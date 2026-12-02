//! How much one account or one organization may create: settings of the
//! instance, like the limits of a project (`ProjectLimits`). Without them an
//! account allowed to create organizations could create them without end,
//! and each one costs every page that lists or counts them.

use anyhow::{anyhow, Result};
use rusqlite::params;

use crate::db::Database;

/// Limits on what is created, read from the settings of the instance
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountLimits {
    /// Organizations an account may own
    pub organizations: i64,
    /// Projects an organization may hold
    pub projects: i64,
    /// API tokens an account may hold
    pub tokens: i64,
}

impl Default for AccountLimits {
    fn default() -> Self {
        AccountLimits { organizations: 20, projects: 200, tokens: 20 }
    }
}

impl AccountLimits {
    pub const ORGANIZATIONS: std::ops::RangeInclusive<i64> = 1..=1_000;
    pub const PROJECTS: std::ops::RangeInclusive<i64> = 1..=10_000;
    pub const TOKENS: std::ops::RangeInclusive<i64> = 1..=200;
}

/// Events the history of one project may gain within a day through
/// applications added, removed or changed of version (#129). Each of these
/// writes an event per matching CVE, and nothing else bounded how fast a
/// history, which is never pruned, could be made to grow. Far above what a
/// project writes: an inventory of a thousand packages is a few thousand.
/// Synchronizations and decisions are never refused.
pub const HISTORY_EVENTS_PER_DAY: i64 = 100_000;

const KEY_MAX_ORGANIZATIONS: &str = "setting.max_account_organizations";
const KEY_MAX_PROJECTS: &str = "setting.max_organization_projects";
const KEY_MAX_TOKENS: &str = "setting.max_account_tokens";

impl Database {
    /// Refuses a change of the applications of a project whose history
    /// already gained `HISTORY_EVENTS_PER_DAY` events within a day
    pub(super) fn check_history_room(&self, project_id: i64) -> Result<()> {
        if self.history_gained_within_a_day(project_id, HISTORY_EVENTS_PER_DAY)? {
            return Err(crate::db::watchlist::UserFacing(format!(
                "The history of this project gained more than {HISTORY_EVENTS_PER_DAY} events within a day: \
                 adding, removing and changing applications waits until tomorrow."
            ))
            .into());
        }
        Ok(())
    }

    /// Whether the last `count` events of a project were all written within
    /// a day. Reads `count` rows of an index at most, whatever the history holds.
    fn history_gained_within_a_day(&self, project_id: i64, count: i64) -> Result<bool> {
        use rusqlite::OptionalExtension;
        let oldest_of_the_last: Option<bool> = self
            .conn()
            .query_row(
                "SELECT at > datetime('now', '-1 day') FROM watchlist_events
                 WHERE project_id = ?1 ORDER BY id DESC LIMIT 1 OFFSET ?2",
                params![project_id, count - 1],
                |r| r.get(0),
            )
            .optional()?;
        Ok(oldest_of_the_last.unwrap_or(false))
    }

    pub fn account_limits(&self) -> Result<AccountLimits> {
        let default = AccountLimits::default();
        let stored = |key: &str, range: &std::ops::RangeInclusive<i64>, default: i64| -> Result<i64> {
            Ok(self.get_metadata(key)?.and_then(|v| v.parse::<i64>().ok()).filter(|n| range.contains(n)).unwrap_or(default))
        };
        Ok(AccountLimits {
            organizations: stored(KEY_MAX_ORGANIZATIONS, &AccountLimits::ORGANIZATIONS, default.organizations)?,
            projects: stored(KEY_MAX_PROJECTS, &AccountLimits::PROJECTS, default.projects)?,
            tokens: stored(KEY_MAX_TOKENS, &AccountLimits::TOKENS, default.tokens)?,
        })
    }

    /// Sets the limits. What already exists beyond a lowered limit stays; no
    /// more can be added. A change is written to the security log with its
    /// author; returns false when nothing changed.
    pub fn set_account_limits(&self, limits: &AccountLimits, actor: &crate::db::Actor) -> Result<bool> {
        for (value, range, what) in [
            (limits.organizations, AccountLimits::ORGANIZATIONS, "Organizations per account"),
            (limits.projects, AccountLimits::PROJECTS, "Projects per organization"),
            (limits.tokens, AccountLimits::TOKENS, "API tokens per account"),
        ] {
            if !range.contains(&value) {
                return Err(anyhow!("{what}: {} to {}.", range.start(), range.end()));
            }
        }
        let tx = self.write_tx()?;
        if self.account_limits()? == *limits {
            return Ok(false);
        }
        self.set_metadata(KEY_MAX_ORGANIZATIONS, &limits.organizations.to_string())?;
        self.set_metadata(KEY_MAX_PROJECTS, &limits.projects.to_string())?;
        self.set_metadata(KEY_MAX_TOKENS, &limits.tokens.to_string())?;
        let detail = format!(
            "{} organizations per account, {} projects per organization, {} API tokens per account",
            limits.organizations, limits.projects, limits.tokens
        );
        self.log_security_event(actor, None, "account_limits", Some(&detail))?;
        tx.commit()?;
        Ok(true)
    }

    /// Refuses one more organization to an account that owns as many as allowed
    pub(super) fn check_organization_limit(&self, owner_id: i64) -> Result<()> {
        let limit = self.account_limits()?.organizations;
        let owned: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM memberships WHERE user_id = ?1 AND role = 'owner'",
            params![owner_id],
            |r| r.get(0),
        )?;
        if owned >= limit {
            return Err(anyhow!("An account owns at most {limit} organizations on this instance."));
        }
        Ok(())
    }

    /// Refuses one more project to an organization that holds as many as allowed
    pub(super) fn check_project_limit(&self, org_id: i64) -> Result<()> {
        let limit = self.account_limits()?.projects;
        let held: i64 = self.conn().query_row("SELECT COUNT(*) FROM projects WHERE organization_id = ?1", params![org_id], |r| r.get(0))?;
        if held >= limit {
            return Err(anyhow!("An organization holds at most {limit} projects on this instance."));
        }
        Ok(())
    }

    /// Refuses one more API token to an account that holds as many as allowed
    pub(super) fn check_token_limit(&self, user_id: i64) -> Result<()> {
        let limit = self.account_limits()?.tokens;
        let held: i64 = self.conn().query_row("SELECT COUNT(*) FROM api_tokens WHERE user_id = ?1", params![user_id], |r| r.get(0))?;
        if held >= limit {
            return Err(anyhow!("An account holds at most {limit} API tokens on this instance: delete one first."));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Actor;

    #[test]
    fn what_an_account_and_an_organization_create_is_bounded_by_the_instance() {
        let db = Database::open_in_memory().unwrap();
        let alice = db.create_account("alice", None, "h", false).unwrap();
        let actor = Actor::user(alice, "alice");
        assert_eq!(db.account_limits().unwrap(), AccountLimits::default());
        let small = AccountLimits { organizations: 2, projects: 1, tokens: 1 };
        assert!(db.set_account_limits(&small, &actor).unwrap());
        assert!(!db.set_account_limits(&small, &actor).unwrap());
        assert!(db.set_account_limits(&AccountLimits { organizations: 0, ..small }, &actor).is_err());

        let acme = db.create_org("acme", alice).unwrap();
        db.create_org("other", alice).unwrap();
        assert!(db.create_org("third", alice).unwrap_err().to_string().contains("at most 2 organizations"));
        db.create_org_project(acme, alice, "infra", None).unwrap();
        assert!(db.create_org_project(acme, alice, "web", None).unwrap_err().to_string().contains("at most 1 projects"));
        db.create_api_token(alice, "ci", "hash-1").unwrap();
        assert!(db.create_api_token(alice, "more", "hash-2").unwrap_err().to_string().contains("at most 1 API tokens"));

        // Raised, more is allowed; the change is in the security log
        assert!(db.set_account_limits(&AccountLimits::default(), &actor).unwrap());
        db.create_org("third", alice).unwrap();
        let logged = db.list_security_events(None, 10).unwrap();
        assert!(logged.iter().any(|e| e.event == "account_limits" && e.detail.as_deref().is_some_and(|d| d.starts_with("2 organizations per account"))));
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;
    use crate::models::Application;

    /// #129: the growth of a history through its applications is bounded
    #[test]
    fn the_last_events_of_a_project_tell_how_fast_its_history_grows() {
        let db = Database::open_in_memory().unwrap();
        let alice = db.create_account("alice", None, "h", false).unwrap();
        let org = db.create_org("acme", alice).unwrap();
        let project = db.create_org_project(org, alice, "infra", None).unwrap();
        let other = db.create_org_project(org, alice, "web", None).unwrap();
        for n in 0..6 {
            let mut cve = crate::models::Cve::new(format!("CVE-2024-60{n:02}"));
            cve.affected_products.push(crate::models::AffectedProduct {
                vendor: Some("acme".into()),
                product: Some("widget".into()),
                version: Some("*".into()),
                cpe: Some("cpe".into()),
                ..Default::default()
            });
            db.upsert_cve(&cve).unwrap();
        }
        let mut app = Application::new(project, "widget".into());
        app.version = Some("1.0".into());
        assert_eq!(db.add_application_scanned(&mut app).unwrap(), 6);

        // Six events today: the bound is reached at six, not at seven, and not for another project
        assert!(db.history_gained_within_a_day(project, 6).unwrap());
        assert!(!db.history_gained_within_a_day(project, 7).unwrap());
        assert!(!db.history_gained_within_a_day(other, 1).unwrap());
        // Written two days ago, they no longer count
        db.rewriting_history();
        db.conn().execute("UPDATE watchlist_events SET at = datetime('now', '-2 days')", []).unwrap();
        assert!(!db.history_gained_within_a_day(project, 6).unwrap());
        // Far from the bound, nothing is refused
        db.check_history_room(project).unwrap();
        db.delete_application_by_id(project, app.id.unwrap(), &crate::db::Actor::system("cli")).unwrap();
    }
}
