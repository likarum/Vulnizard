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

const KEY_MAX_ORGANIZATIONS: &str = "setting.max_account_organizations";
const KEY_MAX_PROJECTS: &str = "setting.max_organization_projects";
const KEY_MAX_TOKENS: &str = "setting.max_account_tokens";

impl Database {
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
