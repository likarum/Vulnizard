//! Accounts that stopped being used are suspended (#89).
//!
//! An instance setting, in months (0: never). An account is active when it
//! signed in, holds a session still open, used one of its API tokens (API or
//! MCP), or was created or changed by an administrator, within that time.
//! Accounts whose state comes from an identity provider (single sign-on,
//! provisioning) are left to it, and the last administrator able to sign in
//! is never suspended. A suspended account loses its API tokens; an
//! administrator resumes it, which counts as a change and gives it the whole
//! delay again.

use anyhow::{anyhow, Result};
use chrono::{DateTime, Months, Utc};
use rusqlite::params;

use crate::db::{Actor, Database};

const KEY_MONTHS: &str = "setting.suspend_inactive_months";
/// The longest delay that can be set (ten years)
pub const MAX_INACTIVITY_MONTHS: u32 = 120;

impl Database {
    /// Months without activity after which an account is suspended (0: never)
    pub fn inactivity_months(&self) -> Result<u32> {
        Ok(self.get_metadata(KEY_MONTHS)?.and_then(|v| v.parse().ok()).unwrap_or(0))
    }

    /// Sets the delay; true when it changed. Written in the security log.
    pub fn set_inactivity_months(&self, months: u32, actor: &Actor) -> Result<bool> {
        if months > MAX_INACTIVITY_MONTHS {
            return Err(anyhow!("The delay is at most {MAX_INACTIVITY_MONTHS} months"));
        }
        let before = self.inactivity_months()?;
        if before == months {
            return Ok(false);
        }
        self.set_metadata(KEY_MONTHS, &months.to_string())?;
        let say = |months: u32| if months == 0 { "never".to_string() } else { format!("{months} months") };
        self.log_security_event(actor, None, "inactivity_delay", Some(&format!("{} -> {}", say(before), say(months))))?;
        Ok(true)
    }

    /// Suspends the accounts that were not used for the delay set, and gives
    /// their names. Nothing happens while the delay is 0.
    pub fn suspend_inactive(&self, now: DateTime<Utc>) -> Result<Vec<String>> {
        let months = self.inactivity_months()?;
        let Some(cutoff) = (months > 0).then(|| now.checked_sub_months(Months::new(months))).flatten() else {
            return Ok(Vec::new());
        };
        let stamp = |at: DateTime<Utc>| at.format("%Y-%m-%d %H:%M:%S").to_string();
        // Administrators last: when several are idle, the one that must stay is among them
        let idle: Vec<(i64, String)> = {
            let mut stmt = self.conn().prepare(
                "SELECT u.id, u.username FROM users u
                 WHERE u.disabled = 0 AND u.password_hash IS NOT NULL
                   AND u.oidc_subject IS NULL AND u.provisioned = 0
                   AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.user_id = u.id AND s.expires_at > ?1)
                   AND MAX(COALESCE(u.last_login_at, ''), COALESCE(u.created_at, ''), COALESCE(u.updated_at, ''),
                           COALESCE((SELECT MAX(t.last_used_at) FROM api_tokens t WHERE t.user_id = u.id), '')) < ?2
                 ORDER BY u.is_admin, u.id",
            )?;
            let rows = stmt
                .query_map(params![now.timestamp(), stamp(cutoff)], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        let actor = Actor::system("system");
        let mut suspended = Vec::new();
        for (id, username) in idle {
            // Refused for the last administrator able to sign in: it stays
            if self.set_disabled(id, true).is_err() {
                continue;
            }
            self.conn().execute("DELETE FROM api_tokens WHERE user_id = ?1", params![id])?;
            self.log_security_event(&actor, Some(id), "account_suspended", Some(&format!("not used for {months} months")))?;
            suspended.push(username);
        }
        Ok(suspended)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aged(db: &Database, id: i64, months_ago: u32) {
        let at = (Utc::now() - Months::new(months_ago)).format("%Y-%m-%d %H:%M:%S").to_string();
        db.conn()
            .execute("UPDATE users SET created_at = ?2, updated_at = ?2, last_login_at = NULL WHERE id = ?1", params![id, at])
            .unwrap();
    }

    fn disabled(db: &Database, id: i64) -> bool {
        db.conn().query_row("SELECT disabled FROM users WHERE id = ?1", [id], |r| r.get(0)).unwrap()
    }

    #[test]
    fn accounts_not_used_for_the_delay_are_suspended_and_lose_their_tokens() {
        let db = Database::open_in_memory().unwrap();
        let root = db.create_account("root", None, "h", true).unwrap();
        let idle = db.create_account("idle", None, "h", false).unwrap();
        let recent = db.create_account("recent", None, "h", false).unwrap();
        let by_token = db.create_account("by-token", None, "h", false).unwrap();
        let in_session = db.create_account("in-session", None, "h", false).unwrap();
        for id in [root, idle, by_token, in_session] {
            aged(&db, id, 7);
        }
        aged(&db, recent, 5);
        db.create_api_token(idle, "old", "hash-idle").unwrap();
        db.create_api_token(by_token, "ci", "hash-ci").unwrap();
        db.conn().execute("UPDATE api_tokens SET last_used_at = datetime('now', '-3 days') WHERE token_hash = 'hash-ci'", []).unwrap();
        db.conn()
            .execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ('s', ?1, CAST(strftime('%s','now') AS INTEGER) + 3600)",
                [in_session],
            )
            .unwrap();

        // No delay set: nothing happens
        assert!(db.suspend_inactive(Utc::now()).unwrap().is_empty());

        assert!(db.set_inactivity_months(6, &Actor::system("test")).unwrap());
        assert!(!db.set_inactivity_months(6, &Actor::system("test")).unwrap());
        assert!(db.set_inactivity_months(MAX_INACTIVITY_MONTHS + 1, &Actor::system("test")).is_err());

        // The only administrator is idle too: it stays
        assert_eq!(db.suspend_inactive(Utc::now()).unwrap(), ["idle"]);
        assert!(disabled(&db, idle) && !disabled(&db, root));
        for id in [recent, by_token, in_session] {
            assert!(!disabled(&db, id));
        }
        let tokens = |id: i64| -> i64 { db.conn().query_row("SELECT COUNT(*) FROM api_tokens WHERE user_id = ?1", [id], |r| r.get(0)).unwrap() };
        assert_eq!((tokens(idle), tokens(by_token)), (0, 1));
        let events = db.list_security_events(Some(idle), 5).unwrap();
        assert!(events.iter().any(|e| e.event == "account_suspended" && e.detail.as_deref() == Some("not used for 6 months")));

        // Run again: nothing more. Resumed by an administrator: the delay starts over
        assert!(db.suspend_inactive(Utc::now()).unwrap().is_empty());
        db.set_disabled(idle, false).unwrap();
        assert!(db.suspend_inactive(Utc::now()).unwrap().is_empty());
        assert!(!disabled(&db, idle));
    }

    #[test]
    fn accounts_of_an_identity_provider_and_the_last_administrator_are_left_alone() {
        let db = Database::open_in_memory().unwrap();
        let root = db.create_account("root", None, "h", true).unwrap();
        let second = db.create_account("second", None, "h", true).unwrap();
        let sso = db.create_oidc_account("jane", None, "https://id.example.org sub", false, crate::db::Scope::Instance).unwrap();
        let scim = db.create_account("provided", None, "h", false).unwrap();
        db.conn().execute("UPDATE users SET provisioned = 1 WHERE id = ?1", [scim]).unwrap();
        for id in [root, second, sso, scim] {
            aged(&db, id, 13);
        }
        db.set_inactivity_months(12, &Actor::system("test")).unwrap();
        // Two idle administrators: one goes, the last one able to sign in stays
        assert_eq!(db.suspend_inactive(Utc::now()).unwrap(), ["root"]);
        assert!(disabled(&db, root) && !disabled(&db, second) && !disabled(&db, sso) && !disabled(&db, scim));
        assert!(db.suspend_inactive(Utc::now()).unwrap().is_empty());
    }
}
