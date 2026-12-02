//! Password reset by e-mail (#40, schema v39).
//!
//! A link sent to the address of the account, kept as a hash, good once and
//! for a short time. Only an account that signs in with a password, is not
//! suspended and has an address gets one; an account of an identity provider
//! has no password to reset here. Asking tells nothing: the caller answers
//! the same whether a link was made or not.

use anyhow::Result;
use rusqlite::{params, OptionalExtension};

use crate::db::Database;

/// How long a link works
pub const RESET_TTL_SECS: i64 = 30 * 60;
/// Links one account may be sent within an hour
pub const RESETS_PER_HOUR: i64 = 3;

/// The account a reset link was made for
#[derive(Debug, Clone, PartialEq)]
pub struct ResetTarget {
    pub user_id: i64,
    pub username: String,
    pub email: String,
}

impl Database {
    pub(super) fn migrate_password_resets(&self) -> Result<()> {
        let tx = self.write_tx()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS password_resets (
                 token_hash TEXT PRIMARY KEY,
                 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                 created_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_password_resets_user ON password_resets(user_id);
             INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '39');",
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Records a reset link for the account named by its username or its
    /// address, and says whom to write to. None when nothing is to be sent:
    /// no such account, no password, no address, suspended, an address shared
    /// by several accounts, or too many links asked within the hour.
    pub fn start_password_reset(&self, identifier: &str, token_hash: &str) -> Result<Option<ResetTarget>> {
        let identifier = identifier.trim();
        if identifier.is_empty() {
            return Ok(None);
        }
        let tx = self.write_tx()?;
        tx.execute("DELETE FROM password_resets WHERE expires_at < CAST(strftime('%s','now') AS INTEGER)", [])?;
        let matches: Vec<ResetTarget> = {
            let mut stmt = tx.prepare(
                "SELECT id, username, email FROM users
                 WHERE (username = ?1 COLLATE NOCASE OR email = ?1 COLLATE NOCASE)
                   AND password_hash IS NOT NULL AND disabled = 0
                   AND oidc_subject IS NULL AND provisioned = 0
                   AND email IS NOT NULL AND email != ''
                 LIMIT 2",
            )?;
            let rows = stmt
                .query_map(params![identifier], |r| Ok(ResetTarget { user_id: r.get(0)?, username: r.get(1)?, email: r.get(2)? }))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        let [target] = matches.as_slice() else {
            return Ok(None);
        };
        let recent: i64 = tx.query_row(
            "SELECT COUNT(*) FROM password_resets WHERE user_id = ?1 AND created_at > CAST(strftime('%s','now') AS INTEGER) - 3600",
            params![target.user_id],
            |r| r.get(0),
        )?;
        if recent >= RESETS_PER_HOUR {
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO password_resets (token_hash, user_id, created_at, expires_at)
             VALUES (?1, ?2, CAST(strftime('%s','now') AS INTEGER), CAST(strftime('%s','now') AS INTEGER) + ?3)",
            params![token_hash, target.user_id, RESET_TTL_SECS],
        )?;
        tx.commit()?;
        Ok(Some(target.clone()))
    }

    /// The account of a link that still works, without using the link
    pub fn pending_password_reset(&self, token_hash: &str) -> Result<Option<(i64, String)>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT u.id, u.username FROM password_resets r JOIN users u ON u.id = r.user_id
                 WHERE r.token_hash = ?1 AND r.expires_at >= CAST(strftime('%s','now') AS INTEGER)
                   AND u.disabled = 0 AND u.password_hash IS NOT NULL",
                params![token_hash],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// Uses a link: the password is replaced, which closes the sessions and
    /// revokes the API tokens of the account, and every link of the account is
    /// gone. False when the link no longer works. The second factors are not
    /// touched: the next sign-in still asks for them.
    pub fn finish_password_reset(&self, token_hash: &str, password_hash: &str) -> Result<Option<i64>> {
        let Some((user_id, _)) = self.pending_password_reset(token_hash)? else {
            return Ok(None);
        };
        // Whoever comes first uses the link
        if self.conn().execute("DELETE FROM password_resets WHERE token_hash = ?1", params![token_hash])? == 0 {
            return Ok(None);
        }
        self.set_password(user_id, password_hash)?;
        self.conn().execute("DELETE FROM password_resets WHERE user_id = ?1", params![user_id])?;
        self.log_security_event(&crate::db::Actor::system("system"), Some(user_id), "password_reset_email", None)?;
        Ok(Some(user_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> (Database, i64) {
        let db = Database::open_in_memory().unwrap();
        let alice = db.create_account("alice", Some("alice@example.org"), "old-hash", false).unwrap();
        (db, alice)
    }

    #[test]
    fn a_link_is_made_for_the_username_or_the_address_and_works_once() {
        let (db, alice) = db();
        db.create_api_token(alice, "ci", "token-hash").unwrap();
        let by_name = db.start_password_reset(" Alice ", "h1").unwrap().unwrap();
        assert_eq!(by_name, ResetTarget { user_id: alice, username: "alice".into(), email: "alice@example.org".into() });
        assert!(db.start_password_reset("ALICE@example.org", "h2").unwrap().is_some());

        assert_eq!(db.pending_password_reset("h1").unwrap(), Some((alice, "alice".to_string())));
        assert_eq!(db.pending_password_reset("unknown").unwrap(), None);
        assert_eq!(db.finish_password_reset("h1", "new-hash").unwrap(), Some(alice));
        assert_eq!(db.get_credentials("alice").unwrap().unwrap().1, "new-hash");
        // Used once, and the other link of the account went with it; tokens are revoked
        assert_eq!(db.finish_password_reset("h1", "again").unwrap(), None);
        assert_eq!(db.finish_password_reset("h2", "again").unwrap(), None);
        assert_eq!(db.get_credentials("alice").unwrap().unwrap().1, "new-hash");
        assert!(db.get_token_account("token-hash").unwrap().is_none());
        assert!(db.list_security_events(Some(alice), 5).unwrap().iter().any(|e| e.event == "password_reset_email"));
    }

    #[test]
    fn nothing_is_made_for_who_cannot_reset_a_password_here() {
        let (db, alice) = db();
        // Unknown, without an address, suspended, of an identity provider, an address shared
        assert!(db.start_password_reset("nobody", "h").unwrap().is_none());
        assert!(db.start_password_reset("", "h").unwrap().is_none());
        db.create_account("bob", None, "h", false).unwrap();
        assert!(db.start_password_reset("bob", "h").unwrap().is_none());
        let carol = db.create_account("carol", Some("carol@example.org"), "h", false).unwrap();
        db.create_account("root", Some("root@example.org"), "h", true).unwrap();
        db.set_disabled(carol, true).unwrap();
        assert!(db.start_password_reset("carol", "h").unwrap().is_none());
        db.create_oidc_account("jane", Some("jane@example.org"), "https://id.example.org sub", false, crate::db::Scope::Instance).unwrap();
        assert!(db.start_password_reset("jane", "h").unwrap().is_none());
        db.create_account("twin", Some("alice@example.org"), "h", false).unwrap();
        assert!(db.start_password_reset("alice@example.org", "h").unwrap().is_none());
        // By its name the account is still the only one
        assert!(db.start_password_reset("alice", "h0").unwrap().is_some());

        // So many within the hour, then no more
        for n in 1..RESETS_PER_HOUR {
            assert!(db.start_password_reset("alice", &format!("h{n}")).unwrap().is_some());
        }
        assert!(db.start_password_reset("alice", "one-too-many").unwrap().is_none());

        // A link past its time does not work, and is cleared at the next request
        db.conn().execute("UPDATE password_resets SET expires_at = 1, created_at = 1", []).unwrap();
        assert_eq!(db.pending_password_reset("h0").unwrap(), None);
        assert_eq!(db.finish_password_reset("h0", "new").unwrap(), None);
        assert!(db.start_password_reset("alice", "fresh").unwrap().is_some());
        let left: i64 = db.conn().query_row("SELECT COUNT(*) FROM password_resets", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 1);
        // Suspended meanwhile: the link stops working
        db.create_account("root2", None, "h", true).unwrap();
        db.set_disabled(alice, true).unwrap();
        assert_eq!(db.pending_password_reset("fresh").unwrap(), None);

        // The migration can run again
        db.conn().execute("UPDATE metadata SET value = '38' WHERE key = 'schema_version'", []).unwrap();
        db.migrate_password_resets().unwrap();
        assert_eq!(db.schema_version().unwrap(), 39);
    }
}
