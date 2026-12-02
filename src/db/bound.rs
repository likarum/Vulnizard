//! Sealed values are bound to where they are stored (#124, schema v42).
//!
//! A value was sealed with the key alone: someone who writes the database
//! without holding the key could move it to another column, or to another
//! account, and have the application read it there as its own. Each value is
//! now sealed with its place (`crate::db::place`), and refused anywhere else.
//! This upgrade seals again, at their place, the values sealed before.
//!
//! A value sealed the old way is still read (a row this pass did not know):
//! the binding holds for what was sealed since.

use anyhow::Result;
use rusqlite::params;

use crate::db::{metadata_place, place, Database};

impl Database {
    pub(super) fn migrate_bound_secrets(&self) -> Result<usize> {
        let mut bound = 0;
        let tx = self.write_tx()?;
        for (table, id, column) in [
            ("destinations", "id", "config"),
            ("inventory_sources", "id", "config"),
            ("oidc_providers", "id", "client_secret"),
            ("mfa_totp", "user_id", "secret"),
            ("sessions", "rowid", "sso_id_token"),
        ] {
            let rows: Vec<(i64, String)> = {
                let mut stmt = tx.prepare(&format!("SELECT {id}, {column} FROM {table} WHERE {column} LIKE 'enc:v1:%'"))?;
                let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
                rows
            };
            for (row, stored) in rows {
                // Unreadable with this key: left as it is, as unusable as it was
                let Ok(plain) = crate::secrets::open(&self.key, "", &stored) else { continue };
                let sealed = self.seal(&place::of(table, column, row), &plain);
                tx.execute(&format!("UPDATE {table} SET {column} = ?1 WHERE {id} = ?2"), params![sealed, row])?;
                bound += 1;
            }
        }
        let settings: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT key, value FROM metadata WHERE value LIKE 'enc:v1:%'")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        for (key, stored) in settings {
            let Ok(plain) = crate::secrets::open(&self.key, "", &stored) else { continue };
            tx.execute("UPDATE metadata SET value = ?1 WHERE key = ?2", params![self.seal(&metadata_place(&key), &plain), key])?;
            bound += 1;
        }
        tx.execute("INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '42')", [])?;
        tx.commit()?;
        Ok(bound)
    }
}

#[cfg(test)]
mod tests {
    use crate::db::{place, Database};

    /// A value as the versions before sealed it: with the key alone
    fn sealed_before(db: &Database, plain: &str) -> String {
        use base64::Engine;
        use chacha20poly1305::aead::{Aead, KeyInit};
        let nonce = [7u8; 24];
        let mut bytes = nonce.to_vec();
        bytes.extend(chacha20poly1305::XChaCha20Poly1305::new((&db.key).into()).encrypt((&nonce).into(), plain.as_bytes()).unwrap());
        format!("enc:v1:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes))
    }

    #[test]
    fn a_sealed_value_is_refused_at_another_place() {
        let db = Database::open_in_memory().unwrap();
        assert_eq!(db.schema_version().unwrap(), crate::db::SCHEMA_VERSION);
        let alice = db.create_account("alice", None, "h", false).unwrap();
        let bob = db.create_account("bob", None, "h", false).unwrap();
        db.begin_totp(alice, "ALICESEED").unwrap();
        db.begin_totp(bob, "BOBSEED").unwrap();
        assert_eq!(db.totp(alice).unwrap().unwrap().0, "ALICESEED");
        // The seed of bob written on the row of alice: not read as hers
        db.conn().execute("UPDATE mfa_totp SET secret = (SELECT secret FROM mfa_totp WHERE user_id = ?2) WHERE user_id = ?1", [alice, bob]).unwrap();
        assert!(db.totp(alice).is_err());
        // A secret of the settings moved to another setting, or to another column: refused too
        db.set_secret("setting.one", "s3cret").unwrap();
        db.conn().execute("INSERT INTO metadata (key, value) SELECT 'setting.two', value FROM metadata WHERE key = 'setting.one'", []).unwrap();
        assert_eq!(db.get_secret("setting.one").unwrap().as_deref(), Some("s3cret"));
        assert!(db.get_secret("setting.two").is_err());
        let moved = db.get_metadata("setting.one").unwrap().unwrap();
        assert!(db.unseal(place::DESTINATION, &moved).is_err());
    }

    #[test]
    fn version_42_seals_again_at_their_place_the_values_sealed_before() {
        let db = Database::open_in_memory().unwrap();
        let alice = db.create_account("alice", None, "h", false).unwrap();
        db.begin_totp(alice, "SEED").unwrap();
        let old = sealed_before(&db, "SEED");
        db.conn().execute("UPDATE mfa_totp SET secret = ?1", [&old]).unwrap();
        db.set_metadata("setting.nvd_api_key", &sealed_before(&db, "key-of-the-nvd")).unwrap();
        db.set_metadata("setting.other", &sealed_before(&Database::open_in_memory().unwrap(), "of another key")).unwrap();
        db.conn().execute("UPDATE metadata SET value = '41' WHERE key = 'schema_version'", []).unwrap();
        // Still read before the upgrade; bound after it, once
        assert_eq!(db.totp(alice).unwrap().unwrap().0, "SEED");
        assert_eq!(db.migrate_bound_secrets().unwrap(), 2);
        assert_eq!(db.migrate_bound_secrets().unwrap(), 0);
        assert_eq!(db.schema_version().unwrap(), 42);
        let stored: String = db.conn().query_row("SELECT secret FROM mfa_totp", [], |r| r.get(0)).unwrap();
        assert!(stored.starts_with("enc:v2:"));
        assert_eq!(db.totp(alice).unwrap().unwrap().0, "SEED");
        assert_eq!(db.get_secret("setting.nvd_api_key").unwrap().as_deref(), Some("key-of-the-nvd"));
        // What this key cannot read stays as it was
        assert!(db.get_metadata("setting.other").unwrap().unwrap().starts_with("enc:v1:"));
    }
}
