//! Indexed keys for what is matched at every synchronization (schema v34).
//!
//! Two readings ran for every organization after each synchronization and
//! read whole tables each time:
//! - matching an application to the CVEs of its product compared
//!   `name_key(product)`, a function no index serves: the whole table of
//!   affected products was read, three times per application. The key is now
//!   stored (`product_key`, `vendor_key`) and indexed;
//! - attaching a CVE change to the projects subscribed to its vendor visited
//!   every subscription of every organization: `subscriptions` had no index
//!   starting with the vendor.

use anyhow::Result;

use crate::db::Database;

const KEY_COLUMNS: &str = r#"
ALTER TABLE affected_products_normalized ADD COLUMN product_key TEXT;
ALTER TABLE affected_products_normalized ADD COLUMN vendor_key TEXT;
"#;

const KEYS_SCHEMA: &str = r#"
-- The names as they are compared (`versions::name_key`), for the rows already there
UPDATE affected_products_normalized
SET product_key = name_key(product), vendor_key = name_key(vendor)
WHERE product_key IS NULL OR (vendor IS NOT NULL AND vendor_key IS NULL);
CREATE INDEX IF NOT EXISTS idx_ap_product_key ON affected_products_normalized(product_key);
CREATE INDEX IF NOT EXISTS idx_ap_vendor_key ON affected_products_normalized(vendor_key, product_key);
CREATE INDEX IF NOT EXISTS idx_subscriptions_vendor ON subscriptions(vendor, product);

INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '34');
"#;

impl Database {
    pub(super) fn migrate_match_keys(&self) -> Result<()> {
        let tx = self.write_tx()?;
        let has_columns: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('affected_products_normalized') WHERE name = 'product_key')",
            [],
            |r| r.get(0),
        )?;
        if !has_columns {
            tx.execute_batch(KEY_COLUMNS)?;
        }
        tx.execute_batch(KEYS_SCHEMA)?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AffectedProduct, Cve};

    fn plan(db: &Database, sql: &str) -> String {
        let mut stmt = db.conn().prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let rows = stmt.query_map([], |r| r.get::<_, String>(3)).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
        rows.join(" | ")
    }

    #[test]
    fn a_project_holds_a_bounded_number_of_subscriptions() {
        let db = Database::open_in_memory().unwrap();
        let alice = db.create_account("alice", None, "h", false).unwrap();
        let org = db.create_org("acme", alice).unwrap();
        let infra = db.create_org_project(org, alice, "infra", None).unwrap();
        let web = db.create_org_project(org, alice, "web", None).unwrap();
        // The limit is a setting of the instance: 500 unless an administrator says otherwise
        let root = crate::db::Actor::user(alice, "alice");
        assert_eq!(db.project_limits().unwrap(), crate::db::ProjectLimits::default());
        let limits = crate::db::ProjectLimits { destinations: 5, subscriptions: 30 };
        assert!(db.set_project_limits(&limits, &root).unwrap());
        assert!(!db.set_project_limits(&limits, &root).unwrap());
        assert_eq!(db.project_limits().unwrap(), limits);
        for out_of_range in [crate::db::ProjectLimits { destinations: 0, ..limits }, crate::db::ProjectLimits { subscriptions: 100_000, ..limits }] {
            assert!(db.set_project_limits(&out_of_range, &root).is_err());
        }
        let logged = db.list_security_events(None, 1).unwrap().remove(0);
        assert_eq!((logged.event.as_str(), logged.detail.as_deref()), ("project_limits", Some("per project: 5 destinations, 30 subscriptions")));
        for n in 0..limits.subscriptions {
            db.subscribe(infra, &format!("vendor-{n}"), "").unwrap();
        }
        // One more is refused, with a message for the person; what is held can be asked again
        let refused = db.subscribe(infra, "one-too-many", "").unwrap_err();
        assert!(refused.is::<crate::db::watchlist::UserFacing>(), "{refused}");
        db.subscribe(infra, "vendor-3", "").unwrap();
        assert_eq!(db.list_subscriptions(infra).unwrap().len() as i64, limits.subscriptions);
        // Lowered under what a project holds: what it has stays, it only cannot add
        db.set_project_limits(&crate::db::ProjectLimits { subscriptions: 10, ..limits }, &root).unwrap();
        assert_eq!(db.list_subscriptions(infra).unwrap().len(), 30);
        assert!(db.subscribe(infra, "another", "").is_err());
        db.set_project_limits(&limits, &root).unwrap();
        // The count is that of the project, and removing one makes room
        db.subscribe(web, "one-too-many", "").unwrap();
        db.unsubscribe(infra, "vendor-3", "").unwrap();
        db.subscribe(infra, "one-too-many", "").unwrap();
    }

    #[test]
    fn version_34_keys_are_stored_filled_and_served_by_indexes() {
        let db = Database::open_in_memory().unwrap();
        assert_eq!(db.schema_version().unwrap(), crate::db::SCHEMA_VERSION);
        let mut cve = Cve::new("CVE-2024-3401".into());
        cve.affected_products.push(AffectedProduct {
            vendor: Some("Sudo_Project".into()),
            product: Some("Sudo-RS".into()),
            version: Some("*".into()),
            cpe: Some("cpe".into()),
            ..Default::default()
        });
        db.upsert_cve(&cve).unwrap();
        // Written with the CVE, as they are compared
        let keys: (String, String) = db
            .conn()
            .query_row("SELECT product_key, vendor_key FROM affected_products_normalized WHERE cve_id = 'CVE-2024-3401'", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!(keys, (crate::versions::name_key("Sudo-RS"), crate::versions::name_key("Sudo_Project")));

        // A database from before: the columns are missing, then filled by the migration
        db.conn()
            .execute_batch(
                "DROP INDEX idx_ap_product_key; DROP INDEX idx_ap_vendor_key; DROP INDEX idx_subscriptions_vendor;
                 ALTER TABLE affected_products_normalized DROP COLUMN product_key;
                 ALTER TABLE affected_products_normalized DROP COLUMN vendor_key;
                 UPDATE metadata SET value = '33' WHERE key = 'schema_version';",
            )
            .unwrap();
        db.migrate_match_keys().unwrap();
        assert_eq!(db.schema_version().unwrap(), 34);
        let again: (String, String) = db
            .conn()
            .query_row("SELECT product_key, vendor_key FROM affected_products_normalized WHERE cve_id = 'CVE-2024-3401'", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!(again, keys);
        // Run again, it changes nothing
        db.migrate_match_keys().unwrap();

        // The two readings go through an index instead of reading the table
        let by_product = plan(&db, "SELECT cve_id FROM affected_products_normalized WHERE product_key = 'sudors'");
        assert!(by_product.contains("idx_ap_product_key") && !by_product.contains("SCAN"), "{by_product}");
        let by_vendor = plan(
            &db,
            "SELECT cve_id FROM affected_products_normalized WHERE vendor_key IN ('sudo', 'sudoproject') AND (product_key = 'sudo' OR name_variant(product, 'sudo'))",
        );
        assert!(by_vendor.contains("idx_ap_vendor_key") && !by_vendor.contains("SCAN"), "{by_vendor}");
        let subscribed = plan(&db, &crate::db::SUBSCRIBED_PROJECTS.replace("?1", "'CVE-2024-3401'"));
        assert!(subscribed.contains("idx_ap_cve_id") && subscribed.contains("idx_subscriptions_vendor") && !subscribed.contains("SCAN"), "{subscribed}");
    }
}
