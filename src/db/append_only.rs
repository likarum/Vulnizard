//! The audit of decisions cannot be rewritten in the database (#21, schema v41).
//!
//! The events are chained and their exports signed, so a change shows; these
//! triggers refuse it in the first place, as those of the security log do.
//! An event is written once and linked to the one before; after that nothing
//! of it changes, and it is only removed with its whole organization, which
//! is what deleting an organization does and says.

use anyhow::Result;

use crate::db::Database;

const TRIGGERS: &str = r#"
DROP TRIGGER IF EXISTS watchlist_events_no_update;
DROP TRIGGER IF EXISTS watchlist_events_no_delete;

-- Once linked, an event is what it is. The account that wrote it may be
-- detached from it (`user_id`), which is not part of what is chained.
CREATE TRIGGER watchlist_events_no_update BEFORE UPDATE ON watchlist_events
WHEN OLD.chain IS NOT NULL AND (
       NEW.chain IS NOT OLD.chain OR NEW.id IS NOT OLD.id
    OR NEW.organization_id IS NOT OLD.organization_id OR NEW.project_id IS NOT OLD.project_id
    OR NEW.project_name IS NOT OLD.project_name OR NEW.entry_id IS NOT OLD.entry_id
    OR NEW.cve_id IS NOT OLD.cve_id OR NEW.app_name IS NOT OLD.app_name OR NEW.app_version IS NOT OLD.app_version
    OR NEW.at IS NOT OLD.at OR NEW.kind IS NOT OLD.kind OR NEW.status IS NOT OLD.status
    OR NEW.previous IS NOT OLD.previous OR NEW.actor IS NOT OLD.actor OR NEW.comment IS NOT OLD.comment
    OR NEW.until IS NOT OLD.until OR NEW.since IS NOT OLD.since)
BEGIN SELECT RAISE(ABORT, 'audit events cannot be changed'); END;

-- Removed with its organization only: while the organization exists, no
CREATE TRIGGER watchlist_events_no_delete BEFORE DELETE ON watchlist_events
WHEN EXISTS (SELECT 1 FROM organizations WHERE id = OLD.organization_id)
BEGIN SELECT RAISE(ABORT, 'audit events cannot be removed'); END;

INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '41');
"#;

impl Database {
    pub(super) fn migrate_append_only_audit(&self) -> Result<()> {
        let tx = self.write_tx()?;
        tx.execute_batch(TRIGGERS)?;
        tx.commit()?;
        Ok(())
    }

    /// A test that puts events in the past, or tampers with them to see the
    /// chain break, does what the database now refuses: it lifts the refusal
    #[cfg(test)]
    pub fn rewriting_history(&self) {
        self.conn()
            .execute_batch("DROP TRIGGER IF EXISTS watchlist_events_no_update; DROP TRIGGER IF EXISTS watchlist_events_no_delete;")
            .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Application;

    #[test]
    fn an_audit_event_is_neither_changed_nor_removed_while_its_organization_exists() {
        let db = Database::open_in_memory().unwrap();
        let alice = db.create_account("alice", None, "h", false).unwrap();
        let org = db.create_org("acme", alice).unwrap();
        let project = db.create_org_project(org, alice, "infra", None).unwrap();
        let mut cve = crate::models::Cve::new("CVE-2024-4100".into());
        cve.affected_products.push(crate::models::AffectedProduct {
            vendor: Some("acme".into()),
            product: Some("widget".into()),
            version: Some("*".into()),
            cpe: Some("cpe".into()),
            ..Default::default()
        });
        db.upsert_cve(&cve).unwrap();
        let mut app = Application::new(project, "widget".into());
        app.version = Some("1.0".into());
        app.id = Some(db.create_application(&app).unwrap());
        db.scan_app_for_cves(&app).unwrap();
        let events = || -> i64 { db.conn().query_row("SELECT COUNT(*) FROM watchlist_events", [], |r| r.get(0)).unwrap() };
        assert_eq!(events(), 1);

        for tampering in [
            "UPDATE watchlist_events SET actor = 'someone-else'",
            "UPDATE watchlist_events SET at = '2000-01-01 00:00:00'",
            "UPDATE watchlist_events SET comment = 'added later'",
            "UPDATE watchlist_events SET since = '2000-01-01 00:00:00'",
            "UPDATE watchlist_events SET chain = NULL",
            "UPDATE watchlist_events SET project_name = 'other'",
        ] {
            let refused = db.conn().execute(tampering, []).unwrap_err().to_string();
            assert!(refused.contains("cannot be changed"), "{tampering}: {refused}");
        }
        assert!(db.conn().execute("DELETE FROM watchlist_events", []).unwrap_err().to_string().contains("cannot be removed"));
        assert!(db.check_audit_log(org).unwrap().intact());

        // What the application itself does still works: a new event, and the project deleted
        db.delete_application_by_id(project, app.id.unwrap(), &crate::db::Actor::system("cli")).unwrap();
        assert!(events() > 1);
        let before = events();
        db.delete_project_by_id(project, &crate::db::Actor::system("cli")).unwrap();
        assert_eq!(events(), before, "the history outlives the project");
        assert!(db.check_audit_log(org).unwrap().intact());

        // The organization deleted: its history goes with it, as documented
        db.delete_org(org).unwrap();
        assert_eq!(events(), 0);

        // The migration can run again
        db.conn().execute("UPDATE metadata SET value = '40' WHERE key = 'schema_version'", []).unwrap();
        db.migrate_append_only_audit().unwrap();
        assert_eq!(db.schema_version().unwrap(), 41, "the version of this migration");
    }
}
