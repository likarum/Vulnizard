//! Fields the audit record gained (schema v36).
//!
//! `until`: the last day an accepted risk holds. It was only written in the
//! text of the justification, where a typed "(until …)" could not be told
//! from it. `since`: the first detection of an entry found again after its
//! application was removed while the entry was still to review — the entry
//! keeps its deadline (see `Database::log_detected`).
//!
//! Both are hashed in the chain where they are set (`trail::optional_fields`):
//! the events written before, which do not carry them, verify as they did.

use anyhow::Result;

use crate::db::Database;

const RECORD_INDEX: &str = r#"
-- Finding the last time a CVE was seen in a project, when an entry is created
CREATE INDEX IF NOT EXISTS idx_wevents_cve ON watchlist_events(cve_id, project_id, id);

INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '36');
"#;

impl Database {
    pub(super) fn migrate_record_fields(&self) -> Result<()> {
        let tx = self.write_tx()?;
        for column in ["until", "since"] {
            let has: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('watchlist_events') WHERE name = ?1)",
                [column],
                |r| r.get(0),
            )?;
            if !has {
                tx.execute_batch(&format!("ALTER TABLE watchlist_events ADD COLUMN {column} TEXT;"))?;
            }
        }
        tx.execute_batch(RECORD_INDEX)?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::db::{Actor, Database};
    use crate::models::{AffectedProduct, Application, Cve, CveStatus};

    fn seed(db: &Database, id: &str, product: &str) {
        let mut cve = Cve::new(id.into());
        cve.cvss_v3_score = Some(9.8);
        cve.affected_products.push(AffectedProduct {
            vendor: Some("acme".into()),
            product: Some(product.into()),
            version: Some("*".into()),
            cpe: Some("cpe".into()),
            ..Default::default()
        });
        db.upsert_cve(&cve).unwrap();
    }

    fn track(db: &Database, project: i64, name: &str, version: &str) -> i64 {
        let mut app = Application::new(project, name.to_string());
        app.version = Some(version.into());
        db.add_application_scanned(&mut app).unwrap();
        app.id.unwrap()
    }

    #[test]
    fn an_application_removed_and_added_again_keeps_its_deadlines() {
        let db = Database::open_in_memory().unwrap();
        assert_eq!(db.schema_version().unwrap(), crate::db::SCHEMA_VERSION);
        let alice = db.create_account("alice", None, "h", false).unwrap();
        let acme = db.create_org("acme", alice).unwrap();
        let infra = db.create_org_project(acme, alice, "infra", None).unwrap();
        let actor = Actor::user(alice, "alice");
        seed(&db, "CVE-2024-0001", "widget");
        seed(&db, "CVE-2024-0002", "widget");
        let first = track(&db, infra, "widget", "1.0");
        // Detected 20 days ago: the critical one (7 days to decide) is 13 days late. The other is decided.
        let then = crate::db::days_ago(20);
        db.conn().execute("UPDATE watchlist_entries SET created_at = ?1", [&then]).unwrap();
        db.rewriting_history();
        db.conn().execute("UPDATE watchlist_events SET at = ?1, chain = NULL", [&then]).unwrap();
        db.seal_audit_events().unwrap();
        let decided = db.project_entries_for_cve(infra, "CVE-2024-0002").unwrap()[0].0;
        db.change_entry_status(decided, CveStatus::Treated, &actor, Some("patched")).unwrap();
        let today = chrono::Utc::now().date_naive();
        let overdue = |db: &Database| db.figures(Some(alice), Some(infra), None, 90).unwrap().overdue.total;
        assert_eq!(overdue(&db), 1);

        // Removed, then added again (another version, the CVE still applies): the late entry is still late
        db.delete_application_by_id(infra, first, &actor).unwrap();
        assert_eq!(overdue(&db), 0);
        track(&db, infra, "widget", "1.1");
        assert_eq!(overdue(&db), 1);
        let created = |cve: &str| -> String {
            db.conn().query_row("SELECT created_at FROM watchlist_entries WHERE cve_id = ?1", [cve], |r| r.get(0)).unwrap()
        };
        assert_eq!(created("CVE-2024-0001"), then);
        // What had been decided comes back as a new detection: nobody was late on it
        assert!(created("CVE-2024-0002").starts_with(&today.to_string()));
        // The record says so, in a field of its own, and the history counts the same
        let events = db.lifecycle_events_for(None, Some(infra)).unwrap();
        let again: Vec<_> = events.iter().filter(|e| e.kind == "detected" && e.app_version.as_deref() == Some("1.1")).collect();
        assert_eq!(again.iter().map(|e| (e.cve_id.as_str(), e.since.clone())).collect::<Vec<_>>(), [("CVE-2024-0001", Some(then.clone())), ("CVE-2024-0002", None)]);
        let policies = db.deadline_policies().unwrap();
        let tracks = crate::deadlines::tracks(&events, &policies);
        let back = tracks.iter().find(|t| t.cve_id == "CVE-2024-0001" && t.status.is_some()).unwrap();
        assert_eq!((back.detected, back.overdue_on(today)), (today - chrono::Duration::days(20), true));
        // Removed and added a second time: still the first detection
        let second = db.conn().query_row("SELECT id FROM applications WHERE version = '1.1'", [], |r| r.get(0)).unwrap();
        db.delete_application_by_id(infra, second, &actor).unwrap();
        track(&db, infra, "widget", "1.0");
        assert_eq!((created("CVE-2024-0001"), overdue(&db)), (then, 1));
        // The chain holds with the new field, and breaks if it is rewritten
        assert!(db.check_audit_log(acme).unwrap().intact());
        db.rewriting_history();
        db.conn().execute("UPDATE watchlist_events SET since = '2020-01-01 00:00:00' WHERE since IS NOT NULL", []).unwrap();
        assert!(!db.check_audit_log(acme).unwrap().intact());
    }

    #[test]
    fn the_end_of_an_acceptance_is_a_field_of_the_record() {
        let db = Database::open_in_memory().unwrap();
        let alice = db.create_account("alice", None, "h", false).unwrap();
        let acme = db.create_org("acme", alice).unwrap();
        let infra = db.create_org_project(acme, alice, "infra", None).unwrap();
        let actor = Actor::user(alice, "alice");
        seed(&db, "CVE-2024-0001", "widget");
        track(&db, infra, "widget", "1.0");
        let entry = db.project_entries_for_cve(infra, "CVE-2024-0001").unwrap()[0].0;
        let day = chrono::Utc::now().date_naive() + chrono::Duration::days(60);
        // Someone types what the record used to append: it stays what was typed
        db.decide_entry(entry, CveStatus::Accepted, &actor, Some("isolated (until 2099-01-01)"), Some(day)).unwrap();
        let events = db.lifecycle_events_for(None, Some(infra)).unwrap();
        let decision = events.last().unwrap();
        assert_eq!((decision.comment.as_deref(), decision.until.clone()), (Some("isolated (until 2099-01-01)"), Some(day.to_string())));
        assert_eq!(decision.justification(), format!("isolated (until 2099-01-01) (until {day})"));
        // Hashed with the rest: changing the day breaks the chain, and an event written
        // before the field existed (none set) verifies as it did
        assert!(db.check_audit_log(acme).unwrap().intact());
        let export = db.export_audit_log(acme, "acme").unwrap();
        assert!(serde_json::to_string(&export).unwrap().contains(&format!("\"until\":\"{day}\"")));
        db.rewriting_history();
        db.conn().execute("UPDATE watchlist_events SET until = '2099-01-01' WHERE until IS NOT NULL", []).unwrap();
        assert!(!db.check_audit_log(acme).unwrap().intact());
    }

    #[test]
    fn a_check_of_the_chain_goes_on_from_where_the_last_one_stopped() {
        let db = Database::open_in_memory().unwrap();
        let alice = db.create_account("alice", None, "h", false).unwrap();
        let acme = db.create_org("acme", alice).unwrap();
        let infra = db.create_org_project(acme, alice, "infra", None).unwrap();
        let actor = Actor::user(alice, "alice");
        seed(&db, "CVE-2024-0001", "widget");
        seed(&db, "CVE-2024-0002", "widget");
        track(&db, infra, "widget", "1.0");
        let (check, tip) = db.check_audit_log_from(acme, None).unwrap();
        let tip = tip.unwrap();
        assert_eq!((check.entries, check.intact(), tip.entries), (2, true, 2));
        // Two more events: the check reads those two only, and counts all four
        for cve in ["CVE-2024-0001", "CVE-2024-0002"] {
            let entry = db.project_entries_for_cve(infra, cve).unwrap()[0].0;
            db.change_entry_status(entry, CveStatus::Treated, &actor, None).unwrap();
        }
        let (check, next) = db.check_audit_log_from(acme, Some(&tip)).unwrap();
        assert_eq!((check.entries, check.intact(), next.as_ref().map(|t| t.entries)), (4, true, Some(4)));
        assert_eq!(check, db.check_audit_log(acme).unwrap());
        // One of the new ones rewritten: found from the tip, at its place in the whole log
        db.rewriting_history();
        db.conn().execute("UPDATE watchlist_events SET comment = 'rewritten' WHERE id = (SELECT MAX(id) FROM watchlist_events)", []).unwrap();
        let (broken, none) = db.check_audit_log_from(acme, Some(&tip)).unwrap();
        assert_eq!((broken.broken_at.map(|(position, _)| position), none), (Some(4), None));
        // An export written as text is the signed export, and verifies
        db.rewriting_history();
        db.conn().execute("UPDATE watchlist_events SET comment = NULL WHERE comment = 'rewritten'", []).unwrap();
        let text = db.export_audit_text(acme, "acme", crate::trail::ExportFormat::Json).unwrap().text;
        let export: crate::trail::Export = serde_json::from_str(&text).unwrap();
        assert_eq!((export.count, export.entries.len()), (4, 4));
        assert!(crate::trail::verify(&export, Some(&db.log_key_fingerprint().unwrap())).is_ok());
        let csv = db.export_audit_text(acme, "acme", crate::trail::ExportFormat::Csv).unwrap().text;
        assert_eq!(csv.lines().count(), 5);
        assert!(csv.starts_with("id,organization_id,project,entry_id,cve_id,app_name,app_version,at,kind,status,previous,actor,comment,until,since,chain\n"));
    }

    #[test]
    fn version_36_adds_the_fields_once() {
        let db = Database::open_in_memory().unwrap();
        // Back to v35: the triggers of v41, which name these columns, are not there yet
        db.rewriting_history();
        db.conn()
            .execute_batch(
                "DROP INDEX idx_wevents_cve;
                 ALTER TABLE watchlist_events DROP COLUMN until;
                 ALTER TABLE watchlist_events DROP COLUMN since;
                 UPDATE metadata SET value = '35' WHERE key = 'schema_version';",
            )
            .unwrap();
        db.migrate_record_fields().unwrap();
        db.migrate_record_fields().unwrap();
        assert_eq!(db.schema_version().unwrap(), 36);
    }
}
