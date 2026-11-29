//! New CVEs of the tracked applications as a notification (schema v32).
//!
//! A CVE that starts to affect a tracked application enters the list to
//! review. Since v32 it is also an event, `tracked`, that the destinations
//! covering the project send like the changes of the subscriptions: by their
//! scope, the event types they are set to and their minimum CVSS.
//!
//! Only what the rescan of a synchronization cycle finds is sent. The entries
//! created when a person or a program adds an application or changes its
//! version are not: whoever did it is told how many there are.

use anyhow::Result;
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use std::collections::BTreeMap;

use crate::db::{Database, Notification};

/// Event type of a new CVE on a tracked application
pub const TRACKED_EVENT: &str = "tracked";

const TRACKED_SCHEMA: &str = r#"
-- A destination that sends the new CVEs of the subscriptions sends those of
-- the tracked applications as well; the others keep what they were set to
UPDATE destinations SET events = json_insert(events, '$[#]', 'tracked')
WHERE json_valid(events)
  AND EXISTS (SELECT 1 FROM json_each(destinations.events) WHERE value = 'created')
  AND NOT EXISTS (SELECT 1 FROM json_each(destinations.events) WHERE value = 'tracked');

INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '32');
"#;

/// A CVE that started to affect a tracked application
#[derive(Debug, Clone, Serialize)]
pub struct TrackedEntry {
    pub cve_id: String,
    pub application: String,
    pub version: Option<String>,
    pub cvss: Option<f64>,
    pub kev: bool,
    pub description: Option<String>,
}

/// The new entries of a project to send through one destination covering it
#[derive(Debug, Clone)]
pub struct TrackedDispatch {
    pub notification: Notification,
    pub org: String,
    pub project: String,
    pub entries: Vec<TrackedEntry>,
}

fn destination_takes(n: &Notification, entry: &TrackedEntry) -> bool {
    let cvss_ok = match n.min_cvss {
        Some(min) if min > 0.0 => entry.cvss.is_some_and(|s| s >= min),
        _ => true,
    };
    cvss_ok && n.events.iter().any(|e| e == TRACKED_EVENT)
}

impl Database {
    pub(super) fn migrate_tracked_event(&self) -> Result<()> {
        let tx = self.write_tx()?;
        tx.execute_batch(TRACKED_SCHEMA)?;
        tx.commit()?;
        Ok(())
    }

    /// What to send for the entries a rescan created: per project, one batch
    /// for each enabled destination covering it that sends this event, with
    /// the entries at or above its minimum CVSS, worst first. Entries already
    /// decided (a risk carried over from another version) are left out.
    pub fn tracked_dispatches(&self, entry_ids: &[i64]) -> Result<Vec<TrackedDispatch>> {
        let mut per_project: BTreeMap<i64, Vec<TrackedEntry>> = BTreeMap::new();
        {
            let mut entry = self.conn().prepare(
                "SELECT a.project_id, w.cve_id, a.name, a.version, c.cvss_v3_score,
                        COALESCE(c.kev_known_exploited, 0), c.description
                 FROM watchlist_entries w
                 JOIN applications a ON a.id = w.app_id
                 LEFT JOIN cves c ON c.cve_id = w.cve_id
                 WHERE w.id = ?1 AND w.status = 'untreated'",
            )?;
            for id in entry_ids {
                let found = entry
                    .query_row(params![id], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            TrackedEntry {
                                cve_id: r.get(1)?,
                                application: r.get(2)?,
                                version: r.get(3)?,
                                cvss: r.get(4)?,
                                kev: r.get::<_, i64>(5)? != 0,
                                description: r.get(6)?,
                            },
                        ))
                    })
                    .optional()?;
                if let Some((project_id, entry)) = found {
                    per_project.entry(project_id).or_default().push(entry);
                }
            }
        }

        let mut dispatches = Vec::new();
        for (project_id, mut entries) in per_project {
            // Known exploited first, then by score: a message lists only the first ones
            entries.sort_by(|a, b| {
                b.kev
                    .cmp(&a.kev)
                    .then(b.cvss.unwrap_or(-1.0).total_cmp(&a.cvss.unwrap_or(-1.0)))
                    .then(a.cve_id.cmp(&b.cve_id))
            });
            let (org, project): (String, String) = self.conn().query_row(
                "SELECT COALESCE(o.name, ''), p.name FROM projects p
                 LEFT JOIN organizations o ON o.id = p.organization_id WHERE p.id = ?1",
                params![project_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            for notification in self.list_notifications(project_id)? {
                if !notification.enabled {
                    continue;
                }
                let taken: Vec<TrackedEntry> =
                    entries.iter().filter(|e| destination_takes(&notification, e)).cloned().collect();
                if !taken.is_empty() {
                    dispatches.push(TrackedDispatch {
                        notification,
                        org: org.clone(),
                        project: project.clone(),
                        entries: taken,
                    });
                }
            }
        }
        Ok(dispatches)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AffectedProduct, Application, Cve};
    use serde_json::json;

    fn seed(db: &Database, id: &str, product: &str, cvss: Option<f64>) {
        let mut cve = Cve::new(id.into());
        cve.description = Some("Flaw".into());
        cve.cvss_v3_score = cvss;
        cve.affected_products.push(AffectedProduct {
            vendor: Some("acme".into()),
            product: Some(product.into()),
            version: Some("*".into()),
            cpe: Some("cpe".into()),
            ..Default::default()
        });
        db.upsert_cve(&cve).unwrap();
    }

    fn track(db: &Database, project: i64, name: &str) -> i64 {
        let mut app = Application::new(project, name.to_string());
        app.version = Some("1.0".into());
        db.add_application_scanned(&mut app).unwrap();
        app.id.unwrap()
    }

    /// (organization/project, destination, CVEs) of each batch, in the order they leave
    fn sent(dispatches: &[TrackedDispatch]) -> Vec<(String, String, Vec<String>)> {
        dispatches
            .iter()
            .map(|d| {
                (
                    format!("{}/{}", d.org, d.project),
                    d.notification.name.clone(),
                    d.entries.iter().map(|e| e.cve_id.clone()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn what_a_rescan_finds_leaves_by_the_destinations_covering_the_project() {
        let db = Database::open_in_memory().unwrap();
        let alice = db.create_account("alice", None, "h", false).unwrap();
        let acme = db.create_org("acme", alice).unwrap();
        let infra = db.create_org_project(acme, alice, "infra", None).unwrap();
        let beta = db.create_org("beta", alice).unwrap();
        let edge = db.create_org_project(beta, alice, "edge", None).unwrap();
        let hook = json!({ "url": "https://example.org/h" });
        let team = db.create_destination("organization", Some(acme), "team", "webhook", &hook, false).unwrap();
        let solo = db.create_destination("project", Some(edge), "solo", "webhook", &hook, false).unwrap();

        // What an application matches when it is added is told to whoever adds it, not sent
        seed(&db, "CVE-2024-0001", "widget", Some(5.0));
        track(&db, infra, "widget");
        track(&db, edge, "gadget");
        let found = db.rescan_all_applications().unwrap();
        assert!(found.is_empty());
        assert!(db.tracked_dispatches(&found).unwrap().is_empty());

        // New CVEs of both applications: each goes to the destinations of its own project,
        // the known exploited one first, then by score
        seed(&db, "CVE-2024-0002", "widget", Some(6.0));
        seed(&db, "CVE-2024-0003", "widget", Some(9.8));
        seed(&db, "CVE-2024-0004", "gadget", None);
        let mut exploited = Cve::new("CVE-2024-0005".into());
        exploited.kev_known_exploited = true;
        exploited.cvss_v3_score = Some(4.0);
        exploited.affected_products.push(AffectedProduct {
            vendor: Some("acme".into()),
            product: Some("widget".into()),
            version: Some("*".into()),
            cpe: Some("cpe".into()),
            ..Default::default()
        });
        db.upsert_cve(&exploited).unwrap();
        let found = db.rescan_all_applications().unwrap();
        assert_eq!(found.len(), 4);
        let dispatches = db.tracked_dispatches(&found).unwrap();
        let cves = |ids: &[&str]| ids.iter().map(|id| id.to_string()).collect::<Vec<_>>();
        assert_eq!(
            sent(&dispatches),
            [
                ("acme/infra".to_string(), "team".to_string(), cves(&["CVE-2024-0005", "CVE-2024-0003", "CVE-2024-0002"])),
                ("beta/edge".to_string(), "solo".to_string(), cves(&["CVE-2024-0004"])),
            ]
        );
        let first = &dispatches[0].entries[0];
        assert_eq!((first.application.as_str(), first.version.as_deref(), first.kev), ("widget", Some("1.0"), true));
        // Found once: the next rescan has nothing new
        assert!(db.rescan_all_applications().unwrap().is_empty());

        // The settings of the destination are obeyed: minimum CVSS (an entry without a score
        // is under any minimum), the event unchecked, the destination disabled
        db.update_destination_settings(team, &[TRACKED_EVENT.into()], Some(7.0), true, None).unwrap();
        db.update_destination_settings(solo, &[TRACKED_EVENT.into()], Some(0.1), true, None).unwrap();
        assert_eq!(
            sent(&db.tracked_dispatches(&found).unwrap()),
            [("acme/infra".to_string(), "team".to_string(), cves(&["CVE-2024-0003"]))]
        );
        db.update_destination_settings(team, &["created".into(), "kev".into()], None, true, None).unwrap();
        db.update_destination_settings(solo, &crate::db::all_events(), None, false, None).unwrap();
        assert!(db.tracked_dispatches(&found).unwrap().is_empty());

        // An entry decided meanwhile is no longer news
        db.update_destination_settings(solo, &crate::db::all_events(), None, true, None).unwrap();
        let entry = db.project_entries_for_cve(edge, "CVE-2024-0004").unwrap()[0].0;
        let actor = crate::db::Actor::user(alice, "alice");
        db.change_entry_status(entry, crate::models::CveStatus::Treated, &actor, None).unwrap();
        assert!(db.tracked_dispatches(&found).unwrap().is_empty());
    }

    #[test]
    fn version_32_destinations_sending_new_cves_send_those_of_tracked_applications() {
        let db = Database::open_in_memory().unwrap();
        let hook = json!({ "url": "https://example.org/h" });
        let events_of = |id: i64| db.get_destination(id).unwrap().unwrap().events;
        let with = |name: &str, events: &[&str]| {
            let id = db.create_destination("instance", None, name, "webhook", &hook, false).unwrap();
            let events: Vec<String> = events.iter().map(|e| e.to_string()).collect();
            db.update_destination_settings(id, &events, None, true, None).unwrap();
            id
        };
        // As they were before v32: no destination knew the event
        let news = with("news", &["created", "kev"]);
        let scores = with("scores", &["metrics"]);
        let silent = with("silent", &[]);
        db.conn().execute("UPDATE metadata SET value = '31' WHERE key = 'schema_version'", []).unwrap();

        db.migrate_tracked_event().unwrap();
        assert_eq!(db.schema_version().unwrap(), 32);
        db.conn().execute("UPDATE metadata SET value = '34' WHERE key = 'schema_version'", []).unwrap();
        assert_eq!(events_of(news), ["created", "kev", "tracked"]);
        assert_eq!(events_of(scores), ["metrics"]);
        assert!(events_of(silent).is_empty());
        // Run again, it adds nothing twice
        db.migrate_tracked_event().unwrap();
        assert_eq!(events_of(news), ["created", "kev", "tracked"]);
        // A new destination sends every event, this one included
        let fresh = db.create_destination("instance", None, "fresh", "webhook", &hook, false).unwrap();
        assert!(events_of(fresh).iter().any(|e| e == TRACKED_EVENT));
    }
}
