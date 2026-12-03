//! Daily digest of the remediation deadlines (schema v35).
//!
//! An entry to review becomes overdue with the calendar: nothing happens to
//! it that could be an event. So the destinations that send the `overdue`
//! event are told once a day, for as long as there is something to tell:
//! everything that is past its deadline, and what will be within
//! `DUE_SOON_DAYS`, in the projects each of them covers.
//!
//! One message per destination and per day, whatever the number of entries,
//! applications or projects: a destination of the instance gets a single
//! message that lists its projects one after the other. The day a destination
//! was last told is kept on the destination; a digest that could not be sent
//! is tried again at the next hourly review.

use anyhow::Result;
use chrono::NaiveDate;
use rusqlite::params;
use serde::Serialize;
use std::collections::BTreeMap;

use crate::db::{Database, Notification};

/// Event type of the daily digest of deadlines
pub const OVERDUE_EVENT: &str = "overdue";

/// Days before its deadline an entry is announced as due soon
pub const DUE_SOON_DAYS: i64 = 3;

/// Hour of the day (UTC) from which the digest of the day leaves: the first
/// hourly review at or after it sends it
pub const DIGEST_HOUR_UTC: u32 = 7;

const OVERDUE_COLUMN: &str = r#"
-- Day (UTC) the destination last received the digest of deadlines
ALTER TABLE destinations ADD COLUMN overdue_digest_day TEXT;
"#;

const OVERDUE_SCHEMA: &str = r#"
-- A destination that is told of the new CVEs of tracked applications is told of
-- their deadlines as well; the others keep what they were set to
UPDATE destinations SET events = json_insert(events, '$[#]', 'overdue')
WHERE json_valid(events)
  AND EXISTS (SELECT 1 FROM json_each(destinations.events) WHERE value = 'tracked')
  AND NOT EXISTS (SELECT 1 FROM json_each(destinations.events) WHERE value = 'overdue');

INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '35');
"#;

/// An entry to review and where it stands against its deadline
#[derive(Debug, Clone, Serialize)]
pub struct DeadlineItem {
    pub cve_id: String,
    pub application: String,
    pub version: Option<String>,
    pub cvss: Option<f64>,
    pub kev: bool,
    /// Last day to decide (YYYY-MM-DD)
    pub due_at: String,
    /// Days past the deadline; 0 for an entry that is only due soon
    pub overdue_days: i64,
    /// Days left before the deadline (0: today); negative once overdue
    pub days_left: i64,
}

/// What a digest says of one project
#[derive(Debug, Clone, Serialize)]
pub struct ProjectDeadlines {
    pub organization: String,
    pub project: String,
    /// Past their deadline, most overdue first
    pub overdue: Vec<DeadlineItem>,
    /// Due within `DUE_SOON_DAYS`, soonest first
    pub due_soon: Vec<DeadlineItem>,
}

/// The digest of one destination: its projects with something to tell
#[derive(Debug, Clone)]
pub struct OverdueDigest {
    pub notification: Notification,
    pub projects: Vec<ProjectDeadlines>,
}

impl OverdueDigest {
    pub fn overdue(&self) -> usize {
        self.projects.iter().map(|p| p.overdue.len()).sum()
    }

    pub fn due_soon(&self) -> usize {
        self.projects.iter().map(|p| p.due_soon.len()).sum()
    }
}

impl Database {
    pub(super) fn migrate_overdue_digest(&self) -> Result<()> {
        let tx = self.write_tx()?;
        let has_column: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('destinations') WHERE name = 'overdue_digest_day')",
            [],
            |r| r.get(0),
        )?;
        if !has_column {
            tx.execute_batch(OVERDUE_COLUMN)?;
        }
        tx.execute_batch(OVERDUE_SCHEMA)?;
        tx.commit()?;
        Ok(())
    }

    /// The digests to send today: one per enabled destination that sends the
    /// event, has not been told today, and covers at least one project with an
    /// entry past its deadline or due within `DUE_SOON_DAYS`, at or above its
    /// minimum CVSS. Nothing is written: `overdue_digest_sent` records a digest
    /// once it has left.
    pub fn overdue_digests(&self, today: NaiveDate) -> Result<Vec<OverdueDigest>> {
        let policies = self.deadline_policies()?;
        // What each project has to tell, read once: one short line per entry to review
        let mut per_project: BTreeMap<i64, ProjectDeadlines> = BTreeMap::new();
        {
            let mut stmt = self.conn().prepare(
                "SELECT a.project_id, COALESCE(o.name, ''), p.name, w.cve_id, a.name, a.version,
                        c.cvss_v3_score, COALESCE(c.kev_known_exploited, 0), w.created_at
                 FROM watchlist_entries w
                 JOIN applications a ON a.id = w.app_id
                 JOIN projects p ON p.id = a.project_id
                 LEFT JOIN organizations o ON o.id = p.organization_id
                 LEFT JOIN cves c ON c.cve_id = w.cve_id
                 WHERE w.status = 'untreated' AND p.archived_at IS NULL",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let (cvss, kev): (Option<f64>, bool) = (r.get(6)?, r.get::<_, i64>(7)? != 0);
                let Some(deadline) = policies.deadline(r.get_ref(1)?.as_str()?, r.get_ref(8)?.as_str()?, None, cvss, kev, today) else {
                    continue;
                };
                let days_left = deadline.days_left().unwrap_or(0);
                if days_left > DUE_SOON_DAYS {
                    continue;
                }
                let item = DeadlineItem {
                    cve_id: r.get(3)?,
                    application: r.get(4)?,
                    version: r.get(5)?,
                    cvss,
                    kev,
                    due_at: deadline.due.to_string(),
                    overdue_days: deadline.overdue_days(),
                    days_left,
                };
                let project = per_project.entry(r.get(0)?).or_insert_with(|| ProjectDeadlines {
                    organization: String::new(),
                    project: String::new(),
                    overdue: Vec::new(),
                    due_soon: Vec::new(),
                });
                if project.project.is_empty() {
                    project.organization = r.get(1)?;
                    project.project = r.get(2)?;
                }
                if item.overdue_days > 0 { project.overdue.push(item) } else { project.due_soon.push(item) }
            }
        }
        for project in per_project.values_mut() {
            project.overdue.sort_by(|a, b| b.overdue_days.cmp(&a.overdue_days).then(a.cve_id.cmp(&b.cve_id)));
            project.due_soon.sort_by(|a, b| a.days_left.cmp(&b.days_left).then(a.cve_id.cmp(&b.cve_id)));
        }

        // Each destination once, with every project it covers
        let told_today: std::collections::HashSet<i64> = {
            let mut stmt = self.conn().prepare("SELECT id FROM destinations WHERE overdue_digest_day = ?1")?;
            let ids = stmt.query_map(params![today.to_string()], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
            ids
        };
        let mut digests: BTreeMap<i64, OverdueDigest> = BTreeMap::new();
        for (project_id, deadlines) in &per_project {
            for notification in self.list_notifications(*project_id)? {
                if !notification.enabled
                    || told_today.contains(&notification.id)
                    || !notification.events.iter().any(|e| e == OVERDUE_EVENT)
                {
                    continue;
                }
                let taken = |items: &[DeadlineItem]| -> Vec<DeadlineItem> {
                    items
                        .iter()
                        .filter(|i| match notification.min_cvss {
                            Some(min) if min > 0.0 => i.cvss.is_some_and(|s| s >= min),
                            _ => true,
                        })
                        .cloned()
                        .collect()
                };
                let (overdue, due_soon) = (taken(&deadlines.overdue), taken(&deadlines.due_soon));
                if overdue.is_empty() && due_soon.is_empty() {
                    continue;
                }
                digests
                    .entry(notification.id)
                    .or_insert_with(|| OverdueDigest { notification: notification.clone(), projects: Vec::new() })
                    .projects
                    .push(ProjectDeadlines { organization: deadlines.organization.clone(), project: deadlines.project.clone(), overdue, due_soon });
            }
        }
        let mut digests: Vec<OverdueDigest> = digests.into_values().collect();
        for digest in &mut digests {
            digest.projects.sort_by(|a, b| (&a.organization, &a.project).cmp(&(&b.organization, &b.project)));
        }
        Ok(digests)
    }

    /// Records that a destination received the digest of the day: it is not
    /// told again before tomorrow
    pub fn overdue_digest_sent(&self, destination_id: i64, day: NaiveDate) -> Result<()> {
        self.conn().execute("UPDATE destinations SET overdue_digest_day = ?2 WHERE id = ?1", params![destination_id, day.to_string()])?;
        Ok(())
    }
}

/// Day whose digest is due at this moment: today once `DIGEST_HOUR_UTC` has
/// come, nothing before
pub fn digest_day(now: chrono::DateTime<chrono::Utc>) -> Option<NaiveDate> {
    use chrono::Timelike;
    (now.hour() >= DIGEST_HOUR_UTC).then(|| now.date_naive())
}

/// Used by the tests of this module and of the messages
#[cfg(test)]
pub fn days_ago(n: i64) -> String {
    format!("{} 08:00:00", chrono::Utc::now().date_naive() - chrono::Duration::days(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use crate::models::{AffectedProduct, Application, Cve};
    use serde_json::json;

    fn seed(db: &Database, id: &str, product: &str, cvss: Option<f64>) {
        let mut cve = Cve::new(id.into());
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

    fn track(db: &Database, project: i64, name: &str) {
        let mut app = Application::new(project, name.to_string());
        app.version = Some("1.0".into());
        db.add_application_scanned(&mut app).unwrap();
    }

    /// (destination, [(project, overdue CVEs, due-soon CVEs)]) of each digest
    #[allow(clippy::type_complexity)]
    fn told(digests: &[OverdueDigest]) -> Vec<(String, Vec<(String, Vec<String>, Vec<String>)>)> {
        let cves = |items: &[DeadlineItem]| items.iter().map(|i| i.cve_id.clone()).collect::<Vec<_>>();
        digests
            .iter()
            .map(|d| {
                (
                    d.notification.name.clone(),
                    d.projects.iter().map(|p| (format!("{}/{}", p.organization, p.project), cves(&p.overdue), cves(&p.due_soon))).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn each_destination_gets_one_digest_a_day_for_all_it_covers() {
        let db = Database::open_in_memory().unwrap();
        let alice = db.create_account("alice", None, "h", false).unwrap();
        let acme = db.create_org("acme", alice).unwrap();
        let infra = db.create_org_project(acme, alice, "infra", None).unwrap();
        let web = db.create_org_project(acme, alice, "web", None).unwrap();
        let hook = json!({ "url": "https://example.org/h" });
        let everyone = db.create_destination("instance", None, "everyone", "webhook", &hook, false).unwrap();
        let team = db.create_destination("project", Some(web), "web-team", "webhook", &hook, false).unwrap();
        // Critical: 7 days to decide; medium: 90 days
        seed(&db, "CVE-2024-0001", "widget", Some(9.8));
        seed(&db, "CVE-2024-0002", "widget", Some(5.0));
        seed(&db, "CVE-2024-0003", "gadget", Some(9.8));
        seed(&db, "CVE-2024-0004", "gadget", Some(9.8));
        track(&db, infra, "widget");
        track(&db, web, "gadget");
        let today = chrono::Utc::now().date_naive();
        let one = |name: &str| vec![name.to_string()];
        let none: Vec<String> = Vec::new();

        // Detected today: nothing is late, nothing is close
        assert!(db.overdue_digests(today).unwrap().is_empty());

        // 20 days ago in infra: the critical one is 13 days late. In web, one detected 5 days ago
        // is due in 2 days, the other 10 days ago is 3 days late.
        db.conn().execute("UPDATE watchlist_entries SET created_at = ?1 WHERE cve_id IN ('CVE-2024-0001', 'CVE-2024-0002')", [days_ago(20)]).unwrap();
        db.conn().execute("UPDATE watchlist_entries SET created_at = ?1 WHERE cve_id = 'CVE-2024-0003'", [days_ago(5)]).unwrap();
        db.conn().execute("UPDATE watchlist_entries SET created_at = ?1 WHERE cve_id = 'CVE-2024-0004'", [days_ago(10)]).unwrap();
        let digests = db.overdue_digests(today).unwrap();
        // One message per destination: the instance one lists both projects, the project one its own
        assert_eq!(
            told(&digests),
            [
                (
                    "everyone".to_string(),
                    vec![
                        ("acme/infra".to_string(), one("CVE-2024-0001"), none.clone()),
                        ("acme/web".to_string(), one("CVE-2024-0004"), one("CVE-2024-0003")),
                    ]
                ),
                ("web-team".to_string(), vec![("acme/web".to_string(), one("CVE-2024-0004"), one("CVE-2024-0003"))]),
            ]
        );
        let late = &digests[0].projects[0].overdue[0];
        assert_eq!((late.overdue_days, late.application.as_str(), late.due_at.clone()), (13, "widget", (today - Duration::days(13)).to_string()));
        assert_eq!(digests[0].projects[1].due_soon[0].days_left, 2);
        assert_eq!((digests[0].overdue(), digests[0].due_soon()), (2, 1));

        // Told today, a destination is not told again today; tomorrow it is, for as long as it lasts
        db.overdue_digest_sent(everyone, today).unwrap();
        assert_eq!(told(&db.overdue_digests(today).unwrap()).iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["web-team"]);
        let tomorrow = today + Duration::days(1);
        let again = db.overdue_digests(tomorrow).unwrap();
        assert_eq!(again.len(), 2);
        assert_eq!(again[0].projects[0].overdue[0].overdue_days, 14);

        // A decision takes the entry out of the digest; nothing left to tell, no message
        let actor = crate::db::Actor::user(alice, "alice");
        for cve in ["CVE-2024-0003", "CVE-2024-0004"] {
            let entry = db.project_entries_for_cve(web, cve).unwrap()[0].0;
            db.change_entry_status(entry, crate::models::CveStatus::Treated, &actor, None).unwrap();
        }
        assert_eq!(told(&db.overdue_digests(tomorrow).unwrap()), [("everyone".to_string(), vec![("acme/infra".to_string(), one("CVE-2024-0001"), none.clone())])]);

        // The settings of a destination are obeyed: minimum score, event unchecked, disabled
        db.update_destination_settings(everyone, &[OVERDUE_EVENT.into()], Some(9.9), true, None).unwrap();
        assert!(db.overdue_digests(tomorrow).unwrap().is_empty());
        db.update_destination_settings(everyone, &["tracked".into()], None, true, None).unwrap();
        db.update_destination_settings(team, &crate::db::all_events(), None, false, None).unwrap();
        assert!(db.overdue_digests(tomorrow).unwrap().is_empty());
    }

    #[test]
    fn the_digest_of_the_day_leaves_from_its_hour() {
        use chrono::TimeZone;
        let at = |hour: u32| chrono::Utc.with_ymd_and_hms(2026, 12, 1, hour, 30, 0).unwrap();
        assert_eq!(digest_day(at(DIGEST_HOUR_UTC - 1)), None);
        assert_eq!(digest_day(at(DIGEST_HOUR_UTC)), Some(NaiveDate::from_ymd_opt(2026, 12, 1).unwrap()));
        assert_eq!(digest_day(at(23)), Some(NaiveDate::from_ymd_opt(2026, 12, 1).unwrap()));
    }

    #[test]
    fn version_35_destinations_told_of_tracked_cves_get_the_digest() {
        let db = Database::open_in_memory().unwrap();
        assert_eq!(db.schema_version().unwrap(), crate::db::SCHEMA_VERSION);
        let hook = json!({ "url": "https://example.org/h" });
        let with = |name: &str, events: &[&str]| {
            let id = db.create_destination("instance", None, name, "webhook", &hook, false).unwrap();
            let events: Vec<String> = events.iter().map(|e| e.to_string()).collect();
            db.update_destination_settings(id, &events, None, true, None).unwrap();
            id
        };
        let tracked = with("tracked", &["created", "tracked"]);
        let news = with("news", &["created", "kev"]);
        // As it was at v34
        db.conn()
            .execute_batch("ALTER TABLE destinations DROP COLUMN overdue_digest_day; UPDATE metadata SET value = '34' WHERE key = 'schema_version';")
            .unwrap();
        db.migrate_overdue_digest().unwrap();
        assert_eq!(db.schema_version().unwrap(), 35);
        let events_of = |id: i64| db.get_destination(id).unwrap().unwrap().events;
        assert_eq!(events_of(tracked), ["created", "tracked", "overdue"]);
        assert_eq!(events_of(news), ["created", "kev"]);
        // Run again, it adds nothing twice; a new destination sends every event
        db.migrate_overdue_digest().unwrap();
        assert_eq!(events_of(tracked), ["created", "tracked", "overdue"]);
        let fresh = db.create_destination("instance", None, "fresh", "webhook", &hook, false).unwrap();
        assert!(events_of(fresh).iter().any(|e| e == OVERDUE_EVENT));
    }
}
