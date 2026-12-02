//! Accepted risks that hold until a day (schema v33).
//!
//! A risk can be accepted until a day (`accepted_until`, the last day the
//! acceptance holds) or, as before, until someone decides otherwise. Once the
//! day is past, the entry goes back to review by itself, under the name
//! `expiry` in the history. `REMINDER_DAYS` before, and again when it
//! expires, the destinations covering the project that send the `acceptance`
//! event are told, so that the risk is evaluated again.

use anyhow::Result;
use chrono::{Duration, NaiveDate};
use rusqlite::params;
use serde::Serialize;
use std::collections::BTreeMap;

use crate::db::{Actor, Database, Notification};

/// Event type of an accepted risk about to expire, or expired
pub const ACCEPTANCE_EVENT: &str = "acceptance";

/// Days before its end an acceptance is recalled
pub const REMINDER_DAYS: i64 = 14;

/// A risk cannot be accepted for longer than this at once
pub const MAX_ACCEPTANCE_DAYS: i64 = 3650;

const ACCEPTANCE_COLUMNS: &str = r#"
ALTER TABLE watchlist_entries ADD COLUMN accepted_until TEXT;
-- The reminder before the end was sent (or the acceptance was too short for one)
ALTER TABLE watchlist_entries ADD COLUMN expiry_reminded INTEGER NOT NULL DEFAULT 0;
"#;

const ACCEPTANCE_SCHEMA: &str = r#"
CREATE INDEX IF NOT EXISTS idx_watchlist_accepted_until ON watchlist_entries(accepted_until)
    WHERE accepted_until IS NOT NULL;

-- Destinations that send the new CVEs are those of the people who decide on them
UPDATE destinations SET events = json_insert(events, '$[#]', 'acceptance')
WHERE json_valid(events)
  AND EXISTS (SELECT 1 FROM json_each(destinations.events) WHERE value = 'created')
  AND NOT EXISTS (SELECT 1 FROM json_each(destinations.events) WHERE value = 'acceptance');

INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '33');
"#;

/// Reads the day a risk is accepted until, as a form, the MCP server or the
/// command line give it: nothing (no end), or a day `YYYY-MM-DD` after today
/// and at most `MAX_ACCEPTANCE_DAYS` ahead.
pub fn parse_acceptance_end(value: &str, today: NaiveDate) -> Result<Option<NaiveDate>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let day = NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .map_err(|_| "The end of the acceptance must be a date written YYYY-MM-DD.".to_string())?;
    if day <= today {
        return Err("The end of the acceptance must be after today.".to_string());
    }
    if (day - today).num_days() > MAX_ACCEPTANCE_DAYS {
        return Err(format!("A risk cannot be accepted for more than {MAX_ACCEPTANCE_DAYS} days at once."));
    }
    Ok(Some(day))
}

/// An accepted risk that reaches its end
#[derive(Debug, Clone, Serialize)]
pub struct AcceptanceNotice {
    pub cve_id: String,
    pub application: String,
    pub version: Option<String>,
    pub cvss: Option<f64>,
    pub kev: bool,
    /// Last day the acceptance holds (YYYY-MM-DD)
    pub until: String,
    /// Why the risk was accepted
    pub justification: Option<String>,
}

/// The acceptances of a project to tell one destination covering it about
#[derive(Debug, Clone)]
pub struct AcceptanceDispatch {
    pub notification: Notification,
    pub org: String,
    pub project: String,
    /// Past their end: the entries are back to review
    pub expired: Vec<AcceptanceNotice>,
    /// Still holding, for `REMINDER_DAYS` at most
    pub expiring: Vec<AcceptanceNotice>,
}

fn destination_takes(n: &Notification, notice: &AcceptanceNotice) -> bool {
    let cvss_ok = match n.min_cvss {
        Some(min) if min > 0.0 => notice.cvss.is_some_and(|s| s >= min),
        _ => true,
    };
    cvss_ok && n.events.iter().any(|e| e == ACCEPTANCE_EVENT)
}

impl Database {
    pub(super) fn migrate_acceptance_expiry(&self) -> Result<()> {
        let tx = self.write_tx()?;
        let has_columns: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('watchlist_entries') WHERE name = 'accepted_until')",
            [],
            |r| r.get(0),
        )?;
        if !has_columns {
            tx.execute_batch(ACCEPTANCE_COLUMNS)?;
        }
        tx.execute_batch(ACCEPTANCE_SCHEMA)?;
        tx.commit()?;
        Ok(())
    }

    /// Accepted risks whose end matches `filter` (which reads `?1`), by project
    fn acceptances_where(&self, filter: &str, day: &str) -> Result<Vec<(i64, i64, AcceptanceNotice)>> {
        let mut stmt = self.conn().prepare(&format!(
            "SELECT w.id, a.project_id, w.cve_id, a.name, a.version, c.cvss_v3_score,
                    COALESCE(c.kev_known_exploited, 0), w.accepted_until, w.notes
             FROM watchlist_entries w
             JOIN applications a ON a.id = w.app_id
             JOIN projects p ON p.id = a.project_id
             LEFT JOIN cves c ON c.cve_id = w.cve_id
             -- Nothing changes in an archived project: its acceptances wait for it to come back
             WHERE w.status = 'accepted' AND w.accepted_until IS NOT NULL AND p.archived_at IS NULL AND {filter}
             ORDER BY w.accepted_until, COALESCE(c.kev_known_exploited, 0) DESC, c.cvss_v3_score DESC NULLS LAST, w.cve_id"
        ))?;
        let rows = stmt
            .query_map(params![day], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    AcceptanceNotice {
                        cve_id: r.get(2)?,
                        application: r.get(3)?,
                        version: r.get(4)?,
                        cvss: r.get(5)?,
                        kev: r.get::<_, i64>(6)? != 0,
                        until: r.get(7)?,
                        justification: r.get(8)?,
                    },
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Brings the accepted risks in line with the day it is: those past
    /// their end go back to review, and those ending within `REMINDER_DAYS`
    /// are recalled, once. Returns what to tell the destinations covering
    /// their projects: one batch per destination that sends this event, with
    /// the entries at or above its minimum CVSS.
    pub fn review_acceptances(&self, today: NaiveDate) -> Result<Vec<AcceptanceDispatch>> {
        let mut per_project: BTreeMap<i64, (Vec<AcceptanceNotice>, Vec<AcceptanceNotice>)> = BTreeMap::new();

        // Each entry on its own: one that fails is taken again at the next
        // review, and does not keep the others from being told
        let actor = Actor::system("expiry");
        let day = today.to_string();
        for (entry_id, project_id, notice) in self.acceptances_where("w.accepted_until < ?1", &day)? {
            match self.expire_acceptance(entry_id, &day, &actor) {
                Ok(true) => per_project.entry(project_id).or_default().0.push(notice),
                // Decided otherwise, or accepted for longer, since the list was read
                Ok(false) => {}
                Err(e) => tracing::warn!("accepted risk {} of entry {entry_id} not expired: {e:#}", notice.cve_id),
            }
        }

        let horizon = (today + Duration::days(REMINDER_DAYS)).to_string();
        for (entry_id, project_id, notice) in
            self.acceptances_where("w.expiry_reminded = 0 AND w.accepted_until <= ?1", &horizon)?
        {
            // Only an acceptance still as it was read is recalled
            let marked = self.conn().execute(
                "UPDATE watchlist_entries SET expiry_reminded = 1
                 WHERE id = ?1 AND status = 'accepted' AND expiry_reminded = 0 AND accepted_until = ?2",
                params![entry_id, notice.until],
            );
            match marked {
                Ok(1) => per_project.entry(project_id).or_default().1.push(notice),
                Ok(_) => {}
                Err(e) => tracing::warn!("accepted risk {} of entry {entry_id} not recalled: {e:#}", notice.cve_id),
            }
        }

        let mut dispatches = Vec::new();
        for (project_id, (expired, expiring)) in per_project {
            let named = self.conn().query_row(
                "SELECT COALESCE(o.name, ''), p.name FROM projects p
                 LEFT JOIN organizations o ON o.id = p.organization_id WHERE p.id = ?1",
                params![project_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            );
            let covering = named.map_err(anyhow::Error::from).and_then(|names| Ok((names, self.list_notifications(project_id)?)));
            let ((org, project), notifications) = match covering {
                Ok(found) => found,
                Err(e) => {
                    // The other projects are told all the same
                    tracing::warn!("accepted risks of project {project_id} not announced: {e:#}");
                    continue;
                }
            };
            for notification in notifications {
                if !notification.enabled {
                    continue;
                }
                let taken = |notices: &[AcceptanceNotice]| -> Vec<AcceptanceNotice> {
                    notices.iter().filter(|n| destination_takes(&notification, n)).cloned().collect()
                };
                let (expired, expiring) = (taken(&expired), taken(&expiring));
                if !expired.is_empty() || !expiring.is_empty() {
                    dispatches.push(AcceptanceDispatch {
                        notification,
                        org: org.clone(),
                        project: project.clone(),
                        expired,
                        expiring,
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
    use crate::models::{AffectedProduct, Application, Cve, CveStatus};
    use serde_json::json;

    fn day(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    fn seed(db: &Database, id: &str, cvss: Option<f64>) {
        let mut cve = Cve::new(id.into());
        cve.cvss_v3_score = cvss;
        cve.affected_products.push(AffectedProduct {
            vendor: Some("acme".into()),
            product: Some("widget".into()),
            version: Some("*".into()),
            cpe: Some("cpe".into()),
            ..Default::default()
        });
        db.upsert_cve(&cve).unwrap();
    }

    /// (destination, expired CVEs, expiring CVEs) of each batch
    fn told(dispatches: &[AcceptanceDispatch]) -> Vec<(String, Vec<String>, Vec<String>)> {
        let cves = |notices: &[AcceptanceNotice]| notices.iter().map(|n| n.cve_id.clone()).collect::<Vec<_>>();
        dispatches.iter().map(|d| (d.notification.name.clone(), cves(&d.expired), cves(&d.expiring))).collect()
    }

    #[test]
    fn the_end_of_an_acceptance_is_a_day_to_come() {
        let today = day("2026-06-01");
        assert_eq!(parse_acceptance_end("", today), Ok(None));
        assert_eq!(parse_acceptance_end("  ", today), Ok(None));
        assert_eq!(parse_acceptance_end(" 2026-06-02 ", today), Ok(Some(day("2026-06-02"))));
        for refused in ["2026-06-01", "2025-12-31", "tomorrow", "02/06/2026", "2026-13-01", "2040-01-01"] {
            assert!(parse_acceptance_end(refused, today).is_err(), "{refused} should be refused");
        }
        assert!(parse_acceptance_end(&(today + Duration::days(MAX_ACCEPTANCE_DAYS)).to_string(), today).is_ok());
    }

    #[test]
    fn an_accepted_risk_is_recalled_before_its_end_and_goes_back_to_review_after() {
        let db = Database::open_in_memory().unwrap();
        let alice = db.create_account("alice", None, "h", false).unwrap();
        let acme = db.create_org("acme", alice).unwrap();
        let infra = db.create_org_project(acme, alice, "infra", None).unwrap();
        let hook = json!({ "url": "https://example.org/h" });
        let team = db.create_destination("project", Some(infra), "team", "webhook", &hook, false).unwrap();
        for (cve, cvss) in [("CVE-2024-0001", Some(9.8)), ("CVE-2024-0002", Some(5.0)), ("CVE-2024-0003", None), ("CVE-2024-0004", Some(7.0))] {
            seed(&db, cve, cvss);
        }
        let mut app = Application::new(infra, "widget".into());
        app.version = Some("1.0".into());
        db.add_application_scanned(&mut app).unwrap();
        let entry = |cve: &str| db.project_entries_for_cve(infra, cve).unwrap()[0].0;
        let state = |cve: &str| {
            let e = db.get_watchlist_entry(app.id.unwrap(), cve).unwrap().unwrap();
            (e.status, e.accepted_until)
        };
        let actor = Actor::user(alice, "alice");
        let today = chrono::Utc::now().date_naive();
        let in_days = |n: i64| today + Duration::days(n);

        // 1: for two months; 2: without an end; 3: for a week, too short for a reminder;
        // 4: closed, where a day means nothing
        db.decide_entry(entry("CVE-2024-0001"), CveStatus::Accepted, &actor, Some("isolated network"), Some(in_days(60))).unwrap();
        db.decide_entry(entry("CVE-2024-0002"), CveStatus::Accepted, &actor, Some("no fix upstream"), None).unwrap();
        db.decide_entry(entry("CVE-2024-0003"), CveStatus::Accepted, &actor, Some("until the upgrade"), Some(in_days(7))).unwrap();
        db.decide_entry(entry("CVE-2024-0004"), CveStatus::Treated, &actor, None, Some(in_days(60))).unwrap();
        assert_eq!(state("CVE-2024-0001"), (CveStatus::Accepted, Some(in_days(60).to_string())));
        assert_eq!(state("CVE-2024-0002"), (CveStatus::Accepted, None));
        assert_eq!(state("CVE-2024-0004"), (CveStatus::Treated, None));
        // The history says until when, the note of the entry what was typed
        let events = db.lifecycle_events(alice, Some(infra)).unwrap();
        let comment = |cve: &str| events.iter().rev().find(|e| e.cve_id == cve).map(|e| e.justification());
        assert_eq!(comment("CVE-2024-0001"), Some(format!("isolated network (until {})", in_days(60))));
        assert_eq!(comment("CVE-2024-0002").as_deref(), Some("no fix upstream"));

        // Nothing is due yet
        assert!(db.review_acceptances(today).unwrap().is_empty());
        assert!(db.review_acceptances(in_days(7)).unwrap().is_empty());

        // The week-long one expires without a reminder, and is back to review under the name of no one
        let dispatches = db.review_acceptances(in_days(8)).unwrap();
        assert_eq!(told(&dispatches), [("team".to_string(), vec!["CVE-2024-0003".to_string()], vec![])]);
        assert_eq!(dispatches[0].expired[0].justification.as_deref(), Some("until the upgrade"));
        assert_eq!(state("CVE-2024-0003"), (CveStatus::Untreated, None));
        let last = db.lifecycle_events(alice, Some(infra)).unwrap().pop().unwrap();
        assert_eq!(
            (last.cve_id.as_str(), last.status.as_deref(), last.actor.as_str(), last.automatic, last.comment),
            ("CVE-2024-0003", Some("untreated"), "expiry", true, Some(format!("risk acceptance expired on {}", in_days(7))))
        );

        // Fourteen days before its end the two-month one is recalled, once
        assert!(db.review_acceptances(in_days(45)).unwrap().is_empty());
        let dispatches = db.review_acceptances(in_days(46)).unwrap();
        assert_eq!(told(&dispatches), [("team".to_string(), vec![], vec!["CVE-2024-0001".to_string()])]);
        assert_eq!(dispatches[0].expiring[0].until, in_days(60).to_string());
        assert!(db.review_acceptances(in_days(47)).unwrap().is_empty());
        // It holds on its last day, and no longer the day after
        assert!(db.review_acceptances(in_days(60)).unwrap().is_empty());
        assert_eq!(state("CVE-2024-0001").0, CveStatus::Accepted);

        // Accepted again before its end, for longer: a decision like another, recalled again in time
        db.decide_entry(entry("CVE-2024-0001"), CveStatus::Accepted, &actor, Some("still isolated"), Some(in_days(120))).unwrap();
        assert_eq!(state("CVE-2024-0001"), (CveStatus::Accepted, Some(in_days(120).to_string())));
        let last = db.lifecycle_events(alice, Some(infra)).unwrap().pop().unwrap();
        assert_eq!((last.status.as_deref(), last.previous.as_deref()), (Some("accepted"), Some("accepted")));
        assert!(db.review_acceptances(in_days(61)).unwrap().is_empty());
        assert_eq!(told(&db.review_acceptances(in_days(110)).unwrap()), [("team".to_string(), vec![], vec!["CVE-2024-0001".to_string()])]);
        // The same decision again changes nothing
        let before = db.lifecycle_events(alice, Some(infra)).unwrap().len();
        db.decide_entry(entry("CVE-2024-0001"), CveStatus::Accepted, &actor, Some("again"), Some(in_days(120))).unwrap();
        assert_eq!(db.lifecycle_events(alice, Some(infra)).unwrap().len(), before);

        // A destination that does not send the event, or only above a score, is not told;
        // the entry goes back to review all the same
        db.update_destination_settings(team, &[ACCEPTANCE_EVENT.into()], Some(9.9), true, None).unwrap();
        assert!(db.review_acceptances(in_days(121)).unwrap().is_empty());
        assert_eq!(state("CVE-2024-0001"), (CveStatus::Untreated, None));
        // The one without an end never moves
        assert!(db.review_acceptances(in_days(4000)).unwrap().is_empty());
        assert_eq!(state("CVE-2024-0002"), (CveStatus::Accepted, None));

        // Accepted for exactly the notice of a reminder: no reminder at once, its end alone tells
        db.update_destination_settings(team, &[ACCEPTANCE_EVENT.into()], None, true, None).unwrap();
        db.decide_entry(entry("CVE-2024-0004"), CveStatus::Accepted, &actor, Some("two weeks"), Some(in_days(REMINDER_DAYS))).unwrap();
        assert!(db.review_acceptances(today).unwrap().is_empty());
        assert!(db.review_acceptances(in_days(REMINDER_DAYS)).unwrap().is_empty());

        // A decision taken while the review runs is not overwritten: the entry is read again
        // when it is written. Here it was accepted for longer, then closed, after the list was read.
        let past_its_end = in_days(REMINDER_DAYS + 1).to_string();
        let expiry = Actor::system("expiry");
        db.decide_entry(entry("CVE-2024-0004"), CveStatus::Accepted, &actor, Some("for longer"), Some(in_days(90))).unwrap();
        assert!(!db.expire_acceptance(entry("CVE-2024-0004"), &past_its_end, &expiry).unwrap());
        assert_eq!(state("CVE-2024-0004"), (CveStatus::Accepted, Some(in_days(90).to_string())));
        db.decide_entry(entry("CVE-2024-0004"), CveStatus::Treated, &actor, Some("fixed"), None).unwrap();
        assert!(!db.expire_acceptance(entry("CVE-2024-0004"), &in_days(4000).to_string(), &expiry).unwrap());
        assert_eq!(state("CVE-2024-0004"), (CveStatus::Treated, None));
        let last = db.lifecycle_events(alice, Some(infra)).unwrap().pop().unwrap();
        assert_eq!((last.actor.as_str(), last.comment.as_deref()), ("alice", Some("fixed")));
    }

    #[test]
    fn version_33_destinations_sending_new_cves_are_told_of_expiring_acceptances() {
        let db = Database::open_in_memory().unwrap();
        assert_eq!(db.schema_version().unwrap(), crate::db::SCHEMA_VERSION);
        let hook = json!({ "url": "https://example.org/h" });
        let with = |name: &str, events: &[&str]| {
            let id = db.create_destination("instance", None, name, "webhook", &hook, false).unwrap();
            let events: Vec<String> = events.iter().map(|e| e.to_string()).collect();
            db.update_destination_settings(id, &events, None, true, None).unwrap();
            id
        };
        let news = with("news", &["created", "tracked"]);
        let scores = with("scores", &["metrics"]);
        // As it was at v32
        db.conn()
            .execute_batch(
                "DROP INDEX idx_watchlist_accepted_until;
                 ALTER TABLE watchlist_entries DROP COLUMN accepted_until;
                 ALTER TABLE watchlist_entries DROP COLUMN expiry_reminded;
                 UPDATE metadata SET value = '32' WHERE key = 'schema_version';",
            )
            .unwrap();

        db.migrate_acceptance_expiry().unwrap();
        assert_eq!(db.schema_version().unwrap(), 33);
        let events_of = |id: i64| db.get_destination(id).unwrap().unwrap().events;
        assert_eq!(events_of(news), ["created", "tracked", "acceptance"]);
        assert_eq!(events_of(scores), ["metrics"]);
        assert!(db.review_acceptances(day("2030-01-01")).unwrap().is_empty());
    }
}
