//! Defects of the instance (#157): what is failing right now, for the mark
//! of the header and the Status page, and their trace in the security log.
//!
//! A defect is found by looking at what the database already holds: when the
//! last synchronization completed, how the last run of each source ended,
//! since when a notification destination fails. Nothing is stored about a
//! defect but the list of those already written in the log, so that each is
//! logged once when it appears and once when it is over.

use std::collections::BTreeMap;

use anyhow::Result;
use rusqlite::params;

use super::{Actor, Database};

/// Hours without a completed synchronization before it is a defect
pub const SYNC_STALE_HOURS: i64 = 24;

const LOGGED: &str = "health_defects";

/// Something that is failing
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Defect {
    /// Names the defect across checks: `sync_stale`, `source:nvd`, `destination:12`
    pub key: String,
    /// What is wrong, for who may know
    pub what: String,
}

impl Database {
    /// What is failing right now. Read at every page for the mark of the
    /// header: three short queries.
    #[cfg(test)]
    pub fn defects(&self) -> Result<Vec<Defect>> {
        self.defects_with(None)
    }

    /// Same, with the machines that stopped delivering for `silent_days`
    /// days (#164) when the inventory is open
    pub fn defects_with(&self, silent_days: Option<i64>) -> Result<Vec<Defect>> {
        let mut defects = Vec::new();
        let (last, fresh): (Option<String>, bool) = self.conn().query_row(
            "SELECT MAX(completed_at), COALESCE(MAX(completed_at) > datetime('now', ?1), 0)
             FROM sync_history WHERE status = 'completed'",
            params![format!("-{SYNC_STALE_HOURS} hours")],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if !fresh {
            let what = match last {
                Some(last) => format!("No synchronization completed for more than {SYNC_STALE_HOURS} hours (last: {last} UTC)"),
                None => "The database was never synchronized".to_string(),
            };
            defects.push(Defect { key: "sync_stale".into(), what });
        }
        for run in self.last_sync_runs()? {
            if run.status == "failed" {
                let error = run.error.as_deref().unwrap_or("no reason given");
                let error: String = error.chars().take(200).collect();
                defects.push(Defect { key: format!("source:{}", run.source), what: format!("The last synchronization of {} failed: {error}", run.source) });
            }
        }
        let mut stmt = self.conn().prepare(
            "SELECT id, name, failing_since, COALESCE(last_error, '') FROM destinations
             WHERE failing_since IS NOT NULL AND enabled = 1 ORDER BY id",
        )?;
        let failing = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for (id, name, since, error) in failing {
            let error: String = error.chars().take(200).collect();
            defects.push(Defect { key: format!("destination:{id}"), what: format!("Notifications to '{name}' fail since {since} UTC: {error}") });
        }
        if let Some(days) = silent_days {
            for (id, org, name, last) in self.silent_machines(days)? {
                defects.push(Defect {
                    key: format!("machine:{id}"),
                    what: format!("The machine '{name}' of {org} delivered no inventory for more than {days} days (last: {last} UTC)"),
                });
            }
        }
        Ok(defects)
    }

    /// Records how the last send to a destination ended: the first failure
    /// dates the defect, a success ends it
    pub fn destination_outcome(&self, destination_id: i64, error: Option<&str>) -> Result<()> {
        match error {
            Some(error) => {
                let error: String = error.chars().take(300).collect();
                self.conn().execute(
                    "UPDATE destinations SET failing_since = COALESCE(failing_since, datetime('now')), last_error = ?2 WHERE id = ?1",
                    params![destination_id, error],
                )?;
            }
            None => {
                self.conn().execute(
                    "UPDATE destinations SET failing_since = NULL, last_error = NULL WHERE id = ?1 AND failing_since IS NOT NULL",
                    params![destination_id],
                )?;
            }
        }
        Ok(())
    }

    /// Writes in the security log the defects that appeared since the last
    /// look and those that are over. Returns how many lines were written.
    #[cfg(test)]
    pub fn log_defects(&self) -> Result<usize> {
        self.log_defects_with(None)
    }

    pub fn log_defects_with(&self, silent_days: Option<i64>) -> Result<usize> {
        let now: BTreeMap<String, String> = self.defects_with(silent_days)?.into_iter().map(|d| (d.key, d.what)).collect();
        let logged: BTreeMap<String, String> =
            self.get_metadata(LOGGED)?.and_then(|json| serde_json::from_str(&json).ok()).unwrap_or_default();
        let actor = Actor::system("system");
        let mut written = 0;
        for (key, what) in &now {
            if !logged.contains_key(key) {
                self.log_security_event(&actor, None, "defect_found", Some(what))?;
                written += 1;
            }
        }
        for (key, what) in &logged {
            if !now.contains_key(key) {
                self.log_security_event(&actor, None, "defect_cleared", Some(what))?;
                written += 1;
            }
        }
        // What a defect says may change while it lasts (the last error): the first wording is the one logged
        let kept: BTreeMap<&String, &String> = now.iter().map(|(key, what)| (key, logged.get(key).unwrap_or(what))).collect();
        if written > 0 || kept.len() != logged.len() {
            self.set_metadata(LOGGED, &serde_json::to_string(&kept)?)?;
        }
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_defect_is_seen_while_it_lasts_and_logged_when_it_appears_and_when_it_is_over() {
        let db = Database::open_in_memory().unwrap();
        // Never synchronized: a defect from the start
        assert_eq!(db.defects().unwrap().iter().map(|d| d.key.as_str()).collect::<Vec<_>>(), vec!["sync_stale"]);
        assert_eq!(db.log_defects().unwrap(), 1);
        assert_eq!(db.log_defects().unwrap(), 0);
        let run = db.start_sync("nvd").unwrap();
        db.complete_sync(run, 1, 0, 0).unwrap();
        assert!(db.defects().unwrap().is_empty());
        assert_eq!(db.log_defects().unwrap(), 1);

        // A completed synchronization older than a day
        db.conn().execute("UPDATE sync_history SET completed_at = datetime('now', '-25 hours')", []).unwrap();
        let stale = db.defects().unwrap();
        assert!(stale.len() == 1 && stale[0].what.contains("more than 24 hours"), "{stale:?}");
        db.conn().execute("UPDATE sync_history SET completed_at = datetime('now', '-23 hours')", []).unwrap();
        assert!(db.defects().unwrap().is_empty());

        // A source whose last run failed, until it runs again
        let run = db.start_sync("epss").unwrap();
        db.fail_sync(run, "upstream answered 503").unwrap();
        let failed = db.defects().unwrap();
        assert_eq!(failed.iter().map(|d| d.key.as_str()).collect::<Vec<_>>(), vec!["source:epss"]);
        assert!(failed[0].what.contains("503"));
        let run = db.start_sync("epss").unwrap();
        db.complete_sync(run, 0, 0, 0).unwrap();
        assert!(db.defects().unwrap().is_empty());

        // A destination that fails, then answers again; a disabled one is nobody's defect
        let id = db.create_destination("instance", None, "ops", "ntfy", &json!({ "url": "https://ntfy.example.org/t" }), true).unwrap();
        db.destination_outcome(id, Some("connection refused")).unwrap();
        let since: String = db.conn().query_row("SELECT failing_since FROM destinations WHERE id = ?1", [id], |r| r.get(0)).unwrap();
        db.destination_outcome(id, Some("timed out")).unwrap();
        let failing = db.defects().unwrap();
        assert_eq!(failing.len(), 1);
        assert!(failing[0].key == format!("destination:{id}") && failing[0].what.contains("'ops'") && failing[0].what.contains("timed out") && failing[0].what.contains(&since));
        db.conn().execute("UPDATE destinations SET enabled = 0 WHERE id = ?1", [id]).unwrap();
        assert!(db.defects().unwrap().is_empty());
        db.conn().execute("UPDATE destinations SET enabled = 1 WHERE id = ?1", [id]).unwrap();
        db.log_defects().unwrap();
        db.destination_outcome(id, None).unwrap();
        assert!(db.defects().unwrap().is_empty());
        db.log_defects().unwrap();

        let log: Vec<(String, String)> = db.list_security_events(None, 50).unwrap().into_iter().rev().map(|e| (e.event.clone(), e.level().as_str().to_string())).collect();
        let events: Vec<&str> = log.iter().map(|(event, _)| event.as_str()).collect();
        assert_eq!(events, vec!["defect_found", "defect_cleared", "defect_found", "defect_cleared"]);
        assert_eq!(log[0].1, "error");
        assert_eq!(log[1].1, "info");
    }
}
