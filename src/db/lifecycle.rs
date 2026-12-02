//! Lifecycle of watchlist entries (schema v8): every detection, decision and
//! removal is recorded as an event, with its author. The event log feeds the
//! audit view, the evolution over time and the review of a past state.

use anyhow::{anyhow, Result};
use chrono::NaiveDate;
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use std::collections::BTreeMap;

use crate::db::Database;
use crate::models::{Application, CveStatus};

const LIFECYCLE_SCHEMA: &str = r#"
-- New status 'accepted' (risk accepted): the CHECK constraint must be rebuilt
CREATE TABLE watchlist_entries_v8 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id INTEGER NOT NULL,
    cve_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'untreated',
    priority TEXT DEFAULT 'medium',
    assigned_to TEXT,
    notes TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now')),
    treated_at TEXT,
    FOREIGN KEY (app_id) REFERENCES applications(id) ON DELETE CASCADE,
    UNIQUE(app_id, cve_id),
    CHECK(status IN ('untreated', 'treated', 'not_applicable', 'accepted')),
    CHECK(priority IN ('critical', 'high', 'medium', 'low'))
);
INSERT INTO watchlist_entries_v8 (id, app_id, cve_id, status, priority, assigned_to, notes, created_at, updated_at, treated_at)
SELECT id, app_id, cve_id, status, priority, assigned_to, notes, created_at, updated_at, treated_at FROM watchlist_entries;
DROP TABLE watchlist_entries;
ALTER TABLE watchlist_entries_v8 RENAME TO watchlist_entries;
CREATE INDEX IF NOT EXISTS idx_watchlist_status ON watchlist_entries(status);
CREATE INDEX IF NOT EXISTS idx_watchlist_cve ON watchlist_entries(cve_id);

CREATE TABLE IF NOT EXISTS watchlist_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    -- no foreign key: the event outlives the entry (application removed)
    entry_id INTEGER NOT NULL,
    cve_id TEXT NOT NULL,
    app_name TEXT NOT NULL,
    app_version TEXT,
    at TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('detected', 'status', 'removed')),
    status TEXT,
    previous TEXT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor TEXT NOT NULL,
    comment TEXT
);
CREATE INDEX IF NOT EXISTS idx_wevents_project ON watchlist_events(project_id, id);
CREATE INDEX IF NOT EXISTS idx_wevents_entry ON watchlist_events(entry_id, id);

-- History of the entries that already exist
INSERT INTO watchlist_events (project_id, entry_id, cve_id, app_name, app_version, at, kind, status, actor)
SELECT a.project_id, w.id, w.cve_id, a.name, a.version, w.created_at, 'detected', 'untreated', 'system'
FROM watchlist_entries w JOIN applications a ON a.id = w.app_id ORDER BY w.created_at, w.id;
INSERT INTO watchlist_events (project_id, entry_id, cve_id, app_name, app_version, at, kind, status, previous, actor, comment)
SELECT a.project_id, w.id, w.cve_id, a.name, a.version, COALESCE(w.treated_at, w.updated_at), 'status',
       w.status, 'untreated', 'unknown', w.notes
FROM watchlist_entries w JOIN applications a ON a.id = w.app_id
WHERE w.status != 'untreated' ORDER BY COALESCE(w.treated_at, w.updated_at), w.id;

INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '8');
"#;

/// Schema v10: the history is attached to the organization and keeps the
/// name of the project, so that deleting a project never erases who decided
/// what. Only the deletion of the whole organization removes it.
const HISTORY_SCHEMA: &str = r#"
CREATE TABLE watchlist_events_v10 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    -- no foreign key: the history outlives the project and the entry
    project_id INTEGER NOT NULL,
    project_name TEXT NOT NULL,
    entry_id INTEGER NOT NULL,
    cve_id TEXT NOT NULL,
    app_name TEXT NOT NULL,
    app_version TEXT,
    at TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('detected', 'status', 'removed')),
    status TEXT,
    previous TEXT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor TEXT NOT NULL,
    comment TEXT
);
INSERT INTO watchlist_events_v10
    (id, organization_id, project_id, project_name, entry_id, cve_id, app_name, app_version, at, kind, status,
     previous, user_id, actor, comment)
SELECT e.id, p.organization_id, e.project_id, p.name, e.entry_id, e.cve_id, e.app_name, e.app_version, e.at, e.kind,
       e.status, e.previous, e.user_id, e.actor, e.comment
FROM watchlist_events e JOIN projects p ON p.id = e.project_id
WHERE p.organization_id IS NOT NULL ORDER BY e.id;
DROP TABLE watchlist_events;
ALTER TABLE watchlist_events_v10 RENAME TO watchlist_events;
CREATE INDEX IF NOT EXISTS idx_wevents_org ON watchlist_events(organization_id, id);
CREATE INDEX IF NOT EXISTS idx_wevents_project ON watchlist_events(project_id, id);
CREATE INDEX IF NOT EXISTS idx_wevents_entry ON watchlist_events(entry_id, id);

INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '10');
"#;

/// Who performs a change
#[derive(Debug, Clone)]
pub struct Actor {
    pub user_id: Option<i64>,
    pub name: String,
}

impl Actor {
    pub fn user(id: i64, username: &str) -> Self {
        Self {
            user_id: Some(id),
            name: username.to_string(),
        }
    }

    /// Non-interactive origin: "cli", "mcp-stdio", "rescan", "system"
    pub fn system(name: &str) -> Self {
        Self {
            user_id: None,
            name: name.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LifecycleEvent {
    pub id: i64,
    pub entry_id: i64,
    pub org: String,
    pub project: String,
    pub cve_id: String,
    pub app_name: String,
    pub app_version: Option<String>,
    pub at: String,
    /// detected | status | removed
    pub kind: String,
    pub status: Option<String>,
    pub previous: Option<String>,
    pub actor: String,
    /// Not done by a signed-in user (scan, CLI, MCP, migration)
    pub automatic: bool,
    /// The project no longer exists
    pub project_deleted: bool,
    pub comment: Option<String>,
    /// Last day the accepted risk holds, for an acceptance that has an end
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    /// First detection, for an entry found again after its application was removed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    pub cvss: Option<f64>,
    pub kev: bool,
}

impl LifecycleEvent {
    /// The justification as it is shown: what was typed, and until when the risk is accepted
    pub fn justification(&self) -> String {
        match (self.comment.as_deref(), self.until.as_deref()) {
            (Some(why), Some(day)) => format!("{why} (until {day})"),
            (None, Some(day)) => format!("until {day}"),
            (why, None) => why.unwrap_or("").to_string(),
        }
    }

    pub fn day(&self) -> &str {
        self.at.get(..10).unwrap_or(&self.at)
    }
}

/// Activity of one day and the stock at the end of that day
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct DayStats {
    pub day: String,
    pub new: i64,
    pub accepted: i64,
    pub closed: i64,
    pub not_applicable: i64,
    pub reopened: i64,
    /// Entries still to review at the end of the day
    pub open: i64,
    /// Entries whose risk is accepted at the end of the day
    pub accepted_total: i64,
    /// `open` by severity of the CVE as scored today: critical, high, medium,
    /// low, no score (the order of `crate::deadlines::BANDS`)
    pub open_by_severity: [i64; 5],
}

/// An entry as it was at a given instant
#[derive(Debug, Clone, Serialize)]
pub struct StateItem {
    pub status: String,
    /// Last event that put the entry in this status
    pub event: LifecycleEvent,
}

// ==========================================
// Migration & event writers
// ==========================================

impl Database {
    pub(super) fn migrate_lifecycle(&self) -> Result<()> {
        let tx = self.write_tx()?;
        tx.execute_batch(LIFECYCLE_SCHEMA)?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn migrate_history(&self) -> Result<()> {
        let tx = self.write_tx()?;
        tx.execute_batch(HISTORY_SCHEMA)?;
        tx.commit()?;
        Ok(())
    }

    fn log_event(
        &self,
        entry_id: i64,
        kind: &str,
        status: Option<&str>,
        previous: Option<&str>,
        actor: &Actor,
        comment: Option<&str>,
    ) -> Result<()> {
        self.log_event_with(entry_id, kind, status, previous, actor, comment, None, None)
    }

    /// Same, with the fields only some events carry: `until`, the last day an
    /// accepted risk holds; `since`, the first detection an entry found again
    /// keeps its deadline from
    #[allow(clippy::too_many_arguments)]
    fn log_event_with(
        &self,
        entry_id: i64,
        kind: &str,
        status: Option<&str>,
        previous: Option<&str>,
        actor: &Actor,
        comment: Option<&str>,
        until: Option<&str>,
        since: Option<&str>,
    ) -> Result<()> {
        self.conn().execute(
            "INSERT INTO watchlist_events
                (organization_id, project_id, project_name, entry_id, cve_id, app_name, app_version, at, kind,
                 status, previous, user_id, actor, comment, until, since)
             SELECT p.organization_id, p.id, p.name, w.id, w.cve_id, a.name, a.version, datetime('now'), ?2, ?3, ?4,
                    ?5, ?6, ?7, ?8, ?9
             FROM watchlist_entries w
             JOIN applications a ON a.id = w.app_id
             JOIN projects p ON p.id = a.project_id
             WHERE w.id = ?1 AND p.organization_id IS NOT NULL",
            params![entry_id, kind, status, previous, actor.user_id, actor.name, comment, until, since],
        )?;
        // Linked to the previous event of the organization at once. Detections come by
        // the thousand during a scan: the scan links them all when it ends.
        if kind == "detected" {
            return Ok(());
        }
        self.seal_audit_events()
    }

    /// Records the detection of a new entry (called by the scan)
    ///
    /// An entry found again — its application was removed, or left out of an
    /// inventory, while the entry was still to review, and is back — is not a
    /// new one: it keeps the day it was first detected, in the entry and in
    /// the record (`since`), so that removing an application and adding it
    /// again does not give a late entry a new deadline.
    pub(super) fn log_detected(&self, entry_id: i64) -> Result<()> {
        let since = self.first_detection_of_returning(entry_id)?;
        if let Some(since) = &since {
            self.conn().execute("UPDATE watchlist_entries SET created_at = ?2 WHERE id = ?1", params![entry_id, since])?;
        }
        self.log_event_with(entry_id, "detected", Some("untreated"), None, &Actor::system("system"), None, None, since.as_deref())
    }

    /// When the CVE of a new entry was last seen on an application of that
    /// name in the project, removed while still to review: when it was first
    /// detected then
    fn first_detection_of_returning(&self, entry_id: i64) -> Result<Option<String>> {
        let last: Option<(i64, String, Option<String>)> = self
            .conn()
            .query_row(
                "SELECT e.entry_id, e.kind, e.previous
                 FROM watchlist_entries w
                 JOIN applications a ON a.id = w.app_id
                 JOIN watchlist_events e ON e.cve_id = w.cve_id AND e.project_id = a.project_id
                 WHERE w.id = ?1 AND e.app_name = a.name AND e.entry_id != w.id
                 ORDER BY e.id DESC LIMIT 1",
                params![entry_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((earlier, kind, previous)) = last else { return Ok(None) };
        if kind != "removed" || previous.as_deref() != Some("untreated") {
            return Ok(None);
        }
        Ok(self
            .conn()
            .query_row(
                "SELECT COALESCE(since, at) FROM watchlist_events WHERE entry_id = ?1 AND kind = 'detected' ORDER BY id LIMIT 1",
                params![earlier],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Changes the status of an entry and records who did it and why.
    /// Returns false if the entry does not exist; an unchanged status is a no-op.
    pub fn change_entry_status(
        &self,
        entry_id: i64,
        status: CveStatus,
        actor: &Actor,
        comment: Option<&str>,
    ) -> Result<bool> {
        self.decide_entry(entry_id, status, actor, comment, None)
    }

    /// Same, and an accepted risk may hold until a day only (`until`, the
    /// last day it holds; ignored for any other status): after it the entry
    /// goes back to review (see `db::acceptance`). Accepting again a risk
    /// already accepted changes when it ends, and is a decision like another.
    pub fn decide_entry(
        &self,
        entry_id: i64,
        status: CveStatus,
        actor: &Actor,
        comment: Option<&str>,
        until: Option<chrono::NaiveDate>,
    ) -> Result<bool> {
        let until = until.filter(|_| status == CveStatus::Accepted);
        let until_day = until.map(|day| day.to_string());
        let tx = self.write_tx()?;
        let current: Option<(String, Option<String>)> = tx
            .query_row("SELECT status, accepted_until FROM watchlist_entries WHERE id = ?1", params![entry_id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        let Some((current, current_until)) = current else {
            return Ok(false);
        };
        if current == status.as_str() && current_until == until_day {
            return Ok(true);
        }
        // Accepted for no longer than the notice of a reminder: its end alone will tell
        let today = chrono::Utc::now().date_naive();
        let reminded = until.is_some_and(|day| (day - today).num_days() <= super::REMINDER_DAYS);
        tx.execute(
            "UPDATE watchlist_entries
             SET status = ?1, updated_at = datetime('now'), notes = COALESCE(?2, notes),
                 treated_at = CASE WHEN ?1 = 'untreated' THEN NULL ELSE datetime('now') END,
                 accepted_until = ?4, expiry_reminded = ?5
             WHERE id = ?3",
            params![status.as_str(), comment, entry_id, until_day, reminded as i32],
        )?;
        // The record says until when, in a field of its own: the entry forgets it once
        // decided otherwise, and a justification is only what was typed
        self.log_event_with(entry_id, "status", Some(status.as_str()), Some(&current), actor, comment, until_day.as_deref(), None)?;
        tx.commit()?;
        Ok(true)
    }

    /// Puts back to review an accepted risk whose end is before `today`,
    /// under the name of `actor`. The entry is read again inside the writing
    /// transaction: one decided otherwise meanwhile, or accepted for longer,
    /// is left as it is. Returns whether the entry went back to review.
    pub(super) fn expire_acceptance(&self, entry_id: i64, today: &str, actor: &Actor) -> Result<bool> {
        let tx = self.write_tx()?;
        let until: Option<String> = tx
            .query_row(
                "SELECT accepted_until FROM watchlist_entries
                 WHERE id = ?1 AND status = 'accepted' AND accepted_until IS NOT NULL AND accepted_until < ?2",
                params![entry_id, today],
                |r| r.get(0),
            )
            .optional()?;
        let Some(until) = until else {
            return Ok(false);
        };
        let comment = format!("risk acceptance expired on {until}");
        tx.execute(
            "UPDATE watchlist_entries
             SET status = 'untreated', updated_at = datetime('now'), notes = ?2, treated_at = NULL,
                 accepted_until = NULL, expiry_reminded = 0
             WHERE id = ?1",
            params![entry_id, comment],
        )?;
        self.log_event(entry_id, "status", Some("untreated"), Some("accepted"), actor, Some(&comment))?;
        tx.commit()?;
        Ok(true)
    }

    /// Same, for an entry that must belong to the given project
    #[cfg(test)]
    pub fn set_watchlist_status(
        &self,
        project_id: i64,
        entry_id: i64,
        status: CveStatus,
        actor: &Actor,
        comment: Option<&str>,
    ) -> Result<bool> {
        self.set_watchlist_status_until(project_id, entry_id, status, actor, comment, None)
    }

    /// Same, with the day an accepted risk holds until (see `decide_entry`)
    pub fn set_watchlist_status_until(
        &self,
        project_id: i64,
        entry_id: i64,
        status: CveStatus,
        actor: &Actor,
        comment: Option<&str>,
        until: Option<chrono::NaiveDate>,
    ) -> Result<bool> {
        if !self.entry_in_project(project_id, entry_id)? {
            return Ok(false);
        }
        self.decide_entry(entry_id, status, actor, comment, until)
    }

    pub fn entry_in_project(&self, project_id: i64, entry_id: i64) -> Result<bool> {
        Ok(self.conn().query_row(
            "SELECT EXISTS(SELECT 1 FROM watchlist_entries w JOIN applications a ON a.id = w.app_id
                           WHERE w.id = ?1 AND a.project_id = ?2)",
            params![entry_id, project_id],
            |r| r.get(0),
        )?)
    }

    /// Whether the application of an entry is reported by a collector (it is
    /// tracked for a group of inventory sources) rather than added by hand.
    /// Such an entry is not closed by hand (#155): the next report gives the
    /// version that runs, and the entry goes away when that one is not affected.
    pub fn entry_is_collected(&self, entry_id: i64) -> Result<bool> {
        Ok(self
            .conn()
            .query_row(
                "SELECT a.grp != '' FROM watchlist_entries w JOIN applications a ON a.id = w.app_id WHERE w.id = ?1",
                params![entry_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(false))
    }

    /// Watchlist entries of a project for one CVE: (entry id, application name)
    pub fn project_entries_for_cve(&self, project_id: i64, cve_id: &str) -> Result<Vec<(i64, String)>> {
        let mut stmt = self.conn().prepare(
            "SELECT w.id, a.name FROM watchlist_entries w JOIN applications a ON a.id = w.app_id
             WHERE a.project_id = ?1 AND w.cve_id = ?2 ORDER BY a.name",
        )?;
        let rows = stmt
            .query_map(params![project_id, cve_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Records the removal of the entries of an application (or of every
    /// application of a project) about to be deleted.
    fn log_removed(&self, filter: &str, id: i64, actor: &Actor, comment: &str) -> Result<()> {
        self.conn().execute(
            &format!(
                "INSERT INTO watchlist_events
                    (organization_id, project_id, project_name, entry_id, cve_id, app_name, app_version, at, kind,
                     status, previous, user_id, actor, comment)
                 SELECT p.organization_id, p.id, p.name, w.id, w.cve_id, a.name, a.version, datetime('now'),
                        'removed', NULL, w.status, ?2, ?3, ?4
                 FROM watchlist_entries w
                 JOIN applications a ON a.id = w.app_id
                 JOIN projects p ON p.id = a.project_id
                 WHERE {filter} = ?1 AND p.organization_id IS NOT NULL"
            ),
            params![id, actor.user_id, actor.name, comment],
        )?;
        self.seal_audit_events()
    }

    /// Deletes a project. Its decision history is kept (shown as a deleted
    /// project), and its entries are recorded as removed.
    pub fn delete_project_by_id(&self, project_id: i64, actor: &Actor) -> Result<()> {
        let tx = self.write_tx()?;
        self.log_removed("p.id", project_id, actor, "project deleted")?;
        tx.execute("DELETE FROM projects WHERE id = ?1", params![project_id])?;
        tx.commit()?;
        Ok(())
    }

    /// Removes an application of the project, keeping the history of its entries
    pub fn delete_application_by_id(&self, project_id: i64, app_id: i64, actor: &Actor) -> Result<bool> {
        self.check_history_room(project_id)?;
        let tx = self.write_tx()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM applications WHERE id = ?1 AND project_id = ?2)",
            params![app_id, project_id],
            |r| r.get(0),
        )?;
        if !exists {
            return Ok(false);
        }
        self.log_removed("a.id", app_id, actor, "application removed")?;
        tx.execute("DELETE FROM applications WHERE id = ?1", params![app_id])?;
        tx.commit()?;
        Ok(true)
    }

    /// After a version change: adds the CVEs affecting the new version and
    /// closes the open entries that no longer affect it.
    /// Returns (new entries, entries closed by the upgrade).
    pub fn rescan_after_upgrade(&self, app: &Application, actor: &Actor) -> Result<(i64, i64)> {
        let app_id = app.id.ok_or_else(|| anyhow!("Application must have an ID"))?;
        let (new_entries, _) = self.scan_app_for_cves(app)?;
        let matching: std::collections::HashSet<String> = self.matching_cve_ids(app)?.into_iter().collect();
        let open: Vec<(i64, String)> = {
            let mut stmt = self
                .conn()
                .prepare("SELECT id, cve_id FROM watchlist_entries WHERE app_id = ?1 AND status = 'untreated'")?;
            let rows = stmt
                .query_map(params![app_id], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        let comment = format!("{}{}", super::watchlist::CLOSED_BY_UPGRADE, app.version.as_deref().unwrap_or("?"));
        let mut closed = 0;
        for (entry_id, cve_id) in open {
            if !matching.contains(&cve_id) {
                self.change_entry_status(entry_id, CveStatus::Treated, actor, Some(&comment))?;
                closed += 1;
            }
        }
        // The other way round: an entry closed by an earlier version change, whose CVE
        // affects the version the application is now at (a rollback), is to review again
        let closed_before: Vec<(i64, String, Option<String>)> = {
            let mut stmt = self
                .conn()
                .prepare("SELECT id, cve_id, notes FROM watchlist_entries WHERE app_id = ?1 AND status = 'treated'")?;
            let rows = stmt
                .query_map(params![app_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        for (entry_id, cve_id, notes) in closed_before {
            if matching.contains(&cve_id) && self.closed_by_upgrade(entry_id, notes.as_deref())? {
                self.change_entry_status(entry_id, CveStatus::Untreated, actor, Some(super::watchlist::AFFECTED_AGAIN))?;
            }
        }
        Ok((new_entries, closed))
    }
}

// ==========================================
// Reading the history
// ==========================================

impl Database {
    /// Every lifecycle event of the user's projects (or of one project),
    /// oldest first.
    #[cfg(test)]
    pub fn lifecycle_events(&self, user_id: i64, project_id: Option<i64>) -> Result<Vec<LifecycleEvent>> {
        self.lifecycle_events_for(Some(user_id), project_id)
    }

    /// Same, for a user (`Some`) or without access filter (`None`: the local operator)
    #[cfg(test)]
    pub fn lifecycle_events_for(&self, user_id: Option<i64>, project_id: Option<i64>) -> Result<Vec<LifecycleEvent>> {
        self.lifecycle_events_reaching(user_id, project_id, super::Reach::View)
    }

    /// The events the rights of a user reach. `Reach::Summary` also takes
    /// those of the projects the user is only executive of: for counting
    /// them (the figures), never for showing them.
    #[cfg(test)]
    pub(super) fn lifecycle_events_reaching(
        &self,
        user_id: Option<i64>,
        project_id: Option<i64>,
        reach: super::Reach,
    ) -> Result<Vec<LifecycleEvent>> {
        let mut events = Vec::new();
        self.each_lifecycle_event(user_id, project_id, None, reach, false, |event| events.push(event))?;
        Ok(events)
    }

    /// Hands the events a reader reaches to `each`, oldest first, one at a
    /// time: nothing is kept here. `org` narrows to the organization of that
    /// name; `decisions_only` leaves the detections out (the audit of who
    /// decided what).
    pub(crate) fn each_lifecycle_event(
        &self,
        user_id: Option<i64>,
        project_id: Option<i64>,
        org: Option<&str>,
        reach: super::Reach,
        decisions_only: bool,
        each: impl FnMut(LifecycleEvent),
    ) -> Result<()> {
        self.read_events(user_id, project_id, org, reach, decisions_only, "e.id", each)
    }

    /// Hands the history a reader reaches to `each` one entry at a time: the
    /// events of an entry, oldest first, then those of the next one. What is
    /// held is the events of one entry, so a view that counts as it reads
    /// (the state of a day, the stock of each day, what is overdue) keeps
    /// nothing that grows with the number of entries.
    pub(crate) fn each_entry_history(
        &self,
        user_id: Option<i64>,
        project_id: Option<i64>,
        org: Option<&str>,
        reach: super::Reach,
        mut each: impl FnMut(&[LifecycleEvent]),
    ) -> Result<()> {
        let mut entry: Vec<LifecycleEvent> = Vec::new();
        self.read_events(user_id, project_id, org, reach, false, "e.entry_id, e.id", |event| {
            if entry.first().is_some_and(|first| first.entry_id != event.entry_id) {
                each(&entry);
                entry.clear();
            }
            entry.push(event);
        })?;
        if !entry.is_empty() {
            each(&entry);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn read_events(
        &self,
        user_id: Option<i64>,
        project_id: Option<i64>,
        org: Option<&str>,
        reach: super::Reach,
        decisions_only: bool,
        order: &str,
        mut each: impl FnMut(LifecycleEvent),
    ) -> Result<()> {
        // Reading a large history takes seconds. It is read by a few requests at once
        // only, like a keyword search: the others are told to come back.
        let large: bool = self.conn().query_row(
            &format!(
                "SELECT COUNT(*) > {LARGE_HISTORY} FROM (
                     SELECT 1 FROM watchlist_events e JOIN organizations o ON o.id = e.organization_id
                     {scope} AND (?3 IS NULL OR o.name = ?3) LIMIT {LARGE_HISTORY} + 1)",
                scope = event_scope(reach),
            ),
            params![user_id, project_id, org],
            |r| r.get(0),
        )?;
        let _place = match large {
            true => Some(super::platform::KeywordSlot::take_from(&LARGE_HISTORIES)?),
            false => None,
        };
        let mut stmt = self.conn().prepare(&format!(
            "{EVENT_SELECT} {scope} AND (?3 IS NULL OR o.name = ?3) AND (?4 = 0 OR e.kind != 'detected') ORDER BY {order}",
            scope = event_scope(reach),
        ))?;
        let mut rows = stmt.query(params![user_id, project_id, org, decisions_only])?;
        while let Some(row) = rows.next()? {
            each(lifecycle_event(row)?);
        }
        Ok(())
    }

    /// One page of the entries as they were at the end of a day — to review
    /// first, then by urgency — and how many there were. Counted, ordered and
    /// cut by the database: the entries of that day are not read here.
    pub fn state_page(
        &self,
        user_id: Option<i64>,
        project_id: Option<i64>,
        day: NaiveDate,
        limit: usize,
        offset: usize,
    ) -> Result<(usize, Vec<StateItem>)> {
        // The last event of each entry that says where it stood that day
        let last = format!(
            "WITH last AS (
                 SELECT MAX(e.id) AS id FROM watchlist_events e JOIN organizations o ON o.id = e.organization_id
                 {scope} AND substr(e.at, 1, 10) <= ?3 AND (e.kind = 'removed' OR e.status IS NOT NULL)
                 GROUP BY e.entry_id)",
            scope = event_scope(super::Reach::View),
        );
        let day = day.to_string();
        let total: i64 = self.conn().query_row(
            &format!("{last} SELECT COUNT(*) FROM last JOIN watchlist_events e ON e.id = last.id WHERE e.kind != 'removed'"),
            params![user_id, project_id, day],
            |r| r.get(0),
        )?;
        // The order of `StateItem::by_urgency`
        let mut stmt = self.conn().prepare(&format!(
            "{last} {EVENT_SELECT} JOIN last ON last.id = e.id WHERE e.kind != 'removed'
             ORDER BY CASE e.status WHEN 'untreated' THEN 0 WHEN 'accepted' THEN 1 WHEN 'treated' THEN 2 ELSE 3 END,
                      COALESCE(c.kev_known_exploited, 0) DESC, c.cvss_v3_score DESC, e.cve_id DESC, e.entry_id
             LIMIT {limit} OFFSET {offset}"
        ))?;
        let items = stmt
            .query_map(params![user_id, project_id, day], lifecycle_event)?
            .map(|event| event.map(|event| StateItem { status: event.status.clone().unwrap_or_default(), event }))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok((total as usize, items))
    }

    /// Day an entry was first detected, as its deadline counts it: the first
    /// event of the entry, or the day it says the entry is known since
    pub fn entry_detected(&self, entry_id: i64) -> Result<Option<NaiveDate>> {
        let at: Option<String> = self
            .conn()
            .query_row("SELECT COALESCE(since, at) FROM watchlist_events WHERE entry_id = ?1 ORDER BY id LIMIT 1", params![entry_id], |r| r.get(0))
            .optional()?;
        Ok(at.as_deref().and_then(crate::deadlines::day_of))
    }

    /// One page of the events a reader reaches, most recent first, and how
    /// many there are: of one kind (`detected`, `status`, `removed`) or all,
    /// the decisions being those to one status or all. Cut by the database.
    pub fn lifecycle_events_page(
        &self,
        user_id: Option<i64>,
        project_id: Option<i64>,
        kind: Option<&str>,
        decision: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<(usize, Vec<LifecycleEvent>)> {
        let wanted = format!(
            "{scope} AND (?3 IS NULL OR e.kind = ?3) AND (e.kind != 'status' OR ?4 IS NULL OR e.status = ?4)",
            scope = event_scope(super::Reach::View),
        );
        let total: i64 = self.conn().query_row(
            &format!("SELECT COUNT(*) FROM watchlist_events e JOIN organizations o ON o.id = e.organization_id {wanted}"),
            params![user_id, project_id, kind, decision],
            |r| r.get(0),
        )?;
        let mut stmt = self.conn().prepare(&format!("{EVENT_SELECT} {wanted} ORDER BY e.id DESC LIMIT {limit} OFFSET {offset}"))?;
        let events = stmt
            .query_map(params![user_id, project_id, kind, decision], lifecycle_event)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok((total as usize, events))
    }
}

/// Events beyond which reading a history counts as a costly operation
const LARGE_HISTORY: i64 = 50_000;
/// Large histories being read right now
static LARGE_HISTORIES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

const EVENT_SELECT: &str = "SELECT e.id, e.entry_id, o.name, e.project_name, e.cve_id, e.app_name, e.app_version, e.at, e.kind,
            e.status, e.previous, e.actor, e.comment, c.cvss_v3_score, COALESCE(c.kev_known_exploited, 0),
            e.user_id IS NULL, NOT EXISTS(SELECT 1 FROM projects p WHERE p.id = e.project_id), e.until, e.since
     FROM watchlist_events e
     JOIN organizations o ON o.id = e.organization_id
     LEFT JOIN cves c ON c.cve_id = e.cve_id";

/// Which events a reader (`?1`, none: the local operator) reaches, of one
/// project (`?2`) or all: a role on the organization shows its whole history,
/// deleted projects included; a project role shows that project only
fn event_scope(reach: super::Reach) -> String {
    format!(
        "WHERE (?2 IS NULL OR e.project_id = ?2)
           AND (?1 IS NULL
                OR EXISTS(SELECT 1 FROM {org_view} a WHERE a.organization_id = o.id AND a.user_id = ?1)
                OR EXISTS(SELECT 1 FROM {project_view} pa WHERE pa.project_id = e.project_id AND pa.user_id = ?1))",
        org_view = reach.org_view(),
        project_view = reach.project_view(),
    )
}

fn lifecycle_event(r: &rusqlite::Row) -> rusqlite::Result<LifecycleEvent> {
    Ok(LifecycleEvent {
        id: r.get(0)?,
        entry_id: r.get(1)?,
        org: r.get(2)?,
        project: r.get(3)?,
        cve_id: r.get(4)?,
        app_name: r.get(5)?,
        app_version: r.get(6)?,
        at: r.get(7)?,
        kind: r.get(8)?,
        status: r.get(9)?,
        previous: r.get(10)?,
        actor: r.get(11)?,
        comment: r.get(12)?,
        cvss: r.get(13)?,
        kev: r.get::<_, i64>(14)? != 0,
        automatic: r.get(15)?,
        project_deleted: r.get(16)?,
        until: r.get(17)?,
        since: r.get(18)?,
    })
}

/// Entries to review per severity band, and accepted risks
#[derive(Clone, Copy, Default)]
struct Stock {
    open: [i64; 5],
    accepted: i64,
}

impl Stock {
    fn count(&mut self, status: &str, band: usize, by: i64) {
        match status {
            "untreated" => self.open[band] += by,
            "accepted" => self.accepted += by,
            _ => {}
        }
    }

    fn add(&mut self, other: &Stock) {
        for (band, by) in other.open.iter().enumerate() {
            self.open[band] += by;
        }
        self.accepted += other.accepted;
    }

    fn write(&self, stats: &mut DayStats) {
        stats.open = self.open.iter().sum();
        stats.open_by_severity = self.open;
        stats.accepted_total = self.accepted;
    }
}

/// Day-by-day activity and stock between two dates (inclusive), counted one
/// entry at a time (`Database::each_entry_history`). What it keeps is one
/// line per day of the window, not the entries.
pub struct Timeline {
    from: NaiveDate,
    to: NaiveDate,
    from_s: String,
    to_s: String,
    /// Activity of each day of the window, and what the day adds to the stock
    per_day: BTreeMap<String, (DayStats, Stock)>,
    /// Stock at the end of the day before `from`
    carried: Stock,
}

impl Timeline {
    pub fn new(from: NaiveDate, to: NaiveDate) -> Self {
        Timeline { from, to, from_s: from.to_string(), to_s: to.to_string(), per_day: BTreeMap::new(), carried: Stock::default() }
    }

    /// Counts the events of one entry, oldest first
    pub fn add_entry(&mut self, events: &[LifecycleEvent]) {
        // Status of the entry before the event being counted
        let mut current: Option<&str> = None;
        for e in events {
            let day = e.day();
            if day > self.to_s.as_str() {
                continue;
            }
            let next = match (e.kind.as_str(), e.status.as_deref()) {
                ("detected", _) => Some("untreated"),
                ("status", Some(new)) => Some(new),
                ("removed", _) => None,
                _ => continue,
            };
            // The severity is the one the CVE has today, on every event of the entry
            let band = crate::deadlines::band(e.cvss);
            // Only the days of the window are kept; what comes before is carried up to them
            let stock = if day >= self.from_s.as_str() {
                let (stats, moved) = self.per_day.entry(day.to_string()).or_default();
                match (e.kind.as_str(), next) {
                    ("detected", _) => stats.new += 1,
                    (_, Some("accepted")) => stats.accepted += 1,
                    (_, Some("treated")) => stats.closed += 1,
                    (_, Some("not_applicable")) => stats.not_applicable += 1,
                    (_, Some(_)) => stats.reopened += 1,
                    (_, None) => {}
                }
                moved
            } else {
                &mut self.carried
            };
            if let Some(new) = next {
                stock.count(new, band, 1);
            }
            if let Some(previous) = current {
                stock.count(previous, band, -1);
            }
            current = next;
        }
    }

    /// One line per day of the window; days without event carry the stock
    pub fn finish(mut self) -> Vec<DayStats> {
        let mut out = Vec::new();
        let mut stock = self.carried;
        let mut day = self.from;
        while day <= self.to {
            let key = day.to_string();
            let (mut stats, moved) = self.per_day.remove(&key).unwrap_or_default();
            stock.add(&moved);
            stock.write(&mut stats);
            stats.day = key;
            out.push(stats);
            match day.succ_opt() {
                Some(next) => day = next,
                None => break,
            }
        }
        out
    }
}

impl StateItem {
    /// An entry as it was at the end of a day, from its events oldest first:
    /// the last one that says a status. `None` when the entry was not tracked
    /// then (not detected yet, or removed with its application).
    pub fn at(events: &[LifecycleEvent], day: &str) -> Option<StateItem> {
        let mut last = None;
        for e in events.iter().filter(|e| e.day() <= day) {
            match (e.kind.as_str(), &e.status) {
                ("removed", _) => last = None,
                (_, Some(_)) => last = Some(e),
                _ => {}
            }
        }
        last.map(|e| StateItem { status: e.status.clone().unwrap_or_default(), event: e.clone() })
    }

    /// The order a state is listed in: to review first, then by urgency
    /// (known exploited, highest score), the entries in the order they were
    /// created between equals. `Database::state_page` orders the same way.
    pub fn by_urgency(a: &StateItem, b: &StateItem) -> std::cmp::Ordering {
        let rank = |s: &str| match s {
            "untreated" => 0,
            "accepted" => 1,
            "treated" => 2,
            _ => 3,
        };
        rank(&a.status)
            .cmp(&rank(&b.status))
            .then(b.event.kev.cmp(&a.event.kev))
            .then(b.event.cvss.partial_cmp(&a.event.cvss).unwrap_or(std::cmp::Ordering::Equal))
            .then(b.event.cve_id.cmp(&a.event.cve_id))
            .then(a.event.entry_id.cmp(&b.event.entry_id))
    }
}

/// Events held in memory (the tests), grouped as the database hands them: by entry
#[cfg(test)]
fn by_entry(events: &[LifecycleEvent]) -> Vec<Vec<LifecycleEvent>> {
    let mut entries: BTreeMap<i64, Vec<LifecycleEvent>> = BTreeMap::new();
    for e in events {
        entries.entry(e.entry_id).or_default().push(e.clone());
    }
    entries.into_values().collect()
}

/// Day-by-day activity and stock between two dates (inclusive), from events
/// held in memory (the tests): see [`Timeline`].
#[cfg(test)]
pub fn timeline(events: &[LifecycleEvent], from: NaiveDate, to: NaiveDate) -> Vec<DayStats> {
    let mut timeline = Timeline::new(from, to);
    for entry in by_entry(events) {
        timeline.add_entry(&entry);
    }
    timeline.finish()
}

/// The entries as they were at the end of the given day, from events held in
/// memory (the tests): see [`StateItem::at`].
#[cfg(test)]
pub fn state_at(events: &[LifecycleEvent], day: NaiveDate) -> Vec<StateItem> {
    let day = day.to_string();
    let mut items: Vec<StateItem> = by_entry(events).iter().filter_map(|entry| StateItem::at(entry, &day)).collect();
    items.sort_by(StateItem::by_urgency);
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AffectedProduct, Cve};

    fn setup() -> (Database, i64, i64, Application) {
        let db = Database::open_in_memory().unwrap();
        let alice = db.create_account("alice", None, "h", false).unwrap();
        let org = db.create_org("acme", alice).unwrap();
        let project = db.create_org_project(org, alice, "infra", None).unwrap();
        for (id, end) in [("CVE-2024-8001", "2.0"), ("CVE-2024-8002", "5.0")] {
            let mut cve = Cve::new(id.into());
            cve.description = Some("Flaw".into());
            cve.cvss_v3_score = Some(8.0);
            cve.affected_products.push(AffectedProduct {
                vendor: Some("acme".into()),
                product: Some("widget".into()),
                version: Some("*".into()),
                version_start: None,
                version_end: Some(end.into()),
                cpe: Some("cpe".into()),
                ..Default::default()
            });
            db.upsert_cve(&cve).unwrap();
        }
        let mut app = Application::new(project, "widget".into());
        app.version = Some("1.0".into());
        app.id = Some(db.create_application(&app).unwrap());
        db.scan_app_for_cves(&app).unwrap();
        (db, alice, project, app)
    }

    fn set_day(db: &Database, event_id: i64, day: &str) {
        db.rewriting_history();
        db.conn()
            .execute(
                "UPDATE watchlist_events SET at = ?1 || ' 12:00:00' WHERE id = ?2",
                params![day, event_id],
            )
            .unwrap();
    }

    /// The history as it was replayed before it was read one entry at a time:
    /// every event in the order it was written, the status of each entry kept
    /// on the way. The readings by entry are held to what this answers.
    mod replayed {
        use super::super::{DayStats, LifecycleEvent, StateItem, Stock};
        use chrono::NaiveDate;
        use std::collections::BTreeMap;

        pub struct Timeline {
            from: NaiveDate,
            to: NaiveDate,
            from_s: String,
            to_s: String,
            /// Status and severity band of each entry
            status: BTreeMap<i64, (String, usize)>,
            per_day: BTreeMap<String, DayStats>,
            stock: Stock,
            /// Stock at the end of the day before `from`
            carried: Stock,
        }

        impl Timeline {
            pub fn new(from: NaiveDate, to: NaiveDate) -> Self {
                Timeline {
                    from,
                    to,
                    from_s: from.to_string(),
                    to_s: to.to_string(),
                    status: BTreeMap::new(),
                    per_day: BTreeMap::new(),
                    stock: Stock::default(),
                    carried: Stock::default(),
                }
            }

            pub fn add(&mut self, e: &LifecycleEvent) {
                let day = e.day();
                if day > self.to_s.as_str() {
                    return;
                }
                let in_range = day >= self.from_s.as_str();
                // The severity is the one the CVE has today, on every event of the entry
                let band = crate::deadlines::band(e.cvss);
                // Only the days of the window are kept; the stock is carried up to them
                let mut before_window = DayStats::default();
                let stats = if in_range { self.per_day.entry(day.to_string()).or_default() } else { &mut before_window };
                let before = match (e.kind.as_str(), e.status.as_deref()) {
                    ("detected", _) => {
                        stats.new += 1;
                        self.stock.count("untreated", band, 1);
                        self.status.insert(e.entry_id, ("untreated".into(), band))
                    }
                    ("status", Some(new)) => {
                        match new {
                            "accepted" => stats.accepted += 1,
                            "treated" => stats.closed += 1,
                            "not_applicable" => stats.not_applicable += 1,
                            _ => stats.reopened += 1,
                        }
                        self.stock.count(new, band, 1);
                        self.status.insert(e.entry_id, (new.to_string(), band))
                    }
                    ("removed", _) => self.status.remove(&e.entry_id),
                    _ => None,
                };
                if let Some((previous, band)) = before {
                    self.stock.count(&previous, band, -1);
                }
                self.stock.write(stats);
                if !in_range {
                    self.carried = self.stock;
                }
            }

            /// One line per day of the window; days without event carry the stock
            pub fn finish(mut self) -> Vec<DayStats> {
                let mut out = Vec::new();
                let mut carried = self.carried;
                let mut day = self.from;
                while day <= self.to {
                    let key = day.to_string();
                    let mut stats = self.per_day.remove(&key).unwrap_or_else(|| {
                        let mut quiet = DayStats::default();
                        carried.write(&mut quiet);
                        quiet
                    });
                    stats.day = key;
                    carried = Stock { open: stats.open_by_severity, accepted: stats.accepted_total };
                    out.push(stats);
                    match day.succ_opt() {
                        Some(next) => day = next,
                        None => break,
                    }
                }
                out
            }
        }

        pub struct PastState {
            limit: String,
            state: BTreeMap<i64, StateItem>,
        }

        impl PastState {
            pub fn new(day: NaiveDate) -> Self {
                PastState { limit: day.to_string(), state: BTreeMap::new() }
            }

            pub fn add(&mut self, e: LifecycleEvent) {
                if e.day() > self.limit.as_str() {
                    return;
                }
                match (e.kind.as_str(), e.status.clone()) {
                    ("removed", _) => {
                        self.state.remove(&e.entry_id);
                    }
                    (_, Some(status)) => {
                        self.state.insert(e.entry_id, StateItem { status, event: e });
                    }
                    _ => {}
                }
            }

            /// To review first, then by urgency
            pub fn finish(self) -> Vec<StateItem> {
                let mut items: Vec<StateItem> = self.state.into_values().collect();
                let rank = |s: &str| match s {
                    "untreated" => 0,
                    "accepted" => 1,
                    "treated" => 2,
                    _ => 3,
                };
                items.sort_by(|a, b| {
                    rank(&a.status)
                        .cmp(&rank(&b.status))
                        .then(b.event.kev.cmp(&a.event.kev))
                        .then(b.event.cvss.partial_cmp(&a.event.cvss).unwrap_or(std::cmp::Ordering::Equal))
                        .then(b.event.cve_id.cmp(&a.event.cve_id))
                });
                items
            }
        }

    }

    /// A history written straight to the table: 90 entries of 7 applications over
    /// 80 days from `first`, detected, decided, reopened, removed and found again
    fn write_history(db: &Database, project: i64, first: NaiveDate) {
        for (i, (cvss, kev)) in [(Some(9.8), false), (Some(7.5), true), (Some(5.0), false), (Some(2.0), false), (None, false), (Some(8.1), true)].iter().enumerate() {
            let mut cve = Cve::new(format!("CVE-2030-{:04}", i + 1));
            cve.cvss_v3_score = *cvss;
            cve.kev_known_exploited = *kev;
            db.upsert_cve(&cve).unwrap();
        }
        let mut seed: u64 = 20301;
        let mut next = move |below: u64| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) % below
        };
        let mut tracked: BTreeMap<u64, bool> = BTreeMap::new();
        for step in 0..800u64 {
            let entry = 1 + next(90);
            let (kind, status) = match tracked.get(&entry).copied().unwrap_or(false) {
                false => ("detected", Some("untreated")),
                true => match next(10) {
                    0 => ("removed", None),
                    1..=3 => ("status", Some("accepted")),
                    4..=5 => ("status", Some("treated")),
                    6 => ("status", Some("not_applicable")),
                    _ => ("status", Some("untreated")),
                },
            };
            tracked.insert(entry, kind != "removed");
            let day = first + chrono::Duration::days((step / 10) as i64);
            db.conn()
                .execute(
                    "INSERT INTO watchlist_events (organization_id, project_id, project_name, entry_id, cve_id, app_name, app_version, at, kind, status, actor)
                     SELECT p.organization_id, p.id, p.name, ?2, ?3, ?4, '1.0', ?5 || ' 12:00:00', ?6, ?7, 'test' FROM projects p WHERE p.id = ?1",
                    params![project, 5000 + entry as i64, format!("CVE-2030-{:04}", 1 + entry % 6), format!("app{}", entry % 7), day.to_string(), kind, status],
                )
                .unwrap();
        }
    }

    #[test]
    fn a_history_read_one_entry_at_a_time_gives_what_its_replay_gave() {
        let (db, alice, project, _) = setup();
        // After the two detections of the setup, written today: the events are in the order of their days
        let first = chrono::Utc::now().date_naive() + chrono::Duration::days(3);
        write_history(&db, project, first);
        let events = db.lifecycle_events(alice, Some(project)).unwrap();
        assert_eq!(events.len(), 802);
        let day = |n: i64| first + chrono::Duration::days(n);

        // The stock and the activity of each day
        for (from, to) in [(-5, 85), (10, 30), (70, 100), (0, 0), (200, 230)] {
            let mut replay = replayed::Timeline::new(day(from), day(to));
            events.iter().for_each(|e| replay.add(e));
            let mut read = Timeline::new(day(from), day(to));
            db.each_entry_history(Some(alice), Some(project), None, crate::db::Reach::View, |entry| read.add_entry(entry)).unwrap();
            let (replay, read) = (replay.finish(), read.finish());
            assert_eq!(read, replay, "{from}..{to}");
            assert_eq!(read, timeline(&events, day(from), day(to)));
        }
        let all = timeline(&events, day(0), day(79));
        assert!(all.iter().all(|d| d.new + d.accepted + d.closed + d.not_applicable + d.reopened > 0));
        assert!(all.iter().any(|d| d.open_by_severity.iter().filter(|n| **n > 0).count() >= 4) && all.last().unwrap().accepted_total > 0);

        // The state of a day: the entries, their status, the event that says it, their order
        let line = |i: &StateItem| (i.event.entry_id, i.status.clone(), i.event.id);
        for n in [-10, -1, 0, 15, 40, 79, 300] {
            let mut replay = replayed::PastState::new(day(n));
            events.iter().for_each(|e| replay.add(e.clone()));
            let replay: Vec<_> = replay.finish().iter().map(line).collect();
            let at = day(n).to_string();
            let mut read = Vec::new();
            db.each_entry_history(Some(alice), Some(project), None, crate::db::Reach::View, |entry| read.extend(StateItem::at(entry, &at))).unwrap();
            read.sort_by(StateItem::by_urgency);
            let read: Vec<_> = read.iter().map(line).collect();
            assert_eq!(read, replay, "day {n}");
            // Cut by the database: the same entries in the same order, page after page
            let mut paged = Vec::new();
            for page in 0.. {
                let (total, items) = db.state_page(Some(alice), Some(project), day(n), 7, page * 7).unwrap();
                assert_eq!(total, replay.len(), "day {n}");
                if items.is_empty() {
                    break;
                }
                assert!(items.len() == 7 || paged.len() + items.len() == total);
                paged.extend(items.iter().map(line));
            }
            assert_eq!(paged, replay, "day {n}");
            assert_eq!(n < 0, replay.len() <= 2, "day {n}: {}", replay.len());
        }
        // Somebody else reads nothing of it
        let mallory = db.create_account("mallory", None, "h", false).unwrap();
        assert_eq!(db.state_page(Some(mallory), None, day(40), 100, 0).unwrap().0, 0);
        assert_eq!(db.state_page(None, None, day(40), 1, 0).unwrap().0, db.state_page(Some(alice), Some(project), day(40), 1, 0).unwrap().0);

        // The track of each entry, and how many were overdue at the end of each day
        let policies = db.deadline_policies().unwrap();
        let replay = crate::deadlines::tracks(&events, &policies);
        let read = db.entry_tracks(Some(alice), Some(project), None).unwrap();
        assert_eq!(serde_json::to_value(&read).unwrap(), serde_json::to_value(&replay).unwrap());
        for (from, to) in [(-5, 120), (20, 40), (100, 100), (400, 420)] {
            let counted = crate::deadlines::overdue_per_day(&read, day(from), day(to));
            let expected: Vec<(NaiveDate, i64)> =
                day(from).iter_days().take_while(|d| *d <= day(to)).map(|d| (d, replay.iter().filter(|t| t.overdue_on(d)).count() as i64)).collect();
            assert_eq!(counted, expected, "{from}..{to}");
        }
        assert!(crate::deadlines::overdue_per_day(&read, day(0), day(120)).iter().any(|(_, n)| *n > 5));
        // Of the first detection of an entry
        assert_eq!(db.entry_detected(read[5].entry_id).unwrap(), Some(read[5].detected));
        assert_eq!(db.entry_detected(1).unwrap().is_some(), read.iter().any(|t| t.entry_id == 1));
    }

    #[test]
    fn a_large_history_is_read_by_a_few_requests_at_once() {
        let (db, alice, project, _) = setup();
        let count = |db: &Database| {
            let mut seen = 0;
            db.each_lifecycle_event(Some(alice), Some(project), None, crate::db::Reach::View, false, |_| seen += 1).map(|_| seen)
        };
        // A history of ordinary size is read whatever else is being read
        let held: Vec<_> = (0..4).map(|_| crate::db::platform::KeywordSlot::take_from(&LARGE_HISTORIES).unwrap()).collect();
        let small = count(&db).unwrap();
        // A large one takes one of the few places: none is left here
        db.conn()
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i <= ?2)
                 INSERT INTO watchlist_events (organization_id, project_id, project_name, entry_id, cve_id, app_name, at, kind, status, actor)
                 SELECT p.organization_id, p.id, p.name, 1000000 + i, 'CVE-2024-0001', 'widget', datetime('now'), 'detected', 'untreated', 'system'
                 FROM n, projects p WHERE p.id = ?1",
                params![project, LARGE_HISTORY],
            )
            .unwrap();
        let refused = count(&db).unwrap_err();
        assert!(refused.is::<crate::db::Busy>(), "{refused}");
        // Places given back, it is read, and its place is given back in turn
        drop(held);
        assert_eq!(count(&db).unwrap(), small + LARGE_HISTORY as usize + 1);
        assert_eq!(LARGE_HISTORIES.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn decisions_are_recorded_with_their_author() {
        let (db, alice, project, _) = setup();
        let actor = Actor::user(alice, "alice");
        let entry = db.project_triage(project, false).unwrap()[0].entry_id;

        assert!(db
            .set_watchlist_status(project, entry, CveStatus::Accepted, &actor, Some("compensating control"))
            .unwrap());
        // Same status again: no new event
        db.set_watchlist_status(project, entry, CveStatus::Accepted, &actor, None).unwrap();
        // Unknown entry / wrong project
        assert!(!db.set_watchlist_status(project, 9999, CveStatus::Treated, &actor, None).unwrap());
        assert!(!db.set_watchlist_status(project + 100, entry, CveStatus::Treated, &actor, None).unwrap());

        let events = db.lifecycle_events(alice, Some(project)).unwrap();
        let kinds: Vec<(&str, Option<&str>)> = events.iter().map(|e| (e.kind.as_str(), e.status.as_deref())).collect();
        assert_eq!(
            kinds,
            [("detected", Some("untreated")), ("detected", Some("untreated")), ("status", Some("accepted"))]
        );
        let decision = events.last().unwrap();
        assert_eq!(
            (decision.actor.as_str(), decision.previous.as_deref(), decision.comment.as_deref()),
            ("alice", Some("untreated"), Some("compensating control"))
        );
        assert_eq!(db.project_triage(project, true).unwrap()[0].status, "accepted");
    }

    #[test]
    fn deleting_a_project_keeps_its_decision_history() {
        let (db, alice, project, _) = setup();
        let actor = Actor::user(alice, "alice");
        let entry = db.project_triage(project, false).unwrap()[0].entry_id;
        db.set_watchlist_status(project, entry, CveStatus::Accepted, &actor, Some("accepted for now")).unwrap();

        db.delete_project_by_id(project, &actor).unwrap();
        let events = db.lifecycle_events(alice, None).unwrap();
        let decision = events.iter().find(|e| e.kind == "status").expect("decision kept");
        assert_eq!(
            (decision.actor.as_str(), decision.comment.as_deref(), decision.project.as_str()),
            ("alice", Some("accepted for now"), "infra")
        );
        assert!(decision.project_deleted && !decision.automatic);
        assert!(events.iter().filter(|e| e.kind == "detected").all(|e| e.automatic));
        // Nothing of the deleted project counts as open any more
        assert_eq!(events.iter().filter(|e| e.kind == "removed").count(), 2);
        assert!(state_at(&events, chrono::Utc::now().date_naive()).is_empty());

        // A new project reusing the name starts with an empty history
        let org = db.get_org("acme", alice).unwrap().unwrap().id;
        let again = db.create_org_project(org, alice, "infra", None).unwrap();
        assert!(db.lifecycle_events(alice, Some(again)).unwrap().is_empty());
        // Only deleting the whole organization removes the history
        db.delete_org(org).unwrap();
        assert!(db.lifecycle_events(alice, None).unwrap().is_empty());
    }

    #[test]
    fn history_is_scoped_to_member_projects() {
        let (db, alice, _, _) = setup();
        let bob = db.create_account("bob", None, "h", false).unwrap();
        assert_eq!(db.lifecycle_events(alice, None).unwrap().len(), 2);
        assert!(db.lifecycle_events(bob, None).unwrap().is_empty());
    }

    #[test]
    fn upgrade_closes_entries_that_no_longer_apply_and_removal_keeps_history() {
        let (db, alice, project, mut app) = setup();
        let actor = Actor::user(alice, "alice");
        db.update_application_version(app.id.unwrap(), "3.0").unwrap();
        app.version = Some("3.0".into());
        // 3.0 is past the fix of 8001 (< 2.0) but still below 5.0
        assert_eq!(db.rescan_after_upgrade(&app, &actor).unwrap(), (0, 1));
        let open: Vec<String> = db.project_triage(project, false).unwrap().into_iter().map(|i| i.cve_id).collect();
        assert_eq!(open, ["CVE-2024-8002"]);
        let closed = &db.project_triage(project, true).unwrap()[0];
        assert_eq!((closed.cve_id.as_str(), closed.status.as_str()), ("CVE-2024-8001", "treated"));

        assert!(!db.delete_application_by_id(project + 1, app.id.unwrap(), &actor).unwrap());
        assert!(db.delete_application_by_id(project, app.id.unwrap(), &actor).unwrap());
        let events = db.lifecycle_events(alice, Some(project)).unwrap();
        assert_eq!(events.iter().filter(|e| e.kind == "removed").count(), 2);
        let today = chrono::Utc::now().date_naive();
        assert!(state_at(&events, today).is_empty());
        let stats = timeline(&events, today, today);
        assert_eq!((stats[0].new, stats[0].closed, stats[0].open), (2, 1, 0));
    }

    #[test]
    fn timeline_and_past_state_are_replayed_from_events() {
        let (db, alice, project, _) = setup();
        let actor = Actor::user(alice, "alice");
        let entries = db.project_triage(project, false).unwrap();
        let (first, second) = (entries[0].entry_id, entries[1].entry_id);
        db.set_watchlist_status(project, first, CveStatus::Accepted, &actor, Some("ok")).unwrap();
        db.set_watchlist_status(project, second, CveStatus::Treated, &actor, None).unwrap();
        db.set_watchlist_status(project, second, CveStatus::Untreated, &actor, Some("regression")).unwrap();

        // Spread the five events over several days
        let ids: Vec<i64> = db.lifecycle_events(alice, None).unwrap().iter().map(|e| e.id).collect();
        for (id, day) in ids.iter().zip(["2026-01-01", "2026-01-01", "2026-01-03", "2026-01-03", "2026-01-06"]) {
            set_day(&db, *id, day);
        }
        let events = db.lifecycle_events(alice, None).unwrap();
        let d = |s: &str| NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap();

        let stats = timeline(&events, d("2026-01-01"), d("2026-01-07"));
        assert_eq!(stats.len(), 7);
        let row = |i: usize| (stats[i].new, stats[i].accepted, stats[i].closed, stats[i].reopened, stats[i].open, stats[i].accepted_total);
        assert_eq!(row(0), (2, 0, 0, 0, 2, 0)); // two detections
        assert_eq!(row(1), (0, 0, 0, 0, 2, 0)); // quiet day carries the stock
        assert_eq!(row(2), (0, 1, 1, 0, 0, 1)); // one accepted, one closed
        assert_eq!(row(5), (0, 0, 0, 1, 1, 1)); // reopened
        assert_eq!(row(6), (0, 0, 0, 0, 1, 1));

        // A window starting later starts from the carried stock
        let late = timeline(&events, d("2026-01-04"), d("2026-01-05"));
        assert_eq!((late[0].open, late[0].accepted_total, late[0].new), (0, 1, 0));
        // Before any event
        assert_eq!(timeline(&events, d("2025-12-30"), d("2025-12-31"))[1].open, 0);

        let statuses = |day: &str| -> Vec<String> { state_at(&events, d(day)).into_iter().map(|s| s.status).collect() };
        assert_eq!(statuses("2026-01-02"), ["untreated", "untreated"]);
        assert_eq!(statuses("2026-01-04"), ["accepted", "treated"]);
        assert_eq!(statuses("2026-01-07"), ["untreated", "accepted"]);
        assert!(statuses("2025-12-31").is_empty());
        let accepted = &state_at(&events, d("2026-01-04"))[0];
        assert_eq!((accepted.event.actor.as_str(), accepted.event.comment.as_deref()), ("alice", Some("ok")));
    }

    #[test]
    fn migration_backfills_history_of_existing_entries() {
        let (db, alice, project, app) = setup();
        // Back to a v7 shape: no events, one entry already handled
        db.conn()
            .execute_batch(
                "DROP TABLE watchlist_events;
                 UPDATE watchlist_entries SET status = 'treated', treated_at = '2026-02-02 10:00:00', notes = 'patched'
                 WHERE id = (SELECT MIN(id) FROM watchlist_entries);",
            )
            .unwrap();
        db.migrate_lifecycle().unwrap();
        db.migrate_history().unwrap();
        // The table was rebuilt in its v8 shape: the later migrations follow, as on a real upgrade
        db.migrate_version_unknown().unwrap();
        db.migrate_acceptance_expiry().unwrap();
        db.migrate_record_fields().unwrap();
        let events = db.lifecycle_events(alice, Some(project)).unwrap();
        assert_eq!(events.iter().filter(|e| e.kind == "detected").count(), 2);
        let decision = events.iter().find(|e| e.kind == "status").unwrap();
        assert_eq!(
            (decision.status.as_deref(), decision.actor.as_str(), decision.comment.as_deref(), decision.day()),
            (Some("treated"), "unknown", Some("patched"), "2026-02-02")
        );
        // The new status is accepted by the rebuilt table
        let entry = db.project_triage(project, false).unwrap()[0].entry_id;
        assert!(db.change_entry_status(entry, CveStatus::Accepted, &Actor::system("cli"), Some("x")).unwrap());
        let _ = app;
    }

    #[test]
    fn the_stock_by_severity_adds_up_to_the_stock_and_matches_the_state_of_each_day() {
        let event = |id: i64, entry_id: i64, day: u32, kind: &str, status: Option<&str>, cvss: Option<f64>| LifecycleEvent {
            id,
            entry_id,
            org: "acme".into(),
            project: "infra".into(),
            cve_id: format!("CVE-2026-{entry_id}"),
            app_name: "widget".into(),
            app_version: None,
            at: format!("2026-03-{day:02} 09:00:00"),
            kind: kind.into(),
            status: status.map(String::from),
            previous: None,
            actor: "t".into(),
            automatic: false,
            project_deleted: false,
            comment: None,
            until: None,
            since: None,
            cvss,
            kev: false,
        };
        // One entry per severity and one without a score, then decisions, a reopening and a removal
        let events = vec![
            event(1, 1, 2, "detected", Some("untreated"), Some(9.8)),
            event(2, 2, 2, "detected", Some("untreated"), Some(7.5)),
            event(3, 3, 3, "detected", Some("untreated"), Some(5.0)),
            event(4, 4, 3, "detected", Some("untreated"), Some(2.0)),
            event(5, 5, 4, "detected", Some("untreated"), None),
            event(6, 6, 4, "detected", Some("untreated"), Some(9.1)),
            event(7, 1, 5, "status", Some("accepted"), Some(9.8)),
            event(8, 2, 6, "status", Some("treated"), Some(7.5)),
            event(9, 3, 6, "status", Some("not_applicable"), Some(5.0)),
            event(10, 2, 8, "status", Some("untreated"), Some(7.5)),
            event(11, 6, 9, "removed", None, Some(9.1)),
            event(12, 1, 10, "status", Some("treated"), Some(9.8)),
            event(13, 4, 10, "status", Some("accepted"), Some(2.0)),
            // The same entry detected again by a later scan stays one entry
            event(14, 5, 11, "detected", Some("untreated"), None),
        ];
        let d = |day: u32| NaiveDate::from_ymd_opt(2026, 3, day).unwrap();
        let stats = timeline(&events, d(1), d(12));
        assert_eq!(stats.len(), 12);
        for (i, day) in stats.iter().enumerate() {
            let state = state_at(&events, d(i as u32 + 1));
            let open = |band: usize| state.iter().filter(|s| s.status == "untreated" && crate::deadlines::band(s.event.cvss) == band).count() as i64;
            assert_eq!(day.open_by_severity, [open(0), open(1), open(2), open(3), open(4)], "{}", day.day);
            assert_eq!(day.open_by_severity.iter().sum::<i64>(), day.open, "{}", day.day);
            assert_eq!(day.accepted_total, state.iter().filter(|s| s.status == "accepted").count() as i64, "{}", day.day);
        }
        let by_severity: Vec<[i64; 5]> = stats.iter().map(|s| s.open_by_severity).collect();
        assert_eq!(
            by_severity,
            [
                [0, 0, 0, 0, 0], // 1: nothing yet
                [1, 1, 0, 0, 0], // 2: a critical and a high one
                [1, 1, 1, 1, 0], // 3: a medium and a low one
                [2, 1, 1, 1, 1], // 4: one without a score, a second critical one
                [1, 1, 1, 1, 1], // 5: a critical risk accepted
                [1, 0, 0, 1, 1], // 6: the high one closed, the medium one not applicable
                [1, 0, 0, 1, 1], // 7: a quiet day carries the stock
                [1, 1, 0, 1, 1], // 8: the high one reopened
                [0, 1, 0, 1, 1], // 9: the second critical one left with its application
                [0, 1, 0, 0, 1], // 10: the low risk accepted
                [0, 1, 0, 0, 1], // 11
                [0, 1, 0, 0, 1], // 12
            ]
        );
        assert_eq!(stats.iter().map(|s| s.accepted_total).collect::<Vec<_>>(), [0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1]);
        // A window starting later starts from the stock carried so far, severity by severity
        let late = timeline(&events, d(7), d(8));
        assert_eq!((late[0].open_by_severity, late[0].open, late[0].accepted_total), ([1, 0, 0, 1, 1], 3, 1));
        assert_eq!(late[1].open_by_severity, [1, 1, 0, 1, 1]);
        assert_eq!(timeline(&events, d(20), d(20))[0].open_by_severity, [0, 1, 0, 0, 1]);
        // In the JSON of a day: five counts in the order critical, high, medium, low, no score
        assert_eq!(serde_json::to_value(&stats[3]).unwrap()["open_by_severity"], serde_json::json!([2, 1, 1, 1, 1]));
    }
}
