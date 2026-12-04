//! Machines that deliver their own inventory (#160, schema v44).
//!
//! A machine running the collector has an identity of its own: an Ed25519
//! key it generated, whose public half is all the server holds. It enrolls
//! with an **enrollment token** of an organization, which only gives the
//! right to wait: the machine is *pending* until someone who may manage
//! machines compares its fingerprint and assigns it to a project, which
//! creates the inventory source it feeds. Nothing a machine sends is kept
//! before that, and a machine never appears in a project by itself.
//!
//! A name belongs to one key in an organization: another key asking for it
//! is refused. A revoked machine keeps its line, so its key stays refused.
//!
//! The same schema step widens the sets of permissions to an eighth one,
//! `Permission::ManageMachines`, which the roles that write hold: owner and
//! editor.

use anyhow::{anyhow, bail, Result};
use rusqlite::{params, OptionalExtension};

use super::{Actor, Database};
use crate::machine_proto as proto;

const MACHINES_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS enrollment_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS machines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    -- what the machine names itself with at each delivery: given at enrollment, never reused
    uid TEXT NOT NULL UNIQUE,
    organization_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    -- raw Ed25519 public key, base64
    public_key TEXT NOT NULL UNIQUE,
    fingerprint TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending', 'approved', 'revoked')),
    release TEXT,
    collector_version TEXT,
    enrolled_from TEXT,
    enrolled_with INTEGER REFERENCES enrollment_tokens(id) ON DELETE SET NULL,
    -- highest counter of an accepted delivery: a delivery must be above it
    counter INTEGER NOT NULL DEFAULT 0,
    -- the inventory source it feeds once approved; gone with it, the machine waits again
    source_id INTEGER REFERENCES inventory_sources(id) ON DELETE SET NULL,
    enrolled_at TEXT NOT NULL DEFAULT (datetime('now')),
    decided_at TEXT,
    decided_by TEXT,
    last_seen_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_machines_source ON machines(source_id);
"#;

/// v48: a machine that asks under the name of an approved one, with another
/// key, waits to take its place (`replaces`). The name stays unique among
/// the machines that replace none, and a machine has one replacement at most.
const REPLACEMENT_SCHEMA: &str = r#"
DROP INDEX IF EXISTS idx_machines_name;
CREATE UNIQUE INDEX idx_machines_name ON machines(organization_id, name) WHERE state != 'revoked' AND replaces IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_machines_replaces ON machines(replaces) WHERE replaces IS NOT NULL;
"#;

/// Machines an organization may have waiting at once: beyond it, enrollment
/// waits until some are approved or refused
pub const MAX_PENDING_MACHINES: i64 = 200;

/// How long an enrollment token may live, in minutes: ten minutes (the one
/// of a command pasted on a machine) to thirty days
pub const ENROLLMENT_TOKEN_MINUTES: std::ops::RangeInclusive<i64> = 10..=60 * 24 * 30;

/// A lifetime as it is read: "10 min", "24 h"
pub fn lifetime(minutes: i64) -> String {
    if minutes % 60 == 0 { format!("{} h", minutes / 60) } else { format!("{minutes} min") }
}

#[derive(Debug, Clone)]
pub struct EnrollmentToken {
    pub id: i64,
    pub org_id: i64,
    pub org: String,
    pub project_id: Option<i64>,
    /// The project it enrolls for, when it names one: proposed to who approves
    pub project: Option<String>,
    /// The token itself, while it still enrolls. Kept sealed since v45; a
    /// token created before is known by its hash only.
    pub token: Option<String>,
    pub label: String,
    pub created_by: String,
    pub expires_at: String,
    pub expired: bool,
    /// Machines that enrolled with it
    pub enrolled: i64,
}

#[derive(Debug, Clone)]
pub struct Machine {
    pub id: i64,
    pub org_id: i64,
    pub org: String,
    pub name: String,
    pub public_key: String,
    pub fingerprint: String,
    /// pending | approved | revoked. An approved machine whose inventory
    /// source was deleted is pending again.
    pub state: String,
    pub release: Option<String>,
    pub collector_version: Option<String>,
    pub enrolled_from: Option<String>,
    pub enrolled_at: String,
    pub decided_at: Option<String>,
    pub decided_by: Option<String>,
    pub last_seen_at: Option<String>,
    pub source_id: Option<i64>,
    /// Project it delivers to, once approved
    pub project: Option<String>,
    pub project_id: Option<i64>,
    /// Project proposed to who approves it: the one of the machine it
    /// replaces, else the one its enrollment token named
    pub proposed_project: Option<(i64, String)>,
    /// Fingerprint of the approved machine of the same name whose place it
    /// asks to take: approving it revokes that key
    pub replaces: Option<String>,
}

/// What a machine says of itself when it enrolls
#[derive(Debug, Clone)]
pub struct EnrollmentRequest<'a> {
    pub name: &'a str,
    /// Raw Ed25519 public key
    pub public_key: &'a [u8],
    pub release: Option<&'a str>,
    pub collector_version: Option<&'a str>,
    /// Address the request came from
    pub from: Option<&'a str>,
}

/// Why an enrollment is refused
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollRefusal {
    /// Unknown, expired or revoked enrollment token
    Token,
    /// Not a machine name, or not a key
    Invalid,
    /// The name is held by another key in this organization
    NameTaken,
    /// The key is known under another name or organization, or was revoked
    KeyKnown,
    /// Too many machines are waiting in this organization
    TooMany,
}

impl EnrollRefusal {
    pub fn message(&self) -> &'static str {
        match self {
            EnrollRefusal::Token => "unknown or expired enrollment token",
            EnrollRefusal::Invalid => "invalid machine name or key",
            EnrollRefusal::NameTaken => "a machine with this name is already enrolled in this organization",
            EnrollRefusal::KeyKnown => "this key is already known under another name, or was revoked",
            EnrollRefusal::TooMany => "too many machines are waiting for approval in this organization",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Enrolled {
    pub uid: String,
    pub state: String,
    pub fingerprint: String,
    pub org_id: i64,
    pub org: String,
    /// False when this key had already enrolled under this name: nothing changed
    pub new: bool,
}

/// Columns of a machine, its state as it is in effect
const MACHINE_SELECT: &str = "
    SELECT m.id, m.uid, m.organization_id, o.name, m.name, m.public_key, m.fingerprint,
           CASE WHEN m.state = 'approved' AND m.source_id IS NULL THEN 'pending' ELSE m.state END,
           m.release, m.collector_version, m.enrolled_from, m.enrolled_at, m.decided_at, m.decided_by, m.last_seen_at,
           m.source_id, p.name, p.id, COALESCE(held.id, asked.id), COALESCE(held.name, asked.name), old.fingerprint
    FROM machines m
    JOIN organizations o ON o.id = m.organization_id
    LEFT JOIN inventory_sources s ON s.id = m.source_id
    LEFT JOIN projects p ON p.id = s.project_id
    LEFT JOIN enrollment_tokens t ON t.id = m.enrolled_with
    LEFT JOIN projects asked ON asked.id = t.project_id AND asked.archived_at IS NULL
    LEFT JOIN machines old ON old.id = m.replaces
    LEFT JOIN inventory_sources held_by ON held_by.id = old.source_id
    LEFT JOIN projects held ON held.id = held_by.project_id AND held.archived_at IS NULL";

/// SQL: the machine `m` waits for someone to assign it
const WAITING: &str = "(m.state = 'pending' OR (m.state = 'approved' AND m.source_id IS NULL))";

fn machine_row(r: &rusqlite::Row) -> rusqlite::Result<Machine> {
    Ok(Machine {
        id: r.get(0)?,
        org_id: r.get(2)?,
        org: r.get(3)?,
        name: r.get(4)?,
        public_key: r.get(5)?,
        fingerprint: r.get(6)?,
        state: r.get(7)?,
        release: r.get(8)?,
        collector_version: r.get(9)?,
        enrolled_from: r.get(10)?,
        enrolled_at: r.get(11)?,
        decided_at: r.get(12)?,
        decided_by: r.get(13)?,
        last_seen_at: r.get(14)?,
        source_id: r.get(15)?,
        project: r.get(16)?,
        project_id: r.get(17)?,
        proposed_project: r.get::<_, Option<i64>>(18)?.zip(r.get::<_, Option<String>>(19)?),
        replaces: r.get(20)?,
    })
}

/// What a machine reports about itself, kept short and printable
fn reported(value: Option<&str>, max: usize) -> Option<String> {
    let cleaned: String = value?.chars().filter(|c| !c.is_control()).take(max).collect();
    let cleaned = cleaned.trim().to_string();
    (!cleaned.is_empty()).then_some(cleaned)
}

impl Database {
    /// v44: machines and enrollment tokens; the sets of permissions hold an
    /// eighth one (managing machines), which the owner role has.
    pub(super) fn migrate_machines(&self) -> Result<()> {
        // Rebuilding a table must not cascade to the rows that reference it
        self.conn().execute_batch("PRAGMA foreign_keys=OFF; PRAGMA legacy_alter_table=ON;")?;
        let result = (|| -> Result<()> {
            let tx = self.write_tx()?;
            tx.execute_batch(
                "DROP VIEW IF EXISTS project_access; DROP VIEW IF EXISTS org_access;
                 DROP VIEW IF EXISTS project_summary_access; DROP VIEW IF EXISTS org_summary_access;",
            )?;
            super::executive::rebuild_table(&tx, "custom_roles", |sql| sql.replace("BETWEEN 1 AND 127", "BETWEEN 1 AND 255"))?;
            let widened: bool = tx.query_row(
                "SELECT instr(sql, 'BETWEEN 1 AND 255') > 0 FROM sqlite_master WHERE type = 'table' AND name = 'custom_roles'",
                [],
                |r| r.get(0),
            )?;
            if !widened {
                bail!("schema v44: the permissions of custom_roles are not where they were expected");
            }
            tx.execute_batch(MACHINES_SCHEMA)?;
            tx.execute_batch(&super::custom_roles::access_views(true))?;
            let broken: i64 = tx.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| r.get(0))?;
            if broken > 0 {
                bail!("schema v44: {broken} broken references after rebuilding the roles");
            }
            tx.execute("INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '44')", [])?;
            tx.commit()?;
            Ok(())
        })();
        self.conn().execute_batch("PRAGMA legacy_alter_table=OFF; PRAGMA foreign_keys=ON;")?;
        result
    }

    /// v48: a machine may wait to take the place of an approved one of the
    /// same name (its key was lost). Runs again without harm.
    pub(super) fn migrate_machine_replacements(&self) -> Result<()> {
        let tx = self.write_tx()?;
        let there: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('machines') WHERE name = 'replaces')", [], |r| r.get(0))?;
        if !there {
            tx.execute_batch("ALTER TABLE machines ADD COLUMN replaces INTEGER REFERENCES machines(id) ON DELETE SET NULL;")?;
        }
        tx.execute_batch(REPLACEMENT_SCHEMA)?;
        tx.execute("INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '48')", [])?;
        tx.commit()?;
        Ok(())
    }

    /// v45: an enrollment token is kept sealed, so that who manages the
    /// machines reads it again, and may name the project it enrolls for.
    pub(super) fn migrate_kept_enrollment_tokens(&self) -> Result<()> {
        let tx = self.write_tx()?;
        for (column, definition) in [("token_sealed", "TEXT"), ("project_id", "INTEGER REFERENCES projects(id) ON DELETE CASCADE")] {
            let present: bool =
                tx.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('enrollment_tokens') WHERE name = ?1)", params![column], |r| r.get(0))?;
            if !present {
                tx.execute_batch(&format!("ALTER TABLE enrollment_tokens ADD COLUMN {column} {definition}"))?;
            }
        }
        tx.execute("INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '45')", [])?;
        tx.commit()?;
        Ok(())
    }

    /// v46: what an application is reported by is asked for every entry of
    /// a list (the Machine column), which the index answers
    pub(super) fn migrate_components_by_application(&self) -> Result<()> {
        self.conn().execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_components_application ON inventory_components(application_id);
             INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '46');",
        )?;
        Ok(())
    }

    // ---------- enrollment tokens ----------

    /// Creates an enrollment token of the organization, valid for `minutes`,
    /// for a project of it when one is named: the machines that enroll with
    /// it still wait for approval, with that project proposed. Returns the
    /// token; it is kept sealed, for who manages the machines to read again.
    pub fn create_enrollment_token(&self, org_id: i64, project_id: Option<i64>, label: &str, minutes: i64, actor: &Actor) -> Result<String> {
        if !ENROLLMENT_TOKEN_MINUTES.contains(&minutes) {
            bail!("An enrollment token lives between ten minutes and thirty days");
        }
        let project: Option<String> = match project_id {
            Some(id) => Some(
                self.conn()
                    .query_row(
                        "SELECT name FROM projects WHERE id = ?1 AND organization_id = ?2 AND archived_at IS NULL",
                        params![id, org_id],
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or_else(|| anyhow::anyhow!("This project is not one of the organization, or it is archived"))?,
            ),
            None => None,
        };
        let label: String = label.chars().filter(|c| !c.is_control()).take(64).collect();
        let (token, hash) = crate::auth::new_token();
        self.conn().execute(
            "INSERT INTO enrollment_tokens (organization_id, project_id, token_hash, token_sealed, label, created_by, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, datetime('now', ?7))",
            params![org_id, project_id, hash, self.seal(super::place::ENROLLMENT_TOKEN, &token), label.trim(), actor.name, format!("+{minutes} minutes")],
        )?;
        let org = self.org_name(org_id)?;
        let whom = project.map(|project| format!("{org} for the project {project}")).unwrap_or(org);
        self.log_security_event(actor, None, "enrollment_token", Some(&format!("created in {whom}, valid {}: {}", lifetime(minutes), label.trim())))?;
        Ok(token)
    }

    #[cfg(test)]
    pub fn list_enrollment_tokens(&self, org_id: i64) -> Result<Vec<EnrollmentToken>> {
        self.enrollment_tokens_where("t.organization_id = ?1", &[&org_id])
    }

    /// The enrollment tokens of every organization: the caller keeps those the account manages
    pub fn list_all_enrollment_tokens(&self) -> Result<Vec<EnrollmentToken>> {
        self.enrollment_tokens_where("1", &[])
    }

    pub fn enrollment_token(&self, id: i64) -> Result<Option<EnrollmentToken>> {
        Ok(self.enrollment_tokens_where("t.id = ?1", &[&id])?.pop())
    }

    /// The projects whose machines the account manages, whatever gives it
    /// (a role on the instance, on the organization or on the project):
    /// `(project, organization, name of the organization, name of the project)`.
    /// An archived project receives nothing: it is not one of them.
    pub fn machine_projects(&self, user_id: i64) -> Result<Vec<(i64, i64, String, String)>> {
        let mut stmt = self.conn().prepare(
            "SELECT p.id, o.id, o.name, p.name FROM projects p
             JOIN organizations o ON o.id = p.organization_id
             JOIN project_access pa ON pa.project_id = p.id AND pa.user_id = ?1
             WHERE pa.perms & 128 != 0 AND p.archived_at IS NULL ORDER BY o.name, p.name",
        )?;
        let rows = stmt
            .query_map(params![user_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn enrollment_tokens_where(&self, condition: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<EnrollmentToken>> {
        let mut stmt = self.conn().prepare(&format!(
            "SELECT t.id, t.label, t.created_by, t.expires_at, t.expires_at <= datetime('now'),
                    (SELECT COUNT(*) FROM machines m WHERE m.enrolled_with = t.id), o.name, p.name, t.token_sealed,
                    t.organization_id, t.project_id
             FROM enrollment_tokens t
             JOIN organizations o ON o.id = t.organization_id
             LEFT JOIN projects p ON p.id = t.project_id
             WHERE {condition} ORDER BY o.name, t.id DESC"
        ))?;
        let rows = stmt
            .query_map(args, |r| {
                let expired: bool = r.get(4)?;
                // A token that no longer enrolls is not read back; one that cannot be opened is as if it was not kept
                let token = r
                    .get::<_, Option<String>>(8)?
                    .filter(|_| !expired)
                    .and_then(|sealed| self.unseal(super::place::ENROLLMENT_TOKEN, &sealed).ok());
                Ok(EnrollmentToken {
                    id: r.get(0)?,
                    org_id: r.get(9)?,
                    org: r.get(6)?,
                    project_id: r.get(10)?,
                    project: r.get(7)?,
                    token,
                    label: r.get(1)?,
                    created_by: r.get(2)?,
                    expires_at: r.get(3)?,
                    expired,
                    enrolled: r.get(5)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Removes an enrollment token: no machine enrolls with it any more.
    /// Those that did stay as they are.
    pub fn revoke_enrollment_token(&self, org_id: i64, id: i64, actor: &Actor) -> Result<bool> {
        let removed = self.conn().execute("DELETE FROM enrollment_tokens WHERE id = ?1 AND organization_id = ?2", params![id, org_id])?;
        if removed > 0 {
            let org = self.org_name(org_id)?;
            self.log_security_event(actor, None, "enrollment_token", Some(&format!("removed in {org}")))?;
        }
        Ok(removed > 0)
    }

    fn org_name(&self, org_id: i64) -> Result<String> {
        Ok(self.conn().query_row("SELECT name FROM organizations WHERE id = ?1", params![org_id], |r| r.get(0)).optional()?.unwrap_or_default())
    }

    // ---------- enrollment ----------

    /// True for an enrollment token that still enrolls
    pub fn enrollment_token_valid(&self, token_hash: &str) -> Result<bool> {
        Ok(self.conn().query_row(
            "SELECT EXISTS(SELECT 1 FROM enrollment_tokens WHERE token_hash = ?1 AND expires_at > datetime('now'))",
            params![token_hash],
            |r| r.get(0),
        )?)
    }

    /// Enrolls a machine: it waits for approval. The caller checked that the
    /// machine holds the key. The same key asking again under the same name
    /// gets what it already has; a refusal that may be an attempt to take the
    /// place of a machine is written to the security log.
    pub fn enroll_machine(&self, token_hash: &str, request: &EnrollmentRequest) -> Result<std::result::Result<Enrolled, EnrollRefusal>> {
        let token: Option<(i64, i64, String)> = self
            .conn()
            .query_row(
                "SELECT t.id, t.organization_id, o.name FROM enrollment_tokens t JOIN organizations o ON o.id = t.organization_id
                 WHERE t.token_hash = ?1 AND t.expires_at > datetime('now')",
                params![token_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((token_id, org_id, org)) = token else {
            return Ok(Err(EnrollRefusal::Token));
        };
        if !proto::valid_name(request.name) || request.public_key.len() != proto::PUBLIC_KEY_BYTES {
            return Ok(Err(EnrollRefusal::Invalid));
        }
        let key = proto::encode(request.public_key);
        let fingerprint = proto::fingerprint(request.public_key);
        let from = request.from.unwrap_or("unknown address");
        let actor = Actor::system("system");

        let tx = self.write_tx()?;
        let known: Option<(String, i64, String, String)> = tx
            .query_row("SELECT uid, organization_id, name, state FROM machines WHERE public_key = ?1", params![key], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;
        if let Some((uid, known_org, known_name, state)) = known {
            drop(tx);
            if known_org == org_id && known_name == request.name && state != "revoked" {
                return Ok(Ok(Enrolled { uid, state, fingerprint, org_id, org, new: false }));
            }
            self.log_security_event(
                &actor,
                None,
                "machine_refused",
                Some(&format!("{org}: the key {fingerprint} asked for '{}' from {from}; it is known as '{known_name}' ({state})", request.name)),
            )?;
            return Ok(Err(EnrollRefusal::KeyKnown));
        }
        // Who holds the name, and whether it can be replaced: an approved
        // machine that nobody asks to replace yet. Nothing changes for it
        // until someone approves the newcomer.
        let holder: Option<(i64, bool)> = tx
            .query_row(
                "SELECT h.id, h.state = 'approved' AND NOT EXISTS(SELECT 1 FROM machines r WHERE r.replaces = h.id)
                 FROM machines h WHERE h.organization_id = ?1 AND h.name = ?2 AND h.state != 'revoked' AND h.replaces IS NULL",
                params![org_id, request.name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let replaces = match holder {
            None => None,
            Some((id, true)) => Some(id),
            Some((_, false)) => {
                drop(tx);
                self.log_security_event(
                    &actor,
                    None,
                    "machine_name_conflict",
                    Some(&format!("{org}: another key ({fingerprint}) asked for the name '{}' from {from}", request.name)),
                )?;
                return Ok(Err(EnrollRefusal::NameTaken));
            }
        };
        let waiting: i64 =
            tx.query_row(&format!("SELECT COUNT(*) FROM machines m WHERE m.organization_id = ?1 AND {WAITING}"), params![org_id], |r| r.get(0))?;
        if waiting >= MAX_PENDING_MACHINES {
            return Ok(Err(EnrollRefusal::TooMany));
        }
        let (uid, _) = crate::auth::new_token();
        let uid = uid[..32].to_string();
        tx.execute(
            "INSERT INTO machines (uid, organization_id, name, public_key, fingerprint, release, collector_version, enrolled_from, enrolled_with, replaces)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                uid,
                org_id,
                request.name,
                key,
                fingerprint,
                reported(request.release, 40),
                reported(request.collector_version, 40),
                reported(request.from, 64),
                token_id,
                replaces
            ],
        )?;
        tx.commit()?;
        if replaces.is_some() {
            self.log_security_event(
                &actor,
                None,
                "machine_name_conflict",
                Some(&format!("{org}: another key ({fingerprint}) asked for the name '{}' from {from}: it waits to take the place of the approved machine", request.name)),
            )?;
        } else {
            self.log_security_event(&actor, None, "machine_enrolled", Some(&format!("{org}: '{}' ({fingerprint}) from {from}, waiting for approval", request.name)))?;
        }
        Ok(Ok(Enrolled { uid, state: "pending".into(), fingerprint, org_id, org, new: true }))
    }

    // ---------- reading ----------

    fn machines_where(&self, condition: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<Machine>> {
        let mut stmt = self.conn().prepare(&format!("{MACHINE_SELECT} WHERE {condition} ORDER BY o.name, m.name, m.id"))?;
        let rows = stmt.query_map(args, machine_row)?.collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// The machine a delivery names
    pub fn machine_by_uid(&self, uid: &str) -> Result<Option<Machine>> {
        Ok(self.machines_where("m.uid = ?1", &[&uid])?.pop())
    }

    pub fn machine(&self, id: i64) -> Result<Option<Machine>> {
        Ok(self.machines_where("m.id = ?1", &[&id])?.pop())
    }

    pub fn list_machines(&self, org_id: i64) -> Result<Vec<Machine>> {
        self.machines_where("m.organization_id = ?1", &[&org_id])
    }

    /// Every machine of the instance (its administrators)
    pub fn list_all_machines(&self) -> Result<Vec<Machine>> {
        self.machines_where("1", &[])
    }

    /// Machines waiting for approval that the account hears of: those of
    /// the organizations it belongs to, and those it may decide for (it
    /// manages the machines of the organization, or of the project the
    /// enrollment token of the machine was made for). How many, and whether
    /// it may decide for one of them.
    pub fn waiting_machines(&self, user_id: i64) -> Result<(usize, bool)> {
        // Its project: the one the enrollment token of the machine was made for, when the account manages its machines
        let row = self.conn().query_row(
            &format!(
                "SELECT COUNT(*), COALESCE(MAX(decides), 0) FROM (
                     SELECT a.user_id IS NOT NULL AS member,
                            COALESCE(a.perms & 128 != 0, 0) OR EXISTS(
                                SELECT 1 FROM enrollment_tokens t
                                JOIN project_access pa ON pa.project_id = t.project_id AND pa.user_id = ?1
                                WHERE t.id = m.enrolled_with AND pa.perms & 128 != 0) AS decides
                     FROM machines m
                     LEFT JOIN org_summary_access a ON a.organization_id = m.organization_id AND a.user_id = ?1
                     WHERE {WAITING})
                 WHERE member OR decides"
            ),
            params![user_id],
            |r| Ok((r.get::<_, i64>(0)? as usize, r.get::<_, bool>(1)?)),
        )?;
        Ok(row)
    }

    // ---------- deciding ----------

    /// Approves a waiting machine into a project of its organization: creates
    /// the inventory source it feeds, named after it.
    pub fn approve_machine(&self, org_id: i64, machine_id: i64, project_id: i64, group: &str, auto_monitor: bool, actor: &Actor) -> Result<()> {
        let machine = self
            .machines_where("m.id = ?1 AND m.organization_id = ?2", &[&machine_id, &org_id])?
            .pop()
            .ok_or_else(|| anyhow!("Unknown machine"))?;
        if machine.state != "pending" {
            bail!("This machine is not waiting for approval");
        }
        let project: Option<(String, bool)> = self
            .conn()
            .query_row(
                "SELECT name, archived_at IS NOT NULL FROM projects WHERE id = ?1 AND organization_id = ?2",
                params![project_id, org_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((project, archived)) = project else {
            bail!("Unknown project");
        };
        if archived {
            bail!("The project is archived: it no longer receives inventories");
        }
        let tx = self.write_tx()?;
        // The machine whose place it takes: its key is revoked, and the
        // inventory source it fed, with what was decided there, goes on
        let old: Option<(i64, String, Option<i64>, Option<String>)> = tx
            .query_row(
                "SELECT old.id, old.fingerprint, old.source_id, p.name FROM machines m JOIN machines old ON old.id = m.replaces
                 LEFT JOIN inventory_sources s ON s.id = old.source_id LEFT JOIN projects p ON p.id = s.project_id
                 WHERE m.id = ?1 AND old.state = 'approved'",
                params![machine_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        if let Some((old_id, old_fingerprint, old_source, old_project)) = old {
            tx.execute(
                "UPDATE machines SET state = 'revoked', source_id = NULL, decided_at = datetime('now'), decided_by = ?2 WHERE id = ?1",
                params![old_id, actor.name],
            )?;
            let (source_id, project) = match (old_source, old_project) {
                (Some(source_id), Some(project)) => (source_id, project),
                _ => (
                    self.create_inventory_source(project_id, &machine.name, group, "push", &serde_json::json!({ "auto_monitor": auto_monitor, "machine": true }), None)?,
                    project,
                ),
            };
            tx.execute(
                "UPDATE machines SET state = 'approved', replaces = NULL, source_id = ?2, decided_at = datetime('now'), decided_by = ?3 WHERE id = ?1",
                params![machine_id, source_id, actor.name],
            )?;
            tx.commit()?;
            return self.log_security_event(
                actor,
                None,
                "machine_approved",
                Some(&format!(
                    "{}: '{}' ({}) takes the place of the key {old_fingerprint}, revoked, and delivers to the project {project}",
                    machine.org, machine.name, machine.fingerprint
                )),
            );
        }
        // The source a revoked machine of this name fed in this project (a
        // source without a token, that no machine feeds any more) goes on
        // with what was decided there, instead of refusing the name
        let left: Option<i64> = tx
            .query_row(
                "SELECT s.id FROM inventory_sources s WHERE s.project_id = ?1 AND s.name = ?2 AND s.kind = 'push' AND s.token_hash IS NULL
                 AND NOT EXISTS(SELECT 1 FROM machines m WHERE m.source_id = s.id)",
                params![project_id, machine.name],
                |r| r.get(0),
            )
            .optional()?;
        let source_id = match left {
            Some(id) => id,
            None => self.create_inventory_source(project_id, &machine.name, group, "push", &serde_json::json!({ "auto_monitor": auto_monitor, "machine": true }), None)?,
        };
        tx.execute(
            "UPDATE machines SET state = 'approved', replaces = NULL, source_id = ?2, decided_at = datetime('now'), decided_by = ?3 WHERE id = ?1",
            params![machine_id, source_id, actor.name],
        )?;
        tx.commit()?;
        self.log_security_event(
            actor,
            None,
            "machine_approved",
            Some(&format!("{}: '{}' ({}) delivers to the project {project}", machine.org, machine.name, machine.fingerprint)),
        )
    }

    /// Refuses a waiting machine that was never approved: its line is
    /// removed, its name and its key are free again.
    pub fn refuse_machine(&self, org_id: i64, machine_id: i64, actor: &Actor) -> Result<bool> {
        let machine = self.machines_where("m.id = ?1 AND m.organization_id = ?2 AND m.state = 'pending'", &[&machine_id, &org_id])?.pop();
        let Some(machine) = machine else {
            return Ok(false);
        };
        self.conn().execute("DELETE FROM machines WHERE id = ?1 AND state = 'pending'", params![machine_id])?;
        self.log_security_event(actor, None, "machine_refused", Some(&format!("{}: '{}' ({}) was not approved", machine.org, machine.name, machine.fingerprint)))?;
        Ok(true)
    }

    /// Revokes a machine: its deliveries are refused from now on and its key
    /// stays refused. Its name is free for a machine that enrolls again; the
    /// inventory source it fed stays in the project until it is deleted there.
    pub fn revoke_machine(&self, org_id: i64, machine_id: i64, actor: &Actor) -> Result<bool> {
        let machine = self.machines_where("m.id = ?1 AND m.organization_id = ?2 AND m.state != 'revoked'", &[&machine_id, &org_id])?.pop();
        let Some(machine) = machine else {
            return Ok(false);
        };
        let tx = self.write_tx()?;
        tx.execute(
            "UPDATE machines SET state = 'revoked', source_id = NULL, replaces = NULL, decided_at = datetime('now'), decided_by = ?2 WHERE id = ?1",
            params![machine_id, actor.name],
        )?;
        // A machine that waited to take its place now waits for itself
        tx.execute("UPDATE machines SET replaces = NULL WHERE replaces = ?1", params![machine_id])?;
        tx.commit()?;
        self.log_security_event(actor, None, "machine_revoked", Some(&format!("{}: '{}' ({})", machine.org, machine.name, machine.fingerprint)))?;
        Ok(true)
    }

    // ---------- deliveries ----------

    /// Takes the counter of a delivery whose signature was verified: true
    /// when it is above every counter accepted before. A counter that does
    /// not grow is a delivery sent twice, or a copy of the machine.
    pub fn accept_delivery(&self, machine_id: i64, counter: u64) -> Result<bool> {
        let counter = i64::try_from(counter).map_err(|_| anyhow!("counter out of range"))?;
        let taken = self.conn().execute(
            "UPDATE machines SET counter = ?2, last_seen_at = datetime('now') WHERE id = ?1 AND counter < ?2",
            params![machine_id, counter],
        )?;
        Ok(taken == 1)
    }

    /// What the machine says of itself at a delivery: its release and the version of its collector
    pub fn machine_reported(&self, machine_id: i64, release: Option<&str>, collector_version: Option<&str>) -> Result<()> {
        self.conn().execute(
            "UPDATE machines SET release = COALESCE(?2, release), collector_version = COALESCE(?3, collector_version) WHERE id = ?1",
            params![machine_id, reported(release, 40), reported(collector_version, 40)],
        )?;
        Ok(())
    }

    /// Approved machines that delivered nothing for `days` days, in projects
    /// that still receive: (identifier, organization, name, last delivery)
    pub fn silent_machines(&self, days: i64) -> Result<Vec<(i64, String, String, String)>> {
        let mut stmt = self.conn().prepare(
            "SELECT m.id, o.name, m.name, COALESCE(m.last_seen_at, m.decided_at) FROM machines m
             JOIN organizations o ON o.id = m.organization_id
             JOIN inventory_sources s ON s.id = m.source_id
             JOIN projects p ON p.id = s.project_id AND p.archived_at IS NULL
             WHERE m.state = 'approved' AND COALESCE(m.last_seen_at, m.decided_at) < datetime('now', ?1)
             ORDER BY m.id",
        )?;
        let rows = stmt
            .query_map(params![format!("-{days} days")], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbac::{Permission, Role};

    #[test]
    fn version_44_widens_the_permissions_and_runs_again() {
        let db = Database::open_in_memory().unwrap();
        let owner = db.create_account("owner", None, "h", false).unwrap();
        let org = db.create_org("acme", owner).unwrap();
        let actor = Actor::user(owner, "owner");
        // A role composed before, with every permission there was then
        db.conn().execute("INSERT INTO custom_roles (organization_id, name, permissions) VALUES (?1, 'everything', 127)", params![org]).unwrap();
        db.migrate_machines().unwrap();
        db.migrate_machines().unwrap();
        // v45 after it, and again: the columns are added once
        db.migrate_kept_enrollment_tokens().unwrap();
        db.migrate_kept_enrollment_tokens().unwrap();
        db.migrate_components_by_application().unwrap();
        db.migrate_components_by_application().unwrap();
        // v47 too: the table is built again once
        db.migrate_components_per_version().unwrap();
        db.migrate_components_per_version().unwrap();
        db.migrate_machine_replacements().unwrap();
        let kept: u8 = db.conn().query_row("SELECT permissions FROM custom_roles WHERE name = 'everything'", [], |r| r.get(0)).unwrap();
        assert_eq!(kept, 127);
        assert!(!Role::from_bits(kept).unwrap().allows(Permission::ManageMachines));
        // The eighth permission is stored, and nothing beyond the eight
        let fleet = db.save_custom_role(None, Some(org), "fleet", Role::of(&[Permission::ManageMachines]), &actor).unwrap();
        assert!(fleet > 0);
        assert!(db.conn().execute("UPDATE custom_roles SET permissions = 256 WHERE id = ?1", params![fleet]).is_err());
        // The owner of an organization manages its machines; a role composed for it too, and no other
        assert!(db.get_org("acme", owner).unwrap().unwrap().can(Permission::ManageMachines));
        let keeper = db.create_account("keeper", None, "h", false).unwrap();
        let editor = db.create_account("editor", None, "h", false).unwrap();
        db.add_member(org, "keeper", &format!("custom:{fleet}")).unwrap();
        db.add_member(org, "editor", "editor").unwrap();
        let held = |user: i64| db.get_org("acme", user).unwrap().unwrap();
        assert!(held(keeper).can(Permission::ManageMachines) && !held(keeper).can(Permission::ManageProjects));
        // The role that writes manages machines too; the one that reads does not
        assert!(held(editor).can(Permission::ManageMachines));
        let viewer = db.create_account("viewer", None, "h", false).unwrap();
        db.add_member(org, "viewer", "viewer").unwrap();
        assert!(!held(viewer).can(Permission::ManageMachines));
        assert_eq!(db.schema_version().unwrap(), crate::db::SCHEMA_VERSION);
    }

    #[test]
    fn an_enrollment_token_expires_and_a_machine_waits_where_its_token_belongs() {
        let db = Database::open_in_memory().unwrap();
        let owner = db.create_account("owner", None, "h", false).unwrap();
        let acme = db.create_org("acme", owner).unwrap();
        let globex = db.create_org("globex", owner).unwrap();
        let actor = Actor::user(owner, "owner");
        assert!(db.create_enrollment_token(acme, None, "x", 9, &actor).is_err());
        assert!(db.create_enrollment_token(acme, None, "x", 60 * 24 * 31, &actor).is_err());
        let plain = db.create_enrollment_token(acme, None, "fleet", 10, &actor).unwrap();
        // Kept sealed: the database holds its hash and a value only the key of the instance opens
        let sealed: String = db.conn().query_row("SELECT token_sealed FROM enrollment_tokens", [], |r| r.get(0)).unwrap();
        assert!(sealed.starts_with("enc:") && !sealed.contains(&plain));
        assert_eq!(db.list_enrollment_tokens(acme).unwrap()[0].token.as_deref(), Some(plain.as_str()));
        // A project of another organization, or one that does not exist, is not what a token is made for
        assert!(db.create_enrollment_token(globex, Some(999_999), "x", 60, &actor).is_err());
        let token = crate::auth::hash_token(&plain);
        let other = crate::auth::hash_token(&db.create_enrollment_token(globex, None, "", 60, &actor).unwrap());
        let key = |n: u8| [n; proto::PUBLIC_KEY_BYTES];
        let ask = |token: &str, name: &str, k: u8| {
            let key = key(k);
            db.enroll_machine(token, &EnrollmentRequest { name, public_key: &key, release: Some("Debian:12\n"), collector_version: None, from: None }).unwrap()
        };
        let web = ask(&token, "web01", 1).unwrap();
        assert!(web.new && web.state == "pending" && web.org == "acme");
        // The same name is free in another organization, under another key; a key belongs to one machine
        assert_eq!(ask(&other, "web01", 2).unwrap().org, "globex");
        assert_eq!(ask(&other, "web01", 1), Err(EnrollRefusal::KeyKnown));
        assert_eq!(ask(&token, "web01", 3), Err(EnrollRefusal::NameTaken));
        assert_eq!(ask(&token, "Web 01", 4), Err(EnrollRefusal::Invalid));
        assert_eq!(ask("unknown", "db01", 5), Err(EnrollRefusal::Token));
        // What a machine says of itself is kept printable
        assert_eq!(db.list_machines(acme).unwrap()[0].release.as_deref(), Some("Debian:12"));
        // An expired token enrolls nobody; who enrolled with it stays
        db.conn().execute("UPDATE enrollment_tokens SET expires_at = datetime('now', '-1 minute') WHERE organization_id = ?1", params![acme]).unwrap();
        assert_eq!(ask(&token, "db01", 6), Err(EnrollRefusal::Token));
        assert!(!db.enrollment_token_valid(&token).unwrap() && db.enrollment_token_valid(&other).unwrap());
        let listed = db.list_enrollment_tokens(acme).unwrap();
        assert!(listed.len() == 1 && listed[0].expired && listed[0].enrolled == 1);
        // Once it no longer enrolls, it is not read back
        assert_eq!(listed[0].token, None);
        assert_eq!(db.list_machines(acme).unwrap().len(), 1);
        // Counters only grow
        let id = db.list_machines(acme).unwrap()[0].id;
        assert!(db.accept_delivery(id, 5).unwrap() && !db.accept_delivery(id, 5).unwrap() && !db.accept_delivery(id, 4).unwrap());
        assert!(db.accept_delivery(id, 6).unwrap());
    }

    #[test]
    fn a_machine_whose_key_was_lost_takes_its_place_back_once_approved() {
        let db = Database::open_in_memory().unwrap();
        let owner = db.create_account("owner", None, "h", false).unwrap();
        let acme = db.create_org("acme", owner).unwrap();
        let infra = db.create_org_project(acme, owner, "infra", None).unwrap();
        let actor = Actor::user(owner, "owner");
        let token = crate::auth::hash_token(&db.create_enrollment_token(acme, None, "fleet", 60, &actor).unwrap());
        let ask = |name: &str, k: u8| {
            let key = [k; proto::PUBLIC_KEY_BYTES];
            db.enroll_machine(&token, &EnrollmentRequest { name, public_key: &key, release: None, collector_version: None, from: None }).unwrap()
        };
        let by_key = |k: u8| {
            let key = proto::encode(&[k; proto::PUBLIC_KEY_BYTES]);
            db.list_machines(acme).unwrap().into_iter().find(|m| m.public_key == key).unwrap()
        };
        ask("web01", 1).unwrap();
        // While the first one waits, the name is refused to another key
        assert_eq!(ask("web01", 2), Err(EnrollRefusal::NameTaken));
        db.approve_machine(acme, by_key(1).id, infra, "web", true, &actor).unwrap();
        let source = by_key(1).source_id.unwrap();

        // Approved, another key under its name waits to take its place: nothing changes for the first
        let asked = ask("web01", 2).unwrap();
        assert!(asked.new && asked.state == "pending");
        let waiting = by_key(2);
        assert_eq!(waiting.replaces.as_deref(), Some(by_key(1).fingerprint.as_str()));
        assert_eq!(waiting.proposed_project.as_ref().map(|(id, _)| *id), Some(infra));
        assert!(by_key(1).state == "approved" && by_key(1).source_id == Some(source));
        // One at a time, and the same key asking again gets what it has
        assert_eq!(ask("web01", 3), Err(EnrollRefusal::NameTaken));
        assert!(!ask("web01", 2).unwrap().new);

        // Refused, it leaves no trace and another may ask
        assert!(db.refuse_machine(acme, waiting.id, &actor).unwrap());
        assert!(by_key(1).state == "approved");
        ask("web01", 3).unwrap();

        // Approved, it takes the source and the project; the key it replaces is revoked
        db.approve_machine(acme, by_key(3).id, infra, "", true, &actor).unwrap();
        let new = by_key(3);
        assert!(new.state == "approved" && new.source_id == Some(source) && new.replaces.is_none());
        assert!(by_key(1).state == "revoked" && by_key(1).source_id.is_none());
        let sources: i64 = db.conn().query_row("SELECT COUNT(*) FROM inventory_sources", [], |r| r.get(0)).unwrap();
        assert_eq!(sources, 1);
        let said: String = db.conn().query_row("SELECT detail FROM security_events WHERE event = 'machine_approved' ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
        assert!(said.contains("takes the place of the key"), "{said}");

        // Revoking the one that is replaced frees the one that waits: it is approved as a new machine
        ask("web01", 4).unwrap();
        assert!(db.revoke_machine(acme, new.id, &actor).unwrap());
        assert!(by_key(4).replaces.is_none() && by_key(4).state == "pending");
        db.approve_machine(acme, by_key(4).id, infra, "", true, &actor).unwrap();
        // The source the revoked one left in the project goes on
        assert_eq!(by_key(4).source_id, Some(source));
    }

    #[test]
    fn version_48_runs_again_and_keeps_names_unique() {
        let db = Database::open_in_memory().unwrap();
        db.migrate_machine_replacements().unwrap();
        db.migrate_machine_replacements().unwrap();
        assert_eq!(db.schema_version().unwrap(), crate::db::SCHEMA_VERSION);
        let owner = db.create_account("owner", None, "h", false).unwrap();
        let acme = db.create_org("acme", owner).unwrap();
        let insert = |key: &str| db.conn().execute("INSERT INTO machines (uid, organization_id, name, public_key, fingerprint) VALUES (?1, ?2, 'web01', ?1, 'f')", params![key, acme]);
        insert("a").unwrap();
        assert!(insert("b").is_err());
    }
}
