//! Archived projects (#151, schema v43).
//!
//! An archived project is read-only: its lists, figures and history stay
//! readable, nothing in it changes. The rights views leave only reading and
//! deleting on it (`custom_roles::access_views`), so every change asked by an
//! account is refused where rights are checked; what the server does by
//! itself (rescans, reports of collectors, reviews of accepted risks,
//! digests) leaves it out.
//!
//! The same schema step adds what the health of the instance needs
//! (`super::health`): since when a notification destination fails.

use anyhow::Result;
use rusqlite::{params, OptionalExtension};

use super::Database;

impl Database {
    pub(super) fn migrate_archived_projects(&self) -> Result<()> {
        let tx = self.write_tx()?;
        let has = |table: &str, column: &str| -> rusqlite::Result<bool> {
            tx.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)", params![table, column], |r| r.get(0))
        };
        if !has("projects", "archived_at")? {
            tx.execute_batch("ALTER TABLE projects ADD COLUMN archived_at TEXT;")?;
        }
        if !has("destinations", "failing_since")? {
            tx.execute_batch("ALTER TABLE destinations ADD COLUMN failing_since TEXT; ALTER TABLE destinations ADD COLUMN last_error TEXT;")?;
        }
        tx.execute_batch(&super::custom_roles::access_views(true))?;
        tx.execute("INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '43')", [])?;
        tx.commit()?;
        Ok(())
    }

    /// Archives a project, or brings it back. False when it was already so.
    pub fn set_project_archived(&self, project_id: i64, archived: bool) -> Result<bool> {
        let changed = if archived {
            self.conn().execute("UPDATE projects SET archived_at = datetime('now') WHERE id = ?1 AND archived_at IS NULL", params![project_id])?
        } else {
            self.conn().execute("UPDATE projects SET archived_at = NULL WHERE id = ?1 AND archived_at IS NOT NULL", params![project_id])?
        };
        Ok(changed == 1)
    }

    /// When the project was archived (`None`: it is not, or does not exist)
    pub fn project_archived_at(&self, project_id: i64) -> Result<Option<String>> {
        Ok(self
            .conn()
            .query_row("SELECT archived_at FROM projects WHERE id = ?1", params![project_id], |r| r.get::<_, Option<String>>(0))
            .optional()?
            .flatten())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbac::Permission;

    #[test]
    fn an_archived_project_keeps_reading_and_deleting_and_nothing_else() {
        let db = Database::open_in_memory().unwrap();
        assert_eq!(db.schema_version().unwrap(), 43);
        let owner = db.create_account("owner", None, "h", false).unwrap();
        let editor = db.create_account("editor", None, "h", false).unwrap();
        let org = db.create_org("acme", owner).unwrap();
        db.add_member(org, "editor", "editor").unwrap();
        let project = db.create_org_project(org, owner, "infra", None).unwrap();
        let other = db.create_org_project(org, owner, "web", None).unwrap();
        let can = |user: i64, name: &str, permission: Permission| db.get_project_for_user("acme", name, user).unwrap().is_some_and(|(org, _)| org.can(permission));

        assert!(can(editor, "infra", Permission::Triage) && can(owner, "infra", Permission::ManageMembers));
        assert!(db.set_project_archived(project, true).unwrap());
        assert!(!db.set_project_archived(project, true).unwrap());
        assert!(db.project_archived_at(project).unwrap().is_some());
        let (_, loaded) = db.get_project_for_user("acme", "infra", owner).unwrap().unwrap();
        assert!(loaded.archived);
        // Everyone still reads; only who could delete still can; the other project is untouched
        for user in [owner, editor] {
            assert!(can(user, "infra", Permission::View) && can(user, "infra", Permission::Summary));
            for gone in [Permission::Triage, Permission::ManageProjects, Permission::ManageMembers] {
                assert!(!can(user, "infra", gone), "{gone:?}");
            }
            assert!(can(user, "web", Permission::Triage));
        }
        assert!(can(owner, "infra", Permission::DeleteProject) && !can(editor, "infra", Permission::DeleteProject));
        let summaries = db.project_summaries(owner).unwrap();
        assert_eq!(summaries.iter().map(|p| (p.name.as_str(), p.archived)).collect::<Vec<_>>(), vec![("infra", true), ("web", false)]);

        // Its collectors are no longer listened to
        let source_id = db.create_inventory_source(project, "ci", "", "push", &serde_json::json!({}), Some("hash")).unwrap();
        let source = db.get_inventory_source(project, source_id).unwrap().unwrap();
        let component = crate::db::Component { name: "nginx".into(), version: Some("1.24".into()), vendor: None, ecosystem: None, exposed: false };
        let refused = db.ingest_inventory(&source, std::slice::from_ref(&component)).unwrap_err();
        assert!(refused.to_string().contains("archived"), "{refused}");

        assert!(db.set_project_archived(project, false).unwrap());
        assert!(db.ingest_inventory(&source, std::slice::from_ref(&component)).is_ok());
        assert!(can(editor, "infra", Permission::Triage) && db.project_archived_at(project).unwrap().is_none());
        let _ = other;
    }
}
