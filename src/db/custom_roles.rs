//! Roles composed of permissions (#5, schema v40).
//!
//! The four built-in roles are four sets of permissions; an administrator
//! composes others for the whole instance, and whoever manages the members
//! of an organization composes others for that organization and its
//! projects. A composed role is given wherever a built-in one is: to a
//! member, by an invitation, by a provisioned group, as the default role of a
//! sign-on provider. It is stored as `custom:<id>`.
//!
//! The access views no longer rank roles: they give the set of permissions
//! an account holds on an organization or a project, the union of the sets
//! of every role it holds there. A role of an organization given outside of
//! it, or a role that no longer exists, gives nothing.

use anyhow::{anyhow, bail, Result};
use rusqlite::{params, OptionalExtension};

use crate::db::{Actor, Database};
use crate::rbac::{Grant, Permission, Role};

/// Tables holding a role, with the column that holds it
const ROLE_COLUMNS: [(&str, &str); 6] = [
    ("users", "instance_role"),
    ("memberships", "role"),
    ("project_memberships", "role"),
    ("oidc_providers", "default_role"),
    ("scim_group_roles", "role"),
    ("invitations", "role"),
];
const BUILTIN_ROLES: &str = "IN ('owner', 'editor', 'viewer', 'executive')";

/// SQL: the permissions of the role held in `role`, given in the
/// organization `org` (NULL for the instance). NULL for a role that is not
/// one, or that belongs to another organization.
fn perms_of(role: &str, org: &str) -> String {
    format!(
        "CASE {role} WHEN 'owner' THEN 255 WHEN 'editor' THEN 143 WHEN 'viewer' THEN 3 WHEN 'executive' THEN 1
              ELSE (SELECT c.permissions FROM custom_roles c
                    WHERE {role} = 'custom:' || c.id AND (c.organization_id IS NULL OR c.organization_id = {org})) END"
    )
}

/// SQL: the union of the sets of a group of rows (there is no aggregate that
/// ORs bits: each bit is taken on its own)
const UNION_OF_PERMS: &str =
    "MAX(perms & 1) | MAX(perms & 2) | MAX(perms & 4) | MAX(perms & 8) | MAX(perms & 16) | MAX(perms & 32) | MAX(perms & 64) | MAX(perms & 128)";

/// SQL: an organization that requires a second factor stays closed to an
/// account with a password and no second factor
const WITHOUT_SECOND_FACTOR: &str = "o.require_mfa = 1 AND u.password_hash IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM mfa_totp t WHERE t.user_id = u.id AND t.confirmed = 1)
      AND NOT EXISTS (SELECT 1 FROM mfa_passkeys k WHERE k.user_id = u.id)";

/// SQL: what is left of the rights on a project: everything, or on an
/// archived one the figures, reading and deleting (1 | 2 | 16)
const ARCHIVED_KEEPS: &str = "(SELECT CASE WHEN p.archived_at IS NULL THEN 255 ELSE 19 END FROM projects p WHERE p.id = a.project_id)";

/// SQL: the views of the rights. `archived` (schema v43 on): on an archived
/// project every account keeps reading, and who could delete it still can
/// (which is also what unarchiving asks for); nothing else is left, so that
/// every check made through these views refuses a change.
pub(super) fn access_views(archived: bool) -> String {
    let kept = if archived { ARCHIVED_KEEPS } else { "255" };
    format!(
        r#"
DROP VIEW IF EXISTS project_access;
DROP VIEW IF EXISTS org_access;
DROP VIEW IF EXISTS project_summary_access;
DROP VIEW IF EXISTS org_summary_access;

-- What an account holds on an organization: the union of its roles there
CREATE VIEW org_summary_access AS
SELECT a.user_id, a.organization_id, a.perms FROM (
    SELECT user_id, organization_id, {union} AS perms FROM (
        SELECT m.user_id, m.organization_id, {member} AS perms FROM memberships m
        UNION ALL
        SELECT u.id, o.id, {instance}
        FROM users u JOIN organizations o WHERE u.instance_role IS NOT NULL
        UNION ALL
        SELECT gm.user_id, o.id, {group}
        FROM scim_group_members gm
        JOIN scim_group_roles gr ON gr.group_id = gm.group_id
        JOIN organizations o ON gr.level = 'instance' OR (gr.level = 'organization' AND gr.target_id = o.id)
        WHERE gr.level IN ('instance', 'organization')
    ) WHERE perms IS NOT NULL GROUP BY user_id, organization_id
) a
WHERE NOT EXISTS (
    SELECT 1 FROM organizations o JOIN users u ON u.id = a.user_id
    WHERE o.id = a.organization_id AND {closed}
);

-- May read the organization
CREATE VIEW org_access AS
SELECT user_id, organization_id, perms FROM org_summary_access WHERE perms & 2 != 0;

-- What an account holds on a project: what it holds on its organization, and its roles on the project
CREATE VIEW project_summary_access AS
SELECT a.user_id, a.project_id, a.perms & {kept} AS perms FROM (
    SELECT user_id, project_id, {union} AS perms FROM (
        SELECT a.user_id, p.id AS project_id, a.perms
        FROM org_summary_access a JOIN projects p ON p.organization_id = a.organization_id
        UNION ALL
        SELECT pm.user_id, pm.project_id, {project_member}
        FROM project_memberships pm JOIN projects p ON p.id = pm.project_id
        UNION ALL
        SELECT gm.user_id, gr.target_id, {project_group}
        FROM scim_group_members gm JOIN scim_group_roles gr ON gr.group_id = gm.group_id
        JOIN projects p ON p.id = gr.target_id
        WHERE gr.level = 'project'
    ) WHERE perms IS NOT NULL GROUP BY user_id, project_id
) a
WHERE NOT EXISTS (
    SELECT 1 FROM projects p
    JOIN organizations o ON o.id = p.organization_id
    JOIN users u ON u.id = a.user_id
    WHERE p.id = a.project_id AND {closed}
);

-- May read the project
CREATE VIEW project_access AS
SELECT user_id, project_id, perms FROM project_summary_access WHERE perms & 2 != 0;
"#,
        union = UNION_OF_PERMS,
        // Qualified: inside the lookup of a composed role, a bare `organization_id` is its own
        member = perms_of("m.role", "m.organization_id"),
        instance = perms_of("u.instance_role", "NULL"),
        group = perms_of("gr.role", "CASE gr.level WHEN 'organization' THEN gr.target_id END"),
        project_member = perms_of("pm.role", "p.organization_id"),
        project_group = perms_of("gr.role", "p.organization_id"),
        closed = WITHOUT_SECOND_FACTOR,
        kept = kept,
    )
}

/// A role composed of permissions
#[derive(Debug, Clone, PartialEq)]
pub struct CustomRole {
    pub id: i64,
    /// The organization it belongs to; none for a role of the instance
    pub org_id: Option<i64>,
    pub org: Option<String>,
    pub name: String,
    pub role: Role,
    /// How many times it is given (members, invitations, groups, providers)
    pub in_use: i64,
}

impl CustomRole {
    pub fn grant(&self) -> Grant {
        Grant::Custom(self.id)
    }
}

fn valid_role_name(name: &str) -> bool {
    let reserved = ["owner", "editor", "viewer", "executive", "custom", "rights", "admin", "administrator", "none"];
    (2..=40).contains(&name.chars().count())
        && name.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        && name.trim() == name
        && !reserved.iter().any(|r| r.eq_ignore_ascii_case(name))
}

/// Refuses a grant that cannot be given in this organization (`None`: at
/// the instance): a role that does not exist, or that belongs elsewhere.
/// Takes the connection of the caller, which may be inside a transaction.
pub(super) fn check_grant(conn: &rusqlite::Connection, grant: Grant, org_id: Option<i64>) -> Result<()> {
    let known = match grant {
        Grant::Builtin(role) => role.is_builtin(),
        Grant::Custom(id) => conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM custom_roles WHERE id = ?1 AND (organization_id IS NULL OR organization_id = ?2))",
            params![id, org_id],
            |r| r.get(0),
        )?,
    };
    if known {
        Ok(())
    } else {
        Err(anyhow!("Unknown role"))
    }
}

impl Database {
    /// v40: roles composed of permissions. The tables holding a role accept
    /// `custom:<id>`, and the access views give sets of permissions.
    pub(super) fn migrate_custom_roles(&self) -> Result<()> {
        self.conn().execute_batch("PRAGMA foreign_keys=OFF; PRAGMA legacy_alter_table=ON;")?;
        let result = (|| -> Result<()> {
            let tx = self.write_tx()?;
            tx.execute_batch(
                "DROP VIEW IF EXISTS project_access; DROP VIEW IF EXISTS org_access;
                 DROP VIEW IF EXISTS project_summary_access; DROP VIEW IF EXISTS org_summary_access;
                 CREATE TABLE IF NOT EXISTS custom_roles (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     organization_id INTEGER REFERENCES organizations(id) ON DELETE CASCADE,
                     name TEXT NOT NULL COLLATE NOCASE,
                     permissions INTEGER NOT NULL CHECK(permissions BETWEEN 1 AND 127),
                     created_at TEXT NOT NULL DEFAULT (datetime('now'))
                 );
                 CREATE UNIQUE INDEX IF NOT EXISTS idx_custom_roles_name ON custom_roles(COALESCE(organization_id, 0), name);",
            )?;
            for (table, column) in ROLE_COLUMNS {
                let before = format!("{column} {BUILTIN_ROLES})");
                let after = format!("{column} {BUILTIN_ROLES} OR {column} GLOB 'custom:[1-9]*')");
                let rebuilt = super::executive::rebuild_table(&tx, table, |sql| if sql.contains(&after) { sql.to_string() } else { sql.replace(&before, &after) })?;
                let accepts: bool = tx.query_row(
                    "SELECT instr(sql, ?2) > 0 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    params![table, after],
                    |r| r.get(0),
                )?;
                if !accepts {
                    bail!("schema v40: the roles of {table} are not where they were expected (rebuilt: {rebuilt})");
                }
            }
            tx.execute_batch(&access_views(false))?;
            let broken: i64 = tx.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| r.get(0))?;
            if broken > 0 {
                bail!("schema v40: {broken} broken references after rebuilding the role tables");
            }
            tx.execute("INSERT OR REPLACE INTO metadata (key, value) VALUES ('schema_version', '40')", [])?;
            tx.commit()?;
            Ok(())
        })();
        self.conn().execute_batch("PRAGMA legacy_alter_table=OFF; PRAGMA foreign_keys=ON;")?;
        result
    }

    fn custom_roles_where(&self, condition: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<CustomRole>> {
        let uses: String = ROLE_COLUMNS
            .iter()
            .map(|(table, column)| format!("(SELECT COUNT(*) FROM {table} WHERE {column} = 'custom:' || c.id)"))
            .collect::<Vec<_>>()
            .join(" + ");
        let mut stmt = self.conn().prepare(&format!(
            "SELECT c.id, c.organization_id, o.name, c.name, c.permissions, {uses}
             FROM custom_roles c LEFT JOIN organizations o ON o.id = c.organization_id
             WHERE {condition} ORDER BY c.organization_id IS NOT NULL, c.name"
        ))?;
        let rows = stmt
            .query_map(args, |r| Ok((r.get::<_, i64>(0)?, r.get(1)?, r.get(2)?, r.get::<_, String>(3)?, r.get::<_, u8>(4)?, r.get(5)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows
            .into_iter()
            .filter_map(|(id, org_id, org, name, bits, in_use)| Some(CustomRole { id, org_id, org, name, role: Role::from_bits(bits)?, in_use }))
            .collect())
    }

    /// Every composed role, those of the instance first: what an
    /// administrator chooses from, the level being checked when it is given
    pub fn all_custom_roles(&self) -> Result<Vec<CustomRole>> {
        self.custom_roles_where("1", &[])
    }

    /// The composed roles that can be given in an organization (those of
    /// the instance and its own), or at the instance (`None`: its own only)
    pub fn available_custom_roles(&self, org_id: Option<i64>) -> Result<Vec<CustomRole>> {
        self.custom_roles_where("c.organization_id IS NULL OR c.organization_id = ?1", &[&org_id])
    }

    pub fn get_custom_role(&self, id: i64) -> Result<Option<CustomRole>> {
        Ok(self.custom_roles_where("c.id = ?1", &[&id])?.into_iter().next())
    }

    /// The permissions a grant gives in an organization (`None`: at the
    /// instance). An error for a role that does not exist or belongs elsewhere.
    pub fn resolve_grant(&self, grant: Grant, org_id: Option<i64>) -> Result<Role> {
        match grant {
            Grant::Builtin(role) if role.is_builtin() => Ok(role),
            Grant::Builtin(_) => Err(anyhow!("Unknown role")),
            Grant::Custom(id) => self
                .get_custom_role(id)?
                .filter(|custom| custom.org_id.is_none() || custom.org_id == org_id)
                .map(|custom| custom.role)
                .ok_or_else(|| anyhow!("Unknown role")),
        }
    }

    /// The organization whose roles can be given at this level (none at the instance)
    pub fn org_of_scope(&self, scope: crate::db::Scope) -> Result<Option<i64>> {
        Ok(match scope {
            crate::db::Scope::Instance => None,
            crate::db::Scope::Organization(org) => Some(org),
            crate::db::Scope::Project(project) => self.project_org(project)?,
        })
    }

    /// Creates a composed role (`id` none) or changes one. The name is unique
    /// where the role belongs. Written in the security log.
    pub fn save_custom_role(&self, id: Option<i64>, org_id: Option<i64>, name: &str, role: Role, actor: &Actor) -> Result<i64> {
        let name = name.trim();
        if !valid_role_name(name) {
            bail!("Name of the role: 2 to 40 letters, digits, spaces, '-', '_' or '.', and not the name of a built-in role");
        }
        let taken: bool = self.conn().query_row(
            "SELECT EXISTS (SELECT 1 FROM custom_roles WHERE organization_id IS ?1 AND name = ?2 AND id IS NOT ?3)",
            params![org_id, name, id],
            |r| r.get(0),
        )?;
        if taken {
            bail!("A role with this name already exists here");
        }
        let said = |role: Role| role.permissions().iter().map(|p| p.key()).collect::<Vec<_>>().join(", ");
        let place = match org_id {
            Some(org) => self
                .conn()
                .query_row("SELECT 'organization ' || name FROM organizations WHERE id = ?1", params![org], |r| r.get::<_, String>(0))
                .optional()?
                .ok_or_else(|| anyhow!("Unknown organization"))?,
            None => "instance".to_string(),
        };
        let id = match id {
            Some(id) => {
                let changed = self.conn().execute(
                    "UPDATE custom_roles SET name = ?1, permissions = ?2 WHERE id = ?3 AND organization_id IS ?4",
                    params![name, role.bits(), id, org_id],
                )?;
                if changed == 0 {
                    bail!("Unknown role");
                }
                id
            }
            None => {
                self.conn().execute(
                    "INSERT INTO custom_roles (organization_id, name, permissions) VALUES (?1, ?2, ?3)",
                    params![org_id, name, role.bits()],
                )?;
                self.conn().last_insert_rowid()
            }
        };
        self.log_security_event(actor, None, "role_defined", Some(&format!("{place}: {name} ({})", said(role))))?;
        Ok(id)
    }

    /// Removes a composed role nobody holds. One that is still given is kept:
    /// removing it would silently take rights away.
    pub fn delete_custom_role(&self, id: i64, org_id: Option<i64>, actor: &Actor) -> Result<()> {
        let Some(custom) = self.get_custom_role(id)?.filter(|custom| custom.org_id == org_id) else {
            bail!("Unknown role");
        };
        if custom.in_use > 0 {
            bail!("This role is still given {} time(s): give another one first", custom.in_use);
        }
        self.conn().execute("DELETE FROM custom_roles WHERE id = ?1", params![id])?;
        let place = custom.org.map(|org| format!("organization {org}")).unwrap_or_else(|| "instance".into());
        self.log_security_event(actor, None, "role_removed", Some(&format!("{place}: {}", custom.name)))?;
        Ok(())
    }

    /// Name of every composed role by what is stored where it is given
    /// (`custom:<id>`): what a page shows instead
    pub fn role_names(&self) -> Result<std::collections::HashMap<String, String>> {
        let mut stmt = self.conn().prepare("SELECT 'custom:' || id, name FROM custom_roles")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<std::result::Result<_, _>>()?;
        Ok(rows)
    }
}

/// Writes what an account holds somewhere as an answer of the API shows
/// it: the name of a built-in role, or what several roles add up to
pub(super) fn serialize_held<S: serde::Serializer>(role: &str, serializer: S) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(&role_label(&Default::default(), role))
}

/// What a page shows for a role as it is stored or as the access views give it
pub fn role_label(names: &std::collections::HashMap<String, String>, stored: &str) -> String {
    if let Some(name) = names.get(stored) {
        return name.clone();
    }
    match Role::parse(stored) {
        Some(role) if role.is_builtin() => stored.to_string(),
        // Several roles together, none of the built-in ones: say what they add up to
        Some(role) => {
            let held: Vec<&str> = role.permissions().into_iter().filter(|p| *p != Permission::Summary).map(|p| p.key()).collect();
            format!("custom ({})", held.join(", ").replace('_', " "))
        }
        None if stored.starts_with("custom:") => "removed role".to_string(),
        None => stored.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Scope;

    struct World {
        db: Database,
        owner: i64,
        acme: i64,
        infra: i64,
        web: i64,
        globex: i64,
        shop: i64,
    }

    fn world() -> World {
        let db = Database::open_in_memory().unwrap();
        let owner = db.create_account("owner", None, "h", false).unwrap();
        let acme = db.create_org("acme", owner).unwrap();
        let infra = db.create_org_project(acme, owner, "infra", None).unwrap();
        let web = db.create_org_project(acme, owner, "web", None).unwrap();
        let globex = db.create_org("globex", owner).unwrap();
        let shop = db.create_org_project(globex, owner, "shop", None).unwrap();
        World { db, owner, acme, infra, web, globex, shop }
    }

    fn by() -> Actor {
        Actor::system("cli")
    }

    #[test]
    fn a_composed_role_gives_its_permissions_and_no_other() {
        let w = world();
        let db = &w.db;
        let triager = Role::of(&[Permission::Triage]);
        let id = db.save_custom_role(None, Some(w.acme), "Triager", triager, &by()).unwrap();
        let dev = db.create_account("dev", None, "h", false).unwrap();

        // On one project: that project only
        db.set_project_member(w.infra, dev, Grant::Custom(id)).unwrap();
        assert_eq!(db.project_role(dev, w.infra).unwrap(), Some(triager));
        assert_eq!(db.project_role(dev, w.web).unwrap(), None);
        let (as_org, _) = db.get_project_for_user("acme", "infra", dev).unwrap().unwrap();
        assert!(as_org.can(Permission::View) && as_org.can(Permission::Triage));
        assert!(!as_org.can(Permission::ManageProjects) && !as_org.can(Permission::ManageMembers));
        assert_eq!(as_org.role, format!("rights:{}", triager.bits()));
        assert!(db.get_org("acme", dev).unwrap().is_none(), "a project role does not open the organization");

        // On the organization: every project of it. With a built-in role on one project, the two add up
        db.set_org_member(w.acme, dev, Grant::Custom(id)).unwrap();
        assert_eq!(db.project_role(dev, w.web).unwrap(), Some(triager));
        assert_eq!(db.org_role(dev, w.acme).unwrap(), Some(triager));
        let members = Role::of(&[Permission::ManageMembers]);
        let members_id = db.save_custom_role(None, Some(w.acme), "Member manager", members, &by()).unwrap();
        db.set_project_member(w.web, dev, Grant::Custom(members_id)).unwrap();
        let both = Role::of(&[Permission::Triage, Permission::ManageMembers]);
        assert_eq!(db.project_role(dev, w.web).unwrap(), Some(both));
        assert_eq!(db.project_role(dev, w.infra).unwrap(), Some(triager));
        db.set_project_member(w.web, dev, Role::Editor).unwrap();
        assert_eq!(db.project_role(dev, w.web).unwrap(), Some(Role::Editor), "an editor already triages: the union is the editor");

        // Changing the role changes at once what its holders may do
        db.save_custom_role(Some(id), Some(w.acme), "Triager", Role::Viewer, &by()).unwrap();
        assert_eq!(db.project_role(dev, w.infra).unwrap(), Some(Role::Viewer));
        assert_eq!(db.get_project_for_user("acme", "infra", dev).unwrap().unwrap().0.role, "viewer");
    }

    #[test]
    fn a_role_of_an_organization_gives_nothing_elsewhere() {
        let w = world();
        let db = &w.db;
        let of_acme = db.save_custom_role(None, Some(w.acme), "Triager", Role::of(&[Permission::Triage]), &by()).unwrap();
        let of_instance = db.save_custom_role(None, None, "Auditor", Role::Viewer, &by()).unwrap();
        let dev = db.create_account("dev", None, "h", false).unwrap();

        // Refused where it does not belong, at every level it can be given
        assert!(db.set_org_member(w.globex, dev, Grant::Custom(of_acme)).is_err());
        assert!(db.set_project_member(w.shop, dev, Grant::Custom(of_acme)).is_err());
        assert!(db.set_instance_grant(dev, Some(Grant::Custom(of_acme))).is_err());
        assert!(db.add_member(w.globex, "dev", &Grant::Custom(of_acme).stored()).is_err());
        assert!(db.invite(Scope::Organization(w.globex), "dev", Grant::Custom(of_acme), &Actor::user(w.owner, "owner")).is_err());
        assert!(db.set_org_member(w.acme, dev, Grant::Custom(999)).is_err());
        assert!(db.resolve_grant(Grant::Custom(of_acme), Some(w.globex)).is_err());
        assert_eq!(db.resolve_grant(Grant::Custom(of_acme), Some(w.acme)).unwrap(), Role::of(&[Permission::Triage]));
        assert_eq!(db.project_role(dev, w.shop).unwrap(), None);

        // Written there all the same (a row of before, a restored backup): it gives nothing
        db.conn().execute("INSERT INTO memberships (organization_id, user_id, role) VALUES (?1, ?2, ?3)", params![w.globex, dev, format!("custom:{of_acme}")]).unwrap();
        db.conn().execute("UPDATE users SET instance_role = ?2 WHERE id = ?1", params![dev, format!("custom:{of_acme}")]).unwrap();
        assert_eq!(db.project_role(dev, w.shop).unwrap(), None);
        assert_eq!(db.org_role(dev, w.globex).unwrap(), None);
        assert!(db.list_user_projects(dev).unwrap().is_empty());

        // A role of the instance is given anywhere, the instance included
        db.set_instance_grant(dev, Some(Grant::Custom(of_instance))).unwrap();
        assert_eq!(db.project_role(dev, w.shop).unwrap(), Some(Role::Viewer));
        assert_eq!(db.project_role(dev, w.infra).unwrap(), Some(Role::Viewer));
        db.set_instance_grant(dev, None).unwrap();
        db.conn().execute("DELETE FROM memberships WHERE user_id = ?1", [dev]).unwrap();
        db.set_org_member(w.globex, dev, Grant::Custom(of_instance)).unwrap();
        assert_eq!(db.project_role(dev, w.shop).unwrap(), Some(Role::Viewer));
        assert_eq!(db.project_role(dev, w.infra).unwrap(), None);

        // What can be given where
        let names = |org: Option<i64>| db.available_custom_roles(org).unwrap().into_iter().map(|c| c.name).collect::<Vec<_>>();
        assert_eq!(names(None), ["Auditor"]);
        assert_eq!(names(Some(w.acme)), ["Auditor", "Triager"]);
        assert_eq!(names(Some(w.globex)), ["Auditor"]);
        assert_eq!(db.all_custom_roles().unwrap().len(), 2);
    }

    #[test]
    fn a_role_is_named_once_where_it_belongs_and_kept_while_it_is_given() {
        let w = world();
        let db = &w.db;
        let role = Role::of(&[Permission::Triage]);
        let id = db.save_custom_role(None, Some(w.acme), "Triager", role, &by()).unwrap();
        // The same name: refused in the same organization whatever the case, fine elsewhere
        assert!(db.save_custom_role(None, Some(w.acme), "triager", role, &by()).is_err());
        db.save_custom_role(None, Some(w.globex), "Triager", role, &by()).unwrap();
        db.save_custom_role(None, None, "Triager", role, &by()).unwrap();
        // Renaming it to itself is not a clash
        db.save_custom_role(Some(id), Some(w.acme), "Triager", role, &by()).unwrap();
        // It is changed where it belongs only
        assert!(db.save_custom_role(Some(id), Some(w.globex), "Hijacked", Role::Owner, &by()).is_err());
        assert!(db.save_custom_role(Some(id), None, "Hijacked", Role::Owner, &by()).is_err());
        assert_eq!(db.get_custom_role(id).unwrap().unwrap().role, role);
        for refused in ["owner", "Editor", "custom", "rights", "x", "", "semi;colon", &"a".repeat(41)] {
            assert!(db.save_custom_role(None, Some(w.acme), refused, role, &by()).is_err(), "{refused:?}");
        }

        // Given to a member, by an invitation, to a group, by a provider: each counts, and keeps it
        let dev = db.create_account("dev", None, "h", false).unwrap();
        db.set_project_member(w.infra, dev, Grant::Custom(id)).unwrap();
        db.invite(Scope::Organization(w.acme), "someone", Grant::Custom(id), &Actor::user(w.owner, "owner")).unwrap();
        assert_eq!(db.get_custom_role(id).unwrap().unwrap().in_use, 2);
        assert!(db.delete_custom_role(id, Some(w.acme), &by()).unwrap_err().to_string().contains("still given 2"));
        assert!(db.delete_custom_role(id, Some(w.globex), &by()).is_err(), "not from another organization");
        db.remove_project_member(w.infra, dev).unwrap();
        db.conn().execute("DELETE FROM invitations", []).unwrap();
        db.delete_custom_role(id, Some(w.acme), &by()).unwrap();
        assert!(db.get_custom_role(id).unwrap().is_none());

        // What is shown for what is stored
        let names = db.role_names().unwrap();
        assert_eq!(role_label(&names, "editor"), "editor");
        assert_eq!(role_label(&names, &format!("custom:{id}")), "removed role");
        assert_eq!(role_label(&names, &format!("rights:{}", role.bits())), "custom (view, triage)");
        let kept = db.all_custom_roles().unwrap().remove(0);
        assert_eq!(role_label(&names, &kept.grant().stored()), "Triager");
        let events: Vec<String> = db.list_security_events(None, 20).unwrap().into_iter().map(|e| e.event).collect();
        assert!(events.contains(&"role_defined".to_string()) && events.contains(&"role_removed".to_string()));

        // Deleting the organization takes its roles with it
        db.conn().execute("DELETE FROM organizations WHERE id = ?1", [w.globex]).unwrap();
        assert!(db.available_custom_roles(Some(w.globex)).unwrap().iter().all(|c| c.org_id.is_none()));
    }

    #[test]
    fn an_account_with_only_roles_that_do_not_read_is_confined_to_the_overview() {
        let w = world();
        let db = &w.db;
        let figures = db.save_custom_role(None, None, "Board", Role::Executive, &by()).unwrap();
        let reads = db.save_custom_role(None, None, "Reader", Role::Viewer, &by()).unwrap();
        let board = db.create_account("board", None, "h", false).unwrap();
        assert!(!db.summary_only(board).unwrap(), "no role at all: not confined");
        db.set_org_member(w.acme, board, Grant::Custom(figures)).unwrap();
        assert!(db.summary_only(board).unwrap());
        assert_eq!(db.project_role(board, w.infra).unwrap(), Some(Role::Executive));
        assert!(db.get_project_for_user("acme", "infra", board).unwrap().is_none());
        assert!(db.get_project_for_summary("acme", "infra", board).unwrap().is_some());
        db.set_project_member(w.shop, board, Grant::Custom(reads)).unwrap();
        assert!(!db.summary_only(board).unwrap(), "one role that reads opens the rest");
    }

    #[test]
    fn version_40_keeps_the_roles_given_and_runs_again() {
        let w = world();
        let db = &w.db;
        let dev = db.create_account("dev", None, "h", false).unwrap();
        db.set_project_member(w.infra, dev, Role::Editor).unwrap();
        db.set_instance_role(dev, Some(Role::Executive)).unwrap();
        let rows = |db: &Database| -> Vec<String> {
            let mut out = Vec::new();
            for (table, column) in ROLE_COLUMNS {
                let mut stmt = db.conn().prepare(&format!("SELECT COALESCE({column}, '-') FROM {table} ORDER BY rowid")).unwrap();
                let values: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
                out.push(format!("{table}: {}", values.join(",")));
            }
            out
        };
        let before = rows(db);
        db.conn().execute("UPDATE metadata SET value = '39' WHERE key = 'schema_version'", []).unwrap();
        db.migrate_custom_roles().unwrap();
        db.migrate_custom_roles().unwrap();
        assert_eq!(db.schema_version().unwrap(), 40, "the version of this migration");
        assert_eq!(rows(db), before);
        assert_eq!(db.project_role(dev, w.infra).unwrap(), Some(Role::Editor));
        assert_eq!(db.project_role(dev, w.shop).unwrap(), Some(Role::Executive));
        // The columns take a composed role and still refuse anything else
        for (table, column) in ROLE_COLUMNS {
            let definition: String = db.conn().query_row("SELECT sql FROM sqlite_master WHERE name = ?1", [table], |r| r.get(0)).unwrap();
            assert_eq!(definition.matches("GLOB 'custom:[1-9]*'").count(), 1, "{table}.{column}: {definition}");
        }
        assert!(db.conn().execute("UPDATE memberships SET role = 'superuser'", []).is_err());
        assert!(db.conn().execute("UPDATE memberships SET role = 'custom:0'", []).is_err());
        assert!(db.conn().execute("UPDATE users SET instance_role = 'rights:127' WHERE id = ?1", [dev]).is_err());
        assert!(db.conn().execute("UPDATE users SET instance_role = 'custom:7' WHERE id = ?1", [dev]).is_ok());
        let broken: i64 = db.conn().query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| r.get(0)).unwrap();
        assert_eq!(broken, 0);
    }
}
