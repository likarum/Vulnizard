//! Role-based access control inside an organization.
//!
//! Every permission check of the web UI and API goes through
//! [`Role::allows`], so the role/permission matrix lives in one place.
//! Instance-wide administration (user management, sync) is a separate flag
//! on the account (`is_admin`).

/// A set of permissions: what an account may do somewhere.
///
/// Four sets have a name and are the built-in roles; an administrator or
/// the owner of an organization composes others (`Grant::Custom`). What an
/// account holds through several roles is the union of their sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Role(u8);

#[allow(non_upper_case_globals)]
impl Role {
    /// Full control, including members and deletion of the organization
    pub const Owner: Role = Role(0b1111_1111);
    /// Manages projects, applications, subscriptions, notifications and
    /// machines; triages CVEs
    pub const Editor: Role = Role(0b1000_1111);
    /// Read-only access
    pub const Viewer: Role = Role(0b000_0011);
    /// The figures of the Overview and nothing else: no list, no CVE, no name
    /// of an application.
    pub const Executive: Role = Role(0b000_0001);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    /// Read the figures of the Overview (`deadlines::Figures`), and nothing they do not imply
    Summary,
    /// Read projects, watchlists, reports
    View,
    /// Change the treatment status of watchlist entries
    Triage,
    /// Create/delete projects, applications, subscriptions, notifications
    ManageProjects,
    /// Delete a project (its decision history is kept)
    DeleteProject,
    /// Add/remove members and change their role
    ManageMembers,
    /// Delete the organization
    DeleteOrganization,
    /// Let machines enroll, approve them into a project, revoke them
    ManageMachines,
}

impl Permission {
    pub const ALL: [Permission; 8] = [
        Permission::Summary,
        Permission::View,
        Permission::Triage,
        Permission::ManageProjects,
        Permission::DeleteProject,
        Permission::ManageMembers,
        Permission::DeleteOrganization,
        Permission::ManageMachines,
    ];

    /// Its bit in a set, which is how sets are stored and combined in SQL
    pub const fn bit(self) -> u8 {
        match self {
            Permission::Summary => 1,
            Permission::View => 2,
            Permission::Triage => 4,
            Permission::ManageProjects => 8,
            Permission::DeleteProject => 16,
            Permission::ManageMembers => 32,
            Permission::DeleteOrganization => 64,
            Permission::ManageMachines => 128,
        }
    }

    /// Name in forms and in the API
    pub fn key(self) -> &'static str {
        match self {
            Permission::Summary => "summary",
            Permission::View => "view",
            Permission::Triage => "triage",
            Permission::ManageProjects => "manage_projects",
            Permission::DeleteProject => "delete_project",
            Permission::ManageMembers => "manage_members",
            Permission::DeleteOrganization => "delete_organization",
            Permission::ManageMachines => "manage_machines",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Permission::Summary => "see the figures of the Overview",
            Permission::View => "read projects, lists, CVEs and reports",
            Permission::Triage => "decide on the CVEs to review",
            Permission::ManageProjects => "manage projects, applications, subscriptions and destinations",
            Permission::DeleteProject => "delete a project",
            Permission::ManageMembers => "invite and remove members, change their role, define roles",
            Permission::DeleteOrganization => "delete the organization",
            Permission::ManageMachines => "let machines enroll, approve them into a project, revoke them",
        }
    }
}

impl Role {
    /// The built-in roles, from the highest to the lowest
    pub const ALL: [Role; 4] = [Role::Owner, Role::Editor, Role::Viewer, Role::Executive];

    /// A built-in role by its name, or a set as the access views give it
    /// (`rights:<bits>`) when it is none of them
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "owner" => Some(Role::Owner),
            "editor" => Some(Role::Editor),
            "viewer" => Some(Role::Viewer),
            "executive" => Some(Role::Executive),
            _ => s.strip_prefix("rights:").and_then(|bits| bits.parse().ok()).and_then(Role::from_bits),
        }
    }

    /// A set from its bits: nothing for no permission at all or for bits that are none
    pub fn from_bits(bits: u8) -> Option<Role> {
        (bits != 0).then_some(Role(bits))
    }

    /// The set made of these permissions, completed with what they need:
    /// the figures always, and reading for anything that is done on what is read
    pub fn of(permissions: &[Permission]) -> Role {
        let mut bits = permissions.iter().fold(Permission::Summary.bit(), |bits, p| bits | p.bit());
        if bits != Permission::Summary.bit() {
            bits |= Permission::View.bit();
        }
        Role(bits)
    }

    pub fn bits(self) -> u8 {
        self.0
    }

    /// True for one of the four built-in roles
    pub fn is_builtin(self) -> bool {
        Role::ALL.contains(&self)
    }

    /// Name of a built-in role; `custom` for any other set
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Editor => "editor",
            Role::Viewer => "viewer",
            Role::Executive => "executive",
            _ => "custom",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Role::Owner => "full control, members included",
            Role::Editor => "manages projects and machines, triages CVEs",
            Role::Viewer => "read-only",
            Role::Executive => "the figures of the Overview only",
            _ => "a set of permissions of its own",
        }
    }

    pub fn allows(self, permission: Permission) -> bool {
        self.0 & permission.bit() != 0
    }

    pub fn permissions(self) -> Vec<Permission> {
        Permission::ALL.into_iter().filter(|p| self.allows(*p)).collect()
    }

    /// True when this set holds every permission of the other: one cannot
    /// give, or compose, more than one holds
    pub fn covers(self, other: Role) -> bool {
        self.0 & other.0 == other.0
    }
}

/// A role as it is given to an account: a built-in one, or one composed by
/// an administrator or an organization, named by its identifier
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    Builtin(Role),
    Custom(i64),
}

impl From<Role> for Grant {
    fn from(role: Role) -> Self {
        Grant::Builtin(role)
    }
}

/// A grant is a built-in role when it is that role
impl PartialEq<Role> for Grant {
    fn eq(&self, role: &Role) -> bool {
        *self == Grant::Builtin(*role)
    }
}

impl Grant {
    /// As stored and as sent by forms: `editor`, `custom:12`
    pub fn parse(s: &str) -> Option<Grant> {
        match s.strip_prefix("custom:") {
            Some(id) => id.parse().ok().filter(|id: &i64| *id > 0).map(Grant::Custom),
            // By its name only: a set of permissions as the access views write it is not a role to give
            None => Role::ALL.into_iter().find(|role| role.as_str() == s).map(Grant::Builtin),
        }
    }

    pub fn stored(self) -> String {
        match self {
            Grant::Builtin(role) => role.as_str().to_string(),
            Grant::Custom(id) => format!("custom:{id}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Permission::*;

    #[test]
    fn permission_matrix() {
        let all = [Summary, View, Triage, ManageProjects, DeleteProject, ManageMembers, DeleteOrganization, ManageMachines];
        assert!(all.iter().all(|p| Role::Owner.allows(*p)));
        assert_eq!(
            all.map(|p| Role::Editor.allows(p)),
            [true, true, true, true, false, false, false, true]
        );
        assert_eq!(
            all.map(|p| Role::Viewer.allows(p)),
            [true, true, false, false, false, false, false, false]
        );
        // The figures, and nothing a viewer has beyond them
        assert_eq!(
            all.map(|p| Role::Executive.allows(p)),
            [true, false, false, false, false, false, false, false]
        );
    }

    #[test]
    fn roles_roundtrip_and_reject_unknown() {
        for role in Role::ALL {
            assert_eq!(Role::parse(role.as_str()), Some(role));
        }
        assert_eq!(Role::parse("member"), None);
        assert_eq!(Role::parse("admin"), None);
    }

    #[test]
    fn a_set_is_composed_of_permissions_and_what_they_need() {
        assert_eq!(Role::of(&[]), Role::Executive);
        assert_eq!(Role::of(&[View]), Role::Viewer);
        assert_eq!(Role::of(&[Triage, ManageProjects, ManageMachines]), Role::Editor);
        assert_eq!(Role::of(&Permission::ALL), Role::Owner);
        // Deciding without managing: a set that is none of the four
        let triager = Role::of(&[Triage]);
        assert!(!triager.is_builtin() && triager.as_str() == "custom");
        assert_eq!(triager.permissions(), [Summary, View, Triage]);
        assert!(triager.allows(Triage) && !triager.allows(ManageProjects));
        assert!(Role::Editor.covers(triager) && !triager.covers(Role::Editor) && !Role::Viewer.covers(triager));
        // As the access views give it, and back
        assert_eq!(Role::parse(&format!("rights:{}", triager.bits())), Some(triager));
        assert_eq!(Role::parse("rights:0"), None);
        assert_eq!(Role::parse("rights:256"), None);
        // Managing machines is a permission like the others: who may write holds it, who only reads does not
        assert!(Role::Owner.allows(ManageMachines) && Role::Editor.allows(ManageMachines) && !Role::Viewer.allows(ManageMachines));
        assert_eq!(Role::parse("rights:143"), Some(Role::Editor));
        assert_eq!(Role::parse("rights:255"), Some(Role::Owner));
        assert_eq!(Role::of(&[ManageMachines]).permissions(), [Summary, View, ManageMachines]);
        assert_eq!(Role::parse("rights:x"), None);
    }

    #[test]
    fn a_grant_is_a_builtin_role_or_a_composed_one() {
        assert_eq!(Grant::parse("editor"), Some(Grant::Builtin(Role::Editor)));
        assert_eq!(Grant::parse("custom:12"), Some(Grant::Custom(12)));
        assert_eq!(Grant::Custom(12).stored(), "custom:12");
        assert_eq!(Grant::from(Role::Owner).stored(), "owner");
        for refused in ["custom", "custom:", "custom:0", "custom:-1", "custom:x", "rights:7", "rights:127", "member", ""] {
            assert_eq!(Grant::parse(refused), None, "{refused}");
        }
    }
}
