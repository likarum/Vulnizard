//! Roles composed of permissions (#5): composing them, and giving them.
//!
//! An administrator composes roles for the whole instance in *Admin → Roles*;
//! whoever manages the members of an organization composes roles for it on
//! its page. Nobody gives or composes more than they hold: an administrator
//! of the instance is not held to that.

use axum::extract::{Form, Path, State};
use maud::{html, Markup};

use super::admin::{admin_tabs, require_admin};
use super::pages::{load_org, redirect, require, ActionResult, HtmlResult};
use super::views::{self, enc, layout, Nav};
use super::{blocking, AppError, St, User};
use crate::db::{Account, Actor, CustomRole, Database, Org};
use crate::rbac::{Grant, Permission, Role};

/// What the account may give in an organization: what it holds there. None
/// for an administrator of the instance, who is not limited.
pub(super) fn held_by(user: &Account, org: &Org) -> Option<Role> {
    if user.is_admin {
        None
    } else {
        Some(Role::parse(&org.role).unwrap_or(Role::Executive))
    }
}

/// Reads the role of a form: a built-in one or one composed for the instance
/// or for this organization (`None`: for the instance only). `giver` is what
/// the one who gives holds; nobody gives more.
pub(super) fn granted(db: &Database, raw: &str, org_id: Option<i64>, giver: Option<Role>) -> Result<Grant, AppError> {
    let unknown = || AppError::Bad("Unknown role.".into());
    let grant = Grant::parse(raw).ok_or_else(unknown)?;
    let role = db.resolve_grant(grant, org_id).map_err(|_| unknown())?;
    if giver.is_some_and(|held| !held.covers(role)) {
        return Err(AppError::Bad("You cannot give a role that holds more than yours.".into()));
    }
    Ok(grant)
}

/// Refuses to change or remove the role of someone who holds more than the
/// one who asks: managing members is not a way above one's own role. `stored`
/// is the role as the member holds it now.
pub(super) fn may_change(db: &Database, stored: &str, org_id: i64, giver: Option<Role>) -> Result<(), AppError> {
    let Some(held) = giver else { return Ok(()) };
    // A role that no longer gives anything is anyone's to replace
    let current = Grant::parse(stored).and_then(|grant| db.resolve_grant(grant, Some(org_id)).ok());
    if current.is_some_and(|current| !held.covers(current)) {
        return Err(AppError::Bad("This member holds more than you do: you cannot change or remove their role.".into()));
    }
    Ok(())
}

/// The options of a role selector: the built-in roles, then those composed
/// for the instance and for this organization
pub(super) fn options(db: &Database, org_id: Option<i64>, selected: &str) -> Result<Markup, AppError> {
    let composed = db.available_custom_roles(org_id)?;
    Ok(html! {
        @for role in Role::ALL.iter().rev() {
            option value=(role.as_str()) selected[selected == role.as_str()] { (role.as_str()) " — " (role.description()) }
        }
        @if !composed.is_empty() {
            optgroup label="Composed roles" {
                @for custom in &composed {
                    @let value = custom.grant().stored();
                    option value=(value) selected[selected == value] { (custom.name) " — " (said(custom.role)) }
                }
            }
        }
    })
}

/// "read, triage": the permissions of a set, the figures aside (every role has them)
pub(super) fn said(role: Role) -> String {
    let held: Vec<String> =
        role.permissions().into_iter().filter(|p| *p != Permission::Summary).map(|p| p.key().replace('_', " ")).collect();
    if held.is_empty() {
        "the figures only".to_string()
    } else {
        held.join(", ")
    }
}

#[derive(serde::Deserialize)]
pub struct RoleForm {
    #[serde(default)]
    id: Option<i64>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    view: String,
    #[serde(default)]
    triage: String,
    #[serde(default)]
    manage_projects: String,
    #[serde(default)]
    delete_project: String,
    #[serde(default)]
    manage_members: String,
    #[serde(default)]
    delete_organization: String,
    #[serde(default)]
    manage_machines: String,
}

impl RoleForm {
    fn role(&self) -> Role {
        let ticked = [
            (&self.view, Permission::View),
            (&self.triage, Permission::Triage),
            (&self.manage_projects, Permission::ManageProjects),
            (&self.delete_project, Permission::DeleteProject),
            (&self.manage_members, Permission::ManageMembers),
            (&self.delete_organization, Permission::DeleteOrganization),
            (&self.manage_machines, Permission::ManageMachines),
        ];
        let permissions: Vec<Permission> = ticked.into_iter().filter(|(field, _)| !field.is_empty()).map(|(_, p)| p).collect();
        Role::of(&permissions)
    }
}

fn form(action: &str, existing: Option<&CustomRole>) -> Markup {
    let held = existing.map(|custom| custom.role);
    html! {
        form.stack.card method="post" action=(action) {
            @if let Some(custom) = existing { input type="hidden" name="id" value=(custom.id); }
            label { "Name" input type="text" name="name" value=[existing.map(|c| c.name.as_str())] maxlength="40" required; }
            @for permission in Permission::ALL {
                @if permission != Permission::Summary {
                    label.check {
                        input type="checkbox" name=(permission.key()) value="1" checked[held.is_some_and(|role| role.allows(permission))];
                        " " (permission.description())
                    }
                }
            }
            p.muted { "Every role sees the figures of the Overview; a role that does anything else also reads." }
            button type="submit" { @if existing.is_some() { "Save" } @else { "Compose the role" } }
        }
    }
}

/// The table of the roles that can be given somewhere, with the forms of
/// those that are composed at `own` (the organization, or none for the instance)
fn listing(db: &Database, own: Option<i64>, action: &str) -> Result<Markup, AppError> {
    let composed = db.available_custom_roles(own)?;
    Ok(html! {
        table.list.fit {
            (views::columns("name - kind act", true))
            thead { tr { th { "Role" } th { "May" } th { "Given" } th {} } }
            tbody {
                @for role in Role::ALL {
                    tr { td { strong { (role.as_str()) } } td { (said(role)) } td.muted { "built-in" } td {} }
                }
                @for custom in &composed {
                    tr {
                        td {
                            strong { (custom.name) }
                            @if custom.org_id != own { div.muted { "of the instance" } }
                        }
                        td { (said(custom.role)) }
                        td { (custom.in_use) @if custom.in_use == 1 { " time" } @else { " times" } }
                        td.right.actions {
                            @if custom.org_id == own {
                                details.inline {
                                    summary.btn { "Edit" }
                                    (form(action, Some(custom)))
                                }
                                " "
                                form.inline method="post" action={ (action) "/" (custom.id) "/delete" } {
                                    button.small.danger type="submit" disabled[custom.in_use > 0]
                                        title=[(custom.in_use > 0).then_some("Still given: give another role first")] { "Remove" }
                                }
                            }
                        }
                    }
                }
            }
        }
        (super::product::add_button("Compose a role", form(action, None)))
    })
}

// ---------- the instance ----------

pub async fn admin(State(st): St, User(user): User) -> HtmlResult {
    require_admin(&user)?;
    blocking(|| {
        let db = st.db()?;
        Ok(layout(
            Nav::Admin,
            "Roles",
            Some(&user),
            html! {
                h1 { "Administration" }
                (admin_tabs("roles"))
                p.muted {
                    "A role is a set of permissions. The four built-in roles cannot be changed; those composed here can be given "
                    "wherever a role is given: at the instance, on an organization or a project, by an invitation, a provisioned "
                    "group or a sign-on provider. An organization composes its own on its page. What an account holds through "
                    "several roles adds up."
                }
                (listing(&db, None, "/admin/roles")?)
            },
        ))
    })
}

pub async fn admin_save(State(st): St, User(user): User, Form(form): Form<RoleForm>) -> ActionResult {
    require_admin(&user)?;
    blocking(|| {
        st.db()?
            .save_custom_role(form.id, None, &form.name, form.role(), &Actor::user(user.id, &user.username))
            .map_err(AppError::bad)?;
        Ok(redirect("/admin/roles".into()))
    })
}

pub async fn admin_delete(State(st): St, User(user): User, Path(id): Path<i64>) -> ActionResult {
    require_admin(&user)?;
    blocking(|| {
        st.db()?.delete_custom_role(id, None, &Actor::user(user.id, &user.username)).map_err(AppError::bad)?;
        Ok(redirect("/admin/roles".into()))
    })
}

// ---------- an organization ----------

/// The roles of an organization, on its page, for whoever manages its members
pub(super) fn org_section(db: &Database, org: &Org) -> Result<Markup, AppError> {
    Ok(html! {
        h2 #roles { "Roles" }
        p.muted {
            "Besides the built-in roles and those of the instance, this organization composes its own, for itself and its "
            "projects. Nobody composes or gives a role that holds more than their own."
        }
        (listing(db, Some(org.id), &format!("/orgs/{}/roles", enc(&org.name)))?)
    })
}

pub async fn org_save(State(st): St, User(user): User, Path(org): Path<String>, Form(form): Form<RoleForm>) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let org = load_org(&db, &user, &org)?;
        require(&org, Permission::ManageMembers)?;
        let role = form.role();
        if held_by(&user, &org).is_some_and(|held| !held.covers(role)) {
            return Err(AppError::Bad("You cannot compose a role that holds more than yours.".into()));
        }
        db.save_custom_role(form.id, Some(org.id), &form.name, role, &Actor::user(user.id, &user.username)).map_err(AppError::bad)?;
        Ok(redirect(format!("/orgs/{}#roles", enc(&org.name))))
    })
}

pub async fn org_delete(State(st): St, User(user): User, Path((org, id)): Path<(String, i64)>) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let org = load_org(&db, &user, &org)?;
        require(&org, Permission::ManageMembers)?;
        db.delete_custom_role(id, Some(org.id), &Actor::user(user.id, &user.username)).map_err(AppError::bad)?;
        Ok(redirect(format!("/orgs/{}#roles", enc(&org.name))))
    })
}
