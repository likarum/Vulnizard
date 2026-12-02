//! Project management and the actions of the "products" side (triage,
//! tracked applications, notifications). The views are in `product.rs`.

use axum::extract::{Form, Path, State};
use maud::{html, Markup};
use serde::Deserialize;

use super::pages::{load_project, redirect, require, ActionResult, HtmlResult, NameForm};
use super::views::{self, layout, product_url, Nav};
use super::{blocking, AppError, St, User};
use crate::auth;
use crate::db::{Actor, Database, Org, OrgProject};
use crate::models::{Application, CveStatus};
use crate::rbac::Permission;

/// Page to come back to after an action: only a local products page is
/// accepted (never an arbitrary URL), otherwise the given default.
fn back_or(back: &str, default: String) -> String {
    let local = (back == "/" || back.starts_with("/product") || back.starts_with("/projects"))
        && !back.contains("//")
        && !back.contains('\\')
        && !back.chars().any(|c| c.is_control());
    if local {
        back.to_string()
    } else {
        default
    }
}

/// May delete the project, which is also what archiving and unarchiving ask for
fn may_delete(p: &crate::db::ProjectSummary) -> bool {
    crate::rbac::Role::parse(&p.role).is_some_and(|role| role.allows(Permission::DeleteProject))
}

fn project_table(projects: &[crate::db::ProjectSummary], listing: &views::Listing) -> Markup {
    html! {
        table.list.fit #projects {
            (views::columns("- flag kind kind day flag actions", true))
            thead {
                tr {
                    (listing.th("project", "Project")) (listing.th("review", "To review"))
                    (listing.th("apps", "Applications")) (listing.th("subs", "Subscriptions"))
                    (listing.th("last", "Last change")) (listing.th("role", "Your role")) th {}
                }
            }
            tbody {
                @for p in projects {
                    tr class=[p.archived.then_some("archived")] {
                        td {
                            a href=(product_url(Some((&p.org, &p.name)), "overview")) { strong { (p.name) } }
                            " " span.muted { (p.org) }
                            @if p.archived { " " span.tag title="Read-only: nothing in it changes until it is unarchived" { "archived" } }
                            @if let Some(d) = &p.description { div.muted { (d) } }
                        }
                        td { @if p.untreated > 0 { strong { (p.untreated) } } @else { span.muted { "0" } } }
                        td { (p.applications) }
                        td { (p.subscriptions) }
                        td.nowrap { (p.last_report.as_deref().unwrap_or("—")) }
                        td { @if p.archived { span.muted { "read-only" } } @else { (views::held_role(&p.role)) } }
                        td.right.icons {
                            @if may_delete(p) {
                                @if p.archived {
                                    form.inline method="post" action={ (project_base(p)) "/unarchive" } {
                                        button.icon type="submit" title="Unarchive: the project is followed again" aria-label={ "Unarchive " (p.name) } { (views::icon("unarchive")) }
                                    }
                                } @else {
                                    a.icon href={ "#archive-" (p.id) } title="Archive: the project becomes read-only" aria-label={ "Archive " (p.name) } { (views::icon("archive")) }
                                }
                                " "
                                a.icon.danger href={ "#delete-" (p.id) } title="Delete the project" aria-label={ "Delete " (p.name) } { (views::icon("trash")) }
                            }
                        }
                    }
                }
                @if projects.is_empty() { tr { td colspan="7" .muted { "No project yet." } } }
            }
        }
        // The confirmations: each opens over the page when its link is followed, without script
        @for p in projects.iter().filter(|p| may_delete(p)) {
            @if !p.archived {
                (confirmation(p, "archive", "Archive", html! {
                    "The project becomes " strong { "read-only" } ": its vulnerabilities are no longer updated, it no longer receives the reports of its collectors, "
                    "and nothing in it can be changed. Its lists, figures and history stay readable. It can be unarchived at any time."
                }))
            }
            (confirmation(p, "delete", "Delete", html! {
                "Applications, subscriptions and notifications are deleted. The decision history stays in the audit view. " strong { "This cannot be undone." }
            }))
        }
    }
}

fn project_base(p: &crate::db::ProjectSummary) -> String {
    format!("/orgs/{}/projects/{}", views::enc(&p.org), views::enc(&p.name))
}

/// A confirmation over the page: the name of the project must be typed (the
/// browser checks it before sending, the server checks it again)
fn confirmation(p: &crate::db::ProjectSummary, action: &str, verb: &str, consequence: Markup) -> Markup {
    let id = format!("{action}-{}", p.id);
    let title = format!("{id}-title");
    // The name as a pattern: every character that means something in one is escaped
    let pattern: String = p.name.chars().flat_map(|c| if c.is_ascii_alphanumeric() { vec![c] } else { vec!['\\', c] }).collect();
    html! {
        div.modal id=(id) {
            a.backdrop href="#projects" aria-label="Cancel" tabindex="-1" {}
            div.box role="dialog" aria-modal="true" aria-labelledby=(title) {
                h2 id=(title) { (verb) " " (p.name) " " span.muted { (p.org) } }
                p { (consequence) }
                form.stack method="post" action={ (project_base(p)) "/" (action) } {
                    label {
                        "Type the name of the project to confirm: " strong { (p.name) }
                        input type="text" name="name" required autocomplete="off" pattern=(pattern) title="The name of the project, exactly";
                    }
                    div.row {
                        button class=[(action == "delete").then_some("danger")] type="submit" { (verb) " project" }
                        a.btn href="#projects" { "Cancel" }
                    }
                }
            }
        }
    }
}

// ==========================================
// Projects list & creation
// ==========================================

pub async fn projects(State(st): St, User(user): User) -> HtmlResult {
    blocking(|| {
        let db = st.db()?;
        let mut projects = db.project_summaries(user.id)?;
        let total = projects.len();
        let listing = views::Listing::from_page("project", false);
        listing.apply(
            &mut projects,
            |p| format!("{} {} {}", p.name, p.org, p.description.as_deref().unwrap_or("")),
            |p, column| match column {
                "project" => Some(views::SortKey::text(&p.name)),
                "review" => Some(views::SortKey::num(p.untreated as f64)),
                "apps" => Some(views::SortKey::num(p.applications as f64)),
                "subs" => Some(views::SortKey::num(p.subscriptions as f64)),
                "last" => Some(views::SortKey::text(p.last_report.as_deref().unwrap_or(""))),
                "role" => Some(views::SortKey::text(&p.role)),
                _ => None,
            },
        );
        let orgs: Vec<Org> = db
            .list_orgs(user.id)?
            .into_iter()
            .filter(|o| o.can(Permission::ManageProjects))
            .collect();
        Ok(layout(
            Nav::PRODUCTS,
            "Projects",
            Some(&user),
            html! {
                div.head {
                    h1 { "Projects" }
                    a href="/orgs" { "Organizations & members →" }
                }
                (listing.filter_box("Filter: project, organization…", projects.len(), total))
                (project_table(&projects, &listing))

                h2 { "New project" }
                @if orgs.is_empty() {
                    p.muted { "You need the owner or editor role in an organization to create projects. " a href="/orgs" { "Create an organization" } "." }
                } @else {
                    form.row method="post" action="/projects" {
                        select name="org" {
                            @for o in &orgs { option value=(o.name) { (o.name) } }
                        }
                        input type="text" name="name" placeholder="project-name" maxlength="64" required;
                        input type="text" name="description" placeholder="Description (optional)" maxlength="200";
                        button type="submit" { "Create project" }
                    }
                }
            },
        ))
    })
}

fn create_project(db: &Database, user: &crate::db::Account, org: &Org, form: &NameForm) -> ActionResult {
    require(org, Permission::ManageProjects)?;
    let name = form.name.trim();
    if !auth::valid_slug(name, 1, 64) {
        return Err(AppError::Bad("Name: letters, digits, '-', '_' or '.' only.".into()));
    }
    let description = Some(form.description.trim()).filter(|d| !d.is_empty());
    if description.is_some_and(|d| d.chars().count() > 200) {
        return Err(AppError::Bad("Description: 200 characters at most.".into()));
    }
    db.create_org_project(org.id, user.id, name, description)
        .map_err(AppError::bad)?;
    super::admin::trace(db, user, None, "project", &format!("created: {}/{name}", org.name))?;
    Ok(redirect(product_url(Some((&org.name, name)), "applications")))
}

#[derive(Deserialize)]
pub struct NewProjectForm {
    org: String,
    #[serde(flatten)]
    project: NameForm,
}

pub async fn project_create_any(State(st): St, User(user): User, Form(form): Form<NewProjectForm>) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let org = db.get_org(&form.org, user.id)?.ok_or(AppError::NotFound)?;
        create_project(&db, &user, &org, &form.project)
    })
}

pub async fn project_create(
    State(st): St,
    User(user): User,
    Path(org): Path<String>,
    Form(form): Form<NameForm>,
) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let org = db.get_org(&org, user.id)?.ok_or(AppError::NotFound)?;
        create_project(&db, &user, &org, &form)
    })
}

// ==========================================
// Project actions
// ==========================================

#[derive(Deserialize)]
pub struct StatusForm {
    status: String,
    #[serde(default)]
    comment: String,
    /// Last day an accepted risk holds (YYYY-MM-DD); empty: no end
    #[serde(default)]
    until: String,
    #[serde(default)]
    back: String,
}

pub async fn watchlist_status(
    State(st): St,
    User(user): User,
    Path((org, project, entry_id)): Path<(String, String, i64)>,
    Form(form): Form<StatusForm>,
) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let (org, project) = load_project(&db, &user, &org, &project)?;
        require(&org, Permission::Triage)?;
        let status = CveStatus::from_str(&form.status).ok_or_else(|| AppError::Bad("Invalid status".into()))?;
        let actor = Actor::user(user.id, &user.username);
        let comment = Some(form.comment.trim()).filter(|c| !c.is_empty());
        if status == CveStatus::Accepted && comment.is_none() {
            return Err(AppError::Bad("Accepting a risk requires a justification.".into()));
        }
        if comment.is_some_and(|c| c.chars().count() > 500) {
            return Err(AppError::Bad("Comment is too long.".into()));
        }
        let until = match status {
            CveStatus::Accepted => crate::db::parse_acceptance_end(&form.until, chrono::Utc::now().date_naive())
                .map_err(AppError::Bad)?,
            _ => None,
        };
        // An application reported by a collector is not closed by hand (#155); the attempt is logged
        if status == CveStatus::Treated && db.entry_is_collected(entry_id)? && db.entry_in_project(project.id, entry_id)? {
            super::admin::trace(&db, &user, None, "close_refused", &format!("{}/{}: entry {entry_id}", org.name, project.name))?;
            return Err(AppError::Bad(
                "This application is reported by a collector: its vulnerabilities close when the reported version is no longer affected. Accept the risk or mark it not applicable instead.".into(),
            ));
        }
        if !db.set_watchlist_status_until(project.id, entry_id, status, &actor, comment, until)? {
            return Err(AppError::NotFound);
        }
        Ok(redirect(back_or(
            &form.back,
            product_url(Some((&org.name, &project.name)), "vulnerabilities"),
        )))
    })
}

#[derive(Deserialize)]
pub struct ApplicationForm {
    /// Project chosen in the form; the address naming a project does not use it
    #[serde(default)]
    project_id: Option<i64>,
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    vendor: String,
    #[serde(default)]
    ecosystem: String,
    #[serde(default)]
    back: String,
}

/// Tracks an application in a project. The caller has checked the right on it.
fn add_application(db: &Database, project_id: i64, form: &ApplicationForm) -> Result<(), AppError> {
    let name = form.name.trim();
    if name.is_empty() || name.len() > 100 || form.version.len() > 64 || form.vendor.len() > 100 {
        return Err(AppError::Bad("Invalid application name, version or vendor.".into()));
    }
    let mut app = Application::new(project_id, name.to_string());
    app.version = Some(form.version.trim().to_string()).filter(|v| !v.is_empty());
    app.vendor = Some(form.vendor.trim().to_string()).filter(|v| !v.is_empty());
    if !form.ecosystem.is_empty() && !crate::db::watchlist::PACKAGE_ECOSYSTEMS.contains(&form.ecosystem.as_str()) {
        return Err(AppError::Bad("Unknown package ecosystem.".into()));
    }
    app.ecosystem = Some(form.ecosystem.clone()).filter(|e| !e.is_empty());
    if db
        .get_application_by_name(project_id, &app.name, app.version.as_deref())?
        .is_some()
    {
        return Err(AppError::Bad("This application is already tracked with this version.".into()));
    }
    if !crate::db::watchlist::is_matchable_name(&app.name) {
        return Err(AppError::Bad("The application name needs at least two letters or digits.".into()));
    }
    db.add_application_scanned(&mut app)?;
    Ok(())
}

pub async fn application_add(
    State(st): St,
    User(user): User,
    Path((org, project)): Path<(String, String)>,
    Form(form): Form<ApplicationForm>,
) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let (org, project) = load_project(&db, &user, &org, &project)?;
        require(&org, Permission::ManageProjects)?;
        add_application(&db, project.id, &form)?;
        Ok(redirect(back_or(
            &form.back,
            product_url(Some((&org.name, &project.name)), "applications"),
        )))
    })
}

/// Same, the project being chosen in the form (the "+" button of the
/// applications view, which also exists with all projects shown). The form
/// only offers projects the user may manage, but a form can be forged: the
/// right is checked on the project received.
pub async fn application_add_any(State(st): St, User(user): User, Form(form): Form<ApplicationForm>) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let project_id = form.project_id.ok_or_else(|| AppError::Bad("Choose a project.".into()))?;
        let allowed = db
            .project_role(user.id, project_id)?
            .is_some_and(|role| role.allows(Permission::ManageProjects));
        if !allowed {
            return Err(AppError::Forbidden);
        }
        add_application(&db, project_id, &form)?;
        Ok(redirect(back_or(&form.back, product_url(None, "applications"))))
    })
}

/// Loads an application and checks that it belongs to the project
fn project_application(db: &Database, project: &OrgProject, app_id: i64) -> Result<Application, AppError> {
    db.get_application(app_id)?
        .filter(|a| a.project_id == project.id)
        .ok_or(AppError::NotFound)
}

#[derive(Deserialize)]
pub struct VersionForm {
    version: String,
    #[serde(default)]
    back: String,
}

#[derive(Deserialize, Default)]
pub struct BackForm {
    #[serde(default)]
    back: String,
}

pub async fn application_version(
    State(st): St,
    User(user): User,
    Path((org, project, app_id)): Path<(String, String, i64)>,
    Form(form): Form<VersionForm>,
) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let (org, project) = load_project(&db, &user, &org, &project)?;
        require(&org, Permission::ManageProjects)?;
        let app = project_application(&db, &project, app_id)?;
        let version = form.version.trim();
        if version.is_empty() || version.len() > 64 {
            return Err(AppError::Bad("Invalid version.".into()));
        }
        if app.version.as_deref() != Some(version) {
            if db.get_application_by_name(project.id, &app.name, Some(version))?.is_some() {
                return Err(AppError::Bad("This application is already tracked with this version.".into()));
            }
            db.change_application_version(app_id, version, &Actor::user(user.id, &user.username))?;
        }
        Ok(redirect(back_or(
            &form.back,
            product_url(Some((&org.name, &project.name)), "applications"),
        )))
    })
}

/// The versions typed in the list of applications, saved by one request:
/// the fields are named `v<id>`. With `only`, the one application whose
/// button was pressed; without, every application whose version changed.
/// Everything is checked before anything is written.
pub async fn application_versions(
    State(st): St,
    User(user): User,
    Path((org, project)): Path<(String, String)>,
    Form(fields): Form<Vec<(String, String)>>,
) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let (org, project) = load_project(&db, &user, &org, &project)?;
        require(&org, Permission::ManageProjects)?;
        let field = |name: &str| fields.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str());
        let only = match field("only") {
            Some(id) => Some(id.parse::<i64>().map_err(|_| AppError::Bad("Invalid application.".into()))?),
            None => None,
        };
        let mut changes: Vec<(Application, String)> = Vec::new();
        for (key, value) in &fields {
            let Some(app_id) = key.strip_prefix('v').and_then(|id| id.parse::<i64>().ok()) else { continue };
            if only.is_some_and(|only| only != app_id) || changes.iter().any(|(app, _)| app.id == Some(app_id)) {
                continue;
            }
            let app = project_application(&db, &project, app_id)?;
            let version = value.trim();
            if version.is_empty() || version.len() > 64 {
                return Err(AppError::Bad(format!("Invalid version for {}.", app.name)));
            }
            if app.version.as_deref() == Some(version) {
                continue;
            }
            // A version another entry of the same name already has, or is given in this request
            if db.get_application_by_name(project.id, &app.name, Some(version))?.is_some()
                || changes.iter().any(|(other, wanted)| other.name == app.name && wanted == version)
            {
                return Err(AppError::Bad(format!("{} is already tracked with version {version}.", app.name)));
            }
            changes.push((app, version.to_string()));
        }
        let actor = Actor::user(user.id, &user.username);
        for (app, version) in &changes {
            if let Some(app_id) = app.id {
                db.change_application_version(app_id, version, &actor)?;
            }
        }
        Ok(redirect(back_or(
            field("back").unwrap_or_default(),
            product_url(Some((&org.name, &project.name)), "applications"),
        )))
    })
}

#[derive(Deserialize)]
pub struct EcosystemForm {
    #[serde(default)]
    ecosystem: String,
    #[serde(default)]
    back: String,
}

/// Attaches an application added by hand to a package ecosystem (#7): the
/// advisories of the package of its name are matched from then on. Empty, it
/// is detached.
pub async fn application_ecosystem(
    State(st): St,
    User(user): User,
    Path((org, project, app_id)): Path<(String, String, i64)>,
    Form(form): Form<EcosystemForm>,
) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let (org, project) = load_project(&db, &user, &org, &project)?;
        require(&org, Permission::ManageProjects)?;
        let app = project_application(&db, &project, app_id)?;
        if !app.group.is_empty() {
            return Err(AppError::Bad("This application is reported by an inventory source, which says what it is.".into()));
        }
        let ecosystem = Some(form.ecosystem.trim()).filter(|e| !e.is_empty());
        db.set_application_ecosystem(app_id, ecosystem).map_err(AppError::bad)?;
        Ok(redirect(back_or(&form.back, product_url(Some((&org.name, &project.name)), "applications"))))
    })
}

pub async fn application_delete(
    State(st): St,
    User(user): User,
    Path((org, project, app_id)): Path<(String, String, i64)>,
    Form(form): Form<BackForm>,
) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let (org, project) = load_project(&db, &user, &org, &project)?;
        require(&org, Permission::ManageProjects)?;
        if !db.delete_application_by_id(project.id, app_id, &Actor::user(user.id, &user.username))? {
            return Err(AppError::NotFound);
        }
        Ok(redirect(back_or(
            &form.back,
            product_url(Some((&org.name, &project.name)), "applications"),
        )))
    })
}

pub async fn project_delete(
    State(st): St,
    User(user): User,
    Path((org, project)): Path<(String, String)>,
    Form(form): Form<NameForm>,
) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let (org, project) = load_project(&db, &user, &org, &project)?;
        require(&org, Permission::DeleteProject)?;
        if form.name.trim() != project.name {
            return Err(AppError::Bad("Confirmation does not match the project name.".into()));
        }
        db.delete_project_by_id(project.id, &Actor::user(user.id, &user.username))?;
        super::admin::trace(&db, &user, None, "project", &format!("deleted: {}/{}", org.name, project.name))?;
        Ok(redirect("/projects".into()))
    })
}

/// Archives a project (it becomes read-only) or brings it back (#151). Asks
/// for what deleting asks: on an archived project that right is what is left.
pub async fn project_archive(
    State(st): St,
    User(user): User,
    Path((org, project)): Path<(String, String)>,
    Form(form): Form<NameForm>,
) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let (org, project) = load_project(&db, &user, &org, &project)?;
        require(&org, Permission::DeleteProject)?;
        if form.name.trim() != project.name {
            return Err(AppError::Bad("Confirmation does not match the project name.".into()));
        }
        if db.set_project_archived(project.id, true)? {
            super::admin::trace(&db, &user, None, "project_archived", &format!("archived: {}/{}", org.name, project.name))?;
        }
        Ok(redirect("/projects".into()))
    })
}

pub async fn project_unarchive(State(st): St, User(user): User, Path((org, project)): Path<(String, String)>) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let (org, project) = load_project(&db, &user, &org, &project)?;
        require(&org, Permission::DeleteProject)?;
        if db.set_project_archived(project.id, false)? {
            super::admin::trace(&db, &user, None, "project_archived", &format!("unarchived: {}/{}", org.name, project.name))?;
        }
        Ok(redirect("/projects".into()))
    })
}

pub async fn report_detail(
    State(st): St,
    User(user): User,
    Path((org, project, day)): Path<(String, String, String)>,
) -> HtmlResult {
    blocking(|| {
        let db = st.db()?;
        let (org, project) = load_project(&db, &user, &org, &project)?;
        let changes = db.get_report(project.id, &day)?.ok_or(AppError::NotFound)?;
        let scope = Some((org.name.as_str(), project.name.as_str()));
        Ok(layout(
            Nav::Product { scope, view: "history" },
            &format!("Report {day}"),
            Some(&user),
            html! {
                p { a href=(product_url(scope, "history")) { "← " (project.name) " history" } }
                h1 { "Report of " (day) }
                p.muted { (changes.len()) " change(s) on subscribed CVEs" }
                (views::report_changes(&changes))
            },
        ))
    })
}

// ==========================================
// Members of one project
// ==========================================

#[derive(Deserialize)]
pub struct ProjectMemberForm {
    username: String,
    role: String,
}

/// A name with a role, for this project only. The name of someone holding a
/// role on this project — the list shows it — changes that role. Any other
/// name is invited: the same answer whether an account bears it or not.
pub async fn project_member_set(
    State(st): St,
    User(user): User,
    Path((org, project)): Path<(String, String)>,
    Form(form): Form<ProjectMemberForm>,
) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let (org, project) = load_project(&db, &user, &org, &project)?;
        require(&org, Permission::ManageMembers)?;
        let role = super::roles::granted(&db, &form.role, Some(org.id), super::roles::held_by(&user, &org))?;
        let name = super::invitations::typed_name(&form.username)?;
        let scope = crate::db::Scope::Project(project.id);
        let page = product_url(Some((&org.name, &project.name)), "settings");
        let member = db
            .list_project_members(project.id)?
            .into_iter()
            .find(|m| m.level == "project" && m.username.eq_ignore_ascii_case(name));
        let Some(member) = member else {
            return super::invitations::invite(&db, &user, scope, name, role, page);
        };
        if !db.may_hold_right(member.user_id, scope)? {
            return Err(AppError::Bad("This account belongs to another project or organization.".into()));
        }
        super::roles::may_change(&db, &member.role, org.id, super::roles::held_by(&user, &org))?;
        db.set_project_member(project.id, member.user_id, role).map_err(AppError::bad)?;
        let given = crate::db::role_label(&db.role_names()?, &role.stored());
        super::admin::trace(&db, &user, Some(member.user_id), "right_changed", &format!("project {}/{}: {given}", org.name, project.name))?;
        Ok(redirect(page))
    })
}

pub async fn project_member_remove(
    State(st): St,
    User(user): User,
    Path((org, project, user_id)): Path<(String, String, i64)>,
) -> ActionResult {
    blocking(|| {
        let db = st.db()?;
        let (org, project) = load_project(&db, &user, &org, &project)?;
        require(&org, Permission::ManageMembers)?;
        if let Some(member) = db.list_project_members(project.id)?.into_iter().find(|m| m.level == "project" && m.user_id == user_id) {
            super::roles::may_change(&db, &member.role, org.id, super::roles::held_by(&user, &org))?;
        }
        db.remove_project_member(project.id, user_id)?;
        super::admin::trace(&db, &user, Some(user_id), "right_changed", &format!("project {}/{}: removed", org.name, project.name))?;
        Ok(redirect(product_url(Some((&org.name, &project.name)), "settings")))
    })
}
