//! Machines that deliver their own inventory (#160, #161): the page of an
//! organization where they are approved, the overview of the instance, and
//! the two endpoints a collector talks to.
//!
//! A collector only ever sends: it enrolls, then delivers. Nothing in an
//! answer is something it acts on, beyond knowing whether it was accepted.

use axum::extract::{Form, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use maud::{html, Markup};
use serde_json::{json, Value};

use super::admin::{admin_tabs, require_admin};
use super::pages::{load_org, redirect, require, ActionResult, HtmlResult};
use super::views::{self, enc, layout, Nav};
use super::{blocking, AppError, AppState, ClientAddr, St, User};
use crate::auth;
use crate::db::{Actor, Database, EnrollRefusal, EnrollmentRequest, EnrollmentToken, Machine, Org};
use crate::machine_proto as proto;
use crate::rbac::Permission;

/// Machines are part of the inventory: closed when the instance closes it
fn require_enabled(st: &AppState) -> Result<(), AppError> {
    if st.config.inventory.enabled {
        Ok(())
    } else {
        Err(AppError::NotFound)
    }
}

fn org_base(org: &Org) -> String {
    format!("/orgs/{}/machines", enc(&org.name))
}

fn load_managed(db: &Database, user: &crate::db::Account, org: &str) -> Result<Org, AppError> {
    let org = load_org(db, user, org)?;
    require(&org, Permission::ManageMachines)?;
    Ok(org)
}

fn fingerprint(machine: &Machine) -> Markup {
    html! { code.fingerprint { (machine.fingerprint) } }
}

fn or_dash(value: &Option<String>) -> &str {
    value.as_deref().unwrap_or("—")
}

// ==========================================
// The page of an organization
// ==========================================

pub async fn page(State(st): St, User(user): User, Path(org): Path<String>) -> HtmlResult {
    require_enabled(&st)?;
    blocking(|| {
        let db = st.db()?;
        let org = load_managed(&db, &user, &org)?;
        let machines = db.list_machines(org.id)?;
        let tokens = db.list_enrollment_tokens(org.id)?;
        let projects: Vec<_> = db.list_org_projects(org.id)?.into_iter().filter(|p| !p.archived).collect();
        let base = org_base(&org);
        let of = |state: &str| machines.iter().filter(|m| m.state == state).collect::<Vec<_>>();
        let (waiting, approved, revoked) = (of("pending"), of("approved"), of("revoked"));
        Ok(layout(
            Nav::PRODUCTS,
            "Machines",
            Some(&user),
            html! {
                p { a href={ "/orgs/" (enc(&org.name)) } { "← " (org.name) } }
                h1 { "Machines " (views::beta(&crate::beta::MACHINES)) }
                p.muted {
                    "A machine running " code { "vulnizard-collector" } " enrolls with an enrollment token, then waits here. "
                    "Nothing it sends is kept until you approve it into a project; it never appears in one by itself."
                }

                (enrollment_card(st.config.web.base_url.trim_end_matches('/'), true, waiting.is_empty()))

                h2 #waiting { "Waiting for approval (" (waiting.len()) ")" }
                @if !waiting.is_empty() {
                    p.muted {
                        "Compare the fingerprint with the one the machine prints (" code { "vulnizard-collector fingerprint" }
                        "): a different one is another machine asking under this name."
                    }
                }
                @for m in &waiting {
                    div.card.machine {
                        h3 { (m.name) }
                        p { "Fingerprint " (fingerprint(m)) }
                        p.muted {
                            @if let Some(release) = &m.release { (release) " · " }
                            "from " (or_dash(&m.enrolled_from)) " · enrolled "
                            span title={ (m.enrolled_at) " UTC" } { (views::time_ago(&m.enrolled_at)) }
                        }
                        @if let Some((_, project)) = &m.proposed_project {
                            p.muted { "Its enrollment token was made for the project " strong { (project) } ": proposed below, yours to confirm." }
                        }
                        div.row {
                            @if projects.is_empty() {
                                span.muted { "Create a project first: a machine is approved into one." }
                            } @else {
                                form.row method="post" action={ (base) "/" (m.id) "/approve" } {
                                    select name="project_id" aria-label="Project" required {
                                        @for p in &projects {
                                            option value=(p.id) selected[m.proposed_project.as_ref().is_some_and(|(id, _)| *id == p.id)] { (p.name) }
                                        }
                                    }
                                    input type="text" name="group" placeholder="group (optional)" maxlength="64" size="16"
                                        title="Machines of the same group are triaged together";
                                    label.check title="Every package it reports is monitored without being ticked" {
                                        input type="checkbox" name="auto_monitor" value="1" checked; " monitor everything it reports"
                                    }
                                    button type="submit" { "Approve" }
                                }
                            }
                            form.inline method="post" action={ (base) "/" (m.id) "/refuse" } {
                                button.danger type="submit" { "Refuse" }
                            }
                        }
                    }
                }
                @if waiting.is_empty() { p.muted { "No machine is waiting." } }

                h2 #approved { "Approved" }
                table.list.fit {
                    (views::columns("name - kind kind kind when act", true))
                    thead { tr { th { "Machine" } th { "Fingerprint" } th { "Project" } th { "Release" } th { "Collector" } th { "Last delivery" } th {} } }
                    tbody {
                        @for m in &approved {
                            tr {
                                td { strong { (m.name) } }
                                td { (fingerprint(m)) }
                                td {
                                    @if let Some(project) = &m.project {
                                        a href=(views::product_url(Some((&org.name, project)), "applications")) { (project) }
                                    }
                                }
                                td { (or_dash(&m.release)) }
                                td { (or_dash(&m.collector_version)) }
                                td title=[m.last_seen_at.as_ref().map(|at| format!("{at} UTC"))] {
                                    @match &m.last_seen_at {
                                        Some(at) => { (views::time_ago(at)) }
                                        None => { span.muted { "never" } }
                                    }
                                }
                                td.right { a.btn.small.danger href={ "#revoke-" (m.id) } { "Revoke" } }
                            }
                        }
                        @if approved.is_empty() { tr { td colspan="7" .muted { "No machine yet." } } }
                    }
                }
                @for m in &approved { (revocation(&base, m)) }

                @if !revoked.is_empty() {
                    h2 #revoked { "Revoked" }
                    p.muted { "Their key stays refused. A machine that was reinstalled enrolls again with a new key, under the same name." }
                    table.list.fit {
                        (views::columns("name - when name", true))
                        thead { tr { th { "Machine" } th { "Fingerprint" } th { "Revoked" } th { "By" } } }
                        tbody {
                            @for m in &revoked {
                                tr {
                                    td { (m.name) }
                                    td { (fingerprint(m)) }
                                    td { (or_dash(&m.decided_at)) }
                                    td { (or_dash(&m.decided_by)) }
                                }
                            }
                        }
                    }
                }

                h2 #tokens { "Enrollment tokens" }
                p.muted {
                    "An enrollment token lets machines ask to be approved here, and nothing else: it reads nothing and delivers nothing. "
                    "It can enroll several machines until it expires or is removed. Made for a project, it proposes that project "
                    "to who approves the machine."
                }
                (tokens_table(&tokens, false, ""))
                form.row method="post" action={ (base) "/tokens" } {
                    input type="text" name="label" placeholder="What it is for (optional)" maxlength="64";
                    select name="project_id" aria-label="Project" {
                        option value="" { "any project, chosen at approval" }
                        @for p in &projects { option value=(p.id) { "for the project " (p.name) } }
                    }
                    (validity())
                    button type="submit" { "Create an enrollment token" }
                }
                script src="/static/secret.js" defer {}
            },
        ))
    })
}

/// How long a new token enrolls
fn validity() -> Markup {
    html! {
        select name="hours" aria-label="Valid for" {
            option value="1" { "valid 1 hour" }
            option value="24" selected { "valid 1 day" }
            option value="168" { "valid 7 days" }
            option value="720" { "valid 30 days" }
        }
    }
}

/// A token that is not shown until asked: hidden, with a button that shows
/// it and one that copies it (`secret.js`)
fn secret(token: &str) -> Markup {
    html! {
        span.secret {
            input type="password" readonly value=(token) size="24" aria-label="Enrollment token" autocomplete="off" spellcheck="false";
            button type="button" data-secret="show" title="Show or hide the token" aria-label="Show or hide the token" aria-pressed="false" {
                (views::icon("eye")) (views::icon("eye-off"))
            }
            button type="button" data-secret="copy" title="Copy the token" aria-label="Copy the token" {
                (views::icon("copy")) (views::icon("check"))
            }
        }
    }
}

/// The enrollment tokens, each readable again while it enrolls. `back` is
/// where removing one returns (the overview of the instance, when not empty).
fn tokens_table(tokens: &[EnrollmentToken], with_org: bool, back: &str) -> Markup {
    html! {
        table.list.fit {
            thead {
                tr {
                    @if with_org { th { "Organization" } }
                    th { "Label" } th { "Project" } th.token { "Token" } th { "Created by" } th { "Expires" } th.count { "Enrolled" } th.act {}
                }
            }
            tbody {
                @for t in tokens {
                    tr {
                        @if with_org { td { a href={ "/orgs/" (enc(&t.org)) "/machines" } { (t.org) } } }
                        td { @if t.label.is_empty() { span.muted { "—" } } @else { (t.label) } }
                        td { @if let Some(project) = &t.project { (project) } @else { span.muted { "any" } } }
                        td {
                            @if let Some(token) = &t.token {
                                (secret(token))
                            } @else if t.expired {
                                span.muted { "—" }
                            } @else {
                                span.muted title="Created before tokens were kept: remove it and create another" { "not kept" }
                            }
                        }
                        td { (t.created_by) }
                        td { @if t.expired { span.muted { "expired" } } @else { (t.expires_at) " UTC" } }
                        td { (t.enrolled) }
                        td.right {
                            form.inline method="post" action={ "/orgs/" (enc(&t.org)) "/machines/tokens/" (t.id) "/delete" } {
                                @if !back.is_empty() { input type="hidden" name="back" value=(back); }
                                button.small.danger type="submit" { "Remove" }
                            }
                        }
                    }
                }
                @if tokens.is_empty() { tr { td colspan=(if with_org { "8" } else { "7" }) .muted { "No enrollment token." } } }
            }
        }
    }
}

/// What to type on a machine to enroll it, where machines are reviewed and
/// where a token has just been created. Folded when machines wait: they come first.
fn enrollment_card(server: &str, with_token_link: bool, open: bool) -> Markup {
    html! {
        details.card.enroll #enroll open[open] {
            summary { "Enroll a machine" }
            p.muted { "On the machine (Debian, Ubuntu), as root. Nothing is run with " code { "sudo" } "." }
            p { "1. Install the collector:" }
            code.token { "curl -fsSL " (RELEASE) "/install-collector.sh | VULNIZARD_COLLECTOR_VERSION=" (crate::build_info::VERSION) " sh" }
            p.muted {
                "The collector of this version of Vulnizard. The script checks the package against the checksums of the release. "
                "Or download the package from " a href=(RELEASE_PAGE) rel="noreferrer noopener" target="_blank" { "the release" } " and "
                code { "apt install ./vulnizard-collector_amd64.deb" } "."
            }
            p { "2. Ask to be approved:" }
            code.token { "vulnizard-collector-enroll " (server) }
            p.muted {
                "It asks for an enrollment token without showing it"
                @if with_token_link { " (" a href="#tokens" { "create one below" } ")" }
                ", generates the key of the machine as the user of the collector and prints its fingerprint. "
                "The token is not kept on the machine."
            }
            p { "3. Compare that fingerprint with the one shown under " em { "Waiting for approval" } ", then approve the machine into a project." }
            p.muted {
                "Without the package: " code { "vulnizard-collector enroll --server " (server) " --token-stdin" } ", as the user that will deliver."
            }
        }
    }
}

/// Where the release of this version holds its files: the installer, the
/// packages and their checksums (a build made before a release has its own,
/// a pre-release)
const RELEASE: &str = concat!("https://github.com/likarum/Vulnizard/releases/download/v", env!("CARGO_PKG_VERSION"));
const RELEASE_PAGE: &str = concat!("https://github.com/likarum/Vulnizard/releases/tag/v", env!("CARGO_PKG_VERSION"));

/// Confirmation of a revocation, shown over the page (`:target`, no script)
fn revocation(base: &str, m: &Machine) -> Markup {
    let id = format!("revoke-{}", m.id);
    let title = format!("{id}-title");
    html! {
        div.modal id=(id) {
            a.backdrop href="#approved" aria-label="Cancel" tabindex="-1" {}
            div.box role="dialog" aria-modal="true" aria-labelledby=(title) {
                h2 id=(title) { "Revoke " (m.name) }
                p {
                    "Its deliveries are refused from now on and its key is never accepted again. What it reported stays in the project "
                    "until its inventory source is deleted there. To come back, the machine enrolls again with a new key."
                }
                form.row method="post" action={ (base) "/" (m.id) "/revoke" } {
                    button.danger type="submit" { "Revoke the machine" }
                    a.btn href="#approved" { "Cancel" }
                }
            }
        }
    }
}

#[derive(serde::Deserialize)]
pub struct TokenForm {
    #[serde(default)]
    label: String,
    #[serde(default)]
    hours: String,
    /// A project of the organization, or nothing: chosen at approval
    #[serde(default)]
    project_id: String,
    /// From the overview of the instance: `<organization id>` or `<organization id>:<project id>`
    #[serde(default)]
    target: String,
}

pub async fn token_create(State(st): St, User(user): User, Path(org): Path<String>, Form(form): Form<TokenForm>) -> HtmlResult {
    require_enabled(&st)?;
    blocking(|| {
        let db = st.db()?;
        let org = load_managed(&db, &user, &org)?;
        let project = match form.project_id.trim() {
            "" => None,
            id => Some(id.parse::<i64>().map_err(|_| AppError::Bad("Invalid project.".into()))?),
        };
        created(&st, &db, &user, &org, project, &form, &org_base(&org))
    })
}

/// From the overview of the instance, for an organization whose machines the
/// administrator manages
pub async fn admin_token_create(State(st): St, User(user): User, Form(form): Form<TokenForm>) -> HtmlResult {
    require_admin(&user)?;
    require_enabled(&st)?;
    blocking(|| {
        let db = st.db()?;
        let (org_id, project) = match form.target.trim().split_once(':') {
            Some((org, project)) => (org.parse::<i64>().ok(), Some(project.parse::<i64>().map_err(|_| AppError::Bad("Invalid project.".into()))?)),
            None => (form.target.trim().parse::<i64>().ok(), None),
        };
        let org = managed_orgs(&db, &user)?
            .into_iter()
            .find(|org| Some(org.id) == org_id)
            .ok_or_else(|| AppError::Bad("Choose an organization whose machines you manage.".into()))?;
        created(&st, &db, &user, &org, project, &form, "/admin/machines")
    })
}

/// The organizations whose machines the account manages
fn managed_orgs(db: &Database, user: &crate::db::Account) -> Result<Vec<Org>, AppError> {
    Ok(db.list_orgs(user.id)?.into_iter().filter(|org| org.can(Permission::ManageMachines)).collect())
}

fn created(
    st: &AppState,
    db: &Database,
    user: &crate::db::Account,
    org: &Org,
    project: Option<i64>,
    form: &TokenForm,
    back: &str,
) -> HtmlResult {
    let hours: i64 = form.hours.trim().parse().map_err(|_| AppError::Bad("Invalid validity.".into()))?;
    let token = db
        .create_enrollment_token(org.id, project, &form.label, hours, &Actor::user(user.id, &user.username))
        .map_err(AppError::bad)?;
    let server = st.config.web.base_url.trim_end_matches('/');
    Ok(layout(
        Nav::PRODUCTS,
        "Enrollment token created",
        Some(user),
        html! {
            h1 { "Enrollment token created" }
            div.card {
                code.token { (token) }
                p.muted {
                    "It lets machines ask to be approved in " strong { (org.name) } " for the next " (hours) " hour(s), and nothing else. "
                    "It stays readable where the machines are managed until it expires or is removed."
                }
            }
            (enrollment_card(server, false, true))
            p { a.button href=(back) { "Back to the machines" } }
        },
    ))
}

#[derive(serde::Deserialize)]
pub struct TokenDeleteForm {
    /// `admin` when asked from the overview of the instance
    #[serde(default)]
    back: String,
}

pub async fn token_delete(
    State(st): St,
    User(user): User,
    Path((org, id)): Path<(String, i64)>,
    Form(form): Form<TokenDeleteForm>,
) -> ActionResult {
    require_enabled(&st)?;
    blocking(|| {
        let db = st.db()?;
        let org = load_managed(&db, &user, &org)?;
        db.revoke_enrollment_token(org.id, id, &Actor::user(user.id, &user.username))?;
        Ok(redirect(if form.back == "admin" { "/admin/machines#tokens".to_string() } else { format!("{}#tokens", org_base(&org)) }))
    })
}

#[derive(serde::Deserialize)]
pub struct ApproveForm {
    #[serde(default)]
    project_id: String,
    #[serde(default)]
    group: String,
    #[serde(default)]
    auto_monitor: String,
}

pub async fn approve(State(st): St, User(user): User, Path((org, id)): Path<(String, i64)>, Form(form): Form<ApproveForm>) -> ActionResult {
    require_enabled(&st)?;
    blocking(|| {
        let db = st.db()?;
        let org = load_managed(&db, &user, &org)?;
        let project_id: i64 = form.project_id.trim().parse().map_err(|_| AppError::Bad("Choose a project.".into()))?;
        let group = form.group.trim();
        if group.chars().count() > 64 || group.chars().any(char::is_control) {
            return Err(AppError::Bad("Invalid group name.".into()));
        }
        db.approve_machine(org.id, id, project_id, group, form.auto_monitor == "1", &Actor::user(user.id, &user.username))
            .map_err(AppError::bad)?;
        Ok(redirect(format!("{}#approved", org_base(&org))))
    })
}

pub async fn refuse(State(st): St, User(user): User, Path((org, id)): Path<(String, i64)>) -> ActionResult {
    require_enabled(&st)?;
    blocking(|| {
        let db = st.db()?;
        let org = load_managed(&db, &user, &org)?;
        db.refuse_machine(org.id, id, &Actor::user(user.id, &user.username))?;
        Ok(redirect(format!("{}#waiting", org_base(&org))))
    })
}

pub async fn revoke(State(st): St, User(user): User, Path((org, id)): Path<(String, i64)>) -> ActionResult {
    require_enabled(&st)?;
    blocking(|| {
        let db = st.db()?;
        let org = load_managed(&db, &user, &org)?;
        db.revoke_machine(org.id, id, &Actor::user(user.id, &user.username))?;
        Ok(redirect(format!("{}#revoked", org_base(&org))))
    })
}

/// What the page of an organization says of its machines, for who may manage them
pub(super) fn org_section(db: &Database, st: &AppState, org: &Org) -> Result<Markup, AppError> {
    if !st.config.inventory.enabled || !org.can(Permission::ManageMachines) {
        return Ok(html! {});
    }
    let machines = db.list_machines(org.id)?;
    let count = |state: &str| machines.iter().filter(|m| m.state == state).count();
    Ok(html! {
        h2 #machines { "Machines " (views::beta(&crate::beta::MACHINES)) }
        p {
            (count("approved")) " approved, " (count("pending")) " waiting for approval. "
            a href=(org_base(org)) { "Manage the machines" }
        }
    })
}

// ==========================================
// The overview of the instance
// ==========================================

pub async fn admin(State(st): St, User(user): User) -> HtmlResult {
    require_admin(&user)?;
    blocking(|| {
        let db = st.db()?;
        let machines = if st.config.inventory.enabled { db.list_all_machines()? } else { Vec::new() };
        // Tokens are read and created where the administrator manages the machines, as anyone would
        let managed = if st.config.inventory.enabled { managed_orgs(&db, &user)? } else { Vec::new() };
        let tokens: Vec<EnrollmentToken> =
            db.list_all_enrollment_tokens()?.into_iter().filter(|t| managed.iter().any(|org| org.name == t.org)).collect();
        let mut targets = Vec::new();
        for org in &managed {
            let projects: Vec<_> = db.list_org_projects(org.id)?.into_iter().filter(|p| !p.archived).collect();
            targets.push((org, projects));
        }
        let waiting = machines.iter().filter(|m| m.state == "pending").count();
        Ok(layout(
            Nav::Admin,
            "Machines",
            Some(&user),
            html! {
                h1 { "Administration" }
                (admin_tabs("machines"))
                h2 { "Machines " (views::beta(&crate::beta::MACHINES)) }
                @if !st.config.inventory.enabled {
                    p.muted { "The inventory is closed on this instance (" code { "[inventory] enabled = false" } "): no machine can enroll." }
                } @else {
                    p.muted {
                        "Every machine that enrolled on this instance. They are approved, refused and revoked in their organization, "
                        "by who may manage its machines."
                    }
                    table.list.fit {
                        (views::columns("kind name - kind kind kind when", true))
                        thead { tr { th { "Organization" } th { "Machine" } th { "Fingerprint" } th { "State" } th { "Project" } th { "Release" } th { "Last delivery" } } }
                        tbody {
                            @for m in &machines {
                                tr {
                                    td { a href={ "/orgs/" (enc(&m.org)) "/machines" } { (m.org) } }
                                    td { strong { (m.name) } }
                                    td { (fingerprint(m)) }
                                    td { @if m.state == "pending" { "waiting" } @else { (m.state) } }
                                    td { (or_dash(&m.project)) }
                                    td { (or_dash(&m.release)) }
                                    td { (or_dash(&m.last_seen_at)) }
                                }
                            }
                            @if machines.is_empty() { tr { td colspan="7" .muted { "No machine enrolled." } } }
                        }
                    }

                    h2 #tokens { "Enrollment tokens" }
                    @if managed.is_empty() {
                        p.muted { "You manage the machines of no organization: their enrollment tokens are created and read there, by who does." }
                    } @else {
                        p.muted {
                            "The tokens of the organizations whose machines you manage. A token enrolls for an organization, or for one of "
                            "its projects: the machine still waits for approval, with that project proposed."
                        }
                        (tokens_table(&tokens, true, "admin"))
                        form.row method="post" action="/admin/machines/tokens" {
                            input type="text" name="label" placeholder="What it is for (optional)" maxlength="64";
                            select name="target" aria-label="Organization or project" required {
                                @for (org, projects) in &targets {
                                    optgroup label=(org.name) {
                                        option value=(org.id) { (org.name) " — any project, chosen at approval" }
                                        @for p in projects { option value={ (org.id) ":" (p.id) } { (org.name) " — for the project " (p.name) } }
                                    }
                                }
                            }
                            (validity())
                            button type="submit" { "Create an enrollment token" }
                        }
                        (enrollment_card(st.config.web.base_url.trim_end_matches('/'), true, waiting == 0))
                        script src="/static/secret.js" defer {}
                    }
                }
            },
        ))
    })
}

// ==========================================
// What a collector talks to
// ==========================================

fn answer(status: StatusCode, body: Value) -> Response {
    (status, Json(body)).into_response()
}

fn refusal(status: StatusCode, message: &str) -> Response {
    answer(status, json!({ "error": message }))
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok()).map(str::trim)
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollBody {
    name: String,
    /// Raw Ed25519 public key, base64
    public_key: String,
    /// Time of the request (Unix seconds), part of what is signed
    timestamp: i64,
    /// Signature of `proto::enroll_message` by that key: the machine holds it
    signature: String,
    #[serde(default)]
    release: Option<String>,
    #[serde(default)]
    collector: Option<String>,
}

/// `POST /api/machines/enroll`, with an enrollment token as bearer. The
/// machine then waits for approval: the answer tells it its identifier.
pub async fn api_enroll(State(st): St, ClientAddr(from): ClientAddr, headers: HeaderMap, body: String) -> Result<Response, super::ApiError> {
    require_enabled(&st)?;
    let Some(token) = header_text(&headers, header::AUTHORIZATION.as_str()).and_then(|v| v.strip_prefix("Bearer ")).map(str::trim) else {
        return Err(AppError::Unauthorized.into());
    };
    let token_hash = auth::hash_token(token);
    blocking(|| {
        let db = st.db()?;
        // Nothing is said of a request to who holds no enrollment token
        if !db.enrollment_token_valid(&token_hash)? {
            return Err(AppError::Unauthorized.into());
        }
        let Ok(request) = serde_json::from_str::<EnrollBody>(&body) else {
            return Ok(refusal(StatusCode::BAD_REQUEST, "invalid enrollment request"));
        };
        let (Some(key), Some(signature)) = (proto::decode(&request.public_key), proto::decode(&request.signature)) else {
            return Ok(refusal(StatusCode::BAD_REQUEST, "invalid key or signature"));
        };
        let held = (request.timestamp - now()).abs() <= proto::CLOCK_SKEW_SECONDS
            && proto::verify(&key, &proto::enroll_message(&request.name, &request.public_key, request.timestamp), &signature);
        if !held {
            return Ok(refusal(StatusCode::BAD_REQUEST, "the signature does not match the key, or the clock of the machine is off"));
        }
        let enrollment = EnrollmentRequest {
            name: &request.name,
            public_key: &key,
            release: request.release.as_deref(),
            collector_version: request.collector.as_deref(),
            from: Some(&from),
        };
        match db.enroll_machine(&token_hash, &enrollment)? {
            Ok(enrolled) => {
                if enrolled.new {
                    let config = st.effective_config(&db)?;
                    let title = format!("Machine waiting for approval: {}", request.name);
                    let body = format!(
                        "'{}' enrolled in {} from {from} with the key {}. Compare the fingerprint, then approve it into a project or refuse it: {}/orgs/{}/machines",
                        request.name,
                        enrolled.org,
                        enrolled.fingerprint,
                        config.web.base_url.trim_end_matches('/'),
                        enc(&enrolled.org),
                    );
                    if let Err(e) = crate::notify::org_event(&config, &db, enrolled.org_id, "machine", &title, &body) {
                        tracing::warn!("machines: notification failed: {e:#}");
                    }
                }
                Ok(answer(StatusCode::OK, json!({ "machine": enrolled.uid, "state": enrolled.state, "fingerprint": enrolled.fingerprint })))
            }
            Err(EnrollRefusal::Token) => Err(AppError::Unauthorized.into()),
            Err(refused @ EnrollRefusal::Invalid) => Ok(refusal(StatusCode::BAD_REQUEST, refused.message())),
            Err(refused @ EnrollRefusal::TooMany) => Ok(refusal(StatusCode::TOO_MANY_REQUESTS, refused.message())),
            Err(refused) => Ok(refusal(StatusCode::CONFLICT, refused.message())),
        }
    })
}

/// `POST /api/machines/inventory`: an inventory signed by an approved
/// machine. Nothing is said to who does not hold the key of the machine it
/// names, and nothing is kept of a machine that is not approved.
pub async fn api_deliver(State(st): St, headers: HeaderMap, body: String) -> Result<Response, super::ApiError> {
    require_enabled(&st)?;
    let unknown = || refusal(StatusCode::UNAUTHORIZED, "unknown machine or wrong signature");
    let read = (|| {
        Some((
            header_text(&headers, proto::HEADER_MACHINE)?.to_string(),
            header_text(&headers, proto::HEADER_TIMESTAMP)?.parse::<i64>().ok()?,
            header_text(&headers, proto::HEADER_COUNTER)?.parse::<u64>().ok()?,
            proto::decode(header_text(&headers, proto::HEADER_SIGNATURE)?)?,
        ))
    })();
    let Some((uid, timestamp, counter, signature)) = read else {
        return Ok(unknown());
    };
    blocking(|| {
        let db = st.db()?;
        let Some(machine) = db.machine_by_uid(&uid)? else {
            return Ok(unknown());
        };
        let actor = Actor::system("system");
        let named = format!("{}: '{}' ({})", machine.org, machine.name, machine.fingerprint);
        let signed = proto::decode(&machine.public_key)
            .is_some_and(|key| proto::verify(&key, &proto::delivery_message(&uid, timestamp, counter, body.as_bytes()), &signature));
        if !signed {
            db.log_security_event(&actor, None, "machine_signature_refused", Some(&format!("{named}: wrong signature")))?;
            return Ok(unknown());
        }
        if (timestamp - now()).abs() > proto::CLOCK_SKEW_SECONDS {
            db.log_security_event(&actor, None, "machine_signature_refused", Some(&format!("{named}: signed at a time too far from now")))?;
            return Ok(refusal(StatusCode::UNAUTHORIZED, "the clock of the machine is too far from the one of the server"));
        }
        // From here on the caller holds the key of the machine
        match machine.state.as_str() {
            "approved" => {}
            "pending" => return Ok(answer(StatusCode::FORBIDDEN, json!({ "error": "this machine waits for approval", "state": "pending" }))),
            _ => return Ok(answer(StatusCode::FORBIDDEN, json!({ "error": "this machine was revoked", "state": "revoked" }))),
        }
        let Some(source) = machine.source_id.map(|id| db.inventory_source(id)).transpose()?.flatten() else {
            return Ok(answer(StatusCode::FORBIDDEN, json!({ "error": "this machine waits for approval", "state": "pending" })));
        };
        if !db.accept_delivery(machine.id, counter)? {
            db.log_security_event(
                &actor,
                None,
                "machine_replay_refused",
                Some(&format!("{named}: counter {counter} was already used; a delivery sent twice, or a copy of the machine")),
            )?;
            return Ok(refusal(StatusCode::CONFLICT, "this delivery was already received, or another copy of this machine delivers"));
        }
        let components = match crate::inventory::parse_inventory(&body) {
            Ok(components) => components,
            Err(e) => {
                db.record_inventory_run(source.id, Some(&e.to_string()))?;
                return Ok(refusal(StatusCode::BAD_REQUEST, &e.to_string()));
            }
        };
        let told: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        db.machine_reported(machine.id, told.get("release").and_then(Value::as_str), told.get("collector").and_then(Value::as_str))?;
        let outcome = match db.ingest_inventory(&source, &components) {
            Ok(outcome) => outcome,
            Err(e) => return Ok(refusal(StatusCode::BAD_REQUEST, &e.to_string())),
        };
        let config = st.effective_config(&db)?;
        crate::inventory::announce(&db, &config, &source, &outcome);
        super::inventory::ensure_distro_advisories(&st, &db);
        Ok(answer(StatusCode::OK, json!(outcome)))
    })
}
