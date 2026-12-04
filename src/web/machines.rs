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

use super::pages::{redirect, ActionResult};
use super::views;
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

fn fingerprint(machine: &Machine) -> Markup {
    html! { code.fingerprint { (machine.fingerprint) } }
}

fn or_dash(value: &Option<String>) -> &str {
    value.as_deref().unwrap_or("—")
}

// ==========================================
// The Machines view of the products
// ==========================================

/// What the account manages. Managing the machines of a project is held on
/// the project, on its organization or on the instance; held on the
/// organization, it covers the machines that no project was named for.
struct Rights {
    /// Organizations whose machines the account manages as a whole
    orgs: Vec<Org>,
    /// Projects whose machines it manages: (project, organization, its name, name of the project)
    projects: Vec<(i64, i64, String, String)>,
}

impl Rights {
    fn load(db: &Database, user: &crate::db::Account) -> Result<Rights, AppError> {
        Ok(Rights {
            orgs: db.list_orgs(user.id)?.into_iter().filter(|org| org.can(Permission::ManageMachines)).collect(),
            projects: db.machine_projects(user.id)?,
        })
    }

    fn org(&self, org_id: i64) -> bool {
        self.orgs.iter().any(|org| org.id == org_id)
    }

    fn project(&self, project_id: i64) -> bool {
        self.projects.iter().any(|p| p.0 == project_id)
    }

    /// Projects the account may approve this waiting machine into: any it
    /// manages in the organization when it manages the organization, the
    /// project the enrollment token named otherwise
    fn targets(&self, m: &Machine) -> Vec<&(i64, i64, String, String)> {
        let asked = m.proposed_project.as_ref().map(|(id, _)| *id);
        self.projects.iter().filter(|p| p.1 == m.org_id && (self.org(m.org_id) || asked == Some(p.0))).collect()
    }

    /// May approve or refuse this waiting machine
    fn decides(&self, m: &Machine) -> bool {
        self.org(m.org_id) || m.proposed_project.as_ref().is_some_and(|(id, _)| self.project(*id))
    }

    /// May revoke this machine: it manages the project it delivers to
    fn revokes(&self, m: &Machine) -> bool {
        self.org(m.org_id) || m.project_id.is_some_and(|id| self.project(id))
    }

    /// May read and remove this enrollment token
    fn token(&self, t: &EnrollmentToken) -> bool {
        self.org(t.org_id) || t.project_id.is_some_and(|id| self.project(id))
    }

    /// What the account may do with this machine right now
    fn acts_on(&self, m: &Machine) -> bool {
        match m.state.as_str() {
            "pending" => self.decides(m),
            "approved" => self.revokes(m),
            _ => false,
        }
    }
}

/// Where the view is opened: a project, an organization chosen in the menu,
/// or everything the account holds
pub(super) struct Within<'a> {
    /// (organization, project) of the selected project
    pub project: Option<(i64, i64)>,
    /// Organization "all projects" is narrowed to
    pub org: Option<&'a str>,
    /// Address of the view, to come back to after an action
    pub url: String,
    /// Projects the account reads: their approved machines are listed to it
    pub readable: Vec<i64>,
    /// Token just made for a command to paste: the command is shown in its frame
    pub line: Option<i64>,
    /// Token just made to be typed: shown in its frame, hidden until asked
    pub token: Option<i64>,
}

impl Within<'_> {
    fn holds_org(&self, org_id: i64, org: &str) -> bool {
        match (self.project, self.org) {
            (Some((selected, _)), _) => selected == org_id,
            (None, Some(name)) => name == org,
            (None, None) => true,
        }
    }

    fn selected(&self) -> Option<i64> {
        self.project.map(|(_, project)| project)
    }

    /// The same view, showing the tokens the address names (`line`, `token`)
    pub fn showing(mut self, line: Option<&str>, token: Option<&str>) -> Self {
        self.line = line.and_then(|id| id.parse().ok());
        self.token = token.and_then(|id| id.parse().ok());
        self
    }
}

/// The Machines view of the products: what waits, what delivers, the
/// enrollment tokens, and how to enroll. It follows the project selector.
pub(super) fn view(db: &Database, st: &AppState, user: &crate::db::Account, within: &Within) -> Result<Markup, AppError> {
    if !st.config.inventory.enabled {
        return Ok(html! {
            p.muted { "The inventory is closed on this instance (" code { "[inventory] enabled = false" } "): no machine can enroll." }
        });
    }
    let rights = Rights::load(db, user)?;
    let selected = within.selected();
    let machines: Vec<Machine> = db.list_all_machines()?.into_iter().filter(|m| within.holds_org(m.org_id, &m.org)).collect();
    // Waiting: in a project, those its token named it for, and those no project was named for when the organization is managed
    let waiting: Vec<&Machine> = machines
        .iter()
        .filter(|m| m.state == "pending" && rights.decides(m))
        .filter(|m| selected.is_none_or(|p| m.proposed_project.as_ref().map_or(rights.org(m.org_id), |(id, _)| *id == p)))
        .collect();
    let approved: Vec<&Machine> = machines
        .iter()
        .filter(|m| m.state == "approved" && selected.is_none_or(|p| m.project_id == Some(p)))
        .filter(|m| rights.revokes(m) || m.project_id.is_some_and(|id| within.readable.contains(&id)))
        .collect();
    let revoked: Vec<&Machine> = machines.iter().filter(|m| m.state == "revoked" && selected.is_none() && rights.org(m.org_id)).collect();
    let tokens: Vec<EnrollmentToken> = db
        .list_all_enrollment_tokens()?
        .into_iter()
        .filter(|t| within.holds_org(t.org_id, &t.org) && rights.token(t) && selected.is_none_or(|p| t.project_id.is_none_or(|id| id == p)))
        .collect();
    // What a new token may be made for, here
    let for_orgs: Vec<&Org> = rights.orgs.iter().filter(|org| within.holds_org(org.id, &org.name)).collect();
    let for_projects: Vec<&(i64, i64, String, String)> =
        rights.projects.iter().filter(|p| within.holds_org(p.1, &p.2) && selected.is_none_or(|s| s == p.0)).collect();
    let manages = !for_orgs.is_empty() || !for_projects.is_empty();
    let back = &within.url;
    // A token the address names, when it is one of those listed here and still enrolls
    let fresh = |id: Option<i64>| id.and_then(|id| tokens.iter().find(|t| t.id == id)).and_then(|t| t.token.as_deref());
    let server = st.config.web.base_url.trim_end_matches('/');
    Ok(html! {
        p.muted {
            "A machine running " code { "vulnizard-collector" } " enrolls with an enrollment token, then waits here " (views::beta(&crate::beta::MACHINES)) ". "
            "Nothing it sends is kept until it is approved into a project; it never appears in one by itself."
        }
        @if manages {
            (enrollment_card(server, back, &for_projects, &for_orgs, selected, fresh(within.line), fresh(within.token)))
        } @else {
            p.muted {
                "Enrolling a machine takes the right to manage machines, which the owner and editor roles hold, "
                @if selected.is_some() { "in this project or its organization." } @else { "in a project or its organization." }
            }
        }

        @if manages || !waiting.is_empty() {
            h2 #waiting { "Waiting for approval (" (waiting.len()) ")" }
            (waiting_table(&rights, &waiting, selected, back))
        }

        h2 #approved { "Approved" }
        table.list.fit {
            (views::columns("name - kind kind kind when act", true))
            thead { tr { th { "Machine" } th { "Fingerprint" } th { "Project" } th { "Release" } th { "Collector" } th { "Last delivery" } th {} } }
            tbody {
                @for m in &approved {
                    tr {
                        td {
                            @if let Some(project) = &m.project {
                                a href={ (views::product_url(Some((&m.org, project)), "vulnerabilities")) "&machine=" (views::enc(&m.name)) }
                                    title="The vulnerabilities of what this machine reports" { strong { (m.name) } }
                            } @else { strong { (m.name) } }
                        }
                        td { (fingerprint(m)) }
                        td title=(m.org) { (or_dash(&m.project)) }
                        td { (or_dash(&m.release)) }
                        td { (or_dash(&m.collector_version)) }
                        td {
                            @if let Some(seen) = &m.last_seen_at { span title={ (seen) " UTC" } { (views::time_ago(seen)) } }
                            @else { span.muted { "never" } }
                        }
                        td.right.icons {
                            @if rights.revokes(m) {
                                a.icon.danger href={ "#revoke-" (m.id) } title="Revoke" aria-label={ "Revoke " (m.name) } { (views::icon("ban")) }
                            }
                        }
                    }
                }
                @if approved.is_empty() { tr { td colspan="7" .muted { "No machine yet." } } }
            }
        }
        @for m in approved.iter().filter(|m| rights.revokes(m)) { (revocation(back, m)) }

        @if !revoked.is_empty() {
            h2 #revoked { "Revoked" }
            p.muted { "Their key stays refused. A machine that was reinstalled enrolls again with a new key, under the same name." }
            table.list.fit {
                (views::columns("name - when who", true))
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

        @if manages {
            h2 #tokens { "Enrollment tokens" }
            p.muted {
                "An enrollment token lets machines ask to be approved, and nothing else: it reads nothing and delivers nothing. "
                "It can enroll several machines until it expires or is removed. Made for a project, it proposes that project "
                "to who approves the machine; made for an organization, the project is chosen at approval."
            }
            form.row method="post" action="/machines/tokens" {
                input type="hidden" name="back" value=(back);
                input type="text" name="label" placeholder="What it is for (optional)" maxlength="64";
                (target_select(&for_projects, &for_orgs, selected))
                (validity())
                button.icon.make type="submit" title="Create an enrollment token" aria-label="Create an enrollment token" { (views::icon("plus")) }
            }
            (tokens_table(&tokens, back))
            script src="/static/secret.js" defer {}
        }
    })
}

/// What a token is made for: a project (proposed at approval) or an organization
fn target_select(projects: &[&(i64, i64, String, String)], orgs: &[&Org], selected: Option<i64>) -> Markup {
    html! {
        select name="target" aria-label="Organization or project" required {
            @for p in projects { option value={ "p" (p.0) } selected[selected == Some(p.0)] { (p.2) " — for the project " (p.3) } }
            @for org in orgs { option value={ "o" (org.id) } { (org.name) " — any project, chosen at approval" } }
        }
    }
}

/// How long a new token enrolls, in minutes
fn validity() -> Markup {
    html! {
        select name="minutes" aria-label="Valid for" {
            option value="10" { "valid 10 minutes" }
            option value="60" { "valid 1 hour" }
            option value="1440" selected { "valid 1 day" }
            option value="10080" { "valid 7 days" }
            option value="43200" { "valid 30 days" }
        }
    }
}

/// How long the token of a command pasted on a machine enrolls: the time to
/// paste it on the machines being installed
const ONE_LINE_MINUTES: i64 = 10;

/// A word of a shell command: quoted when it holds anything a shell reads
fn shell_word(word: &str) -> String {
    let plain = !word.is_empty() && word.chars().all(|c| c.is_ascii_alphanumeric() || "-_.:/@%+=,".contains(c));
    if plain { word.to_string() } else { format!("'{}'", word.replace('\'', "'\\''")) }
}

/// The command that installs the collector and enrolls the machine in one
/// go: the installer of this version, given the token and the server
fn one_line(server: &str, token: &str) -> String {
    format!(
        "curl -fsSL {RELEASE}/install-collector.sh | VULNIZARD_COLLECTOR_VERSION={} VULNIZARD_ENROLLMENT_TOKEN={} sh -s -- {}",
        crate::build_info::VERSION,
        shell_word(token),
        shell_word(server)
    )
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

/// The enrollment tokens, each readable again while it enrolls
fn tokens_table(tokens: &[EnrollmentToken], back: &str) -> Markup {
    html! {
        table.list.fit {
            thead {
                tr {
                    th { "Organization" } th { "Label" } th { "Project" } th.token { "Token" } th { "Created by" } th { "Expires" } th.count { "Enrolled" } th.act {}
                }
            }
            tbody {
                @for t in tokens {
                    tr {
                        td { (t.org) }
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
                        td.right.icons {
                            form.inline method="post" action={ "/machines/tokens/" (t.id) "/delete" } {
                                input type="hidden" name="back" value=(back);
                                button.icon.danger type="submit" title="Remove" aria-label="Remove this token" { (views::icon("trash")) }
                            }
                        }
                    }
                }
                @if tokens.is_empty() { tr { td colspan="8" .muted { "No enrollment token." } } }
            }
        }
    }
}

/// What to type on a machine to enroll it: one command to paste, made with a
/// token of its own, or the steps with a token that is typed. Both frames
/// are there before anything is asked; a token just made fills its own.
fn enrollment_card(
    server: &str,
    back: &str,
    projects: &[&(i64, i64, String, String)],
    orgs: &[&Org],
    selected: Option<i64>,
    line: Option<&str>,
    token: Option<&str>,
) -> Markup {
    let command = line.map(|token| one_line(server, token));
    html! {
        div.card.enroll #enroll {
            h3 { "Enroll a machine" }
            p.muted { "On the machine (Debian, Ubuntu), as root. Nothing is run with " code { "sudo" } "." }
            form.row method="post" action="/machines/tokens" {
                input type="hidden" name="back" value=(back);
                input type="hidden" name="minutes" value=(ONE_LINE_MINUTES);
                input type="hidden" name="shown" value="line";
                (target_select(projects, orgs, selected))
                button.icon.make type="submit" title={ "Make the command (with a token valid " (ONE_LINE_MINUTES) " minutes)" } aria-label="Make the command" {
                    (views::icon("terminal"))
                }
            }
            div.command {
                code.token {
                    @if let Some(command) = &command { (command) }
                }
                span.secret {
                    input type="hidden" value=[&command];
                    button type="button" data-secret="copy" title="Copy the command" aria-label="Copy the command" disabled[command.is_none()] {
                        (views::icon("copy")) (views::icon("check"))
                    }
                }
            }
            p.muted {
                "It installs the collector and asks to be approved. Its token enrolls for " (ONE_LINE_MINUTES) " minutes, on every machine "
                "the command is pasted on, and stays in their shell history. Each machine still waits for approval."
            }
            details.steps #steps open[token.is_some()] {
                summary { "Step by step, with a token that is typed" }
                p { "1. Install the collector:" }
                code.token { "curl -fsSL " (RELEASE) "/install-collector.sh | VULNIZARD_COLLECTOR_VERSION=" (crate::build_info::VERSION) " sh" }
                p.muted {
                    "The script checks the package against the checksums of the release. Or download the package from "
                    a href=(RELEASE_PAGE) rel="noreferrer noopener" target="_blank" { "the release" } " and "
                    code { "apt install ./vulnizard-collector_amd64.deb" } "."
                }
                p { "2. Ask to be approved, with a token:" }
                code.token { "vulnizard-collector-enroll " (server) }
                form.row method="post" action="/machines/tokens" {
                    input type="hidden" name="back" value=(back);
                    input type="hidden" name="minutes" value="60";
                    input type="hidden" name="shown" value="token";
                    (target_select(projects, orgs, selected))
                    span.secret {
                        input type="password" readonly value=[token] placeholder="No token yet" size="24" aria-label="Enrollment token" autocomplete="off" spellcheck="false";
                        button.make type="submit" title="Make a token (valid 1 hour)" aria-label="Make a token" { (views::icon("key")) }
                        button type="button" data-secret="show" title="Show or hide the token" aria-label="Show or hide the token" aria-pressed="false" disabled[token.is_none()] {
                            (views::icon("eye")) (views::icon("eye-off"))
                        }
                        button type="button" data-secret="copy" title="Copy the token" aria-label="Copy the token" disabled[token.is_none()] {
                            (views::icon("copy")) (views::icon("check"))
                        }
                    }
                }
                p.muted { "The command asks for the token without showing it, and does not keep it." }
                p { "3. Compare the fingerprint it prints with the one shown under " em { "Waiting for approval" } ", then approve." }
                p.muted {
                    "Without the package: " code { "vulnizard-collector enroll --server " (server) " --token-stdin" } ", as the user that will deliver."
                }
            }
        }
    }
}

/// The machines that wait, in a table that is there when none does. One is
/// decided with the buttons of its line, several by ticking them; the
/// project, the group and the monitoring below hold for what is approved.
fn waiting_table(rights: &Rights, waiting: &[&Machine], selected: Option<i64>, back: &str) -> Markup {
    let mut targets: Vec<&(i64, i64, String, String)> = waiting.iter().flat_map(|m| rights.targets(m)).collect();
    targets.sort_by_key(|p| (p.2.clone(), p.3.clone()));
    targets.dedup_by_key(|p| p.0);
    let proposed = waiting.iter().any(|m| m.proposed_project.is_some());
    html! {
        form method="post" action="/machines/decide" {
            input type="hidden" name="back" value=(back);
            table.list.fit.waiting {
                thead {
                    tr {
                        th.tick { input type="checkbox" data-check-all title="Tick all" aria-label="Tick all" disabled[waiting.is_empty()]; }
                        th { "Machine" } th { "Fingerprint" } th { "Release" } th { "From" } th { "Enrolled" } th { "Asked project" } th.act {}
                    }
                }
                tbody {
                    @for m in waiting {
                        tr {
                            td.tick { input type="checkbox" name="ids" value=(m.id) aria-label={ "Tick " (m.name) }; }
                            td { strong { (m.name) } " " span.muted { "· " (m.org) } }
                            td {
                                (fingerprint(m))
                                @if let Some(old) = &m.replaces {
                                    div.replaces title="Approve it only if the key of this machine was lost (package purged, machine reinstalled). Approving revokes the key it replaces and keeps its inventory." {
                                        "Asks to replace the approved machine of this name, key " code { (old) }
                                    }
                                }
                            }
                            td { (or_dash(&m.release)) }
                            td { (or_dash(&m.enrolled_from)) }
                            td { span title={ (m.enrolled_at) " UTC" } { (views::time_ago(&m.enrolled_at)) } }
                            td { @if let Some((_, project)) = &m.proposed_project { (project) } @else { span.muted { "—" } } }
                            td.right.icons {
                                @if !rights.targets(m).is_empty() {
                                    button.icon type="submit" formaction={ "/machines/" (m.id) "/approve" } title="Approve" aria-label={ "Approve " (m.name) } {
                                        (views::icon("check"))
                                    }
                                    " "
                                }
                                button.icon.danger type="submit" formaction={ "/machines/" (m.id) "/refuse" } title="Refuse" aria-label={ "Refuse " (m.name) } {
                                    (views::icon("x"))
                                }
                            }
                        }
                    }
                    @if waiting.is_empty() { tr { td colspan="8" .muted { "No machine is waiting." } } }
                }
            }
            @if !waiting.is_empty() {
                div.row.batch {
                    @if targets.is_empty() {
                        span.muted { "Create a project first: a machine is approved into one." }
                    } @else {
                        select name="project_id" aria-label="Project to approve into" {
                            @if proposed { option value="" selected[selected.is_none()] { "into the project each one asked" } }
                            @for p in &targets { option value=(p.0) selected[selected == Some(p.0)] { "into " (p.2) " / " (p.3) } }
                        }
                        input type="text" name="group" placeholder="group (optional)" maxlength="64" size="16"
                            title="Machines of the same group are triaged together";
                        label.check title="Every package they report is monitored without being ticked" {
                            input type="checkbox" name="auto_monitor" value="1" checked; " monitor everything"
                        }
                        button.icon.labelled type="submit" name="do" value="approve" title="Approve the ticked machines" { (views::icon("check")) "Approve the ticked" }
                    }
                    button.icon.labelled.danger type="submit" name="do" value="refuse" title="Refuse the ticked machines" { (views::icon("x")) "Refuse the ticked" }
                }
                p.muted {
                    "Compare each fingerprint with the one the machine prints (" code { "vulnizard-collector fingerprint" }
                    "): a different one is another machine asking under this name."
                }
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
fn revocation(back: &str, m: &Machine) -> Markup {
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
                form.row method="post" action={ "/machines/" (m.id) "/revoke" } {
                    input type="hidden" name="back" value=(back);
                    button.danger type="submit" { "Revoke the machine" }
                    a.btn href="#approved" { "Cancel" }
                }
            }
        }
    }
}

/// Where an action returns: the view it was asked from, when it is a page of
/// the products of this site
fn back_to(back: &str) -> String {
    let local = back.starts_with("/product") && !back.starts_with("//") && !back.contains('\\') && !back.chars().any(|c| c.is_control());
    if local { back.to_string() } else { MACHINES.to_string() }
}

/// The Machines view of everything the account holds
pub const MACHINES: &str = "/product?view=machines";

/// The page machines had in their organization: its address is in the
/// notifications already sent
pub async fn old_page(Path(_org): Path<String>) -> Response {
    redirect(MACHINES.to_string()).into_response()
}

#[derive(serde::Deserialize)]
pub struct TokenForm {
    #[serde(default)]
    label: String,
    #[serde(default)]
    minutes: String,
    /// What the view shows of the token once made: `line`, the command to
    /// paste; `token`, the token to type; nothing, its line in the list
    #[serde(default)]
    shown: String,
    /// `o<organization>`: the project is chosen at approval; `p<project>`: proposed to who approves
    #[serde(default)]
    target: String,
    #[serde(default)]
    back: String,
}

pub async fn token_create(State(st): St, User(user): User, Form(form): Form<TokenForm>) -> ActionResult {
    require_enabled(&st)?;
    blocking(|| {
        let db = st.db()?;
        let rights = Rights::load(&db, &user)?;
        let target = form.target.trim();
        let id: Option<i64> = target.get(1..).and_then(|id| id.parse().ok());
        // An organization or a project the account does not manage is refused like one that does not exist
        let (org_id, project) = match (target.chars().next(), id) {
            (Some('o'), Some(id)) => rights.orgs.iter().find(|org| org.id == id).map(|org| (org.id, None)),
            (Some('p'), Some(id)) => rights.projects.iter().find(|p| p.0 == id).map(|p| (p.1, Some(p.0))),
            _ => None,
        }
        .ok_or_else(|| AppError::Bad("Choose an organization or a project whose machines you manage.".into()))?;
        let minutes: i64 = form.minutes.trim().parse().map_err(|_| AppError::Bad("Invalid validity.".into()))?;
        let (label, shows, anchor) = match form.shown.as_str() {
            "line" => ("one-line install", "line", "enroll"),
            "token" => ("step by step", "token", "steps"),
            _ => (form.label.as_str(), "", "tokens"),
        };
        let token = db
            .create_enrollment_token(org_id, project, label, minutes, &Actor::user(user.id, &user.username))
            .map_err(AppError::bad)?;
        // The token is read again in the view: the address names it, never holds it
        let back = back_to(&form.back);
        let id = db.list_all_enrollment_tokens()?.into_iter().find(|t| t.token.as_deref() == Some(token.as_str())).map(|t| t.id);
        Ok(match (shows, id) {
            ("", _) | (_, None) => redirect(format!("{back}#{anchor}")),
            (shows, Some(id)) => redirect(format!("{back}{}{shows}={id}#{anchor}", if back.contains('?') { '&' } else { '?' })),
        })
    })
}

#[derive(serde::Deserialize)]
pub struct BackForm {
    #[serde(default)]
    back: String,
}

pub async fn token_delete(State(st): St, User(user): User, Path(id): Path<i64>, Form(form): Form<BackForm>) -> ActionResult {
    require_enabled(&st)?;
    blocking(|| {
        let db = st.db()?;
        let rights = Rights::load(&db, &user)?;
        let token = db.enrollment_token(id)?.filter(|token| rights.token(token)).ok_or(AppError::NotFound)?;
        db.revoke_enrollment_token(token.org_id, id, &Actor::user(user.id, &user.username))?;
        Ok(redirect(format!("{}#tokens", back_to(&form.back))))
    })
}

/// The machine an action names, when the account may act on it; nothing is
/// said of one it may not
fn machine_to_act_on(db: &Database, rights: &Rights, id: i64) -> Result<Machine, AppError> {
    db.machine(id)?.filter(|machine| rights.acts_on(machine)).ok_or(AppError::NotFound)
}

#[derive(serde::Deserialize)]
pub struct ApproveForm {
    #[serde(default)]
    project_id: String,
    #[serde(default)]
    group: String,
    #[serde(default)]
    auto_monitor: String,
    #[serde(default)]
    back: String,
}

/// Approves a waiting machine into the project the form names, or the one
/// its token asked when the form names none
fn approve_one(db: &Database, rights: &Rights, machine: &Machine, project: &str, group: &str, monitor: bool, actor: &Actor) -> Result<(), AppError> {
    let project_id: i64 = match (project.trim(), &machine.proposed_project) {
        // A machine that takes the place of another keeps its project
        (_, Some((held, _))) if machine.replaces.is_some() => *held,
        ("", Some((asked, _))) => *asked,
        ("", None) => return Err(AppError::Bad(format!("Choose a project for {}: its token asked none.", machine.name))),
        (named, _) => named.parse().map_err(|_| AppError::Bad("Choose a project.".into()))?,
    };
    if machine.state == "pending" && !rights.targets(machine).iter().any(|p| p.0 == project_id) {
        return Err(AppError::Bad(format!("Choose a project whose machines you manage for {}.", machine.name)));
    }
    let group = group.trim();
    if group.chars().count() > 64 || group.chars().any(char::is_control) {
        return Err(AppError::Bad("Invalid group name.".into()));
    }
    db.approve_machine(machine.org_id, machine.id, project_id, group, monitor, actor).map_err(AppError::bad)
}

pub async fn approve(State(st): St, User(user): User, Path(id): Path<i64>, Form(form): Form<ApproveForm>) -> ActionResult {
    require_enabled(&st)?;
    blocking(|| {
        let db = st.db()?;
        let rights = Rights::load(&db, &user)?;
        let machine = machine_to_act_on(&db, &rights, id)?;
        approve_one(&db, &rights, &machine, &form.project_id, &form.group, form.auto_monitor == "1", &Actor::user(user.id, &user.username))?;
        Ok(redirect(format!("{}#approved", back_to(&form.back))))
    })
}

/// The ticked machines, approved or refused together. Nothing is done when
/// one of them cannot be: the whole choice is checked first.
pub async fn decide(State(st): St, User(user): User, Form(fields): Form<Vec<(String, String)>>) -> ActionResult {
    require_enabled(&st)?;
    blocking(|| {
        let db = st.db()?;
        let rights = Rights::load(&db, &user)?;
        let field = |name: &str| fields.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str()).unwrap_or("");
        let approves = match field("do") {
            "approve" => true,
            "refuse" => false,
            _ => return Err(AppError::Bad("Approve or refuse.".into())),
        };
        let mut machines = Vec::new();
        for (_, id) in fields.iter().filter(|(k, _)| k == "ids") {
            let id: i64 = id.parse().map_err(|_| AppError::NotFound)?;
            let machine = machine_to_act_on(&db, &rights, id)?;
            if machine.state != "pending" {
                return Err(AppError::Bad(format!("{} is not waiting for approval.", machine.name)));
            }
            machines.push(machine);
        }
        if machines.is_empty() {
            return Err(AppError::Bad("Tick the machines to decide on.".into()));
        }
        let actor = Actor::user(user.id, &user.username);
        let back = back_to(field("back"));
        if !approves {
            for machine in &machines {
                db.refuse_machine(machine.org_id, machine.id, &actor)?;
            }
            return Ok(redirect(format!("{back}#waiting")));
        }
        // Every project is settled before the first machine is approved
        for machine in &machines {
            match (field("project_id").trim(), &machine.proposed_project) {
                ("", None) => return Err(AppError::Bad(format!("Choose a project for {}: its token asked none.", machine.name))),
                ("", Some(_)) => {}
                (named, _) => {
                    let project: i64 = named.parse().map_err(|_| AppError::Bad("Choose a project.".into()))?;
                    if !rights.targets(machine).iter().any(|p| p.0 == project) {
                        return Err(AppError::Bad(format!("Choose a project whose machines you manage for {}.", machine.name)));
                    }
                }
            }
        }
        for machine in &machines {
            approve_one(&db, &rights, machine, field("project_id"), field("group"), field("auto_monitor") == "1", &actor)?;
        }
        Ok(redirect(format!("{back}#approved")))
    })
}

pub async fn refuse(State(st): St, User(user): User, Path(id): Path<i64>, Form(form): Form<BackForm>) -> ActionResult {
    require_enabled(&st)?;
    blocking(|| {
        let db = st.db()?;
        let rights = Rights::load(&db, &user)?;
        let machine = machine_to_act_on(&db, &rights, id)?;
        db.refuse_machine(machine.org_id, id, &Actor::user(user.id, &user.username))?;
        Ok(redirect(format!("{}#waiting", back_to(&form.back))))
    })
}

pub async fn revoke(State(st): St, User(user): User, Path(id): Path<i64>, Form(form): Form<BackForm>) -> ActionResult {
    require_enabled(&st)?;
    blocking(|| {
        let db = st.db()?;
        let rights = Rights::load(&db, &user)?;
        let machine = machine_to_act_on(&db, &rights, id)?;
        db.revoke_machine(machine.org_id, id, &Actor::user(user.id, &user.username))?;
        Ok(redirect(format!("{}#approved", back_to(&form.back))))
    })
}

/// On the page of an organization: how many machines, and where they are managed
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
            a href=(MACHINES) { "Manage the machines" }
        }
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
                        "'{}' enrolled in {} from {from} with the key {}. Compare the fingerprint, then approve it into a project or refuse it: {}{MACHINES}",
                        request.name,
                        enrolled.org,
                        enrolled.fingerprint,
                        config.web.base_url.trim_end_matches('/'),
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
