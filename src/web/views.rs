//! Shared HTML components (layout, badges, change rendering).

use maud::{html, Markup, DOCTYPE};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};

use crate::changes::Event;
use crate::db::{Account, ChangeRow, CveSummary, ProjectChange, TriageItem};

/// Percent-encodes a value for use in a URL path segment or query value
pub fn enc(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

/// Views of the "products" side, in navigation order: (key, label)
pub const PRODUCT_VIEWS: [(&str, &str); 8] = [
    ("overview", "Overview"),
    ("vulnerabilities", "Vulnerabilities"),
    ("overdue", "Overdue"),
    ("applications", "Applications"),
    // Shown while the inventory is open on the instance
    ("machines", "Machines"),
    ("subscriptions", "Subscriptions"),
    ("history", "History"),
    ("audit", "Audit"),
];

/// Color themes, in the order of the menu: (key, label). The first one is the
/// default. Each has a day and a night palette in `app.css`.
pub const THEMES: [(&str, &str); 8] = [
    ("classic", "Classic"),
    ("forest", "Forest"),
    ("plum", "Plum"),
    ("sand", "Sand"),
    ("dracula", "Dracula"),
    ("nord", "Nord"),
    ("noctis", "Noctis"),
    ("contrast", "High contrast"),
];

/// Where the page sits in the navigation
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Nav<'a> {
    /// "My products" side: selected project (None = all) and active view
    Product {
        scope: Option<(&'a str, &'a str)>,
        view: &'a str,
    },
    /// "CVE database" side (reference information)
    Info(ExploreTab),
    Admin,
    None,
}

impl Nav<'_> {
    /// Products side without an active view (project and organization management)
    pub const PRODUCTS: Nav<'static> = Nav::Product { scope: None, view: "" };
}

/// Pages of the reference database
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ExploreTab {
    Cves,
    Vendors,
    Weaknesses,
}

/// Data shown in the page chrome on every page: sync status and the user's
/// projects (for the project selector). Set per request by the
/// `page_context` middleware and read by [`layout`].
#[derive(Clone, Default)]
pub struct PageContext {
    /// Last completed sync, `YYYY-MM-DD HH:MM:SS` UTC
    pub last_sync: Option<String>,
    pub sync_running: bool,
    /// (organization, project) the user holds a role on, executive included
    pub projects: Vec<(String, String)>,
    /// Those of `projects` the user is only executive of: their Overview and
    /// nothing else, so no other view is offered for them
    pub figures_only: Vec<(String, String)>,
    /// The account is confined to the Overview (`Database::summary_only`):
    /// nothing but it, the account settings and signing out is offered
    pub confined: bool,
    /// Organization the lists of "all projects" are narrowed to. Always one
    /// of those of `projects`: it is checked on every request, and it only
    /// hides rows; it never gives access to anything.
    pub org: Option<String>,
    /// Path and query of the current page (to come back after an action)
    pub path: String,
    /// Invitations waiting for the answer of the signed-in account
    pub invitations: usize,
    /// Defects of the instance right now (`Database::defects`): how many,
    /// which is all the header says
    pub defects: usize,
    /// Machines waiting for approval in the organizations of the account
    pub machines_waiting: usize,
    /// The account may approve or refuse one of them: the mark leads to the Machines view
    pub machines_decide: bool,
    /// The inventory is open on the instance: the Machines view is in the menu
    pub inventory: bool,
}

impl PageContext {
    /// Organizations the user sees a project of, in the order of the menu
    pub fn orgs(&self) -> Vec<&str> {
        let mut orgs: Vec<&str> = self.projects.iter().map(|(org, _)| org.as_str()).collect();
        orgs.dedup();
        orgs
    }

    /// Whether the lists of a scope may be opened: the project is read
    /// (viewer or more), or at the `*` scope one of the projects is. An
    /// account without any project keeps the views, which invite it to start.
    pub fn can_list(&self, scope: Option<(&str, &str)>) -> bool {
        let only_figures = |org: &str, project: &str| self.figures_only.iter().any(|(o, p)| o == org && p == project);
        match scope {
            Some((org, project)) => !only_figures(org, project),
            None => !self.confined && (self.projects.is_empty() || self.projects.iter().any(|(org, project)| !only_figures(org, project))),
        }
    }
}

tokio::task_local! {
    pub static PAGE: PageContext;
}

/// Cookie holding the organization chosen in the menu (its name, percent-encoded)
pub const ORG_COOKIE: &str = "vz_org";

/// Key of a product view as written in an address. Views were renamed: the
/// addresses people bookmarked, and those in notifications already sent,
/// keep answering.
pub fn canonical_view(view: &str) -> &str {
    match view {
        "review" => "vulnerabilities",
        "evolution" => "history",
        other => other,
    }
}

/// URL of a product view for a scope
pub fn product_url(scope: Option<(&str, &str)>, view: &str) -> String {
    let base = match scope {
        Some((org, project)) => format!("/product/{}/{}", enc(org), enc(project)),
        None => "/product".to_string(),
    };
    if view.is_empty() || view == "overview" {
        base
    } else {
        format!("{base}?view={view}")
    }
}

/// What an account holds somewhere, as the access views give it: the name
/// of a built-in role, or what several roles add up to
pub fn held_role(role: &str) -> String {
    crate::db::role_label(&Default::default(), role)
}

/// A small "i" in a circle: the note shows in a bubble under the pointer, on
/// keyboard focus and on touch. No script.
pub fn info(note: Markup) -> Markup {
    html! {
        span.info tabindex="0" {
            span.i aria-hidden="true" { "i" }
            span.bubble role="note" { (note) }
        }
    }
}

/// The mark of a feature that was not tried against the real thing (see
/// `crate::beta`): the word and a small icon, which open a GitHub issue
/// already filled with the feature and the version.
pub fn beta(feature: &crate::beta::Feature) -> Markup {
    let title = format!("Beta: {}. Report a problem (opens a GitHub issue, already filled)", feature.untested);
    html! {
        a.beta href=(feature.issue_url()) target="_blank" rel="noreferrer noopener" title=(title) aria-label=(title) {
            "beta" (icon("external"))
        }
    }
}

/// "12 min ago" from a UTC `YYYY-MM-DD HH:MM:SS` timestamp
pub fn time_ago(timestamp: &str) -> String {
    let Ok(then) = chrono::NaiveDateTime::parse_from_str(timestamp, "%Y-%m-%d %H:%M:%S") else {
        return timestamp.to_string();
    };
    let minutes = (chrono::Utc::now().naive_utc() - then).num_minutes().max(0);
    match minutes {
        0 => "just now".to_string(),
        1..=59 => format!("{minutes} min ago"),
        60..=1439 => format!("{} h ago", minutes / 60),
        _ => format!("{} d ago", minutes / 1440),
    }
}

/// Page without an active navigation section
pub fn page(title: &str, user: Option<&Account>, body: Markup) -> Markup {
    layout(Nav::None, title, user, body)
}

/// Page of the reference database
pub fn explore_page(tab: ExploreTab, title: &str, user: Option<&Account>, body: Markup) -> Markup {
    layout(Nav::Info(tab), title, user, body)
}

/// Row of tabs: (link, label, active)
pub fn tabs(items: &[(&str, &str, bool)]) -> Markup {
    html! {
        nav.tabs {
            @for (href, label, active) in items {
                a href=(href) class=[active.then_some("active")] { (label) }
            }
        }
    }
}

/// When the reference database was last synchronized, as the page being
/// built knows it. Shown on the Overview; starting a synchronization is done
/// from the administration page of the sources.
pub fn sync_status() -> Markup {
    let ctx = PAGE.try_with(|c| c.clone()).unwrap_or_default();
    html! {
        div.sync {
            @if ctx.sync_running {
                span.dot.running {} "Database sync in progress…"
            } @else if let Some(last) = &ctx.last_sync {
                span.dot {} span title={ (last) " UTC" } { "Database synced " (time_ago(last)) }
            } @else {
                span.dot.never {} "Database never synced"
            }
        }
    }
}

/// The mark of a build that is not a published version, next to the name
fn channel_mark(channel: &str) -> Markup {
    let title = format!("This instance runs {}, a build made before its release: not a published version.", crate::build_info::LONG);
    html! { span.channel title=(title) { (channel) } }
}

/// Organization selector, for who sees the projects of several: a no-script
/// dropdown whose entries are the buttons of one form. Choosing one narrows
/// the project menu and the lists of "all projects"; nothing else.
fn org_menu(ctx: &PageContext, back: &str) -> Markup {
    let orgs = ctx.orgs();
    html! {
        @if orgs.len() > 1 {
            details.menu.org {
                summary title="Switch organization" {
                    @match &ctx.org {
                        Some(org) => { (org) }
                        None => { "All organizations" }
                    }
                }
                form method="post" action="/org-filter" {
                    input type="hidden" name="back" value=(back);
                    ul {
                        li { button type="submit" name="org" value="" class=[ctx.org.is_none().then_some("active")] { "All organizations" } }
                        @for org in orgs {
                            li { button type="submit" name="org" value=(org) class=[(ctx.org.as_deref() == Some(org)).then_some("active")] { (org) } }
                        }
                    }
                }
            }
        }
    }
}

/// Project selector: a no-script dropdown keeping the current view
fn project_menu(ctx: &PageContext, scope: Option<(&str, &str)>, view: &str) -> Markup {
    let listed = || ctx.projects.iter().filter(|(org, _)| ctx.org.as_ref().is_none_or(|chosen| chosen == org));
    let several_orgs = listed().any(|(org, _)| Some(org) != listed().next().map(|(o, _)| o));
    html! {
        details.menu {
            summary title="Switch project" {
                @match (scope, &ctx.org) {
                    (Some((_, project)), _) => { (project) }
                    (None, Some(org)) => { "All projects" span.muted { " of " (org) } }
                    (None, None) => { "All projects" span.muted { " (*)" } }
                }
            }
            ul {
                li {
                    a href=(product_url(None, if ctx.can_list(None) { view } else { "overview" })) class=[scope.is_none().then_some("active")] {
                        "All projects" @if let Some(org) = &ctx.org { " of " (org) } " (*)"
                    }
                }
                @for (org, project) in listed() {
                    @let current = scope == Some((org.as_str(), project.as_str()));
                    // A project the account is executive of only has its Overview
                    @let view = if ctx.can_list(Some((org, project))) { view } else { "overview" };
                    li {
                        a href=(product_url(Some((org, project)), view)) class=[current.then_some("active")] {
                            (project) @if several_orgs { " " span.muted { (org) } }
                        }
                    }
                }
                @if !ctx.confined { li.sep { a href="/projects" { "Manage projects…" } } }
            }
        }
    }
}

/// Icons of the header, drawn in the color of the text around them. An icon
/// says nothing by itself: what carries it gives the name (`title` and
/// `aria-label`).
pub fn icon(name: &str) -> Markup {
    let paths: &[&str] = match name {
        "admin" => &[
            "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
            "M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h0a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h0a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v0a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z",
        ],
        "account" => &["M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8z", "M4 21v-1a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v1"],
        "logout" => &["M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4", "M16 17l5-5-5-5", "M21 12H9"],
        "menu" => &["M3 6h18", "M3 12h18", "M3 18h18"],
        "report" => &["M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z", "M12 9v4", "M12 17h.01"],
        "save" => &["M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z", "M17 21v-8H7v8", "M7 3v5h8"],
        "trash" => &[
            "M3 6h18",
            "M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6",
            "M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2",
            "M10 11v6",
            "M14 11v6",
        ],
        // Decisions on a vulnerability
        "check" => &["M20 6L9 17l-5-5"],
        // A value that is hidden until asked
        "eye" => &["M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z", "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z"],
        "eye-off" => &[
            "M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94",
            "M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19",
            "M14.12 14.12a3 3 0 1 1-4.24-4.24",
            "M1 1l22 22",
        ],
        "copy" => &["M9 9h11a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H11a2 2 0 0 1-2-2z", "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"],
        "machine" => &["M2 3h20v7H2z", "M2 14h20v7H2z", "M6 6.5h.01", "M6 17.5h.01"],
        "shield" => &["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"],
        "ban" => &["M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z", "M4.93 4.93l14.14 14.14"],
        "undo" => &["M1 4v6h6", "M3.51 15a9 9 0 1 0 2.13-9.36L1 10"],
        "archive" => &["M21 8v13H3V8", "M1 3h22v5H1z", "M10 12h4"],
        "unarchive" => &["M21 8v13H3V8", "M1 3h22v5H1z", "M12 18v-6", "M9 15l3-3 3 3"],
        "x" => &["M18 6L6 18", "M6 6l12 12"],
        "plus" => &["M12 5v14", "M5 12h14"],
        "terminal" => &["M4 17l6-6-6-6", "M12 19h8"],
        "key" => &["M21 2l-2 2", "M11.4 11.6a5.5 5.5 0 1 1-7.8 7.8 5.5 5.5 0 0 1 7.8-7.8z", "M11.4 11.6L15.5 7.5", "M15.5 7.5l3 3L22 7l-3-3"],
        "external" => &["M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6", "M15 3h6v6", "M10 14L21 3"],
        "sync" => &["M23 4v6h-6", "M1 20v-6h6", "M3.5 9a9 9 0 0 1 14.9-3.4L23 10", "M1 14l4.6 4.4A9 9 0 0 0 20.5 15"],
        _ => &[],
    };
    html! {
        svg.icon viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"
            stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" {
            @for d in paths { path d=(d) {} }
        }
    }
}

/// The warning beside the name: something is failing on the instance. An
/// administrator is led to the Status page, which says what; anyone else is
/// told that something is wrong, and no more.
fn defect_mark(count: usize, admin: bool) -> Markup {
    html! {
        @if admin {
            @let name = format!("{count} defect{} on this instance: see what is failing", if count == 1 { "" } else { "s" });
            a.defect href="/admin#defects" title=(name) aria-label=(name) { (icon("report")) }
        } @else {
            @let name = "Something is failing on this instance. Its administrators can see what.";
            span.defect role="img" title=(name) aria-label=(name) { (icon("report")) }
        }
    }
}

/// The mark of the header when machines wait for approval (#161): everyone of
/// the organization sees that some wait; who may approve them is led to them
fn machines_mark(count: usize, decides: bool) -> Markup {
    let waits = format!("{count} machine{} waiting for approval", if count == 1 { " is" } else { "s are" });
    html! {
        @if decides {
            @let name = format!("{waits}: approve or refuse");
            a.waiting href={ (super::machines::MACHINES) "#waiting" } title=(name) aria-label=(name) { (icon("machine")) (count) }
        } @else {
            @let name = format!("{waits}. Who manages the machines of the organization or of the project can approve.");
            span.waiting role="img" title=(name) aria-label=(name) { (icon("machine")) (count) }
        }
    }
}

/// Day/night button of the header. The choice lives in the browser, so the
/// button is driven by theme.js and hidden by the stylesheet where it does not run.
fn mode_toggle() -> Markup {
    let name = "Switch between day and night colors";
    html! {
        div.theme {
            button.secondary type="button" data-mode-toggle title=(name) aria-label=(name) {
                span.to-night aria-hidden="true" { "☾" }
                span.to-day aria-hidden="true" { "☀" }
            }
        }
    }
}

/// Choice of the color theme, on the settings page of the user. Kept in the
/// browser like the day/night choice: driven by theme.js, hidden without it.
pub fn theme_choice() -> Markup {
    html! {
        section.theme-choice {
            h2 { "Appearance" }
            label {
                "Color theme "
                select data-theme-choice autocomplete="off" {
                    @for (key, label) in THEMES { option value=(key) { (label) } }
                }
            }
            p.muted { "Applies at once and is kept in this browser. Day or night colors: the button at the top of every page." }
        }
    }
}

pub fn layout(nav: Nav, title: &str, user: Option<&Account>, body: Markup) -> Markup {
    layout_refreshing(nav, title, user, None, body)
}

/// Layout of a page that reloads itself every `refresh` seconds (used while
/// something is in progress; the page stops asking once it is over).
pub fn layout_refreshing(nav: Nav, title: &str, user: Option<&Account>, refresh: Option<u32>, body: Markup) -> Markup {
    layout_with(nav, title, user, refresh.map(|seconds| seconds.to_string()), body)
}

/// A page shown to nobody in particular that says something and, with
/// `go_to`, takes the browser there at once (the link in the body is for a
/// browser that does not)
pub fn auth_notice(title: &str, body: Markup, go_to: Option<&str>) -> Markup {
    layout_with(Nav::None, title, None, go_to.map(|url| format!("0; url={url}")), html! { h1 { (title) } (body) })
}

fn layout_with(nav: Nav, title: &str, user: Option<&Account>, refresh: Option<String>, body: Markup) -> Markup {
    let ctx = PAGE.try_with(|c| c.clone()).unwrap_or_default();
    let (scope, view) = match nav {
        Nav::Product { scope, view } => (scope, view),
        _ => (None, ""),
    };
    let on_products = matches!(nav, Nav::Product { .. });
    let info = |tab: ExploreTab, href: &str, label: &str| -> Markup {
        html! { a href=(href) class=[(nav == Nav::Info(tab)).then_some("active")] { (label) } }
    };
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                @if let Some(refresh) = &refresh { meta http-equiv="refresh" content=(refresh); }
                title { (title) " · Vulnizard" }
                link rel="stylesheet" href="/static/app.css";
                link rel="icon" type="image/svg+xml" href="/static/logo.svg";
                // Not deferred: it sets the colors chosen in this browser before anything is drawn
                script src="/static/theme.js" {}
            }
            body {
                header.top {
                    div.bar {
                        a.brand href="/" { img src="/static/logo.svg" alt="" width="22" height="22"; "Vulnizard" }
                        // Everyone signed in sees that something is failing; what it is, only administrators (#157)
                        @if let Some(u) = user {
                            // A build made before its release says so where nobody can miss it
                            @if let Some(channel) = crate::build_info::channel() { (channel_mark(channel)) }
                            @if ctx.defects > 0 { (defect_mark(ctx.defects, u.is_admin)) }
                            @if ctx.machines_waiting > 0 { (machines_mark(ctx.machines_waiting, ctx.machines_decide)) }
                        }
                        div.user {
                            (mode_toggle())
                            @if let Some(u) = user {
                                @if u.is_admin {
                                    a.icon href="/admin" title="Admin" aria-label="Admin" class=[(nav == Nav::Admin).then_some("active")] { (icon("admin")) }
                                }
                                @if ctx.invitations > 0 {
                                    a.invited href="/settings#invitations" title="You were invited to an organization or a project: accept or decline in your settings" {
                                        (ctx.invitations) @if ctx.invitations == 1 { " invitation" } @else { " invitations" }
                                    }
                                }
                                a.icon href="/settings" title={ (u.username) " — your settings" } aria-label={ (u.username) " — your settings" } { (icon("account")) }
                                form.inline method="post" action="/logout" {
                                    button.icon type="submit" title="Log out" aria-label="Log out" { (icon("logout")) }
                                }
                            } @else {
                                a href="/login" { "Log in" }
                            }
                        }
                    }
                    @if user.is_some() {
                        div.zones {
                            div.zone.product.head {
                                span.zone-label { "My products" }
                                // From a products page the choice leads to all the projects of the view
                                // shown; from any other page, back to that page
                                (org_menu(&ctx, &if on_products && !view.is_empty() { product_url(None, view) } else { ctx.path.clone() }))
                                (project_menu(&ctx, scope, if view.is_empty() { "overview" } else { view }))
                                // Where the window is too narrow for the views, this button unrolls them
                                // over the page (no script: the box holds whether the menu is open)
                                input #menu-toggle.menu-toggle type="checkbox" aria-label="Menu" autocomplete="off";
                                label.menu-btn for="menu-toggle" title="Menu" { (icon("menu")) }
                            }
                            div.menu-panel {
                                nav.zone.product.views {
                                    // Where the account is executive, the Overview is all there is
                                    @let lists = ctx.can_list(scope);
                                    @for (key, label) in PRODUCT_VIEWS {
                                        @if (lists || key == "overview") && (key != "machines" || ctx.inventory) {
                                            a href=(product_url(scope, key)) class=[(on_products && view == key).then_some("active")] { (label) }
                                        }
                                    }
                                    @if scope.is_some() && lists {
                                        a href=(product_url(scope, "settings")) class=[(view == "settings").then_some("active")] { "Settings" }
                                    }
                                }
                                @if !ctx.confined {
                                    nav.zone.info {
                                        span.zone-label { "CVE database" }
                                        (info(ExploreTab::Cves, "/cve", "CVEs"))
                                        (info(ExploreTab::Vendors, "/vendors", "Vendors"))
                                        (info(ExploreTab::Weaknesses, "/weaknesses", "Weaknesses"))
                                    }
                                }
                            }
                        }
                    }
                }
                main { (body) }
                footer.bottom {
                    span {
                        "Vulnizard"
                        // The version helps whoever attacks: only for signed-in users
                        @if user.is_some() {
                            " " (crate::build_info::VERSION)
                            @if let Some(commit) = crate::build_info::commit() { " · " (commit) }
                        }
                    }
                    a href="https://github.com/likarum/Vulnizard" rel="noreferrer noopener" target="_blank" { "Source" }
                    a href="https://github.com/likarum/Vulnizard/blob/main/DISCLAIMER.md" rel="noreferrer noopener" target="_blank" { "Disclaimer" }
                    a href="https://github.com/likarum/Vulnizard/issues" rel="noreferrer noopener" target="_blank" { "Report a problem" }
                    span.muted { "Provided as is, without warranty." }
                }
                script src="/static/filter.js" defer {}
            }
        }
    }
}

// ==========================================
// Sortable, filterable lists
// ==========================================

/// Value a list is sorted on
pub enum SortKey {
    Text(String),
    Num(f64),
}

impl SortKey {
    pub fn text(value: impl AsRef<str>) -> Self {
        SortKey::Text(value.as_ref().to_lowercase())
    }

    pub fn num(value: impl Into<f64>) -> Self {
        SortKey::Num(value.into())
    }

    /// Missing numbers sort below every value
    pub fn opt(value: Option<f64>) -> Self {
        SortKey::Num(value.unwrap_or(f64::NEG_INFINITY))
    }

    fn compare(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (SortKey::Text(a), SortKey::Text(b)) => a.cmp(b),
            (SortKey::Num(a), SortKey::Num(b)) => a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal),
            (SortKey::Num(_), SortKey::Text(_)) => std::cmp::Ordering::Less,
            (SortKey::Text(_), SortKey::Num(_)) => std::cmp::Ordering::Greater,
        }
    }
}

/// Sort and filter state of a list, carried by the `sort`, `dir` and `q`
/// query parameters. Works without JavaScript: column headers are links and
/// the filter is a GET form, both keeping the other parameters of the page.
pub struct Listing {
    pub sort: String,
    pub desc: bool,
    pub q: String,
    path: String,
    /// Other query parameters of the page (kept in every link)
    others: Vec<(String, String)>,
}

impl Listing {
    /// Reads the state from the current page. `default_sort` is only used to
    /// show which column orders the list when none was chosen.
    pub fn from_page(default_sort: &str, default_desc: bool) -> Self {
        let current = PAGE.try_with(|c| c.path.clone()).unwrap_or_default();
        Self::parse(&current, default_sort, default_desc)
    }

    pub fn parse(path_and_query: &str, default_sort: &str, default_desc: bool) -> Self {
        let (path, query) = path_and_query.split_once('?').unwrap_or((path_and_query, ""));
        let mut listing = Listing {
            sort: default_sort.to_string(),
            desc: default_desc,
            q: String::new(),
            path: path.to_string(),
            others: Vec::new(),
        };
        let mut chosen = false;
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "sort" if !value.is_empty() => {
                    listing.sort = value.chars().take(32).collect();
                    chosen = true;
                }
                "sort" => {}
                "dir" => listing.desc = value == "desc",
                "q" => listing.q = value.trim().chars().take(100).collect(),
                // A new order or filter restarts from the first page
                "page" => {}
                _ => listing.others.push((key.into_owned(), value.into_owned())),
            }
        }
        if !chosen {
            listing.sort = default_sort.to_string();
            listing.desc = default_desc;
        }
        listing
    }

    fn url(&self, sort: &str, desc: bool, q: &str) -> String {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in &self.others {
            query.append_pair(key, value);
        }
        if !sort.is_empty() {
            query.append_pair("sort", sort);
            query.append_pair("dir", if desc { "desc" } else { "asc" });
        }
        if !q.is_empty() {
            query.append_pair("q", q);
        }
        let query = query.finish();
        if query.is_empty() {
            self.path.clone()
        } else {
            format!("{}?{}", self.path, query)
        }
    }

    /// Query string of the current state (without `page`), for pagers
    pub fn query(&self) -> String {
        self.url(&self.sort, self.desc, &self.q)
            .split_once('?')
            .map(|(_, q)| q.to_string())
            .unwrap_or_default()
    }

    /// Sortable column header: a click sorts on the column, a second one reverses
    pub fn th(&self, key: &str, label: &str) -> Markup {
        let active = self.sort == key;
        // Numbers and dates are most useful largest first
        let desc = if active { !self.desc } else { false };
        html! {
            th {
                a.sort href=(self.url(key, desc, &self.q)) class=[active.then_some("active")]
                    title=(if active { "Reverse the order" } else { "Sort on this column" }) {
                    (label)
                    @if active { span.arrow { (if self.desc { " ▼" } else { " ▲" }) } }
                }
            }
        }
    }

    /// Filter box; `shown` / `total` tell how many rows match
    pub fn filter_box(&self, placeholder: &str, shown: usize, total: usize) -> Markup {
        html! {
            form.filters method="get" action=(self.path) {
                @for (key, value) in &self.others { input type="hidden" name=(key) value=(value); }
                input type="hidden" name="sort" value=(self.sort);
                input type="hidden" name="dir" value=(if self.desc { "desc" } else { "asc" });
                input type="search" name="q" value=(self.q) placeholder=(placeholder) maxlength="100";
                button.secondary type="submit" { "Filter" }
                span.filter-status {
                    @if !self.q.is_empty() {
                        a href=(self.url(&self.sort, self.desc, "")) { "Clear" }
                        " " span.muted { (shown) " of " (total) }
                    } @else {
                        span.muted { (total) " row" @if total != 1 { "s" } }
                    }
                }
            }
        }
    }

    /// Filters the rows on the search text, then sorts them. `text` gives the
    /// searchable content of a row, `key` its value for a column.
    pub fn apply<T>(&self, items: &mut Vec<T>, text: impl Fn(&T) -> String, key: impl Fn(&T, &str) -> Option<SortKey>) {
        items.retain(|item| self.keeps(|| text(item)));
        // An unknown column keeps the order given by the caller
        if items.first().is_some_and(|first| key(first, &self.sort).is_some()) {
            items.sort_by(|a, b| self.order(a, b, &key));
        }
    }

    /// Whether the search text keeps a row; `text` gives its searchable
    /// content, asked for only when there is something to search
    pub fn keeps(&self, text: impl FnOnce() -> String) -> bool {
        self.q.is_empty() || text().to_lowercase().contains(&self.q.to_lowercase())
    }

    /// Order of two rows on the chosen column; equal on a column the list
    /// does not know, which leaves the order to the caller
    pub fn order<T>(&self, a: &T, b: &T, key: impl Fn(&T, &str) -> Option<SortKey>) -> std::cmp::Ordering {
        let ordering = match (key(a, &self.sort), key(b, &self.sort)) {
            (Some(a), Some(b)) => a.compare(&b),
            _ => std::cmp::Ordering::Equal,
        };
        if self.desc {
            ordering.reverse()
        } else {
            ordering
        }
    }
}

/// The first rows of a list in its order, kept while the rows are read one
/// at a time: at most twice as many as are shown are held, whatever the
/// number of rows read.
pub struct FirstRows<T> {
    limit: usize,
    rows: Vec<T>,
}

impl<T> FirstRows<T> {
    pub fn new(limit: usize) -> Self {
        FirstRows { limit, rows: Vec::new() }
    }

    /// Adds a row; `order` is the whole order of the list, the same at every call
    pub fn push(&mut self, row: T, order: impl Fn(&T, &T) -> std::cmp::Ordering) {
        self.rows.push(row);
        if self.rows.len() >= 2 * self.limit.max(1) {
            self.cut(order);
        }
    }

    /// Orders what is held and keeps the first rows: to call once every row is read
    pub fn cut(&mut self, order: impl Fn(&T, &T) -> std::cmp::Ordering) {
        self.rows.sort_by(order);
        self.rows.truncate(self.limit);
    }

    pub fn rows(&self) -> &[T] {
        &self.rows
    }
}

/// Counter tile of the dashboards
pub fn tile(value: i64, label: &str, alert: bool) -> Markup {
    html! {
        div class=(if alert && value > 0 { "tile alert" } else { "tile" }) {
            div.value { (value) }
            div.label { (label) }
        }
    }
}

pub fn error_page(status: u16, message: &str) -> Markup {
    page(
        "Error",
        None,
        html! {
            h1 { (status) }
            p.error { (message) }
            p { a href="/" { "Back to home" } }
        },
    )
}

pub fn cvss_badge(score: Option<f64>) -> Markup {
    let (class, label) = match score {
        Some(s) if s >= 9.0 => ("sev critical", format!("{s:.1} Critical")),
        Some(s) if s >= 7.0 => ("sev high", format!("{s:.1} High")),
        Some(s) if s >= 4.0 => ("sev medium", format!("{s:.1} Medium")),
        Some(s) => ("sev low", format!("{s:.1} Low")),
        None => ("sev none", "N/A".to_string()),
    };
    html! { span class=(class) { (label) } }
}

pub fn short_date(date: Option<&str>) -> &str {
    date.and_then(|d| d.get(..10)).unwrap_or("—")
}

pub fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let cut: String = text.chars().take(max_chars).collect();
        format!("{cut}…")
    }
}

/// Column header, sortable when the list has a [`Listing`]
pub fn th(listing: Option<&Listing>, key: &str, label: &str) -> Markup {
    match listing {
        Some(listing) => listing.th(key, label),
        None => html! { th { (label) } },
    }
}

pub fn cve_table(cves: &[CveSummary], listing: Option<&Listing>) -> Markup {
    html! {
        table.list.fit {
            (columns("cve cvss flag - day", true))
            thead {
                tr {
                    (th(listing, "id", "CVE")) (th(listing, "cvss", "CVSS")) (th(listing, "epss", "EPSS"))
                    th { "Description" } (th(listing, "updated", "Updated"))
                }
            }
            tbody {
                @for c in cves {
                    tr {
                        td.cve {
                            a href={ "/cve/" (enc(&c.cve_id)) } { (c.cve_id) }
                            @if c.kev { " " span.tag.kev title="CISA Known Exploited" { "KEV" } }
                        }
                        td.nowrap { (cvss_badge(c.cvss)) }
                        td.nowrap {
                            @if let Some(e) = c.epss { (format!("{:.1}%", e * 100.0)) } @else { "—" }
                        }
                        td { (truncate(c.description.as_deref().unwrap_or(""), 220)) }
                        td.nowrap { (short_date(c.modified_at.as_deref().or(c.published_at.as_deref()))) }
                    }
                }
                @if cves.is_empty() {
                    tr { td colspan="5" .muted { "No CVE found." } }
                }
            }
        }
    }
}

fn string_list(label: &str, class: &str, items: &[String]) -> Markup {
    html! {
        @if !items.is_empty() {
            div class=(class) {
                strong { (label) }
                ul { @for item in items.iter().take(20) { li { (item) } } }
                @if items.len() > 20 { p.muted { "… and " (items.len() - 20) " more" } }
            }
        }
    }
}

pub fn event_details(event: &Event) -> Markup {
    html! {
        div.event {
            span.tag { (event.label()) }
            @match event {
                Event::Created | Event::Kev => {}
                Event::Description { old, new } => {
                    @if let Some(old) = old { p.removed { (old) } }
                    @if let Some(new) = new { p.added { (new) } }
                }
                Event::Metrics { old, new } => {
                    p { (cvss_badge(*old)) " → " (cvss_badge(*new)) }
                }
                Event::Vendors { added, removed }
                | Event::References { added, removed }
                | Event::Weaknesses { added, removed } => {
                    (string_list("Added", "added", added))
                    (string_list("Removed", "removed", removed))
                }
            }
        }
    }
}

/// Change list for a single CVE (detail page)
pub fn change_history(changes: &[ChangeRow]) -> Markup {
    html! {
        @for change in changes {
            div.change {
                div.muted { (change.created_at) }
                @for event in &change.events { (event_details(event)) }
            }
        }
        @if changes.is_empty() {
            p.muted { "No change recorded yet." }
        }
    }
}

/// Change list across CVEs (project report)
pub fn report_changes(changes: &[ChangeRow]) -> Markup {
    html! {
        @for change in changes {
            div.change {
                div {
                    a href={ "/cve/" (enc(&change.cve_id)) } { strong { (change.cve_id) } }
                    " " (cvss_badge(change.cvss)) " "
                    span.muted { (change.created_at) }
                }
                @if let Some(desc) = &change.description { p { (truncate(desc, 300)) } }
                @for event in &change.events { (event_details(event)) }
            }
        }
        @if changes.is_empty() {
            p.muted { "No change in this report." }
        }
    }
}

/// One-line summary of the events of a change
pub fn event_tags(events: &[Event]) -> Markup {
    html! { @for e in events { span.tag { (e.label()) } " " } }
}

/// Latest changes on subscribed CVEs, across projects
pub fn project_changes(changes: &[ProjectChange], show_project: bool) -> Markup {
    html! {
        table.list.fit {
            (columns("cve cvss - project when", show_project))
            thead {
                tr {
                    th { "CVE" } th { "CVSS" } th { "What changed" }
                    @if show_project { th { "Project" } }
                    th { "When (UTC)" }
                }
            }
            tbody {
                @for c in changes {
                    tr {
                        td.cve { a href={ "/cve/" (enc(&c.cve_id)) } { (c.cve_id) } }
                        td.nowrap { (cvss_badge(c.cvss)) }
                        td { (event_tags(&c.events)) }
                        @if show_project {
                            td.project {
                                a href={ "/orgs/" (enc(&c.org)) "/projects/" (enc(&c.project)) } title=(c.project) { (c.project) }
                            }
                        }
                        td.nowrap { (c.created_at.replace('T', " ").trim_end_matches('Z')) }
                    }
                }
                @if changes.is_empty() {
                    tr { td colspan=(if show_project { "5" } else { "4" }) .muted {
                        "No change yet on the subscribed vendors and products."
                    } }
                }
            }
        }
    }
}

/// Watchlist entries to review. `actions` renders the buttons of a row.
/// Searchable text and sort keys of a watchlist entry
pub fn triage_text(item: &TriageItem) -> String {
    format!(
        "{} {} {} {} {} {} {}",
        item.cve_id,
        item.app_name,
        item.app_version.as_deref().unwrap_or(""),
        item.project,
        item.group,
        item.machines.join(" "),
        item.description.as_deref().unwrap_or("")
    )
}

pub fn triage_key(item: &TriageItem, column: &str) -> Option<SortKey> {
    match column {
        "cve" => Some(SortKey::text(&item.cve_id)),
        "cvss" => Some(SortKey::opt(item.cvss)),
        "app" => Some(SortKey::text(&item.app_name)),
        "project" => Some(SortKey::text(&item.project)),
        "machine" => Some(SortKey::text(&item.machines.join(" "))),
        "status" => Some(SortKey::text(&item.status)),
        // The nearest deadline first, the most overdue before all
        "due" => Some(SortKey::opt(item.deadline.and_then(|d| d.days_left()).map(|days| days as f64))),
        _ => None,
    }
}

/// Columns of a list of vulnerabilities to decide on. Their widths are set
/// by the stylesheet (`table.fit`): the table is as wide as its box at any
/// window width, and it is the long texts that wrap.
pub fn triage_columns(show_project: bool, show_machine: bool, middle: &str) -> Markup {
    columns(&format!("cve cvss app {}project {middle} actions", if show_machine { "machine " } else { "" }), show_project)
}

/// True when a list has something to say in its Machine column: one of its
/// applications is reported by a machine or another inventory source
pub fn reported_by_machines(items: &[TriageItem]) -> bool {
    items.iter().any(|item| !item.machines.is_empty())
}

/// The machines that report the application of an entry: the first two, and
/// how many more; the title names them all
pub fn machines_cell(item: &TriageItem) -> Markup {
    let all = item.machines.join(", ");
    html! {
        td.machine title=(all) {
            @for (i, name) in item.machines.iter().take(2).enumerate() {
                @if i > 0 { ", " }
                (name)
            }
            @if item.machines.len() > 2 { " " span.muted { "+" (item.machines.len() - 2) } }
        }
    }
}

/// Column group of a list sized by the stylesheet (`table.fit`): one word per
/// column, separated by spaces. A name gives the column its width (`cve`,
/// `when`, `num`, `name`, `act`…: see the stylesheet); a dash is a column of
/// free text, which takes what is left. The `project` column is dropped when
/// the list is the one of a single project.
pub fn columns(names: &str, show_project: bool) -> Markup {
    html! {
        colgroup {
            @for name in names.split_whitespace().filter(|n| show_project || *n != "project") {
                col class=[(name != "-").then_some(name)];
            }
        }
    }
}

/// Where an entry to review stands against its remediation deadline: "in 12
/// days", "today", or a red mark once overdue. The title gives the dates.
pub fn due_cell(item: &TriageItem) -> Markup {
    html! {
        @if let Some(deadline) = item.deadline.filter(|d| d.days_left().is_some()) {
            @let title = format!("Due {}: {} days after its detection on {}", deadline.due, deadline.delay_days, deadline.detected);
            @if deadline.is_overdue() {
                td.due.late { span.tag.late title=(title) { (deadline.label()) } }
            } @else {
                td.due title=(title) { (deadline.label()) }
            }
        } @else { td.due {} }
    }
}

/// Vulnerabilities to review, with the buttons deciding on each
pub fn triage_table(
    items: &[TriageItem],
    show_project: bool,
    listing: Option<&Listing>,
    actions: impl Fn(&TriageItem) -> Markup,
) -> Markup {
    let show_machine = reported_by_machines(items);
    // With both the machine and the project, the text has no room left: the page of the CVE has it
    let show_text = !(show_machine && show_project);
    html! {
        table.list.triage.fit {
            (triage_columns(show_project, show_machine, if show_text { "due desc" } else { "due" }))
            thead {
                tr {
                    (th(listing, "cve", "CVE")) (th(listing, "cvss", "CVSS")) (th(listing, "app", "Application"))
                    @if show_machine { (th(listing, "machine", "Machine")) }
                    @if show_project { (th(listing, "project", "Project")) }
                    (th(listing, "due", "Due")) @if show_text { th { "Description" } } th {}
                }
            }
            tbody {
                @for item in items {
                    @let description = item.description.as_deref().unwrap_or("");
                    tr {
                        td.cve {
                            a href={ "/cve/" (enc(&item.cve_id)) } { (item.cve_id) }
                            @if item.kev { " " span.tag.kev title="CISA Known Exploited" { "KEV" } }
                            @if item.version_unknown { " " span.tag.warn title="No source gives the versions this CVE affects: the application is kept out of caution. Read the CVE before deciding." { "version not given" } }
                        }
                        td.nowrap.cvss { (cvss_badge(item.cvss)) }
                        td.app { (item.app_name) " " span.muted { (item.app_version.as_deref().unwrap_or("")) } @if !item.group.is_empty() { div { span.tag title="Group of inventory sources this decision holds for" { (item.group) } } } }
                        @if show_machine { (machines_cell(item)) }
                        @if show_project {
                            td.project {
                                a href={ "/orgs/" (enc(&item.org)) "/projects/" (enc(&item.project)) } title=(item.project) { (item.project) }
                            }
                        }
                        (due_cell(item))
                        // The title gives the text back where a narrow window cuts it after a few lines
                        @if show_text {
                            td.desc { @if !description.is_empty() { div.clamp title=(truncate(description, 160)) { (truncate(description, 160)) } } }
                        }
                        td.right.actions { (actions(item)) }
                    }
                }
                @if items.is_empty() {
                    tr { td colspan=(5 + usize::from(show_text) + usize::from(show_project) + usize::from(show_machine)) .muted { "Nothing to review." } }
                }
            }
        }
    }
}

pub const STYLESHEET: &str = include_str!("app.css");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_rows_kept_while_reading_are_those_of_the_whole_list() {
        // (name, number): filtered on the name, sorted on a column, the number between equals
        let rows: Vec<(String, i64)> = (0..3000i64).map(|i| (format!("{}{}", ["ab", "cd", "abc"][(i % 3) as usize], i * 7919 % 13), i * 104729 % 1000)).collect();
        let key = |row: &(String, i64), column: &str| match column {
            "name" => Some(SortKey::text(&row.0)),
            "n" => Some(SortKey::num(row.1 as f64)),
            _ => None,
        };
        let rest = |a: &(String, i64), b: &(String, i64)| b.1.cmp(&a.1).then(a.0.cmp(&b.0));
        for page in ["/l", "/l?sort=name&dir=asc", "/l?sort=n&dir=desc&q=ab", "/l?sort=name&dir=desc&q=C", "/l?sort=unknown&q=abc1", "/l?q=nothing"] {
            let listing = Listing::parse(page, "", false);
            // The whole list: in the order of the caller, then filtered and sorted
            let mut whole = rows.clone();
            whole.sort_by(rest);
            listing.apply(&mut whole, |row| row.0.clone(), key);
            for limit in [1, 50, 500] {
                let order = |a: &(String, i64), b: &(String, i64)| listing.order(a, b, key).then_with(|| rest(a, b));
                let mut first = FirstRows::new(limit);
                let mut held = 0;
                for row in rows.iter().filter(|row| listing.keeps(|| row.0.clone())) {
                    first.push(row.clone(), order);
                    held = held.max(first.rows().len());
                }
                first.cut(order);
                assert_eq!(first.rows(), &whole[..whole.len().min(limit)], "{page} {limit}");
                assert!(held < 2 * limit.max(1), "{page} {limit}: {held}");
            }
        }
    }

    #[test]
    fn listing_reads_and_rebuilds_the_query() {
        let l = Listing::parse("/product?view=review&sort=cvss&dir=desc&q=+open%20ssh+&page=3", "cve", false);
        assert_eq!((l.sort.as_str(), l.desc, l.q.as_str()), ("cvss", true, "open ssh"));
        // Other parameters are kept, the page is dropped
        assert_eq!(l.query(), "view=review&sort=cvss&dir=desc&q=open+ssh");
        let header = l.th("cvss", "CVSS").into_string();
        assert!(header.contains("dir=asc") && header.contains("▼"));
        let other = l.th("app", "Application").into_string();
        assert!(other.contains("sort=app") && other.contains("dir=asc") && !other.contains("▼"));

        let default = Listing::parse("/admin/users", "user", false);
        assert_eq!((default.sort.as_str(), default.desc, default.q.as_str()), ("user", false, ""));
        // Values are escaped in links and form fields
        let evil = Listing::parse("/x?q=%22%3E%3Cscript%3E&tab=%22%3E", "a", false);
        let html = format!("{}{}", evil.th("a", "A").into_string(), evil.filter_box("f", 0, 0).into_string());
        assert!(!html.contains("<script>") && html.contains("&quot;&gt;&lt;script&gt;"));
    }

    #[test]
    fn the_vulnerabilities_table_is_sized_by_the_stylesheet() {
        let item = TriageItem {
            entry_id: 1,
            cve_id: "CVE-2024-6387".into(),
            status: "untreated".into(),
            priority: None,
            app_name: "org.apache.logging.log4j:log4j-core-enterprise-distribution".into(),
            app_version: Some("2.17.1".into()),
            org: "acme".into(),
            project: "customer-facing-payment-platform".into(),
            cvss: Some(8.1),
            kev: true,
            description: Some("A race condition. ".repeat(30)),
            group: "web".into(),
            version_unknown: true,
            detected_at: "2026-01-01 00:00:00".into(),
            decided_at: None,
            accepted_until: None,
            machines: Vec::new(),
            deadline: None,
        };
        // Added by hand: no Machine column. Reported by machines: the first two are named, the title names them all
        assert!(!triage_table(std::slice::from_ref(&item), true, None, |_| html! {}).into_string().contains("Machine"));
        let reported = TriageItem { machines: vec!["db01".into(), "web01".into(), "web02".into()], ..item.clone() };
        let with_machines = triage_table(&[reported.clone(), item.clone()], true, None, |_| html! {}).into_string();
        assert!(with_machines.contains("<col class=\"app\"><col class=\"machine\"><col class=\"project\">") && with_machines.contains("<th>Machine</th>"), "{with_machines}");
        assert!(with_machines.contains("<td class=\"machine\" title=\"db01, web01, web02\">db01, web01 <span class=\"muted\">+1</span></td>"));
        assert!(with_machines.contains("<td class=\"machine\" title=\"\"></td>"), "an application added by hand keeps the column empty");
        assert!(triage_text(&reported).contains("web02") && triage_key(&reported, "machine").is_some());
        let today = chrono::NaiveDate::from_ymd_opt(2026, 2, 5).unwrap();
        let delays = crate::deadlines::Delays::default();
        // High and known exploited: 14 days from January 1st, so 21 days late on February 5th
        let item = TriageItem { deadline: Some(delays.assess(today - chrono::Duration::days(35), None, item.cvss, item.kev, today)), ..item };
        let all = triage_table(std::slice::from_ref(&item), true, None, |_| html! { button { "Close" } }).into_string();
        // The columns are named for the stylesheet, which gives each its width
        assert!(all.contains("<table class=\"list triage fit\"><colgroup><col class=\"cve\"><col class=\"cvss\"><col class=\"app\"><col class=\"project\"><col class=\"due\"><col class=\"desc\"><col class=\"actions\"></colgroup>"), "{all}");
        // Overdue entries carry a mark; the dates are in its title
        assert!(all.contains("<td class=\"due late\"><span class=\"tag late\" title=\"Due 2026-01-15: 14 days after its detection on 2026-01-01\">overdue by 21 days</span></td>"), "{all}");
        let later = TriageItem { deadline: Some(delays.assess(today - chrono::Duration::days(2), None, item.cvss, false, today)), ..item.clone() };
        let in_time = triage_table(&[later.clone()], true, None, |_| html! {}).into_string();
        assert!(in_time.contains("<td class=\"due\" title=\"Due 2026-03-05: 30 days after its detection on 2026-02-03\">in 28 days</td>"), "{in_time}");
        // The nearest deadline sorts first; a decided entry has none
        let decided = TriageItem { deadline: Some(delays.assess(today, Some(today), None, false, today)), ..item.clone() };
        assert_eq!(triage_key(&item, "due").unwrap().compare(&triage_key(&later, "due").unwrap()), std::cmp::Ordering::Less);
        assert!(triage_table(&[decided], true, None, |_| html! {}).into_string().contains("<td class=\"due\"></td>"));
        // Only the score is kept on one line: names, tags and buttons wrap inside their column
        assert_eq!(all.matches("nowrap").count(), 1, "{all}");
        assert!(all.contains("title=\"customer-facing-payment-platform\">customer-facing-payment-platform</a>"));
        for cell in ["<td class=\"cve\">", "<td class=\"nowrap cvss\">", "<td class=\"app\">", "<td class=\"project\">", "<td class=\"right actions\">"] {
            assert!(all.contains(cell), "{cell}");
        }
        // The description is cut at 160 characters, and its title keeps that text where the window cuts further
        let shown = format!("{}…", "A race condition. ".repeat(30).chars().take(160).collect::<String>());
        assert!(all.contains(&format!("<td class=\"desc\"><div class=\"clamp\" title=\"{shown}\">{shown}</div></td>")), "{all}");

        // One project: no project column, in the column group as in the rows
        let one = triage_table(&[item], false, None, |_| html! {}).into_string();
        assert!(one.contains("<col class=\"app\"><col class=\"due\"><col class=\"desc\">") && !one.contains("class=\"project\""));
        let empty = triage_table(&[], false, None, |_| html! {}).into_string();
        assert!(empty.contains("colspan=\"6\"") && empty.contains("Nothing to review."));
        assert!(triage_columns(true, false, "decision").into_string().contains("<col class=\"project\"><col class=\"decision\"><col class=\"actions\">"));

        // The stylesheet fixes the layout, sizes every named column and lets long words break
        let comments = regex::Regex::new(r"(?s)/\*.*?\*/").unwrap();
        let css = comments.replace_all(STYLESHEET, "").into_owned();
        assert!(css.contains("table.list.fit { table-layout: fixed; }") && css.contains("table.fit td { overflow-wrap: anywhere; }"));
        for column in ["cve", "cvss", "app", "project", "due", "desc", "decision", "actions"] {
            // The description is the one column left without a width: it takes what remains
            assert_eq!(css.contains(&format!("table.fit col.{column} {{ width:")), column != "desc", "{column}");
        }
        // On a phone the rows are cards: the column group must not take part in them
        assert!(css.contains("table.list colgroup { display: none; }"));
    }

    #[test]
    fn a_list_names_its_columns_and_the_stylesheet_sizes_them() {
        // One name per column; the project column is dropped for a single project
        assert_eq!(
            columns("when who project -", true).into_string(),
            "<colgroup><col class=\"when\"><col class=\"who\"><col class=\"project\"><col></colgroup>"
        );
        assert_eq!(columns("when who project -", false).into_string(), "<colgroup><col class=\"when\"><col class=\"who\"><col></colgroup>");

        let comments = regex::Regex::new(r"(?s)/\*.*?\*/").unwrap();
        let css = comments.replace_all(STYLESHEET, "").into_owned();
        // Between the phone layout and a wide window the same columns are tighter
        let narrow = css.split("@media (min-width: 761px) and (max-width: 1199px) {").nth(1).unwrap().split("\n}\n").next().unwrap();
        let sized = ["check", "cve", "cvss", "when", "day", "num", "fig", "flag", "kind", "decision", "name", "app", "who", "project", "wide", "version", "act", "actions"];
        for column in sized {
            assert!(css.contains(&format!("\ntable.fit col.{column} {{ width:")), "{column}");
            // One button keeps its width: its text has to fit
            assert_eq!(narrow.contains(&format!("table.fit col.{column} {{ width:")), column != "act", "{column} in a narrow window");
        }
        // No name is also a class of the page: a column that became a flex box would shift every column after it
        for column in sized.iter().chain(["desc"].iter()) {
            assert!(!css.contains(&format!("\n.{column} ")) && !css.contains(&format!(", .{column} ")), "{column}");
        }
        // A date goes over its time, and the header never sticks out of its column
        assert!(narrow.contains("table.fit td.nowrap { white-space: normal; }") && css.contains("table.fit th { overflow-wrap: break-word; }"));
        // Names cut on one line where the window is narrow carry a title
        assert!(narrow.contains("table.fit td.project a, table.fit .cut { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }"));

        // The lists of seven or eight columns keep a width they can be read at, and scroll in their own box below it
        assert!(css.contains("\n.scroll { overflow-x: auto; }") && narrow.contains("table.fit.dense { min-width: 960px; }"));
        assert!(!css.split("@media (max-width: 760px)").nth(1).unwrap().contains("min-width: 960px"));

        // Cells asking for it are aligned on the right: the rule comes after the one aligning every cell on the
        // left (same weight, the later wins), and the cards of a phone put them back on the left
        let left = css.find("table.list th, table.list td {").unwrap();
        let right = css.find("table.list td.right { text-align: right; }").unwrap();
        let phone = css.find("@media (max-width: 760px)").unwrap();
        assert!(left < right && right < phone);
        // The form a decision opens follows its buttons
        assert!(css.contains("table.list td.right form.row { justify-content: flex-end; }"));
        assert!(css[phone..].contains("table.list td, table.list td.nowrap, table.list td.right {") && css[phone..].contains("text-align: left;"));
    }

    #[test]
    fn the_lists_of_cves_and_of_changes_fit_the_window() {
        let cve = CveSummary {
            cve_id: "CVE-2024-6387".into(),
            description: Some("A race condition. ".repeat(30)),
            cvss: Some(8.1),
            epss: Some(0.42),
            kev: true,
            published_at: Some("2024-07-01T08:15:00Z".into()),
            modified_at: None,
        };
        let list = cve_table(&[cve], None).into_string();
        assert!(list.starts_with("<table class=\"list fit\"><colgroup><col class=\"cve\"><col class=\"cvss\"><col class=\"flag\"><col><col class=\"day\"></colgroup>"), "{list}");
        // The identifier is kept whole by the stylesheet (td.cve a), its tag may go under it
        assert!(list.contains("<td class=\"cve\"><a href=\"/cve/CVE%2D2024%2D6387\">CVE-2024-6387</a>"), "{list}");
        assert_eq!(list.matches("<col").count() - 1, list.matches("<th").count() - 1);

        let change = ProjectChange {
            cve_id: "CVE-2024-6387".into(),
            cvss: Some(8.1),
            org: "acme".into(),
            project: "customer-facing-payment-platform".into(),
            created_at: "2026-11-22T15:13:41Z".into(),
            events: vec![Event::Kev],
        };
        let all = project_changes(std::slice::from_ref(&change), true).into_string();
        assert!(all.starts_with("<table class=\"list fit\"><colgroup><col class=\"cve\"><col class=\"cvss\"><col><col class=\"project\"><col class=\"when\"></colgroup>"), "{all}");
        // A long project name no longer widens the table: it wraps, or is cut with its title where the window is narrow
        assert!(all.contains("<td class=\"project\"><a href=\"/orgs/acme/projects/customer%2Dfacing%2Dpayment%2Dplatform\" title=\"customer-facing-payment-platform\">"), "{all}");
        let one = project_changes(&[change], false).into_string();
        assert!(one.contains("<col class=\"cvss\"><col><col class=\"when\">") && !one.contains("class=\"project\""));
    }

    #[test]
    fn listing_filters_then_sorts() {
        let rows = || vec![("openssh", Some(8.1)), ("nginx", None), ("mongodb", Some(9.0)), ("OpenSSL", Some(5.0))];
        let text = |r: &(&str, Option<f64>)| r.0.to_string();
        let key = |r: &(&str, Option<f64>), col: &str| match col {
            "name" => Some(SortKey::text(r.0)),
            "cvss" => Some(SortKey::opt(r.1)),
            _ => None,
        };
        let names = |l: &Listing| {
            let mut items = rows();
            l.apply(&mut items, text, key);
            items.into_iter().map(|r| r.0).collect::<Vec<_>>()
        };
        assert_eq!(names(&Listing::parse("/x?sort=name", "name", false)), ["mongodb", "nginx", "openssh", "OpenSSL"]);
        assert_eq!(names(&Listing::parse("/x?sort=cvss&dir=desc", "name", false)), ["mongodb", "openssh", "OpenSSL", "nginx"]);
        assert_eq!(names(&Listing::parse("/x?sort=cvss", "name", false)), ["nginx", "OpenSSL", "openssh", "mongodb"]);
        assert_eq!(names(&Listing::parse("/x?q=OPENSS&sort=name&dir=desc", "name", false)), ["OpenSSL", "openssh"]);
        // Unknown column: the caller's order is kept
        assert_eq!(names(&Listing::parse("/x?sort=bogus", "name", false)), ["openssh", "nginx", "mongodb", "OpenSSL"]);
    }

    /// Variables set by the first rule of the stylesheet with this selector
    fn variables(css: &str, selector: &str) -> std::collections::BTreeMap<String, String> {
        let opening = format!("{selector} {{");
        let start = css
            .match_indices(&opening)
            // ":root {" must not be found inside "x:root {"
            .find(|(at, _)| css[..*at].chars().next_back().is_none_or(char::is_whitespace))
            .unwrap_or_else(|| panic!("no rule {selector}"))
            .0;
        let body = css[start + opening.len()..].split('}').next().unwrap();
        body.split(';')
            .filter_map(|declaration| declaration.trim().split_once(':'))
            .filter(|(name, _)| name.starts_with("--"))
            .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
            .collect()
    }

    /// Relative luminance of `#rrggbb` (WCAG 2)
    fn luminance(color: &str) -> f64 {
        let hex = color.strip_prefix('#').filter(|h| h.len() == 6).unwrap_or_else(|| panic!("not #rrggbb: {color}"));
        let channel = |i: usize| {
            let c = u8::from_str_radix(&hex[i..i + 2], 16).unwrap() as f64 / 255.0;
            if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * channel(0) + 0.7152 * channel(2) + 0.0722 * channel(4)
    }

    fn contrast(a: &str, b: &str) -> f64 {
        let (la, lb) = (luminance(a), luminance(b));
        (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
    }

    #[test]
    fn every_theme_keeps_text_badges_and_dots_readable_by_day_and_by_night() {
        let comments = regex::Regex::new(r"(?s)/\*.*?\*/").unwrap();
        let css = comments.replace_all(STYLESHEET, "").into_owned();
        let day = variables(&css, ":root");
        let night = variables(&css, ":root[data-mode=\"dark\"]");
        // Night is written twice (system setting without script, button): the two must not drift apart
        assert_eq!(night, variables(&css, ":root:not([data-mode=\"light\"])"));
        assert!(night.len() > 15 && night.keys().all(|name| day.contains_key(name)));

        // Text on its background: 4.5 (WCAG AA, normal size)
        let text_pairs = [
            ("--text", "--bg"), ("--text", "--surface"), ("--muted", "--bg"), ("--muted", "--surface"),
            ("--accent", "--bg"), ("--accent", "--surface"), ("--danger", "--bg"), ("--danger", "--surface"),
            ("--on-accent", "--accent"), ("--on-danger", "--danger"),
            ("--text", "--tag-bg"), ("--text", "--added"), ("--text", "--removed"),
            ("--accent", "--product-wash"), ("--text", "--product-wash"),
            ("--info-ink", "--info-bg"), ("--info-ink", "--info-wash"), ("--text", "--info-bg"), ("--text", "--info-wash"),
            ("--badge-critical-ink", "--badge-critical"), ("--badge-high-ink", "--badge-high"),
            ("--badge-medium-ink", "--badge-medium"), ("--badge-low-ink", "--badge-low"),
        ];
        // A dot or a mark told from what is around it: 3 (WCAG, graphical objects)
        let mark_pairs = [
            ("--ok", "--surface"), ("--busy", "--surface"), ("--neutral", "--surface"), ("--danger", "--surface"),
            ("--warn", "--surface"), ("--accent", "--surface"),
        ];
        let mut failures = Vec::new();
        for (theme, _) in THEMES {
            for mode in ["light", "dark"] {
                let mut palette = day.clone();
                if mode == "dark" {
                    palette.extend(night.clone());
                }
                if theme != THEMES[0].0 {
                    let own = variables(&css, &format!(":root[data-theme=\"{theme}\"][data-mode=\"{mode}\"]"));
                    assert!(own.keys().all(|name| day.contains_key(name)), "{theme} {mode} sets an unknown variable");
                    assert!(own.len() >= 6, "{theme} {mode}");
                    palette.extend(own);
                }
                let pairs = text_pairs.iter().map(|p| (p, 4.5)).chain(mark_pairs.iter().map(|p| (p, 3.0)));
                for ((ink, ground), required) in pairs {
                    let ratio = contrast(&palette[*ink], &palette[*ground]);
                    // Shown with --nocapture: the figures of the whole grid
                    println!("{theme:9} {mode:5} {ink:20} on {ground:16} {ratio:5.2} (min {required})");
                    if ratio < required {
                        failures.push(format!("{theme} {mode}: {ink} on {ground} is {ratio:.2}, below {required}"));
                    }
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        // The measure itself: black on white is 21, and a known pair
        assert!((contrast("#000000", "#ffffff") - 21.0).abs() < 0.01);
        assert!((contrast("#767676", "#ffffff") - 4.54).abs() < 0.01);
    }
}
