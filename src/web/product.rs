//! "My products" side: what the user runs and follows, for one project or
//! for all of them (`*`). Every view exists at both scopes.

use axum::extract::{Form, Path, Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use chrono::{Datelike, Duration, NaiveDate, Utc};
use maud::{html, Markup};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};

use super::charts::{self, Segment};
use super::pages::{load_summary_project, nonempty, redirect, HtmlResult};
use super::views::{self, enc, layout, product_url, FirstRows, Listing, Nav, SortKey, PAGE};
use super::{blocking, AppError, St, User, SESSION_TTL_SECS};
use crate::db::{
    Account, Database, LifecycleEvent, Org, OrgProject, ProjectChange, ProjectSummary, ScopedApplication, ScopedSubscription,
    StateItem, Timeline, TriageItem,
};
use crate::deadlines::{band, EntryTrack, Figures, OverduePerDay, BANDS};
use crate::rbac::{Permission, Role};

#[derive(Deserialize, Default)]
pub struct ProductQuery {
    view: Option<String>,
    /// Vulnerabilities: "handled" lists the decided entries, "overdue" those
    /// to review that are past their remediation deadline
    show: Option<String>,
    /// History: day whose state is shown (YYYY-MM-DD)
    at: Option<String>,
    /// History: length of the window in days
    days: Option<String>,
    /// Audit: decision filter
    decision: Option<String>,
    /// Settings: type of the notification destination being added
    new: Option<String>,
    /// Overview: length in days of the period the averages are taken over
    period: Option<String>,
    /// Vulnerabilities: only the entries of the application of this name
    app: Option<String>,
    /// Vulnerabilities: only the CVEs of this severity (a key of `charts::SEVERITIES`)
    severity: Option<String>,
    /// Vulnerabilities: only what this machine (or other inventory source) reports
    machine: Option<String>,
    /// Vulnerabilities: `app` lists the applications with their CVEs counted,
    /// `cve` every entry (default: by application once the list is long)
    by: Option<String>,
    /// Machines: enrollment token just made, whose command is shown
    line: Option<String>,
    /// Machines: enrollment token just made, shown to be typed
    token: Option<String>,
}

/// Selected project, or all the user's projects, or those of them that
/// belong to the organization chosen in the menu
struct Scope {
    project: Option<(Org, OrgProject)>,
    /// Organization "all projects" is narrowed to; never set with a project.
    /// It hides rows the user's rights give: no right ever comes from it.
    org: Option<String>,
    /// The projects the user reads (viewer or more), of that organization
    /// only when one is chosen: what the lists are about
    summaries: Vec<ProjectSummary>,
    /// The account holds roles, and all of them are executive: at the `*`
    /// scope too, the Overview is all there is
    confined: bool,
    /// Projects of the scope the user is only executive of: counted by the
    /// figures, absent from every list
    figures_only: usize,
    /// Color slot of each of the user's projects, whatever the organization chosen
    slots: HashMap<i64, usize>,
}

impl Scope {
    /// What the page shows: the project selected in the address, or all the
    /// user's projects narrowed to the organization chosen in the menu. That
    /// choice was checked against the user's projects when the request came in.
    fn load(db: &Database, user: &Account, project: Option<(Org, OrgProject)>) -> Result<Self, AppError> {
        let mut summaries = db.project_summaries(user.id)?;
        let held = db.held_projects(user.id)?;
        // Confined by the roles it was given, or because none of the projects it holds is one it reads
        let confined = db.summary_only(user.id)? || (!held.is_empty() && !held.iter().any(|p| p.can_view()));
        // By creation order, so a project keeps its color whatever the filter or the ranking
        let mut ids: Vec<i64> = summaries.iter().map(|p| p.id).collect();
        ids.sort_unstable();
        let slots = ids.into_iter().enumerate().map(|(slot, id)| (id, slot)).collect();
        let org = match project {
            Some(_) => None,
            None => PAGE.try_with(|c| c.org.clone()).ok().flatten(),
        };
        if let Some(org) = &org {
            summaries.retain(|p| p.org == *org);
        }
        let figures_only = held
            .iter()
            .filter(|p| !p.can_view())
            .filter(|p| project.as_ref().is_none_or(|(_, selected)| selected.id == p.id))
            .filter(|p| org.as_ref().is_none_or(|org| p.org == *org))
            .count();
        Ok(Scope {
            project,
            org,
            summaries,
            confined,
            figures_only,
            slots,
        })
    }

    // Everything a view lists or counts is read through the methods below, so
    // that the chosen organization narrows all of it and no view forgets to.

    fn applications(&self, db: &Database, user: &Account) -> Result<Vec<ScopedApplication>, AppError> {
        let mut rows = db.scoped_applications(user.id, self.project_id())?;
        rows.retain(|a| self.org.as_ref().is_none_or(|org| a.org == *org));
        Ok(rows)
    }

    fn subscriptions(&self, db: &Database, user: &Account) -> Result<Vec<ScopedSubscription>, AppError> {
        let mut rows = db.scoped_subscriptions(user.id, self.project_id())?;
        rows.retain(|s| self.org.as_ref().is_none_or(|org| s.org == *org));
        Ok(rows)
    }

    fn triage(&self, db: &Database, user: &Account, handled: bool, limit: i64) -> Result<Vec<TriageItem>, AppError> {
        Ok(db.scoped_triage(user.id, self.project_id(), self.org.as_deref(), handled, limit)?)
    }

    /// The entries to review that are past their remediation deadline, most overdue first
    fn overdue(&self, db: &Database, user: &Account) -> Result<Vec<TriageItem>, AppError> {
        Ok(db.scoped_overdue(user.id, self.project_id(), self.org.as_deref())?)
    }

    fn changes(&self, db: &Database, user: &Account, limit: i64) -> Result<Vec<ProjectChange>, AppError> {
        Ok(db.recent_project_changes(user.id, self.project_id(), self.org.as_deref(), limit)?)
    }

    /// Who decided what: the events of the scope that are not detections,
    /// handed to `each` one at a time, oldest first
    fn each_decision(&self, db: &Database, user: &Account, each: impl FnMut(LifecycleEvent)) -> Result<(), AppError> {
        Ok(db.each_lifecycle_event(Some(user.id), self.project_id(), self.org.as_deref(), crate::db::Reach::View, true, each)?)
    }

    /// The activity of each day from `from` to `to`, and the entries as they
    /// were at the end of the day `at`, read in one pass over the history,
    /// one entry at a time: what is kept is a line per day, the counts of
    /// the state and the rows of the list that are shown — not the entries
    fn history<'a>(
        &'a self,
        db: &Database,
        user: &Account,
        (from, to): (NaiveDate, NaiveDate),
        at: NaiveDate,
        listing: &'a Listing,
    ) -> Result<(Vec<crate::db::DayStats>, DayState<'a>), AppError> {
        let (mut days, mut state) = (Timeline::new(from, to), DayState::new(self, listing));
        let at = at.to_string();
        db.each_entry_history(Some(user.id), self.project_id(), self.org.as_deref(), crate::db::Reach::View, |events| {
            days.add_entry(events);
            if let Some(item) = StateItem::at(events, &at) {
                state.add(item);
            }
        })?;
        state.cut();
        Ok((days.finish(), state))
    }

    /// What is overdue today and how it got there, since `from`: counted one
    /// entry at a time, each with the delays of its organization
    fn lateness(&self, db: &Database, user: &Account, from: NaiveDate, today: NaiveDate) -> Result<Lateness, AppError> {
        let mut late = Lateness::new(from, today);
        db.each_entry_track(Some(user.id), self.project_id(), self.org.as_deref(), |track| late.add(&track))?;
        Ok(late)
    }

    /// The executive figures, the averages being taken over the last
    /// `period_days` days. They count every project of the scope the user
    /// holds a role on, those it is only executive of included.
    fn figures(&self, db: &Database, user: &Account, period_days: i64) -> Result<Figures, AppError> {
        Ok(db.figures(Some(user.id), self.project_id(), self.org.as_deref(), period_days)?)
    }

    /// Days of the remediation deadline of each severity band (`BANDS`), as
    /// the organizations of the scope set them: "30 d", or "14–30 d" when
    /// they differ. A CVE without a score follows the medium delay.
    fn delays(&self, db: &Database) -> Result<[String; 5], AppError> {
        use crate::deadlines::Severity;
        let policies = db.deadline_policies()?;
        let held = views::PAGE.try_with(|c| c.projects.clone()).unwrap_or_default();
        let orgs: Vec<&str> = match (self.names(), &self.org) {
            (Some((org, _)), _) => vec![org],
            (None, Some(org)) => vec![org.as_str()],
            (None, None) => held.iter().map(|(org, _)| org.as_str()).collect(),
        };
        let of = |severity: Severity| -> String {
            let days: Vec<u32> = orgs.iter().map(|org| policies.of_org(org).of(severity)).collect();
            let (low, high) = match (days.iter().min(), days.iter().max()) {
                (Some(low), Some(high)) => (*low, *high),
                _ => (policies.instance.of(severity), policies.instance.of(severity)),
            };
            if low == high { format!("{low} d") } else { format!("{low}–{high} d") }
        };
        Ok([of(Severity::Critical), of(Severity::High), of(Severity::Medium), of(Severity::Low), of(Severity::Medium)])
    }

    /// Whether a view other than the Overview may be opened: the project is
    /// read, or at the `*` scope the account is not confined to its figures
    fn may_open_views(&self) -> bool {
        match &self.project {
            Some((org, _)) => org.can(Permission::View),
            None => !self.confined,
        }
    }

    /// May open the lists of entries a figure counts: the right to read the
    /// project, or at the `*` scope one of the projects
    fn can_list(&self) -> bool {
        match &self.project {
            Some((org, _)) => org.can(Permission::View),
            None => self.summaries.iter().any(|p| Role::parse(&p.role).is_some_and(|r| r.allows(Permission::View))),
        }
    }

    fn project_id(&self) -> Option<i64> {
        self.project.as_ref().map(|(_, p)| p.id)
    }

    /// Where the Machines view is opened
    fn machines(&self) -> super::machines::Within<'_> {
        super::machines::Within {
            project: self.project.as_ref().map(|(org, project)| (org.id, project.id)),
            org: self.org.as_deref(),
            url: self.url("machines"),
            readable: self.summaries.iter().map(|p| p.id).collect(),
            line: None,
            token: None,
        }
    }

    fn names(&self) -> Option<(&str, &str)> {
        self.project.as_ref().map(|(o, p)| (o.name.as_str(), p.name.as_str()))
    }

    fn all(&self) -> bool {
        self.project.is_none()
    }

    fn url(&self, view: &str) -> String {
        product_url(self.names(), view)
    }

    /// Permission in the selected project (false at the `*` scope)
    fn can(&self, permission: Permission) -> bool {
        self.project.as_ref().is_some_and(|(org, _)| org.can(permission))
    }

    /// Permission in the project owning an item listed at the `*` scope
    fn can_in(&self, org: &str, project: &str, permission: Permission) -> bool {
        self.summaries
            .iter()
            .find(|p| p.org == org && p.name == project)
            .and_then(|p| Role::parse(&p.role))
            .is_some_and(|r| r.allows(permission))
    }

    /// Projects an addition made from this page may go to: the selected one,
    /// or at the `*` scope every project the user may manage
    fn manageable(&self) -> Vec<&ProjectSummary> {
        self.summaries
            .iter()
            .filter(|p| self.project_id().is_none_or(|id| p.id == id))
            .filter(|p| Role::parse(&p.role).is_some_and(|r| r.allows(Permission::ManageProjects)))
            .collect()
    }
}

#[derive(Deserialize)]
pub struct OrgFilterForm {
    /// Name of the organization; empty: all of them
    #[serde(default)]
    org: String,
    #[serde(default)]
    back: String,
}

/// Records the organization chosen in the menu of the products bar. The
/// answer is the same whatever is asked: an organization the account sees no
/// project of is forgotten like one that does not exist, and the choice is
/// checked again on every page (`chosen_org`).
pub async fn org_filter(State(st): St, User(user): User, Form(form): Form<OrgFilterForm>) -> Result<Response, AppError> {
    blocking(|| {
        // The organizations of the bar are those of the projects the account holds a role on
        let visible = st.db()?.held_projects(user.id)?.iter().any(|p| p.org == form.org);
        let (value, max_age) = if visible { (enc(&form.org), SESSION_TTL_SECS) } else { (String::new(), 0) };
        let cookie = format!(
            "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{}",
            views::ORG_COOKIE,
            if st.secure_cookies() { "; Secure" } else { "" }
        );
        // Only a page of this site is come back to
        let back = form.back.as_str();
        let local = back.starts_with('/')
            && !back.starts_with("//")
            && !back.contains('\\')
            && !back.chars().any(|c| c.is_control());
        let to = if local { back.to_string() } else { "/product".to_string() };
        Ok(([(header::SET_COOKIE, cookie)], redirect(to)).into_response())
    })
}

pub async fn product_all(State(st): St, User(user): User, Query(q): Query<ProductQuery>) -> HtmlResult {
    blocking(|| {
        let db = st.db()?;
        render(&db, &st, &st.effective_config(&db)?, &user, None, &q)
    })
}

pub async fn product_project(
    State(st): St,
    User(user): User,
    Path((org, project)): Path<(String, String)>,
    Query(q): Query<ProductQuery>,
) -> HtmlResult {
    blocking(|| {
        let db = st.db()?;
        // The Overview answers to an executive of the project; every other view asks to read it
        let selected = load_summary_project(&db, &user, &org, &project)?;
        render(&db, &st, &st.effective_config(&db)?, &user, Some(selected), &q)
    })
}

fn render(
    db: &Database,
    st: &super::AppState,
    config: &crate::config::Config,
    user: &Account,
    project: Option<(Org, OrgProject)>,
    q: &ProductQuery,
) -> HtmlResult {
    let scope = Scope::load(db, user, project)?;
    let view = nonempty(&q.view).unwrap_or_else(|| "overview".into());
    let view = views::canonical_view(&view);
    // Anything that is not one of the other views shows the Overview
    let other_view = views::PRODUCT_VIEWS.iter().any(|(key, _)| *key == view && *key != "overview") || (view == "settings" && !scope.all());
    if other_view && !scope.may_open_views() {
        return Err(AppError::Forbidden);
    }
    let (title, body) = match view {
        "vulnerabilities" => ("Vulnerabilities", vulnerabilities(db, user, &scope, q)?),
        "overdue" => ("Overdue", overdue(db, user, &scope, q)?),
        "applications" => ("Applications", applications(db, st, user, &scope, q)?),
        "machines" => ("Machines", super::machines::view(db, st, user, &scope.machines().showing(q.line.as_deref(), q.token.as_deref()))?),
        "subscriptions" => ("Subscriptions", subscriptions(db, user, &scope)?),
        "history" => ("History", history(db, user, &scope, q)?),
        "audit" => ("Audit", audit(db, user, &scope, q)?),
        "settings" if !scope.all() => ("Settings", settings(db, config, &scope, q.new.as_deref())?),
        _ => ("Overview", overview(db, user, &scope, q)?),
    };
    let heading = match (scope.names(), &scope.org) {
        (Some((org, project)), _) => html! { (project) " " span.muted { "· " (org) } },
        (None, Some(org)) => html! { "All projects of " (org) },
        (None, None) => html! { "All projects" },
    };
    Ok(layout(
        Nav::Product {
            scope: scope.names(),
            view,
        },
        title,
        Some(user),
        html! {
            div.head {
                h1 { (heading) " " span.muted { "— " (title) } }
                @if let Some((org, project)) = &scope.project {
                    @if project.archived {
                        span.tag title="Nothing in it changes until it is unarchived (Projects page)" { "archived — read-only" }
                    } @else {
                        span.muted { "Your role: " (views::held_role(&org.role)) }
                    }
                }
            }
            (body)
        },
    ))
}

fn onboarding(scope: &Scope) -> Markup {
    html! {
        (views::sync_status())
        div.card.notice {
            @if scope.summaries.is_empty() {
                strong { "Nothing is monitored yet." }
                ol.steps {
                    li { a href="/projects" { "Create a project" } " (one per server, product or team)." }
                    li { "Add the applications you run, with their version: CVEs affecting that version are listed to review." }
                    li { "Subscribe to vendors or products to follow every change on their CVEs." }
                }
            } @else {
                strong { "This project does not monitor anything yet." }
                ol.steps {
                    li { a href=(scope.url("applications")) { "Add the applications you run" } ", with their version." }
                    li { a href=(scope.url("subscriptions")) { "Subscribe to vendors or products" } " to follow their CVEs." }
                }
            }
        }
    }
}

// ==========================================
// Triage actions
// ==========================================

fn current_path() -> String {
    PAGE.try_with(|c| c.path.clone()).unwrap_or_default()
}

/// Buttons deciding on a watchlist entry. Accepting a risk asks for a justification.
fn triage_actions(item: &TriageItem) -> Markup {
    let action = format!(
        "/orgs/{}/projects/{}/watchlist/{}",
        enc(&item.org),
        enc(&item.project),
        item.entry_id
    );
    let back = current_path();
    // Each decision is an icon; its name is the tooltip and what assistive tools read (#154)
    let quick = |status: &str, name: &str, icon: &str| -> Markup {
        html! {
            form.inline method="post" action=(action) {
                input type="hidden" name="status" value=(status);
                input type="hidden" name="back" value=(back);
                button.icon type="submit" title=(name) aria-label=(name) { (views::icon(icon)) }
            }
            " "
        }
    };
    // Accepting a risk, or accepting it again: why, and until when if it is to be evaluated again
    let tomorrow = (chrono::Utc::now().date_naive() + chrono::Duration::days(1)).to_string();
    let accept = |name: &str, button: &str| -> Markup {
        html! {
            details.inline {
                summary title=(name) aria-label=(name) { span.btn.icon { (views::icon("shield")) } }
                form.row method="post" action=(action) {
                    input type="hidden" name="status" value="accepted";
                    input type="hidden" name="back" value=(back);
                    input type="text" name="comment" placeholder="Justification (required)" maxlength="500" size="32" required;
                    label.until title="Last day the acceptance holds: the entry then goes back to review, and a reminder is sent before. Empty: it holds until decided otherwise." {
                        "until "
                        input type="date" name="until" min=(tomorrow) value=[item.accepted_until.as_deref()];
                    }
                    button.small type="submit" { (button) }
                }
            }
            " "
        }
    };
    html! {
        @if item.status == "untreated" {
            // An application reported by a collector is not closed by hand (#155): its next
            // report gives the version it runs, and the entry goes away when that one is not affected
            @if item.group.is_empty() { (quick("treated", "Close: fixed, or no longer present", "check")) }
            (accept("Accept risk…", "Accept risk"))
            (quick("not_applicable", "Not applicable", "ban"))
        } @else {
            @if item.status == "accepted" { (accept("Accept again…", "Accept again")) }
            (quick("untreated", "Reopen", "undo"))
        }
    }
}

/// Author of an event: automatic origins never look like a user
fn actor_cell(e: &LifecycleEvent) -> Markup {
    html! {
        @if e.automatic { span.muted { em { (e.actor) } " (automatic)" } } @else { strong { (e.actor) } }
    }
}

fn project_cell(e: &LifecycleEvent) -> Markup {
    html! { span.cut title=(e.project) { (e.project) } @if e.project_deleted { " " span.muted { "(deleted)" } } }
}

fn status_badge(status: &str) -> Markup {
    html! {
        span.status {
            svg.swatch width="10" height="10" viewBox="0 0 10 10" aria-hidden="true" {
                rect width="10" height="10" rx="2" class={ "fill-" (charts::status_color(status)) } {}
            }
            (charts::status_label(status))
        }
    }
}

// ==========================================
// Overview: the executive figures, and nothing else
// ==========================================

/// A number of days as a figure: "12 days", "2.5 days", or a dash when there
/// is nothing to measure (never 0, which would read as "at once")
fn days_figure(days: Option<f64>) -> Markup {
    html! {
        @match days {
            Some(days) => {
                (if days.fract() == 0.0 { format!("{days:.0}") } else { format!("{days:.1}") })
                span.unit { (if days == 1.0 { " day" } else { " days" }) }
            }
            None => { span.nodata title="Nothing to measure" { "—" } }
        }
    }
}

/// A figure in a tile. `href` leads to the list of what it counts.
fn figure(value: Markup, label: &str, href: Option<String>, alert: bool) -> Markup {
    html! {
        div class=(if alert { "tile alert" } else { "tile" }) {
            div.value {
                @match href {
                    Some(href) => { a href=(href) { (value) } }
                    None => { (value) }
                }
            }
            div.label { (label) }
        }
    }
}

/// A count of entries, linked to the list showing them when there is one to show
fn count_link(count: i64, href: Option<String>) -> Markup {
    html! {
        @match href.filter(|_| count > 0) {
            Some(href) => { a href=(href) { (count) } }
            None => { (count) }
        }
    }
}

fn severity_label(label: &str, color: &str) -> Markup {
    html! {
        span.status {
            svg.swatch width="10" height="10" viewBox="0 0 10 10" aria-hidden="true" {
                rect width="10" height="10" rx="2" class={ "fill-" (color) } {}
            }
            (label)
        }
    }
}

fn overview(db: &Database, user: &Account, scope: &Scope, q: &ProductQuery) -> Result<Markup, AppError> {
    // Where the user is only executive, what is monitored is not its to see: the figures say it
    if scope.figures_only == 0 && scope.applications(db, user)?.is_empty() && scope.subscriptions(db, user)?.is_empty() {
        return Ok(onboarding(scope));
    }
    let period = match nonempty(&q.period).as_deref() {
        Some("30") => 30,
        Some("365") => 365,
        _ => 90,
    };
    let f = scope.figures(db, user, period)?;
    // A count leads to the list of what it counts, for who may open that list
    let list = scope.can_list().then(|| scope.url("vulnerabilities"));
    let to = |narrowing: &str| list.as_ref().map(|base| format!("{base}{narrowing}"));
    let base = scope.url("overview");
    let last = match period {
        30 => "30 days",
        365 => "365 days",
        _ => "90 days",
    };
    let (open, overdue, resolved, took) = (f.open.bands(), f.overdue.bands(), f.resolved.bands(), f.resolved_avg_days.bands());

    let delays = scope.delays(db)?;

    Ok(html! {
        (views::sync_status())
        p.muted {
            "Where the tracked vulnerabilities stand on " (f.as_of) " (UTC). A vulnerability is one CVE affecting one application; "
            strong { "open" } " means still to review."
        }
        div.tiles {
            (figure(html! { (f.open.total) }, "open vulnerabilities", to("").filter(|_| f.open.total > 0), false))
            (figure(html! { (f.overdue.total) }, "overdue on their remediation deadline", to("&show=overdue").filter(|_| f.overdue.total > 0), f.overdue.total > 0))
            (figure(days_figure(f.overdue_days.avg), "average lateness of the overdue ones", None, false))
            (figure(days_figure(f.overdue_days.max.map(|days| days as f64)), "worst lateness", None, false))
            (figure(days_figure(f.resolved_avg_days.total), &format!("average time to resolve, last {last}"), None, false))
        }
        div.chips.period {
            span.muted { "Time to resolve over the last" }
            @for (n, label) in [(30, "30 days"), (90, "90 days"), (365, "365 days")] {
                a href={ (base) @if n != 90 { "?period=" (n) } } class=[(period == n).then_some("active")] { (label) }
            }
            (views::info(html! {
                strong { "Resolved" } " means decided: closed, not applicable or risk accepted. The time runs from the detection of the vulnerability to that decision. "
                "The average is over the decisions taken during the last " (last) " (" (f.as_of - Duration::days(period - 1)) " to " (f.as_of)
                ", UTC) that still stand: one reopened since does not count. "
                strong { "Overdue" } ": still to review after its remediation deadline; the lateness is the number of days past that deadline."
            }))
        }

        (overview_charts(&f, last, &delays))

        h2 { "By severity" }
        table.list.fit.totals {
            (views::columns("- num num kind num", true))
            thead {
                tr {
                    th { "Severity" } th { "Open" } th { "Overdue" } th { "Average time to resolve" }
                    th { "Resolved in " (last) }
                }
            }
            tbody {
                @for (i, (key, label, color)) in charts::SEVERITIES.iter().enumerate() {
                    tr {
                        td { (severity_label(label, color)) }
                        td { (count_link(*open[i], to(&format!("&severity={key}")))) }
                        td { (count_link(*overdue[i], to(&format!("&show=overdue&severity={key}")))) }
                        td { (days_figure(*took[i])) }
                        td { (resolved[i]) }
                    }
                }
                tr.total {
                    td { "All" }
                    td { (count_link(f.open.total, to(""))) }
                    td { (count_link(f.overdue.total, to("&show=overdue"))) }
                    td { (days_figure(f.resolved_avg_days.total)) }
                    td { (f.resolved.total) }
                }
            }
        }
        p.muted {
            "The severity is the one each CVE has today. "
            @if list.is_some() {
                "What is late and where: " a href=(scope.url("overdue")) { "Overdue" }
                ". Charts, and the state of any past day: " a href=(scope.url("history")) { "History" } "."
            }
        }
    })
}

/// The figures of the Overview, drawn: nothing here that the tiles and the
/// table do not say, and nothing read beyond what they read
fn overview_charts(f: &crate::deadlines::Figures, last: &str, delays: &[String; 5]) -> Markup {
    let (open, overdue, resolved, took) = (f.open.bands(), f.overdue.bands(), f.resolved.bands(), f.resolved_avg_days.bands());
    if f.open.total == 0 && f.resolved.total == 0 {
        return html! {};
    }
    let per_severity = |value: &dyn Fn(usize) -> i64| -> Vec<Segment> {
        charts::SEVERITIES.iter().enumerate().map(|(i, (_, label, color))| Segment::new(*label, value(i), *color)).collect()
    };
    let in_time = [Segment::new("In time", 0, "st-closed"), Segment::new("Overdue", 0, "sev-critical")];
    let deadlines: Vec<(String, Vec<Segment>)> = charts::SEVERITIES
        .iter()
        .enumerate()
        .map(|(i, (_, label, _))| {
            // Beside the severity, the days its remediation deadline gives
            (format!("{label} · {}", delays[i]), vec![Segment::new("In time", *open[i] - *overdue[i], "st-closed"), Segment::new("Overdue", *overdue[i], "sev-critical")])
        })
        .collect();
    let single = |values: Vec<Segment>| -> Vec<(String, Vec<Segment>)> { values.into_iter().map(|s| (s.label.clone(), vec![s])).collect() };
    html! {
        div.charts.figures {
            div.card {
                h3 { "Open, by severity" }
                (charts::donut(&per_severity(&|i| *open[i]), "open"))
            }
            div.card {
                h3 { "Open: in time or overdue" }
                (charts::stacked_rows(&deadlines, &in_time))
            }
            div.card {
                h3 { "Average time to resolve " small { "days, last " (last) } }
                (charts::stacked_rows(&single(per_severity(&|i| took[i].map_or(0, |days| days.round() as i64))), &[]))
            }
            div.card {
                h3 { "Resolved " small { "last " (last) } }
                // What was resolved, in the colour of what is closed: the colours of the severities are those of what is open
                (charts::stacked_rows(&single(charts::SEVERITIES.iter().enumerate().map(|(i, (_, label, _))| Segment::new(*label, *resolved[i], "st-closed")).collect()), &[]))
            }
        }
    }
}

// ==========================================
// Breakdown charts of the state of a day (History)
// ==========================================

/// Entries of a day counted per project, status and severity
struct Breakdown {
    /// [`GONE`] for a project that no longer exists
    project_id: i64,
    status: String,
    /// A key of `charts::SEVERITIES`
    severity: &'static str,
    count: i64,
}

/// Stands for the projects deleted since the day shown
const GONE: i64 = -1;

fn count(breakdown: &[Breakdown], filter: impl Fn(&Breakdown) -> bool) -> i64 {
    breakdown.iter().filter(|b| filter(b)).map(|b| b.count).sum()
}

/// Rows of the state of a day that the list shows
const STATE_ROWS: usize = 500;

/// The state of a day, digested as its entries are read: what the tiles and
/// the charts count, and the first rows of the list in its order. What it
/// keeps does not grow with the number of entries.
struct DayState<'a> {
    scope: &'a Scope,
    listing: &'a Listing,
    /// Entries per project ([`GONE`]: deleted since), status and severity band (today's)
    counts: BTreeMap<(i64, String, usize), i64>,
    /// To review and known exploited
    exploited: i64,
    /// To review, per application
    per_app: BTreeMap<String, i64>,
    total: usize,
    /// Entries the filter keeps
    matched: usize,
    /// The first rows of the list, in its order
    rows: FirstRows<StateItem>,
}

impl<'a> DayState<'a> {
    fn new(scope: &'a Scope, listing: &'a Listing) -> Self {
        DayState { scope, listing, counts: BTreeMap::new(), exploited: 0, per_app: BTreeMap::new(), total: 0, matched: 0, rows: FirstRows::new(STATE_ROWS) }
    }

    fn add(&mut self, item: StateItem) {
        let e = &item.event;
        let project = self
            .scope
            .summaries
            .iter()
            // A project created since under the name of a deleted one is another project
            .find(|p| !e.project_deleted && p.org == e.org && p.name == e.project)
            .map_or(GONE, |p| p.id);
        *self.counts.entry((project, item.status.clone(), band(e.cvss))).or_default() += 1;
        if item.status == "untreated" {
            self.exploited += i64::from(e.kev);
            match self.per_app.get_mut(&e.app_name) {
                Some(count) => *count += 1,
                None => {
                    self.per_app.insert(e.app_name.clone(), 1);
                }
            }
        }
        self.total += 1;
        if self.listing.keeps(|| state_text(&item)) {
            self.matched += 1;
            let listing = self.listing;
            self.rows.push(item, |a, b| state_order(listing, a, b));
        }
    }

    /// To call once every entry is read
    fn cut(&mut self) {
        let listing = self.listing;
        self.rows.cut(|a, b| state_order(listing, a, b));
    }

    fn breakdown(&self) -> Vec<Breakdown> {
        self.counts
            .iter()
            .map(|((project_id, status, band), count)| Breakdown { project_id: *project_id, status: status.clone(), severity: BANDS[*band], count: *count })
            .collect()
    }
}

/// The order of the list of a state: the chosen column, then to review first and by urgency
fn state_order(listing: &Listing, a: &StateItem, b: &StateItem) -> std::cmp::Ordering {
    listing.order(a, b, state_key).then_with(|| StateItem::by_urgency(a, b))
}

/// What the filter of the state of a day searches
fn state_text(i: &StateItem) -> String {
    format!(
        "{} {} {} {} {} {}",
        i.event.cve_id,
        i.event.app_name,
        i.event.project,
        charts::status_label(&i.status),
        i.event.actor,
        i.event.justification()
    )
}

/// The columns the state of a day is sorted on
fn state_key(i: &StateItem, column: &str) -> Option<SortKey> {
    match column {
        "cve" => Some(SortKey::text(&i.event.cve_id)),
        "cvss" => Some(SortKey::opt(i.event.cvss)),
        "app" => Some(SortKey::text(&i.event.app_name)),
        "project" => Some(SortKey::text(&i.event.project)),
        "status" => Some(SortKey::text(&i.status)),
        "since" => Some(SortKey::text(&i.event.at)),
        "by" => Some(SortKey::text(&i.event.actor)),
        _ => None,
    }
}

/// `*` scope: projects are told apart by color; severity levels are separate bars
fn breakdown_charts_all(scope: &Scope, breakdown: &[Breakdown]) -> Markup {
    let slots = &scope.slots;
    let mut projects: Vec<(i64, String)> = scope.summaries.iter().map(|p| (p.id, p.name.clone())).collect();
    projects.sort_by_key(|(id, _)| *id);
    if breakdown.iter().any(|b| b.project_id == GONE) {
        projects.push((GONE, "Deleted projects".to_string()));
    }
    let color = |id: i64| charts::project_color(slots.get(&id).copied().unwrap_or(usize::MAX));

    // One segment per project (those beyond the palette share "Other")
    let per_project = |filter: &dyn Fn(&Breakdown) -> bool| -> Vec<Segment> {
        let mut segments: Vec<Segment> = Vec::new();
        for (id, name) in &projects {
            let value = count(breakdown, |b| b.project_id == *id && filter(b));
            let key = color(*id);
            if key == "other" {
                match segments.iter_mut().find(|s| s.color == "other") {
                    Some(other) => other.value += value,
                    None => segments.push(Segment::new("Other projects", value, "other")),
                }
            } else {
                segments.push(Segment::new(name.clone(), value, key));
            }
        }
        segments
    };
    let by_project = per_project(&|b| b.status == "untreated");
    let by_severity: Vec<(String, Vec<Segment>)> = charts::SEVERITIES
        .iter()
        .map(|(key, label, _)| {
            (
                label.to_string(),
                per_project(&|b| b.status == "untreated" && b.severity == *key),
            )
        })
        .collect();
    let by_status: Vec<(String, Vec<Segment>)> = projects
        .iter()
        .map(|(id, name)| {
            (
                views::truncate(name, 16),
                charts::STATUSES
                    .iter()
                    .map(|(key, label, class)| {
                        Segment::new(*label, count(breakdown, |b| b.project_id == *id && b.status == *key), *class)
                    })
                    .collect(),
            )
        })
        .collect();
    let status_legend: Vec<Segment> = charts::STATUSES
        .iter()
        .map(|(key, label, class)| Segment::new(*label, count(breakdown, |b| b.status == *key), *class))
        .collect();

    html! {
        div.charts {
            div.card {
                h3 { "To review, by project" }
                (charts::donut(&by_project, "to review"))
            }
            div.card {
                h3 { "To review, by severity " small { "— colored by project" } }
                (charts::stacked_rows(&by_severity, &by_project))
            }
            div.card {
                h3 { "All tracked CVEs, by project and status" }
                (charts::stacked_rows(&by_status, &status_legend))
            }
        }
    }
}

/// One project: severity levels are told apart by color
fn breakdown_charts_project(scope: &Scope, breakdown: &[Breakdown], per_app: &BTreeMap<String, i64>) -> Markup {
    let by_severity: Vec<Segment> = charts::SEVERITIES
        .iter()
        .map(|(key, label, class)| {
            Segment::new(*label, count(breakdown, |b| b.status == "untreated" && b.severity == *key), *class)
        })
        .collect();
    let by_status: Vec<Segment> = charts::STATUSES
        .iter()
        .map(|(key, label, class)| Segment::new(*label, count(breakdown, |b| b.status == *key), *class))
        .collect();
    let slot = scope
        .project_id()
        .and_then(|id| scope.slots.get(&id).copied())
        .unwrap_or(0);
    let mut apps: Vec<(&str, i64)> = per_app.iter().map(|(name, count)| (name.as_str(), *count)).collect();
    apps.sort_by(|a, b| b.1.cmp(&a.1));
    let by_app: Vec<(String, Vec<Segment>)> = apps
        .iter()
        .take(10)
        .map(|(name, untreated)| (views::truncate(name, 16), vec![Segment::new("to review", *untreated, charts::project_color(slot))]))
        .collect();
    html! {
        div.charts {
            div.card {
                h3 { "To review, by severity" }
                (charts::donut(&by_severity, "to review"))
            }
            div.card {
                h3 { "All tracked CVEs, by status" }
                (charts::donut(&by_status, "tracked"))
            }
            div.card {
                h3 { "To review, by application" }
                @if by_app.is_empty() { p.muted { "Nothing to review." } } @else { (charts::stacked_rows(&by_app, &[])) }
            }
        }
    }
}

// ==========================================
// Vulnerabilities: to review by default, decided on request
// ==========================================

fn vulnerabilities(db: &Database, user: &Account, scope: &Scope, q: &ProductQuery) -> Result<Markup, AppError> {
    let show = nonempty(&q.show);
    let handled = show.as_deref() == Some("handled");
    let overdue = show.as_deref() == Some("overdue");
    // Narrowed to one application or one severity, as the figures of the other views link to it
    let app = nonempty(&q.app);
    let severity = nonempty(&q.severity).and_then(|key| charts::SEVERITIES.iter().find(|(known, _, _)| *known == key));
    let machine = nonempty(&q.machine);
    let narrowed = app.is_some() || severity.is_some() || machine.is_some();
    // By application: asked for, or by itself once the list to review is long. Never for
    // one application, nor for what is decided
    let by = nonempty(&q.by);
    let may_group = !handled && app.is_none() && by.as_deref() != Some("cve");
    // What is narrowed or counted afterwards is read whole, so that nothing is cut before
    let mut items = if overdue { scope.overdue(db, user)? } else { scope.triage(db, user, handled, if narrowed || may_group { -1 } else { 2000 })? };
    if let Some(app) = &app {
        items.retain(|i| i.app_name == *app);
    }
    if let Some((key, _, _)) = severity {
        items.retain(|i| BANDS[band(i.cvss)] == *key);
    }
    if let Some(machine) = &machine {
        items.retain(|i| i.machines.iter().any(|name| name == machine));
    }
    let grouped = may_group && (by.as_deref() == Some("app") || items.len() > GROUP_FROM);
    let groups = if grouped { by_application(&items) } else { Vec::new() };
    items.truncate(2000);
    // The narrowing stays when switching between the three lists
    // The severity and the machine stay when one application is opened from the list by application
    let kept = format!(
        "{}{}",
        severity.map(|(key, _, _)| format!("&severity={key}")).unwrap_or_default(),
        machine.as_ref().map(|machine| format!("&machine={}", enc(machine))).unwrap_or_default()
    );
    let narrowing = format!("{}{kept}", app.as_ref().map(|app| format!("&app={}", enc(app))).unwrap_or_default());
    let shown = if overdue { "&show=overdue" } else if handled { "&show=handled" } else { "" };
    if grouped {
        return Ok(applications_to_review(scope, groups, shown, &kept, severity.map(|(_, label, _)| *label), machine.as_deref(), overdue));
    }
    let total = items.len();
    // Default order: the most severe first (#153; at the same score, the known exploited ones lead);
    // the most overdue first among the overdue
    let listing = if overdue { Listing::from_page("due", false) } else { Listing::from_page("cvss", true) };
    listing.apply(&mut items, views::triage_text, views::triage_key);
    let base = scope.url("vulnerabilities");
    // One project follows the delays of its organization; "all projects" may mix several
    let delays = match &scope.project {
        Some((org, _)) => db.org_delays(org.id)?,
        None => db.instance_delays()?,
    };
    Ok(html! {
        div.chips {
            a href={ (base) (narrowing) } class=[(!handled && !overdue).then_some("active")] { "To review" }
            a href={ (base) "&show=overdue" (narrowing) } class=[overdue.then_some("active")] { "Overdue" }
            a href={ (base) "&show=handled" (narrowing) } class=[handled.then_some("active")] { "Decided (accepted, closed, not applicable)" }
        }
        @if narrowed {
            p.narrowed {
                "Only "
                @if let Some(app) = &app { "the application " strong { (app) } }
                @if app.is_some() && severity.is_some() { ", " }
                @if let Some((_, label, _)) = severity { "the CVEs of severity " strong { (label) } }
                @if (app.is_some() || severity.is_some()) && machine.is_some() { ", " }
                @if let Some(machine) = &machine { "what the machine " strong { (machine) } " reports" }
                " · " a href={ (base) (shown) } { "Show all" }
            }
        }
        @if may_group {
            div.chips.by {
                a href={ (base) (shown) (narrowing) "&by=app" } { "By application" }
                a.active href={ (base) (shown) (narrowing) "&by=cve" } { "By CVE" }
            }
        }
        (listing.filter_box("Filter: CVE, application, project, text…", items.len(), total))
        @if handled {
            table.list.fit.decided {
                @let show_machine = views::reported_by_machines(&items);
                (views::triage_columns(scope.all(), show_machine, "decision"))
                thead {
                    tr {
                        (listing.th("cve", "CVE")) (listing.th("cvss", "CVSS")) (listing.th("app", "Application"))
                        @if show_machine { (listing.th("machine", "Machine")) }
                        @if scope.all() { (listing.th("project", "Project")) }
                        (listing.th("status", "Decision")) th {}
                    }
                }
                tbody {
                    @for item in &items {
                        tr {
                            td.cve {
                                a href={ "/cve/" (enc(&item.cve_id)) } { (item.cve_id) }
                                @if item.kev { " " span.tag.kev { "KEV" } }
                                @if item.version_unknown { " " span.tag.warn title="No source gives the versions this CVE affects: the application is kept out of caution. Read the CVE before deciding." { "version not given" } }
                            }
                            td.nowrap.cvss { (views::cvss_badge(item.cvss)) }
                            td.app { (item.app_name) " " span.muted { (item.app_version.as_deref().unwrap_or("")) } @if !item.group.is_empty() { div { span.tag title="Group of inventory sources this decision holds for" { (item.group) } } } }
                            @if show_machine { (views::machines_cell(item)) }
                            @if scope.all() { td.project { a href=(product_url(Some((&item.org, &item.project)), "vulnerabilities")) title=(item.project) { (item.project) } } }
                            td {
                                (status_badge(&item.status))
                                @if let Some(until) = &item.accepted_until { div.muted.nowrap title="Last day the acceptance holds: the entry then goes back to review" { "until " (until) } }
                            }
                            td.right.actions {
                                @if scope.can_in(&item.org, &item.project, Permission::Triage) { (triage_actions(item)) }
                            }
                        }
                    }
                    @if items.is_empty() { tr { td colspan=(5 + usize::from(scope.all()) + usize::from(show_machine)) .muted { "No decision yet." } } }
                }
            }
            p.muted { "Who decided what, and why: see " a href=(scope.url("audit")) { "Audit" } "." }
        } @else {
            @if overdue && total == 0 { p.muted { "No entry to review is past its deadline." } }
            (views::triage_table(&items, scope.all(), Some(&listing), |item| {
                if scope.can_in(&item.org, &item.project, Permission::Triage) { triage_actions(item) } else { html! {} }
            }))
            p.muted {
                strong { "Close" } " once fixed · " strong { "Accept risk" } " to keep it knowingly, with a justification, until a day if it is to be evaluated again · "
                strong { "Not applicable" } " if it does not concern your deployment."
            }
            p.muted {
                strong { "Due" } ": time left to decide, counted from the detection of the entry"
                @if scope.all() { " with the delays of the organization of each project" }
                ". Any decision stops it."
                (views::info(html! {
                    @if scope.all() { "Delays of the instance, which an organization may replace for its projects: " }
                    (delays.critical) " days for a critical CVE, " (delays.high) " for high, " (delays.medium) " for medium, "
                    (delays.low) " for low. A CVE without a score follows the medium delay. A CVE known to be exploited (KEV) is due in "
                    (delays.kev) " days when that is shorter. Reopening an entry or changing the version of the application does not move its deadline."
                }))
            }
        }
    })
}

/// From how many entries the list to review is shown by application unless
/// asked otherwise: an upgrade closes the entries of a package together
const GROUP_FROM: usize = 100;

/// An application with what is to review on it
struct AppGroup {
    org: String,
    project: String,
    name: String,
    version: Option<String>,
    group: String,
    machines: Vec<String>,
    cves: usize,
    /// The CVE with the highest score (a known exploited one first at the same score), and that score
    worst_cve: String,
    worst: Option<f64>,
    worst_kev: bool,
    kev: usize,
    late: usize,
}

/// The entries, counted by application (one line per project, name, version
/// and group), the highest score first (#153); at the same score the known
/// exploited ones lead, then the number of CVEs
fn by_application(items: &[TriageItem]) -> Vec<AppGroup> {
    let mut groups: Vec<AppGroup> = Vec::new();
    let mut index: HashMap<(&str, &str, &str, Option<&str>, &str), usize> = HashMap::new();
    for item in items {
        let key = (item.org.as_str(), item.project.as_str(), item.app_name.as_str(), item.app_version.as_deref(), item.group.as_str());
        let at = *index.entry(key).or_insert_with(|| {
            groups.push(AppGroup {
                org: item.org.clone(),
                project: item.project.clone(),
                name: item.app_name.clone(),
                version: item.app_version.clone(),
                group: item.group.clone(),
                machines: item.machines.clone(),
                cves: 0,
                worst_cve: item.cve_id.clone(),
                worst: item.cvss,
                worst_kev: item.kev,
                kev: 0,
                late: 0,
            });
            groups.len() - 1
        });
        let group = &mut groups[at];
        group.cves += 1;
        group.kev += usize::from(item.kev);
        group.late += usize::from(item.deadline.is_some_and(|d| d.is_overdue()));
        let (held, this) = (group.worst.unwrap_or(-1.0), item.cvss.unwrap_or(-1.0));
        if this > held || (this == held && item.kev && !group.worst_kev) {
            (group.worst_cve, group.worst, group.worst_kev) = (item.cve_id.clone(), item.cvss, item.kev);
        }
    }
    groups.sort_by(|a, b| {
        b.worst.unwrap_or(-1.0).total_cmp(&a.worst.unwrap_or(-1.0))
            .then((b.kev > 0).cmp(&(a.kev > 0)))
            .then(b.cves.cmp(&a.cves))
            .then(a.name.cmp(&b.name))
    });
    groups
}

/// The list to review by application: one line each, which opens its CVEs
fn applications_to_review(scope: &Scope, mut groups: Vec<AppGroup>, shown: &str, narrowing: &str, severity: Option<&str>, machine: Option<&str>, overdue: bool) -> Markup {
    let base = scope.url("vulnerabilities");
    let (total, entries) = (groups.len(), groups.iter().map(|g| g.cves).sum::<usize>());
    // No column chosen: the order above, shown as what it is, the highest score first
    let listing = Listing::from_page("cvss", true);
    let chosen = PAGE.try_with(|c| c.path.contains("sort=")).unwrap_or(false);
    listing.apply(
        &mut groups,
        |g| format!("{} {} {} {} {}", g.name, g.version.as_deref().unwrap_or(""), g.group, g.project, g.machines.join(" ")),
        |g, key| match key {
            "app" => Some(SortKey::text(&g.name)),
            "machine" => Some(SortKey::text(g.machines.join(" "))),
            "project" => Some(SortKey::text(&g.project)),
            "cves" => Some(SortKey::num(g.cves as f64)),
            // The default order already is by score, with what breaks the ties
            "cvss" if chosen => Some(SortKey::opt(g.worst)),
            "kev" => Some(SortKey::num(g.kev as f64)),
            "late" => Some(SortKey::num(g.late as f64)),
            _ => None,
        },
    );
    let show_machine = groups.iter().any(|g| !g.machines.is_empty());
    html! {
        div.chips {
            a href={ (base) (narrowing) } class=[(!overdue).then_some("active")] { "To review" }
            a href={ (base) "&show=overdue" (narrowing) } class=[overdue.then_some("active")] { "Overdue" }
            a href={ (base) "&show=handled" (narrowing) } { "Decided (accepted, closed, not applicable)" }
        }
        @if severity.is_some() || machine.is_some() {
            p.narrowed {
                "Only "
                @if let Some(label) = severity { "the CVEs of severity " strong { (label) } }
                @if severity.is_some() && machine.is_some() { ", " }
                @if let Some(machine) = machine { "what the machine " strong { (machine) } " reports" }
                " · " a href={ (base) (shown) } { "Show all" }
            }
        }
        div.chips.by {
            a.active href={ (base) (shown) (narrowing) "&by=app" } { "By application" }
            a href={ (base) (shown) (narrowing) "&by=cve" } { "By CVE" }
        }
        (listing.filter_box("Filter: application, version, machine, project…", groups.len(), total))
        table.list.fit.byapp {
            (views::columns(if show_machine { "- machine project cve cvss num fig num" } else { "- project cve cvss num fig num" }, scope.all()))
            thead {
                tr {
                    (listing.th("app", "Application"))
                    @if show_machine { (listing.th("machine", "Machine")) }
                    @if scope.all() { (listing.th("project", "Project")) }
                    th { "Worst CVE" } (listing.th("cvss", "CVSS")) (listing.th("cves", "Others")) (listing.th("kev", "KEV")) (listing.th("late", "Overdue"))
                }
            }
            tbody {
                @for g in &groups {
                    @let cves = format!("{}&app={}{shown}{}&by=cve", product_url(Some((&g.org, &g.project)), "vulnerabilities"), enc(&g.name), narrowing);
                    tr {
                        td.app {
                            a href=(cves) title="The CVEs of this application" { (g.name) } " " span.muted { (g.version.as_deref().unwrap_or("")) }
                            @if !g.group.is_empty() { " " span.tag title="Group of inventory sources its decisions hold for" { (g.group) } }
                        }
                        @if show_machine {
                            td.machine.nowrap title=(g.machines.join(", ")) {
                                @if let Some(first) = g.machines.first() { (first) }
                                @if g.machines.len() > 1 { " " span.muted { "+" (g.machines.len() - 1) } }
                            }
                        }
                        @if scope.all() { td.project { a href=(product_url(Some((&g.org, &g.project)), "vulnerabilities")) title=(g.project) { (g.project) } } }
                        td.cve { a href={ "/cve/" (enc(&g.worst_cve)) } { (g.worst_cve) } }
                        td.nowrap.cvss { (views::cvss_badge(g.worst)) }
                        td.num { @if g.cves > 1 { a href=(cves) title="Every CVE of this application" { "+" (g.cves - 1) } } }
                        td.num { @if g.kev > 0 { span.tag.kev title="Known to be exploited" { (g.kev) } } }
                        td.num { @if g.late > 0 { span.tag.late title="Past their remediation deadline" { (g.late) } } }
                    }
                }
                @if groups.is_empty() { tr { td colspan=(6 + usize::from(scope.all()) + usize::from(show_machine)) .muted { "Nothing to review." } } }
            }
        }
        p.muted {
            (entries) " " (if entries == 1 { "entry" } else { "entries" }) " to review on " (total) " " (if total == 1 { "application" } else { "applications" })
            ": each line gives the CVE with the highest score and how many others there are. An upgrade closes the entries of an "
            "application together; decisions are taken on its CVEs, opened by its name."
        }
    }
}

// ==========================================
// Applications & subscriptions
// ==========================================

/// "+" button at the top of a view, opening the form that adds to it. A
/// `details` element: it opens without JavaScript.
pub(super) fn add_button(label: &str, form: Markup) -> Markup {
    html! {
        details.add {
            summary { span.plus aria-hidden="true" { "+" } (label) }
            (form)
        }
    }
}

/// Project an addition goes to: the selected one, or at the `*` scope a
/// choice among those the user may manage. The server checks the right again
/// on the project it receives.
fn project_field(scope: &Scope, projects: &[&ProjectSummary]) -> Markup {
    let several_orgs = projects.iter().any(|p| Some(&p.org) != projects.first().map(|first| &first.org));
    html! {
        @if let Some(id) = scope.project_id() {
            input type="hidden" name="project_id" value=(id);
        } @else {
            label {
                "Project"
                select name="project_id" required {
                    @for p in projects {
                        option value=(p.id) { (p.name) @if several_orgs { " · " (p.org) } }
                    }
                }
            }
        }
    }
}

/// Said in place of the "+" button to who cannot add anything
fn cannot_add(scope: &Scope, what: &str) -> Markup {
    html! {
        p.muted {
            @if scope.summaries.is_empty() {
                a href="/projects" { "Create a project" } " to add " (what) "."
            } @else if scope.all() {
                "Adding " (what) " takes the owner or editor role, which you hold in none of your projects."
            } @else {
                "Adding " (what) " takes the owner or editor role in this project."
            }
        }
    }
}

fn applications(
    db: &Database,
    st: &super::AppState,
    user: &Account,
    scope: &Scope,
    q: &ProductQuery,
) -> Result<Markup, AppError> {
    let mut apps = scope.applications(db, user)?;
    // A machine reports hundreds of packages: those without anything to review are hidden unless asked
    let quiet = apps.iter().filter(|a| !a.group.is_empty() && a.untreated == 0).count();
    let show_quiet = q.show.as_deref() == Some("quiet") || quiet <= 30;
    if !show_quiet {
        apps.retain(|a| a.group.is_empty() || a.untreated > 0);
    }
    let total = apps.len();
    let listing = Listing::from_page("name", false);
    listing.apply(
        &mut apps,
        |a| format!("{} {} {} {} {} {}", a.name, a.vendor.as_deref().unwrap_or(""), a.version.as_deref().unwrap_or(""), a.project, a.group, a.sources.join(" ")),
        |a, column| match column {
            "name" => Some(SortKey::text(&a.name)),
            "vendor" => Some(SortKey::text(a.vendor.as_deref().unwrap_or(""))),
            "version" => Some(SortKey::text(a.version.as_deref().unwrap_or(""))),
            "project" => Some(SortKey::text(&a.project)),
            "group" => Some(SortKey::text(&a.group)),
            "review" => Some(SortKey::num(a.untreated as f64)),
            _ => None,
        },
    );
    let manage = scope.can(Permission::ManageProjects);
    let back = current_path();
    let targets = scope.manageable();
    Ok(html! {
        p.muted { "Applications you run, with the deployed version. They are rescanned after every sync; changing the version closes the CVEs it fixes." }
        @if targets.is_empty() { (cannot_add(scope, "applications")) } @else {
            (add_button("Add an application", html! {
                form.stack method="post" action="/applications" {
                    input type="hidden" name="back" value=(back);
                    (project_field(scope, &targets))
                    label { "Product" input type="text" name="name" placeholder="e.g. vaultwarden" maxlength="100" required; }
                    label { "Version" input type="text" name="version" placeholder="e.g. 1.37.4" maxlength="64"; }
                    label { "Vendor (optional)" input type="text" name="vendor" placeholder="e.g. openbsd" maxlength="100"; }
                    label {
                        "Package ecosystem (optional)"
                        select name="ecosystem" title="Package ecosystem, to also match the advisories of its package" {
                            option value="" { "no package ecosystem" }
                            @for ecosystem in crate::db::watchlist::PACKAGE_ECOSYSTEMS { option value=(ecosystem) { (ecosystem) } }
                        }
                    }
                    button type="submit" { "Add and scan" }
                }
                p.muted {
                    "Use the product and vendor names of the " a href="/vendors" { "CVE database" }
                    " (e.g. product " code { "openssh" } ", vendor " code { "openbsd" } "): the product is matched exactly, case and separators aside. With a vendor (written as the CVE database writes it; " code { "sudo" } " also stands for " code { "sudo_project" } "), only its products are matched, including those named after the application (" code { "nginx_open_source" } " for " code { "nginx" } "). "
                    "A package ecosystem also matches the advisories published for the package of that name (Go module, npm or PyPI package, crate, Maven artifact), "
                    "which is the only way to follow software the NVD does not describe. "
                    "An application marked " em { "unknown to the sources" } " has no CVE recorded under its name at any version."
                }
            }))
        }
        (listing.filter_box("Filter: application, version, group, source…", apps.len(), total))
        @if !show_quiet {
            p.muted {
                (quiet) " packages reported by inventory sources have nothing to review and are hidden. "
                a href={ (current_path()) (if current_path().contains('?') { "&" } else { "?" }) "show=quiet" } { "Show them" }
            }
        }
        // The version fields and the save buttons of the table all belong to this form, which
        // holds nothing else: one field saved alone or every changed one, by the same request
        @if let (true, Some((org, project))) = (manage, &scope.project) {
            form #versions method="post" action={ "/orgs/" (enc(&org.name)) "/projects/" (enc(&project.name)) "/applications/versions" } {
                input type="hidden" name="back" value=(back);
            }
        }
        table.list.fit {
            // Without the right to change them there is no version field and no button: their columns shrink
            (views::columns(if manage { "name - version - project kind act" } else { "name - kind - project kind check" }, scope.all()))
            thead {
                tr {
                    (listing.th("name", "Application")) (listing.th("vendor", "Vendor")) (listing.th("version", "Version"))
                    (listing.th("group", "Group / sources"))
                    @if scope.all() { (listing.th("project", "Project")) }
                    (listing.th("review", "To review"))
                    th.right {
                        // The first button of the form: the one Enter presses in a version field
                        @if manage && apps.iter().any(|app| app.group.is_empty()) {
                            button.icon.labelled type="submit" form="versions" title="Update every version changed in the list" {
                                (views::icon("save")) " all"
                            }
                        }
                    }
                }
            }
            tbody {
                @for app in &apps {
                    @let base = format!("/orgs/{}/projects/{}/applications/{}", enc(&app.org), enc(&app.project), app.id);
                    tr {
                        td { (app.name) @if let Some(ecosystem) = &app.ecosystem { " " span.tag { (ecosystem) } } }
                        td { (app.vendor.as_deref().unwrap_or("—")) }
                        td {
                            @if manage && app.group.is_empty() {
                                input type="text" form="versions" name={ "v" (app.id) } value=[app.version.as_deref()] size="12" maxlength="64"
                                    required aria-label={ "Version of " (app.name) };
                            } @else { (app.version.as_deref().unwrap_or("—")) }
                        }
                        td {
                            @if app.group.is_empty() { span.muted { "added by hand" } } @else {
                                span.tag { (app.group) } " "
                                span.muted title=(app.sources.join(", ")) {
                                    @if app.sources.len() == 1 { (app.sources[0]) } @else { (app.sources.len()) " sources" }
                                }
                            }
                        }
                        @if scope.all() { td.project { a href=(product_url(Some((&app.org, &app.project)), "applications")) title=(app.project) { (app.project) } } }
                        td {
                            (app.untreated)
                            @if app.known_cves == Some(0) {
                                " " span.tag.warn title="No source holds a CVE under this name: nothing can be matched. Check the product name and vendor against the CVE database, or give the package ecosystem." { "unknown to the sources" }
                                // The advisories of the package ecosystems may know it: one click attaches it
                                @if manage && app.group.is_empty() && app.ecosystem.is_none() {
                                    @for candidate in db.package_candidates(&app.name)? {
                                        form.inline.candidate method="post" action={ (base) "/ecosystem" } {
                                            input type="hidden" name="back" value=(back);
                                            input type="hidden" name="ecosystem" value=(candidate.ecosystem);
                                            button.small.secondary type="submit"
                                                title={ "Follow the advisories of the " (candidate.ecosystem) " package " (candidate.package) " (" (candidate.cves) " CVE" @if candidate.cves != 1 { "s" } " known). Check that it is the software you run." } {
                                                "follow " (candidate.ecosystem) " · " (candidate.package)
                                            }
                                        }
                                    }
                                }
                            } @else if let (0, Some(known)) = (app.untreated, app.known_cves) {
                                " " span.muted title="CVEs the sources hold under this name, whatever the version" { "of " (known) " known" }
                            }
                        }
                        td.right.icons {
                            @if manage && app.group.is_empty() {
                                button.icon type="submit" form="versions" name="only" value=(app.id)
                                    title="Update the version" aria-label={ "Update the version of " (app.name) } { (views::icon("save")) }
                                form.inline method="post" action={ (base) "/delete" } {
                                    input type="hidden" name="back" value=(back);
                                    button.icon.danger type="submit" title="Remove" aria-label={ "Remove " (app.name) } { (views::icon("trash")) }
                                }
                            }
                        }
                    }
                }
                @if apps.is_empty() { tr { td colspan="7" .muted { "No application tracked yet." } } }
            }
        }
        @if scope.all() {
            p.muted { "Select a project in the menu to update or remove applications, and to connect an inventory source." }
        }
        @if let Some((org, project)) = &scope.project {
            (super::inventory::project_section(db, st, org, project, q.show.as_deref(), q.new.as_deref())?)
        }
    })
}

fn subscriptions(db: &Database, user: &Account, scope: &Scope) -> Result<Markup, AppError> {
    let mut subs = scope.subscriptions(db, user)?;
    let total = subs.len();
    let listing = Listing::from_page("vendor", false);
    listing.apply(
        &mut subs,
        |s| format!("{} {} {}", s.vendor, s.product, s.project),
        |s, column| match column {
            "vendor" => Some(SortKey::text(&s.vendor)),
            "product" => Some(SortKey::text(&s.product)),
            "project" => Some(SortKey::text(&s.project)),
            _ => None,
        },
    );
    let manage = scope.can(Permission::ManageProjects);
    let targets = scope.manageable();
    Ok(html! {
        p.muted { "Every change on a CVE of these vendors or products is recorded in the project's history and sent to its notifications." }
        @if targets.is_empty() { (cannot_add(scope, "subscriptions")) } @else {
            (add_button("Add a subscription", html! {
                form.stack method="post" action="/subscriptions" {
                    input type="hidden" name="action" value="subscribe";
                    // Back to the page the form is on, at the scope it was opened from
                    input type="hidden" name="back" value=(if scope.all() { "all" } else { "project" });
                    (project_field(scope, &targets))
                    label { "Vendor" input type="text" name="vendor" placeholder="e.g. openbsd" maxlength="200" required; }
                    label { "Product (empty: every product of the vendor)" input type="text" name="product" placeholder="e.g. openssh" maxlength="200"; }
                    button type="submit" { "Subscribe" }
                }
                p.muted {
                    "Names must match the CVE database exactly. Easier: "
                    a href={ "/vendors" @if let Some(id) = scope.project_id() { "?project=" (id) } } { "browse vendors and products" }
                    " and subscribe from there."
                }
            }))
        }
        @if total == 0 {
            // An empty list read as a failure: say what belongs here, and what does not
            div.card.notice {
                p { strong { "No subscription yet." } }
                p {
                    "A subscription follows a vendor, or one product of a vendor, " strong { "without a version" }
                    ": every change on one of its CVEs goes into the daily report of the project and is sent to its notifications."
                }
                p {
                    "It is not a tracked application. An " a href=(scope.url("applications")) { "application" }
                    " has a name and a " strong { "version" } ": it is matched against the CVEs affecting that version, and feeds the list of "
                    a href=(scope.url("vulnerabilities")) { "vulnerabilities" } " to decide on. To know what affects what you run, add it to the "
                    a href=(scope.url("applications")) { "applications" } "; subscribe to be told of everything published about a vendor or a product."
                }
                @if !targets.is_empty() { p.muted { "Use the “+ Add a subscription” button above to subscribe." } }
            }
        } @else {
        (listing.filter_box("Filter: vendor, product…", subs.len(), total))
        table.list.fit {
            (views::columns("- - project act", scope.all()))
            thead {
                tr {
                    (listing.th("vendor", "Vendor")) (listing.th("product", "Product"))
                    @if scope.all() { (listing.th("project", "Project")) }
                    th {}
                }
            }
            tbody {
                @for s in &subs {
                    tr {
                        td { a href={ "/vendors/" (enc(&s.vendor)) "?project=" (s.project_id) } { (s.vendor) } }
                        td {
                            @if s.product.is_empty() { span.muted { "all products" } } @else {
                                a href={ "/cve?vendor=" (enc(&s.vendor)) "&product=" (enc(&s.product)) } { (s.product) }
                            }
                        }
                        @if scope.all() { td.project { a href=(product_url(Some((&s.org, &s.project)), "subscriptions")) title=(s.project) { (s.project) } } }
                        td.right {
                            @if manage {
                                form.inline method="post" action="/subscriptions" {
                                    input type="hidden" name="project_id" value=(s.project_id);
                                    input type="hidden" name="vendor" value=(s.vendor);
                                    input type="hidden" name="product" value=(s.product);
                                    input type="hidden" name="action" value="unsubscribe";
                                    input type="hidden" name="back" value="project";
                                    button.small.secondary type="submit" { "Unsubscribe" }
                                }
                            }
                        }
                    }
                }
                @if subs.is_empty() { tr { td colspan="4" .muted { "No subscription matches." } } }
            }
        }
        }
        @if scope.all() && total > 0 {
            p.muted { "Select a project in the menu to unsubscribe." }
        }
    })
}

// ==========================================
// Overdue: what is late, where, and since when
// ==========================================

/// Monday of the week of a day
fn week_of(day: NaiveDate) -> NaiveDate {
    day - Duration::days(i64::from(day.weekday().num_days_from_monday()))
}

/// Overdue entries of one application
struct LateApp {
    org: String,
    project: String,
    name: String,
    count: i64,
    total_days: i64,
    worst: i64,
}

impl LateApp {
    fn average(&self) -> f64 {
        (self.total_days as f64 / self.count as f64 * 10.0).round() / 10.0
    }
}

/// What is overdue today — where, and since when — and how many entries
/// were overdue at the end of each day of a window, counted one entry at a
/// time: what it keeps is a line per application, per week and per day.
struct Lateness {
    today: NaiveDate,
    per_day: OverduePerDay,
    /// Per organization, project and application
    apps: BTreeMap<(String, String, String), LateApp>,
    /// Per Monday: overdue entries detected that week, and due that week
    weeks: BTreeMap<NaiveDate, (i64, i64)>,
    count: i64,
    total_days: i64,
    worst: i64,
}

impl Lateness {
    fn new(from: NaiveDate, today: NaiveDate) -> Self {
        Lateness { today, per_day: OverduePerDay::new(from, today), apps: BTreeMap::new(), weeks: BTreeMap::new(), count: 0, total_days: 0, worst: 0 }
    }

    fn add(&mut self, track: &EntryTrack) {
        self.per_day.add(track);
        // Overdue today, and by how many days
        let Some(days) = track.deadline(self.today).filter(|d| d.is_overdue()).map(|d| d.overdue_days()) else { return };
        self.count += 1;
        self.total_days += days;
        self.worst = self.worst.max(days);
        self.weeks.entry(week_of(track.detected)).or_default().0 += 1;
        self.weeks.entry(week_of(track.due)).or_default().1 += 1;
        let app = self.apps.entry((track.org.clone(), track.project.clone(), track.app_name.clone())).or_insert_with(|| LateApp {
            org: track.org.clone(),
            project: track.project.clone(),
            name: track.app_name.clone(),
            count: 0,
            total_days: 0,
            worst: 0,
        });
        app.count += 1;
        app.total_days += days;
        app.worst = app.worst.max(days);
    }

    /// (Monday of the week, detected, due), every week from the first to the last one included
    fn weeks(&self) -> Vec<(String, i64, i64)> {
        let (Some(first), Some(last)) = (self.weeks.keys().next().copied(), self.weeks.keys().next_back().copied()) else {
            return Vec::new();
        };
        first
            .iter_weeks()
            .take_while(|week| *week <= last)
            .map(|week| {
                let (detected, due) = self.weeks.get(&week).copied().unwrap_or_default();
                (week.to_string(), detected, due)
            })
            .collect()
    }
}

fn overdue(db: &Database, user: &Account, scope: &Scope, q: &ProductQuery) -> Result<Markup, AppError> {
    let today = Utc::now().date_naive();
    // The same window as the History view
    let days = match nonempty(&q.days).as_deref() {
        Some("90") => 90,
        Some("365") => 365,
        _ => 30,
    };
    let late = scope.lateness(db, user, today - Duration::days(days - 1), today)?;
    let weeks = late.weeks();
    let Lateness { per_day, apps, count: late_count, total_days: total, worst, .. } = late;
    let per_day: Vec<(String, i64)> = per_day.finish().into_iter().map(|(day, n)| (day.to_string(), n)).collect();
    let base = scope.url("overdue");
    let history = scope.url("history");
    let day_link = |day: &str| format!("{history}&at={day}");
    let window = html! {
        div.chips {
            @for (n, label) in [(30, "30 days"), (90, "90 days"), (365, "1 year")] {
                a href={ (base) "&days=" (n) } class=[(days == n).then_some("active")] { (label) }
            }
        }
        div.card.days {
            h3 { "Overdue at the end of each day " small { "— " (per_day.first().map_or("", |(day, _)| day.as_str())) " to " (today) " · click a day for its state" } }
            (charts::line_chart(&per_day, "p0", "overdue", 120.0, None, &day_link))
            details.daily {
                summary { "The figures of this chart, day by day" }
                table.list.fit {
                    (views::columns("- num", true))
                    thead { tr { th { "Day" } th { "Overdue" } } }
                    tbody { @for (day, n) in per_day.iter().rev() { tr { td { (day) } td { (n) } } } }
                }
            }
        }
    };
    if late_count == 0 {
        return Ok(html! {
            div.card.notice {
                strong { "Nothing is overdue." }
                " Every vulnerability to review is within its remediation deadline, or none is to review."
            }
            // What was late before is still worth a look
            @if per_day.iter().any(|(_, n)| *n > 0) { (window) }
        });
    }

    // Worst first; the most entries, then the name, between equals
    let mut apps: Vec<LateApp> = apps.into_values().collect();
    apps.sort_by(|a, b| b.worst.cmp(&a.worst).then(b.count.cmp(&a.count)).then(a.name.cmp(&b.name)));
    let listing = Listing::from_page("", true);
    listing.apply(
        &mut apps,
        |a| format!("{} {}", a.name, a.project),
        |a, column| match column {
            "app" => Some(SortKey::text(&a.name)),
            "project" => Some(SortKey::text(&a.project)),
            "count" => Some(SortKey::num(a.count as f64)),
            "average" => Some(SortKey::num(a.average())),
            "worst" => Some(SortKey::num(a.worst as f64)),
            _ => None,
        },
    );
    let can_list = scope.can_list();
    let average = (total as f64 / late_count as f64 * 10.0).round() / 10.0;

    Ok(html! {
        p.muted {
            "The vulnerabilities still to review after their remediation deadline: where they are, and whether they came at once or piled up. "
            "The lateness is the number of days past the deadline."
        }
        div.tiles {
            (figure(html! { (late_count) }, "overdue vulnerabilities", can_list.then(|| format!("{}&show=overdue", scope.url("vulnerabilities"))), true))
            (figure(days_figure(Some(average)), "average lateness", None, false))
            (figure(days_figure(Some(worst as f64)), "worst lateness", None, false))
        }

        h2 { "By application" }
        table.list.fit {
            (views::columns("- project num num num", scope.all()))
            thead {
                tr {
                    (listing.th("app", "Application"))
                    @if scope.all() { (listing.th("project", "Project")) }
                    (listing.th("count", "Overdue")) (listing.th("average", "Average lateness")) (listing.th("worst", "Worst lateness"))
                }
            }
            tbody {
                @for app in &apps {
                    // The list of that application in its project, narrowed to what is overdue
                    @let list = format!("{}&show=overdue&app={}", product_url(Some((&app.org, &app.project)), "vulnerabilities"), enc(&app.name));
                    tr {
                        td { @if can_list { a href=(list) { (app.name) } } @else { (app.name) } }
                        @if scope.all() { td.project { a href=(product_url(Some((&app.org, &app.project)), "overdue")) title=(app.project) { (app.project) } } }
                        td { (app.count) }
                        td { (days_figure(Some(app.average()))) }
                        td { (days_figure(Some(app.worst as f64))) }
                    }
                }
            }
        }

        h2 { "Over time" }
        p.muted {
            "A batch that arrived at once shows as one tall week of detection; a period without triage, as a number of overdue vulnerabilities climbing day after day."
        }
        div.card.days {
            h3 { "Today's overdue vulnerabilities, by week of detection and by week of deadline " small { "— weeks start on Monday" } }
            (charts::paired_bars(&weeks, ("detected that week", "p0"), ("due that week", "p1"), "Overdue vulnerabilities per week of detection and of deadline"))
            details.daily {
                summary { "The figures of this chart, week by week" }
                table.list.fit {
                    (views::columns("- num num", true))
                    thead { tr { th { "Week starting" } th { "Detected" } th { "Due" } } }
                    tbody {
                        @for (week, detected, due) in weeks.iter().rev().filter(|(_, detected, due)| detected + due > 0) {
                            tr { td { (week) } td { (detected) } td { (due) } }
                        }
                    }
                }
            }
        }
        (window)
    })
}

// ==========================================
// History: evolution over time, and state at a date
// ==========================================

fn history(db: &Database, user: &Account, scope: &Scope, q: &ProductQuery) -> Result<Markup, AppError> {
    let today = Utc::now().date_naive();
    let days = match nonempty(&q.days).as_deref() {
        Some("90") => 90,
        Some("365") => 365,
        _ => 30,
    };
    let at = nonempty(&q.at)
        .and_then(|d| NaiveDate::parse_from_str(&d, "%Y-%m-%d").ok())
        // Between a day no history can precede and today: the arithmetic below stays in range
        .map(|d| d.clamp(NaiveDate::from_ymd_opt(2000, 1, 1).unwrap_or(today), today))
        .unwrap_or(today);
    // The window always contains the selected day
    let to = if at < today - Duration::days(days - 1) { at + Duration::days(days / 2).min(today - at) } else { today };
    let from = to - Duration::days(days - 1);

    // Default order: to review first, then by urgency
    let listing = Listing::from_page("urgency", true);
    let (stats, state) = scope.history(db, user, (from, to), at, &listing)?;
    let accepted: Vec<(String, i64)> = stats.iter().map(|d| (d.day.clone(), d.accepted_total)).collect();
    // The state of the day in charts: every entry of that day, whatever the filter of the list
    let breakdown = state.breakdown();
    let in_status = |status: &str| count(&breakdown, |b| b.status == status);
    let exploited = state.exploited;
    let breakdown_charts =
        if scope.all() { breakdown_charts_all(scope, &breakdown) } else { breakdown_charts_project(scope, &breakdown, &state.per_app) };
    let (state_total, matched, rows) = (state.total, state.matched, state.rows.rows());
    let at_s = at.to_string();
    let base = scope.url("history");
    let link = |day: &str| format!("{base}&days={days}&at={day}");
    let past = at < today;
    let previous = (at - Duration::days(1)).to_string();
    let next = (at + Duration::days(1)).to_string();
    let changes = scope.changes(db, user, 30)?;
    let reports = match scope.project_id() {
        Some(id) => db.list_reports(id, 30)?,
        None => Vec::new(),
    };

    Ok(html! {
        p.muted {
            "How the tracked CVEs evolved, and what they looked like on any past day. "
            strong { "Every day of a chart is a link" }
            ": point at it for its figures, click it to go back to that day. The date field does the same."
        }
        // Going back in time is the point of the view: the day shown is said first, with the ways to change it
        div.card.timetravel class=[past.then_some("past")] {
            div.when {
                @if past {
                    span.tag.warn { "Past state" }
                    " " strong { "You are looking at " (at_s) "." }
                    " The counters and the list below are those of the end of that day, not today's."
                } @else {
                    span.tag { "Today" }
                    " " strong { "You are looking at the current state." }
                    " Pick a day to see the state at the end of that day."
                }
            }
            form.row method="get" action=(scope.url("")) {
                input type="hidden" name="view" value="history";
                input type="hidden" name="days" value=(days);
                a.button href=(link(&previous)) title={ "State on " (previous) } { "← Previous day" }
                label { "Go to " input type="date" name="at" value=(at_s) max=(today.to_string()) required; }
                button type="submit" { "Show that day" }
                @if past {
                    a.button href=(link(&next)) title={ "State on " (next) } { "Next day →" }
                    a.button.today href={ (base) "&days=" (days) } { "Back to today" }
                }
            }
        }
        div.chips {
            @for (n, label) in [(30, "30 days"), (90, "90 days"), (365, "1 year")] {
                a href={ (base) "&days=" (n) "&at=" (at_s) } class=[(days == n).then_some("active")] { (label) }
            }
        }
        div.card.days {
            h3 { "CVEs to review, by severity " small { "— " (from) " to " (to) " · the severity is the one each CVE has today · click a day" } }
            (charts::severity_chart(&stats, Some(&at_s), &link))
            h3.next { "Accepted risks " small { "— " (stats.last().map_or(0, |d| d.accepted_total)) " on " (to) } }
            (charts::line_chart(&accepted, "st-accepted", "accepted risks", 60.0, Some(&at_s), &link))
            details.daily {
                summary { "The figures of these two charts, day by day" }
                table.list.fit {
                    (views::columns("- fig fig fig fig fig fig fig", true))
                    thead {
                        tr {
                            th { "Day" }
                            @for (_, label, _) in charts::SEVERITIES { th { (label) } }
                            th { "To review" } th { "Accepted" }
                        }
                    }
                    tbody {
                        @for d in stats.iter().rev() {
                            tr {
                                td { (d.day) }
                                @for n in d.open_by_severity { td { (n) } }
                                td { (d.open) } td { (d.accepted_total) }
                            }
                        }
                    }
                }
            }
        }
        div.card.days {
            h3 { "Activity per day: new entries and decisions " small { "— click a day" } }
            (charts::activity_chart(&stats, Some(&at_s), &link))
        }

        div.head {
            h2 { "State on " (at_s) @if past { " " span.tag.warn { "past" } } @else { " (today)" } }
            @if past { a href={ (base) "&days=" (days) } { "Back to today →" } }
        }
        div.tiles {
            (views::tile(in_status("untreated"), "to review", false))
            (views::tile(in_status("accepted"), "risks accepted", false))
            (views::tile(in_status("treated"), "closed", false))
            (views::tile(in_status("not_applicable"), "not applicable", false))
            (views::tile(exploited, "to review and known exploited (KEV)", true))
        }
        (breakdown_charts)
        (listing.filter_box("Filter: CVE, application, status, author…", matched, state_total))
        div.scroll {
            table.list.fit.dense {
                (views::columns("cve cvss app project decision when who -", scope.all()))
                thead {
                    tr {
                        (listing.th("cve", "CVE")) (listing.th("cvss", "CVSS")) (listing.th("app", "Application"))
                        @if scope.all() { (listing.th("project", "Project")) }
                        (listing.th("status", "Status that day")) (listing.th("since", "Since (UTC)")) (listing.th("by", "By"))
                        th { "Justification" }
                    }
                }
                tbody {
                    @for item in rows {
                        @let e = &item.event;
                        tr {
                            td.cve {
                                a href={ "/cve/" (enc(&e.cve_id)) } { (e.cve_id) }
                                @if e.kev { " " span.tag.kev { "KEV" } }
                            }
                            td.nowrap { (views::cvss_badge(e.cvss)) }
                            td { (e.app_name) " " span.muted { (e.app_version.as_deref().unwrap_or("")) } }
                            @if scope.all() { td { (project_cell(e)) } }
                            td { (status_badge(&item.status)) }
                            td.nowrap { (e.at) }
                            td { (actor_cell(e)) }
                            td { (e.justification()) }
                        }
                    }
                    @if rows.is_empty() { tr { td colspan="8" .muted { "Nothing was tracked at that date." } } }
                }
            }
        }
        @if matched > rows.len() { p.muted { "Showing " (rows.len()) " of " (matched) " entries." } }

        h2 { "Changes on subscribed products" }
        (views::project_changes(&changes, scope.all()))
        @if !reports.is_empty() {
            @if let Some((org, project)) = scope.names() {
                h2 { "Daily reports" }
                p {
                    @for r in &reports {
                        a href={ "/orgs/" (enc(org)) "/projects/" (enc(project)) "/reports/" (r.day) } { (r.day) }
                        " " span.muted { "(" (r.changes) ")" } " · "
                    }
                }
            }
        }
    })
}

// ==========================================
// Audit: who decided what
// ==========================================

/// Rows of the audit that the list shows
const AUDIT_ROWS: usize = 500;

const DECISIONS: [(&str, &str); 6] = [
    ("accepted", "Risk accepted"),
    ("all", "All decisions"),
    ("treated", "Closed"),
    ("not_applicable", "Not applicable"),
    ("untreated", "Reopened"),
    ("removed", "Removed"),
];

fn audit(db: &Database, user: &Account, scope: &Scope, q: &ProductQuery) -> Result<Markup, AppError> {
    let filter = nonempty(&q.decision)
        .filter(|d| DECISIONS.iter().any(|(key, _)| key == d))
        .unwrap_or_else(|| "accepted".into());
    let matches = |e: &LifecycleEvent| match (e.kind.as_str(), filter.as_str()) {
        ("detected", _) => false,
        (_, "all") => true,
        ("removed", f) => f == "removed",
        ("status", f) => e.status.as_deref() == Some(f),
        _ => false,
    };
    // Default order: most recent first
    let listing = Listing::from_page("when", true);
    let order = |a: &LifecycleEvent, b: &LifecycleEvent| {
        let key = |e: &LifecycleEvent, column: &str| match column {
            "when" => Some(SortKey::num(e.id as f64)),
            "who" => Some(SortKey::text(&e.actor)),
            "decision" => Some(SortKey::text(e.status.as_deref().unwrap_or("removed"))),
            "cve" => Some(SortKey::text(&e.cve_id)),
            "cvss" => Some(SortKey::opt(e.cvss)),
            "app" => Some(SortKey::text(&e.app_name)),
            "project" => Some(SortKey::text(&e.project)),
            _ => None,
        };
        listing.order(a, b, key).then_with(|| b.id.cmp(&a.id))
    };
    // The decisions are counted as they are read: what is kept is the rows shown and a
    // count per author, not the decisions. Detections are never listed: they are not read.
    let (mut total, mut matched) = (0usize, 0usize);
    let mut rows: FirstRows<LifecycleEvent> = FirstRows::new(AUDIT_ROWS);
    // Who accepted how many risks
    let mut by_actor: BTreeMap<String, i64> = BTreeMap::new();
    scope.each_decision(db, user, |e| {
        if e.kind == "status" && e.status.as_deref() == Some("accepted") && !e.automatic {
            match by_actor.get_mut(&e.actor) {
                Some(count) => *count += 1,
                None => {
                    by_actor.insert(e.actor.clone(), 1);
                }
            }
        }
        if !matches(&e) {
            return;
        }
        total += 1;
        let kept = listing.keeps(|| {
            format!(
                "{} {} {} {} {} {}",
                e.cve_id,
                e.app_name,
                e.project,
                e.actor,
                charts::status_label(e.status.as_deref().unwrap_or("")),
                e.justification()
            )
        });
        if kept {
            matched += 1;
            rows.push(e, order);
        }
    })?;
    rows.cut(order);
    let decisions = rows.rows();
    let base = scope.url("audit");

    Ok(html! {
        p.muted { "Every decision on a tracked CVE, with its author and justification. Entries are never rewritten: a later decision adds a line." }
        @if !by_actor.is_empty() {
            p {
                "Risks accepted by: "
                @for (actor, n) in &by_actor { strong { (actor) } " (" (n) ") " }
            }
        }
        div.chips {
            @for (key, label) in DECISIONS {
                a href={ (base) "&decision=" (key) } class=[(filter == key).then_some("active")] { (label) }
            }
        }
        (listing.filter_box("Filter: author, CVE, application, justification…", matched, total))
        div.scroll {
            table.list.fit.dense {
                (views::columns("when who decision cve cvss app project -", scope.all()))
                thead {
                    tr {
                        (listing.th("when", "When (UTC)")) (listing.th("who", "Who")) (listing.th("decision", "Decision"))
                        (listing.th("cve", "CVE")) (listing.th("cvss", "CVSS")) (listing.th("app", "Application"))
                        @if scope.all() { (listing.th("project", "Project")) }
                        th { "Justification" }
                    }
                }
                tbody {
                    @for e in decisions {
                        tr {
                            td.nowrap { (e.at) }
                            td { (actor_cell(e)) }
                            td {
                                @if e.kind == "removed" {
                                    span.muted { "removed" }
                                } @else {
                                    span.muted { (charts::status_label(e.previous.as_deref().unwrap_or(""))) " → " }
                                    (status_badge(e.status.as_deref().unwrap_or("")))
                                }
                            }
                            td.cve {
                                a href={ "/cve/" (enc(&e.cve_id)) } { (e.cve_id) }
                                @if e.kev { " " span.tag.kev { "KEV" } }
                            }
                            td.nowrap { (views::cvss_badge(e.cvss)) }
                            td { (e.app_name) " " span.muted { (e.app_version.as_deref().unwrap_or("")) } }
                            @if scope.all() { td { (project_cell(e)) } }
                            td { (e.justification()) }
                        }
                    }
                    @if decisions.is_empty() { tr { td colspan="8" .muted { "No decision of this kind yet." } } }
                }
            }
        }
        @if matched > decisions.len() { p.muted { "Showing " (decisions.len()) " of " (matched) "." } }
    })
}

// ==========================================
// Project settings
// ==========================================

fn settings(db: &Database, config: &crate::config::Config, scope: &Scope, new_kind: Option<&str>) -> Result<Markup, AppError> {
    let Some((org, project)) = &scope.project else {
        return Err(AppError::NotFound);
    };
    let notifications = super::notifications::project_section(db, config, org, project, new_kind)?;
    let mut members = db.list_project_members(project.id)?;
    let role_names = db.role_names()?;
    if !org.can(crate::rbac::Permission::ManageMembers) {
        // Who holds a role on the whole instance is not a reader's business
        members.retain(|m| m.level != "instance");
    }
    let base = format!("/orgs/{}/projects/{}", enc(&org.name), enc(&project.name));
    Ok(html! {
        @if let Some(d) = &project.description { p.muted { (d) } }
        (notifications)

        h2 { "Members" }
        p.muted { "Who can access this project, and where the right comes from. A right given here applies to this project only." }
        table.list.fit {
            (views::columns("- kind - act", true))
            thead { tr { th { "User" } th { "Role" } th { "Level" } th {} } }
            tbody {
                @for m in &members {
                    tr {
                        td { (m.username) }
                        td { (crate::db::role_label(&role_names, &m.role)) }
                        td {
                            @match m.level.as_str() {
                                "project" => { "this project" }
                                "organization" => { span.muted { "organization " (org.name) } }
                                _ => { span.muted { "whole instance" } }
                            }
                        }
                        td.right {
                            @if m.level == "project" && org.can(Permission::ManageMembers) {
                                form.inline method="post" action={ (base) "/members/" (m.user_id) "/delete" } {
                                    button.small.danger type="submit" { "Remove" }
                                }
                            }
                        }
                    }
                }
                @if members.is_empty() { tr { td colspan="4" .muted { "No member." } } }
            }
        }
        @if org.can(Permission::ManageMembers) {
            form.row method="post" action={ (base) "/members" } {
                input type="text" name="username" placeholder="username" required;
                select name="role" { (super::roles::options(db, Some(org.id), "viewer")?) }
                button type="submit" { "Invite to this project" }
            }
            (super::invitations::pending_section(db, crate::db::Scope::Project(project.id), &base)?)
        }

        @if org.can(Permission::DeleteProject) {
            h2 { "Danger zone" }
            form.row method="post" action={ (base) "/delete" } {
                input type="text" name="name" placeholder="Type the project name to confirm" size="32" required;
                button.danger type="submit" { "Delete project" }
            }
            p.muted { "Applications, subscriptions and notifications are deleted. The decision history stays in the audit view." }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applications_are_listed_by_their_highest_score() {
        let entry = |app: &str, cve: &str, cvss: Option<f64>, kev: bool| TriageItem {
            entry_id: 1,
            cve_id: cve.into(),
            status: "untreated".into(),
            priority: None,
            app_name: app.into(),
            app_version: Some("1.0".into()),
            org: "acme".into(),
            project: "infra".into(),
            cvss,
            kev,
            description: None,
            group: String::new(),
            version_unknown: false,
            detected_at: "2026-01-01 00:00:00".into(),
            decided_at: None,
            accepted_until: None,
            machines: vec!["web01".into(), "web02".into()],
            deadline: None,
        };
        let groups = by_application(&[
            entry("exploited", "CVE-1", Some(7.5), true),
            entry("worst", "CVE-2", Some(5.0), false),
            entry("worst", "CVE-3", Some(10.0), false),
            entry("tied", "CVE-4", Some(9.8), false),
            entry("tied-exploited", "CVE-5", Some(9.8), false),
            entry("tied-exploited", "CVE-6", Some(9.8), true),
            entry("unscored", "CVE-7", None, false),
        ]);
        // The highest score first, whatever is exploited below it; exploited leads at the same score
        let order: Vec<&str> = groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(order, ["worst", "tied-exploited", "tied", "exploited", "unscored"]);
        // Each line names the CVE of its highest score, an exploited one first at the same score
        assert_eq!((groups[0].worst_cve.as_str(), groups[0].worst, groups[0].cves), ("CVE-3", Some(10.0), 2));
        assert_eq!((groups[1].worst_cve.as_str(), groups[1].kev), ("CVE-6", 1));
    }
}
