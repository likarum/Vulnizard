//! Notification delivery: generic webhook, Slack incoming webhook, email (SMTP).

use anyhow::{anyhow, bail, Context, Result};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use crate::config::Config;
use crate::db::{
    AcceptanceDispatch, AcceptanceNotice, ChangeRow, Database, DeadlineItem, Dispatch, Notification, OverdueDigest,
    TrackedDispatch, TrackedEntry, ACCEPTANCE_EVENT, DUE_SOON_DAYS, OVERDUE_EVENT, REMINDER_DAYS, TRACKED_EVENT,
};

/// Maximum number of changes detailed in a Slack/email message
const MAX_LISTED: usize = 30;

/// Sends a batch of changes of a project through one destination covering it
pub fn send(config: &Config, d: &Dispatch) -> Result<()> {
    let n = &d.notification;
    match n.kind.as_str() {
        "webhook" => post_json(config, url_of(n)?, &webhook_payload(config, d)),
        "slack" => post_json(config, url_of(n)?, &json!({ "text": slack_plain(&text_summary(config, d)) })),
        "ntfy" => post_ntfy(config, url_of(n)?, &title_of(d), &text_summary(config, d), worst_cvss(d), d
            .changes
            .first()
            .map(|c| cve_url(config, &c.cve_id))),
        "email" => send_email(config, n, &format!("[Vulnizard] {}", title_of(d)), &text_summary(config, d)),
        other => bail!("unknown notification type: {other}"),
    }
}

/// Sends the new CVEs of the tracked applications of a project through one
/// destination covering it
pub fn send_tracked(config: &Config, d: &TrackedDispatch) -> Result<()> {
    let n = &d.notification;
    let title = format!("{}/{}: {} new CVE(s) on tracked applications", d.org, d.project, d.entries.len());
    let worst = d.entries.iter().filter_map(|e| e.cvss).fold(0.0, f64::max);
    match n.kind.as_str() {
        "webhook" => post_json(config, url_of(n)?, &tracked_payload(config, d)),
        // Names of applications are typed by people or reported by machines:
        // nothing of them is markup or a mention for Slack
        "slack" => post_json(config, url_of(n)?, &json!({ "text": slack_plain(&tracked_summary(config, d)) })),
        "ntfy" => post_ntfy(
            config,
            url_of(n)?,
            &title,
            &tracked_summary(config, d),
            worst,
            d.entries.first().map(|e| cve_url(config, &e.cve_id)),
        ),
        "email" => send_email(config, n, &format!("[Vulnizard] {title}"), &tracked_summary(config, d)),
        other => bail!("unknown notification type: {other}"),
    }
}

/// Text as Slack shows it literally: nothing in it is markup, a mention
/// (`<!channel>`) or a link with a label (`<url|label>`)
fn slack_plain(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn tracked_payload(config: &Config, d: &TrackedDispatch) -> serde_json::Value {
    json!({
        "event": TRACKED_EVENT,
        "organization": d.org,
        "project": d.project,
        "notification": d.notification.name,
        "entries": d.entries.iter().map(|e| json!({
            "cve_id": e.cve_id,
            "url": cve_url(config, &e.cve_id),
            "application": e.application,
            "version": e.version,
            "cvss": e.cvss,
            "kev": e.kev,
            "description": e.description,
        })).collect::<Vec<_>>(),
    })
}

/// One entry of a tracked application, on one line whatever its name holds:
/// "- CVE (CVSS, known exploited) — application version"
fn entry_head(cve_id: &str, cvss: Option<f64>, kev: bool, application: &str, version: Option<&str>) -> String {
    let plain = |s: &str| s.chars().filter(|c| !c.is_control()).collect::<String>();
    let mut marks = Vec::new();
    if let Some(score) = cvss {
        marks.push(format!("CVSS {score:.1}"));
    }
    if kev {
        marks.push("known exploited".to_string());
    }
    let marks = if marks.is_empty() { String::new() } else { format!(" ({})", marks.join(", ")) };
    let version = version.map(|v| format!(" {}", plain(v))).unwrap_or_default();
    format!("- {cve_id}{marks} — {}{version}", plain(application))
}

fn tracked_line(config: &Config, e: &TrackedEntry) -> String {
    format!(
        "{} — {}",
        entry_head(&e.cve_id, e.cvss, e.kev, &e.application, e.version.as_deref()),
        cve_url(config, &e.cve_id)
    )
}

/// Sends a destination its digest of the day: everything past its deadline
/// and what is about to be, in every project it covers, in one message
pub fn send_overdue(config: &Config, d: &OverdueDigest) -> Result<()> {
    let n = &d.notification;
    let title = overdue_title(d);
    let all = || d.projects.iter().flat_map(|p| p.overdue.iter().chain(&p.due_soon));
    let worst = all().filter_map(|i| i.cvss).fold(0.0, f64::max);
    match n.kind.as_str() {
        "webhook" => post_json(config, url_of(n)?, &overdue_payload(config, d)),
        "slack" => post_json(config, url_of(n)?, &json!({ "text": slack_plain(&overdue_summary(config, d)) })),
        "ntfy" => post_ntfy(config, url_of(n)?, &title, &overdue_summary(config, d), worst, all().next().map(|i| cve_url(config, &i.cve_id))),
        "email" => send_email(config, n, &format!("[Vulnizard] {title}"), &overdue_summary(config, d)),
        other => bail!("unknown notification type: {other}"),
    }
}

fn overdue_title(d: &OverdueDigest) -> String {
    match (d.overdue(), d.due_soon()) {
        (late, 0) => format!("{late} entries past their deadline"),
        (0, soon) => format!("{soon} entries due within {DUE_SOON_DAYS} days"),
        (late, soon) => format!("{late} entries past their deadline, {soon} due within {DUE_SOON_DAYS} days"),
    }
}

fn overdue_payload(config: &Config, d: &OverdueDigest) -> serde_json::Value {
    let items = |items: &[DeadlineItem]| -> Vec<serde_json::Value> {
        items
            .iter()
            .map(|i| {
                json!({
                    "cve_id": i.cve_id,
                    "url": cve_url(config, &i.cve_id),
                    "application": i.application,
                    "version": i.version,
                    "cvss": i.cvss,
                    "kev": i.kev,
                    "due_at": i.due_at,
                    "overdue_days": i.overdue_days,
                    "days_left": i.days_left,
                })
            })
            .collect()
    };
    json!({
        "event": OVERDUE_EVENT,
        "notification": d.notification.name,
        "overdue": d.overdue(),
        "due_soon": d.due_soon(),
        "projects": d.projects.iter().map(|p| json!({
            "organization": p.organization,
            "project": p.project,
            "overdue": items(&p.overdue),
            "due_soon": items(&p.due_soon),
        })).collect::<Vec<_>>(),
    })
}

/// The digest as text: a heading per project, the entries past their deadline
/// first. At most `MAX_LISTED` entries are detailed over the whole message;
/// every project keeps its counts.
fn overdue_summary(config: &Config, d: &OverdueDigest) -> String {
    let plain = |s: &str| s.chars().filter(|c| !c.is_control()).collect::<String>();
    let mut out = format!("{}\n", overdue_title(d));
    let mut room = MAX_LISTED;
    for p in &d.projects {
        let mut counts = Vec::new();
        if !p.overdue.is_empty() {
            counts.push(format!("{} overdue", p.overdue.len()));
        }
        if !p.due_soon.is_empty() {
            counts.push(format!("{} due soon", p.due_soon.len()));
        }
        out.push_str(&format!("\n[{}/{}] {}\n", plain(&p.organization), plain(&p.project), counts.join(", ")));
        let mut hidden = 0;
        for i in p.overdue.iter().chain(&p.due_soon) {
            if room == 0 {
                hidden += 1;
                continue;
            }
            room -= 1;
            let when = match (i.overdue_days, i.days_left) {
                (late, _) if late > 0 => format!("{late} day(s) overdue, was due {}", i.due_at),
                (_, 0) => "due today".to_string(),
                (_, left) => format!("due in {left} day(s), {}", i.due_at),
            };
            out.push_str(&format!(
                "{} — {when} — {}\n",
                entry_head(&i.cve_id, i.cvss, i.kev, &i.application, i.version.as_deref()),
                cve_url(config, &i.cve_id)
            ));
        }
        if hidden > 0 {
            out.push_str(&format!("… and {hidden} more\n"));
        }
    }
    out
}

/// Tells one destination covering a project about its accepted risks that
/// reach their end: those back to review, and those to evaluate again soon
pub fn send_acceptance(config: &Config, d: &AcceptanceDispatch) -> Result<()> {
    let n = &d.notification;
    let title = format!(
        "{}/{}: {} accepted risk(s) to evaluate again",
        d.org,
        d.project,
        d.expired.len() + d.expiring.len()
    );
    let all = || d.expired.iter().chain(&d.expiring);
    let worst = all().filter_map(|a| a.cvss).fold(0.0, f64::max);
    match n.kind.as_str() {
        "webhook" => post_json(config, url_of(n)?, &acceptance_payload(config, d)),
        "slack" => post_json(config, url_of(n)?, &json!({ "text": slack_plain(&acceptance_summary(config, d)) })),
        "ntfy" => post_ntfy(
            config,
            url_of(n)?,
            &title,
            &acceptance_summary(config, d),
            worst,
            all().next().map(|a| cve_url(config, &a.cve_id)),
        ),
        "email" => send_email(config, n, &format!("[Vulnizard] {title}"), &acceptance_summary(config, d)),
        other => bail!("unknown notification type: {other}"),
    }
}

fn acceptance_payload(config: &Config, d: &AcceptanceDispatch) -> serde_json::Value {
    let notices = |notices: &[AcceptanceNotice]| -> Vec<serde_json::Value> {
        notices
            .iter()
            .map(|a| {
                json!({
                    "cve_id": a.cve_id,
                    "url": cve_url(config, &a.cve_id),
                    "application": a.application,
                    "version": a.version,
                    "cvss": a.cvss,
                    "kev": a.kev,
                    "accepted_until": a.until,
                    "justification": a.justification,
                })
            })
            .collect()
    };
    json!({
        "event": ACCEPTANCE_EVENT,
        "organization": d.org,
        "project": d.project,
        "notification": d.notification.name,
        "expired": notices(&d.expired),
        "expiring": notices(&d.expiring),
    })
}

fn acceptance_summary(config: &Config, d: &AcceptanceDispatch) -> String {
    let mut out = format!("[{}/{}] Accepted risks to evaluate again\n", d.org, d.project);
    let mut section = |heading: String, notices: &[AcceptanceNotice], word: &str| {
        if notices.is_empty() {
            return;
        }
        out.push_str(&heading);
        out.push('\n');
        for a in notices.iter().take(MAX_LISTED) {
            out.push_str(&format!(
                "{} — {word} {} — {}\n",
                entry_head(&a.cve_id, a.cvss, a.kev, &a.application, a.version.as_deref()),
                a.until,
                cve_url(config, &a.cve_id)
            ));
        }
        if notices.len() > MAX_LISTED {
            out.push_str(&format!("… and {} more\n", notices.len() - MAX_LISTED));
        }
    };
    section(format!("{} expired, back to review:", d.expired.len()), &d.expired, "accepted until");
    section(
        format!("{} ending within {REMINDER_DAYS} days:", d.expiring.len()),
        &d.expiring,
        "accepted until",
    );
    out
}

fn tracked_summary(config: &Config, d: &TrackedDispatch) -> String {
    let mut out = format!(
        "[{}/{}] {} new CVE(s) affecting tracked applications, to review\n",
        d.org,
        d.project,
        d.entries.len()
    );
    for e in d.entries.iter().take(MAX_LISTED) {
        out.push_str(&tracked_line(config, e));
        out.push('\n');
    }
    if d.entries.len() > MAX_LISTED {
        out.push_str(&format!("… and {} more\n", d.entries.len() - MAX_LISTED));
    }
    out
}

/// Sends a project event that is not a CVE change (a new probable service…)
/// through the destinations covering the project that send this kind of event.
pub fn project_event(
    config: &Config,
    db: &Database,
    project_id: i64,
    kind: &str,
    title: &str,
    body: &str,
) -> Result<()> {
    let (org, project): (String, String) = db.conn().query_row(
        "SELECT COALESCE(o.name, ''), p.name FROM projects p
         LEFT JOIN organizations o ON o.id = p.organization_id WHERE p.id = ?1",
        [project_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let title = format!("{org}/{project}: {title}");
    for n in db.list_notifications(project_id)? {
        if !n.enabled || !n.events.iter().any(|e| e == kind) {
            continue;
        }
        let sent = deliver(n.id, || match n.kind.as_str() {
            "webhook" => url_of(&n).and_then(|url| {
                post_json(config, url, &json!({ "event": kind, "organization": org, "project": project, "title": title, "message": body }))
            }),
            // The body carries names reported by machines (inventory components)
            "slack" => url_of(&n).and_then(|url| post_json(config, url, &json!({ "text": slack_plain(&format!("{title}\n{body}")) }))),
            "ntfy" => url_of(&n).and_then(|url| post_ntfy(config, url, &title, body, 0.0, None)),
            "email" => send_email(config, &n, &format!("[Vulnizard] {title}"), body),
            other => Err(anyhow!("unknown notification type: {other}")),
        });
        if let Err(e) = sent {
            tracing::warn!("notification to '{}' failed: {e:#}", n.name);
        }
    }
    Ok(())
}

/// Sends an event of an organization that is about none of its projects (a
/// machine waiting for approval) through its destinations and those of the
/// instance that send this kind of event.
pub fn org_event(config: &Config, db: &Database, org_id: i64, kind: &str, title: &str, body: &str) -> Result<()> {
    let org: String = db.conn().query_row("SELECT name FROM organizations WHERE id = ?1", [org_id], |r| r.get(0))?;
    let title = format!("{org}: {title}");
    for destination in db.destinations_of_org(org_id)? {
        let n = destination.notification();
        if !n.enabled || !n.events.iter().any(|e| e == kind) {
            continue;
        }
        let sent = deliver(n.id, || match n.kind.as_str() {
            "webhook" => url_of(&n).and_then(|url| post_json(config, url, &json!({ "event": kind, "organization": org, "title": title, "message": body }))),
            // The body carries a name reported by a machine
            "slack" => url_of(&n).and_then(|url| post_json(config, url, &json!({ "text": slack_plain(&format!("{title}\n{body}")) }))),
            "ntfy" => url_of(&n).and_then(|url| post_ntfy(config, url, &title, body, 0.0, None)),
            "email" => send_email(config, &n, &format!("[Vulnizard] {title}"), body),
            other => Err(anyhow!("unknown notification type: {other}")),
        });
        if let Err(e) = sent {
            tracing::warn!("notification to '{}' failed: {e:#}", n.name);
        }
    }
    Ok(())
}

/// Sends an instance event (sync finished…) to a destination
pub fn send_system(config: &Config, destination: &crate::db::Destination, title: &str, body: &str) -> Result<()> {
    let n = destination.notification();
    match n.kind.as_str() {
        "webhook" => post_json(config, url_of(&n)?, &json!({ "event": "system", "title": title, "message": body })),
        "slack" => post_json(config, url_of(&n)?, &json!({ "text": slack_plain(&format!("{title}\n{body}")) })),
        "ntfy" => post_ntfy(config, url_of(&n)?, title, body, 0.0, None),
        "email" => send_email(config, &n, &format!("[Vulnizard] {title}"), body),
        other => bail!("unknown notification type: {other}"),
    }
}

fn url_of(n: &Notification) -> Result<&str> {
    n.config
        .get("url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("destination has no URL"))
}

fn title_of(d: &Dispatch) -> String {
    format!("{}/{}: {} CVE change(s)", d.org, d.project, d.changes.len())
}

fn worst_cvss(d: &Dispatch) -> f64 {
    d.changes.iter().filter_map(|c| c.cvss).fold(0.0, f64::max)
}

fn cve_url(config: &Config, cve_id: &str) -> String {
    format!("{}/cve/{}", config.web.base_url.trim_end_matches('/'), cve_id)
}

fn webhook_payload(config: &Config, d: &Dispatch) -> serde_json::Value {
    json!({
        "organization": d.org,
        "project": d.project,
        "notification": d.notification.name,
        "changes": d.changes.iter().map(|c| json!({
            "cve_id": c.cve_id,
            "url": cve_url(config, &c.cve_id),
            "cvss": c.cvss,
            "description": c.description,
            "created_at": c.created_at,
            "events": c.events,
        })).collect::<Vec<_>>(),
    })
}

fn change_line(config: &Config, c: &ChangeRow) -> String {
    let events: Vec<&str> = c.events.iter().map(|e| e.label()).collect();
    let cvss = c.cvss.map(|s| format!(" (CVSS {s:.1})")).unwrap_or_default();
    format!("- {}{} — {} — {}", c.cve_id, cvss, events.join(", "), cve_url(config, &c.cve_id))
}

fn text_summary(config: &Config, d: &Dispatch) -> String {
    let mut out = format!(
        "[{}/{}] {} CVE change(s) matching your subscriptions\n",
        d.org,
        d.project,
        d.changes.len()
    );
    for c in d.changes.iter().take(MAX_LISTED) {
        out.push_str(&change_line(config, c));
        out.push('\n');
    }
    if d.changes.len() > MAX_LISTED {
        out.push_str(&format!("… and {} more\n", d.changes.len() - MAX_LISTED));
    }
    out
}

/// A validated webhook target: the URL and, for a host name, the addresses it
/// was resolved to. Delivery connects to exactly these addresses, so a second
/// DNS answer cannot redirect the request elsewhere (DNS rebinding).
pub struct Target {
    pub url: reqwest::Url,
    pinned: Option<(String, Vec<SocketAddr>)>,
}

const NOT_ALLOWED: &str = "target must be a public http(s) URL";

/// Validates a webhook URL: http(s) only and, unless explicitly allowed,
/// not pointing to a loopback/private/link-local/reserved address (SSRF guard).
/// The error is deliberately the same whatever the reason, so that it cannot
/// be used to probe internal DNS names.
pub fn check_webhook_url(config: &Config, target: &str) -> Result<Target> {
    let url = reqwest::Url::parse(target).map_err(|_| anyhow!(NOT_ALLOWED))?;
    if !matches!(url.scheme(), "http" | "https") {
        bail!(NOT_ALLOWED);
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!(NOT_ALLOWED);
    }
    let allow_private = config.web.allow_private_webhooks;
    let port = url.port_or_known_default().unwrap_or(443);
    let pinned = match url.host() {
        Some(url::Host::Ipv4(ip)) => {
            if !allow_private && is_internal(IpAddr::V4(ip)) {
                bail!(NOT_ALLOWED);
            }
            None
        }
        Some(url::Host::Ipv6(ip)) => {
            if !allow_private && is_internal(IpAddr::V6(ip)) {
                bail!(NOT_ALLOWED);
            }
            None
        }
        Some(url::Host::Domain(host)) => {
            let addrs = resolve(host, port).map_err(|_| anyhow!(NOT_ALLOWED))?;
            if addrs.is_empty() || (!allow_private && addrs.iter().any(|a| is_internal(a.ip()))) {
                bail!(NOT_ALLOWED);
            }
            Some((host.to_string(), addrs))
        }
        None => bail!(NOT_ALLOWED),
    };
    Ok(Target { url, pinned })
}

fn is_internal_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || o[0] == 0 // "this network" 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // documentation 192.0.2.0/24
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // documentation 198.51.100.0/24
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // documentation 203.0.113.0/24
        || (o[0] == 192 && o[1] == 88 && o[2] == 99) // 6to4 relay anycast 192.88.99.0/24
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking 198.18.0.0/15
        || o[0] >= 224 // multicast, reserved 240.0.0.0/4, broadcast
}

/// True if the host resolves (or fails to resolve) to an internal address
/// How long a name may take to resolve
const RESOLVE_DEADLINE: Duration = Duration::from_secs(5);

/// The addresses of a host name, within a deadline of its own: the system
/// resolver has none that the server controls, and a name server that never
/// answers would hold a send for as long as it likes. The lookup runs aside
/// and is abandoned past the deadline.
fn resolve(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    let (answer, waiting) = std::sync::mpsc::channel();
    let name = host.to_string();
    std::thread::Builder::new().name("resolve".into()).spawn(move || {
        let _ = answer.send((name.as_str(), port).to_socket_addrs().map(|found| found.collect::<Vec<_>>()));
    })?;
    waiting
        .recv_timeout(RESOLVE_DEADLINE)
        .unwrap_or_else(|_| Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "the name took too long to resolve")))
}

pub fn resolves_to_internal(host: &str, port: u16) -> bool {
    match resolve(host, port) {
        Ok(addrs) => {
            addrs.is_empty() || addrs.iter().any(|a| is_internal(a.ip()))
        }
        Err(_) => true,
    }
}

fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_internal_v4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // Addresses embedding an IPv4 one: mapped/compatible ::/96,
            // NAT64 64:ff9b::/96, 6to4 2002::/16
            let embedded = if s[..5] == [0, 0, 0, 0, 0] && (s[5] == 0 || s[5] == 0xffff) {
                Some(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8))
            } else if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                Some(Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8))
            } else if s[0] == 0x2002 {
                Some(Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8))
            } else {
                None
            };
            if let Some(v4) = embedded {
                // covers ::1 and :: as well (0.0.0.1 and 0.0.0.0 are internal)
                return is_internal_v4(v4);
            }
            // An IPv4 address behind a translator: the local NAT64 prefix
            // 64:ff9b:1::/48 (any of its /96) and IPv4-translated ::ffff:0:0:0/96
            if (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1) || (s[..4] == [0, 0, 0, 0] && s[4] == 0xffff && s[5] == 0) {
                return true;
            }
            (s[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (s[0] & 0xffc0) == 0xfec0 // site-local fec0::/10 (deprecated, still routed inside)
                || (s[0] & 0xff00) == 0xff00 // multicast ff00::/8
                || (s[0] == 0x2001 && s[1] == 0) // Teredo 2001::/32
                || (s[0] == 0x2001 && s[1] == 0xdb8) // documentation 2001:db8::/32
                || (s[0] & 0xfff0) == 0x3ff0 // documentation 3fff::/20
                || (s[0] == 0x100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // discard 100::/64
        }
    }
}

/// HTTP client connecting only to the validated addresses of the target
pub fn client_for(target: &Target) -> Result<reqwest::blocking::Client> {
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        // A proxy named in the environment would resolve the name itself: the address
        // checked would no longer be the one reached
        .no_proxy()
        .user_agent(concat!("vulnizard/", env!("CARGO_PKG_VERSION")));
    if let Some((host, addrs)) = &target.pinned {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    Ok(builder.build()?)
}

fn check_response(result: reqwest::Result<reqwest::blocking::Response>) -> Result<()> {
    // Errors are logged: strip the URL, which may embed a secret (Slack webhooks)
    let resp = result.map_err(|e| anyhow!("{}", e.without_url()))?;
    if !resp.status().is_success() {
        bail!("HTTP {}", resp.status());
    }
    Ok(())
}

fn post_json(config: &Config, target: &str, body: &serde_json::Value) -> Result<()> {
    let target = check_webhook_url(config, target)?;
    check_response(client_for(&target)?.post(target.url.clone()).json(body).send())
}

/// ntfy: the topic URL receives the message as plain text, with a title,
/// a priority following the worst CVSS and an optional click-through.
fn post_ntfy(config: &Config, url: &str, title: &str, body: &str, worst: f64, click: Option<String>) -> Result<()> {
    let target = check_webhook_url(config, url)?;
    let priority = if worst >= 9.0 {
        "urgent"
    } else if worst >= 7.0 {
        "high"
    } else {
        "default"
    };
    // Header values must stay ASCII
    let ascii = |s: &str| s.chars().filter(|c| c.is_ascii() && !c.is_ascii_control()).collect::<String>();
    let mut request = client_for(&target)?
        .post(target.url.clone())
        .header("Title", format!("Vulnizard {}", ascii(title)))
        .header("Priority", priority)
        .header("Tags", "shield");
    if let Some(click) = click {
        request = request.header("Click", ascii(&click));
    }
    check_response(request.body(body.to_string()).send())
}

/// Sample batch used by the "send a test" buttons
pub fn test_dispatch(notification: Notification, org: &str, project: &str) -> Dispatch {
    Dispatch {
        notification,
        org: org.to_string(),
        project: project.to_string(),
        changes: vec![ChangeRow {
            id: 0,
            cve_id: "CVE-0000-0000".to_string(),
            created_at: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            events: vec![crate::changes::Event::Created],
            cvss: Some(7.5),
            description: Some("Test notification sent from Vulnizard.".to_string()),
        }],
    }
}

/// SMTP server of an email destination: its own, else the one of the configuration file
fn smtp_of(config: &Config, n: &Notification) -> Result<crate::config::SmtpConfig> {
    if let Some(own) = n.config.get("smtp").filter(|s| !s.is_null()) {
        return serde_json::from_value(own.clone()).context("invalid SMTP settings of the destination");
    }
    config
        .smtp
        .clone()
        .ok_or_else(|| anyhow!("this email destination has no SMTP server"))
}

/// SMTP server of a destination: standard mail ports only, and no internal
/// address unless the instance allows private targets.
pub fn check_smtp_host(config: &Config, host: &str, port: u16) -> Result<()> {
    if !matches!(port, 25 | 465 | 587 | 2525) {
        bail!("SMTP port must be 25, 465, 587 or 2525");
    }
    if !config.web.allow_private_webhooks && resolves_to_internal(host, port) {
        bail!("this SMTP server is on a private network, which the instance does not allow");
    }
    Ok(())
}

/// Same rule when the destination is saved, without a DNS lookup: the port,
/// and an address written as an IP. Names are resolved when sending.
/// Address to connect to for a destination's own SMTP server, resolved once:
/// every address of the name must be public. `None` when the instance allows
/// private targets (nothing to protect then).
fn pinned_smtp_address(config: &Config, host: &str, port: u16) -> Result<Option<IpAddr>> {
    if config.web.allow_private_webhooks {
        return Ok(None);
    }
    let addresses: Vec<IpAddr> = resolve(host.trim_matches(|c| c == '[' || c == ']'), port)
        .map_err(|_| anyhow!("this SMTP server cannot be resolved"))?
        .into_iter()
        .map(|a| a.ip())
        .collect();
    if addresses.is_empty() || addresses.iter().any(|ip| is_internal(*ip)) {
        bail!("this SMTP server is on a private network, which the instance does not allow");
    }
    Ok(addresses.first().copied())
}

pub fn check_smtp_settings(config: &Config, host: &str, port: u16) -> Result<()> {
    let literal = host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>().is_ok();
    if literal || host.eq_ignore_ascii_case("localhost") {
        return check_smtp_host(config, host.trim_matches(|c| c == '[' || c == ']'), port);
    }
    if !matches!(port, 25 | 465 | 587 | 2525) {
        bail!("SMTP port must be 25, 465, 587 or 2525");
    }
    Ok(())
}

fn send_email(config: &Config, n: &Notification, subject: &str, body: &str) -> Result<()> {
    let smtp = smtp_of(config, n)?;
    // A server chosen in a destination obeys the same rule as webhook targets;
    // the one of the configuration file is the operator's choice. The address
    // that was checked is the one connected to: a name that answers a public
    // address to the check and a private one to the connection gains nothing.
    let pinned = if n.config.get("smtp").is_some_and(|v| v.is_object()) {
        check_smtp_host(config, &smtp.host, smtp.port)?;
        pinned_smtp_address(config, &smtp.host, smtp.port)?
    } else {
        None
    };
    let to = n
        .config
        .get("to")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("destination has no recipient"))?;
    smtp_send(&smtp, pinned, to, subject, body)
}

/// A message of the instance to the address of an account (a password reset
/// link), through the mail server of the configuration file
pub fn send_account_mail(config: &Config, to: &str, subject: &str, body: &str) -> Result<()> {
    let smtp = config.smtp.clone().ok_or_else(|| anyhow!("the instance has no mail server"))?;
    smtp_send(&smtp, None, to, subject, body)
}

fn smtp_send(smtp: &crate::config::SmtpConfig, pinned: Option<IpAddr>, to: &str, subject: &str, body: &str) -> Result<()> {
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::transport::smtp::client::{Tls, TlsParameters};
    use lettre::{Message, SmtpTransport, Transport};

    let message = Message::builder()
        .from(smtp.from.parse().context("invalid sender address")?)
        .to(to.parse().context("invalid recipient")?)
        .subject(subject)
        .body(body.to_string())?;

    // Port 25 is the one a relay may answer without TLS. A password never goes there in
    // the clear: with credentials TLS is required, without them it is used when offered.
    let with_credentials = smtp.username.is_some() && smtp.password.is_some();
    let port_25 = |host: &str| -> Result<Tls> {
        let parameters = TlsParameters::new(host.to_string())?;
        Ok(if with_credentials { Tls::Required(parameters) } else { Tls::Opportunistic(parameters) })
    };
    let builder = match pinned {
        // Connect to the checked address; TLS still verifies the name of the server
        Some(address) => {
            let tls = match smtp.port {
                25 => port_25(&smtp.host)?,
                465 => Tls::Wrapper(TlsParameters::new(smtp.host.clone())?),
                _ => Tls::Required(TlsParameters::new(smtp.host.clone())?),
            };
            SmtpTransport::builder_dangerous(address.to_string()).tls(tls)
        }
        None => match smtp.port {
            25 => SmtpTransport::builder_dangerous(&smtp.host).tls(port_25(&smtp.host)?),
            465 => SmtpTransport::relay(&smtp.host)?,
            _ => SmtpTransport::starttls_relay(&smtp.host)?,
        },
    }
    .port(smtp.port)
    .timeout(Some(Duration::from_secs(30)));
    let builder = match (&smtp.username, &smtp.password) {
        (Some(u), Some(p)) => builder.credentials(Credentials::new(u.clone(), p.clone())),
        _ => builder,
    };
    // The timeout above bounds each exchange, not the whole send, and not the TLS
    // handshake of port 465: a server that accepts the connection and stays silent
    // would hold the caller for ever. The send has a deadline of its own; past it
    // the caller goes on, and the abandoned attempt ends with its connection.
    let transport = builder.build();
    let (done, outcome) = std::sync::mpsc::channel();
    std::thread::Builder::new().name("smtp-send".into()).spawn(move || {
        let _ = done.send(transport.send(&message).map(|_| ()).map_err(|e| anyhow!("{e}")));
    })?;
    match outcome.recv_timeout(SMTP_DEADLINE) {
        Ok(sent) => sent,
        Err(_) => bail!("the mail server did not finish within {} seconds", SMTP_DEADLINE.as_secs()),
    }
}

/// Whole time given to one e-mail, connection and TLS included
const SMTP_DEADLINE: Duration = Duration::from_secs(45);

/// Failures in a row after which a destination is left alone for a while
const FAILURES_BEFORE_PAUSE: u32 = 3;
/// How long it is left alone
const PAUSE: Duration = Duration::from_secs(15 * 60);

fn failing() -> &'static std::sync::Mutex<std::collections::HashMap<i64, (u32, std::time::Instant)>> {
    static FAILING: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<i64, (u32, std::time::Instant)>>> =
        std::sync::OnceLock::new();
    FAILING.get_or_init(Default::default)
}

/// Sends through a destination on behalf of the scheduler, which sends to
/// every destination of every organization one after the other: one that
/// failed several times in a row is left alone for a while instead of
/// costing its timeout again at each message. The pause is kept in memory:
/// a restart forgets it. A test send asked by a person does not go through here.
pub fn deliver(destination_id: i64, send: impl FnOnce() -> Result<()>) -> Result<()> {
    deliver_at(destination_id, std::time::Instant::now(), send)
}

fn deliver_at(destination_id: i64, now: std::time::Instant, send: impl FnOnce() -> Result<()>) -> Result<()> {
    {
        let failing = failing().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((count, last)) = failing.get(&destination_id) {
            if *count >= FAILURES_BEFORE_PAUSE && now.saturating_duration_since(*last) < PAUSE {
                bail!("left alone for {} minutes after {count} failures in a row", PAUSE.as_secs() / 60);
            }
        }
    }
    let sent = send();
    let mut failing = failing().lock().unwrap_or_else(|e| e.into_inner());
    match &sent {
        Ok(()) => {
            failing.remove(&destination_id);
            outcomes().lock().unwrap_or_else(|e| e.into_inner()).insert(destination_id, None);
        }
        Err(e) => {
            let entry = failing.entry(destination_id).or_insert((0, now));
            // After a pause, one more failure is enough to pause again
            *entry = (entry.0.saturating_add(1), now);
            // One failure may be a passing one: the destination is failing once it is left alone
            if entry.0 >= FAILURES_BEFORE_PAUSE {
                outcomes().lock().unwrap_or_else(|e| e.into_inner()).insert(destination_id, Some(format!("{e:#}")));
            }
        }
    }
    sent
}

fn outcomes() -> &'static std::sync::Mutex<std::collections::HashMap<i64, Option<String>>> {
    static OUTCOMES: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<i64, Option<String>>>> = std::sync::OnceLock::new();
    OUTCOMES.get_or_init(Default::default)
}

/// How the last send to each destination ended since the last call: nothing
/// for one that answered, the error for one that failed enough times in a
/// row to be left alone. The scheduler writes it in the database, where the
/// defects of the instance are read (`Database::defects`).
pub fn take_outcomes() -> Vec<(i64, Option<String>)> {
    outcomes().lock().unwrap_or_else(|e| e.into_inner()).drain().collect()
}

/// Sends the scheduler makes at once
const SENDS_AT_ONCE: usize = 8;

/// Destinations of one organization that may fail in a batch before the
/// rest of its sends are left out of that batch
const FAILURES_OF_AN_OWNER: u32 = 5;

/// Sends a batch on behalf of the scheduler, a few at once, and gives the
/// outcome of each in the order of the batch. One after the other, every
/// destination that does not answer cost its whole timeout to all the
/// organizations behind it. The messages of one destination still follow one
/// another, in the order of the batch: a service that limits how fast it is
/// written to is not written to faster than before. Each send goes through
/// [`deliver`].
///
/// `owner` names the organization a send belongs to (none for a destination
/// of the instance, which its administrators answer for). Whoever may add
/// destinations to a project may add many that never answer: once
/// `FAILURES_OF_AN_OWNER` sends of one organization have failed in a batch,
/// its sends not made yet are left out of that batch, so that what one
/// organization can cost the others is bounded.
pub fn deliver_all<T: Sync>(
    batch: &[T],
    destination: impl Fn(&T) -> i64 + Sync,
    owner: impl Fn(&T) -> Option<String> + Sync,
    send: impl Fn(&T) -> Result<()> + Sync,
) -> Vec<Result<()>> {
    let failed: std::sync::Mutex<std::collections::HashMap<String, u32>> = Default::default();
    let mut queues: Vec<(i64, Vec<usize>)> = Vec::new();
    for (at, item) in batch.iter().enumerate() {
        let id = destination(item);
        match queues.iter_mut().find(|(known, _)| *known == id) {
            Some((_, queue)) => queue.push(at),
            None => queues.push((id, vec![at])),
        }
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let outcomes: std::sync::Mutex<Vec<Option<Result<()>>>> = std::sync::Mutex::new(batch.iter().map(|_| None).collect());
    std::thread::scope(|scope| {
        for _ in 0..SENDS_AT_ONCE.min(queues.len()) {
            scope.spawn(|| loop {
                let Some((id, queue)) = queues.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) else { break };
                for &at in queue {
                    let owner = owner(&batch[at]);
                    let failures = |owner: &str| failed.lock().unwrap_or_else(|e| e.into_inner()).get(owner).copied().unwrap_or(0);
                    let outcome = match &owner {
                        Some(owner) if failures(owner) >= FAILURES_OF_AN_OWNER => Err(anyhow!(
                            "left out of this batch: {FAILURES_OF_AN_OWNER} sends of {owner} already failed in it"
                        )),
                        _ => {
                            let sent = deliver(*id, || send(&batch[at]));
                            if let (Err(_), Some(owner)) = (&sent, owner) {
                                *failed.lock().unwrap_or_else(|e| e.into_inner()).entry(owner).or_insert(0) += 1;
                            }
                            sent
                        }
                    };
                    outcomes.lock().unwrap_or_else(|e| e.into_inner())[at] = Some(outcome);
                }
            });
        }
    });
    outcomes
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
        .into_iter()
        .map(|outcome| outcome.unwrap_or_else(|| Err(anyhow!("not sent"))))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_internal_targets() {
        let config = Config::default();
        assert!(check_webhook_url(&config, "http://127.0.0.1:9000/hook").is_err());
        assert!(check_webhook_url(&config, "http://10.0.0.5/hook").is_err());
        assert!(check_webhook_url(&config, "http://[::1]/hook").is_err());
        assert!(check_webhook_url(&config, "http://169.254.169.254/latest").is_err());
        assert!(check_webhook_url(&config, "file:///etc/passwd").is_err());
        for url in [
            "http://0.0.0.0/",
            "http://0.1.2.3/",
            "http://2130706433/",          // decimal 127.0.0.1
            "http://0x7f.0.0.1/",
            "http://100.64.1.1/",
            "http://198.18.0.1/",
            "http://240.0.0.1/",
            "http://224.0.0.1/",
            "http://[::ffff:10.0.0.1]/",
            "http://[::10.0.0.1]/",
            "http://[64:ff9b::7f00:1]/",   // NAT64 of 127.0.0.1
            "http://[2002:7f00:1::]/",     // 6to4 of 127.0.0.1
            "http://[fd00::1]/",
            "http://[fe80::1]/",
            "http://[ff02::1]/",
            "http://192.0.2.1/",
            "http://198.51.100.7/",
            "http://203.0.113.9/",
            "http://192.88.99.1/",
            "http://[64:ff9b:1::a00:1]/",    // local NAT64 of 10.0.0.1
            "http://[::ffff:0:10.0.0.1]/",   // IPv4-translated
            "http://[fec0::1]/",
            "http://[2001:0:1::1]/",         // Teredo
            "http://[2001:db8::1]/",
            "http://[3fff::1]/",
            "http://[100::1]/",
            "http://user:pass@8.8.8.8/",
            "http://localhost/",
        ] {
            assert!(check_webhook_url(&config, url).is_err(), "{url} should be refused");
        }
    }

    #[test]
    fn public_literals_are_accepted_and_errors_are_generic() {
        let config = Config::default();
        assert!(check_webhook_url(&config, "https://8.8.8.8/hook").is_ok());
        assert!(check_webhook_url(&config, "https://[2606:4700:4700::1111]/hook").is_ok());
        let private = check_webhook_url(&config, "http://10.0.0.1/").err().unwrap().to_string();
        let unresolvable = check_webhook_url(&config, "http://does-not-exist.invalid/").err().unwrap().to_string();
        assert_eq!(private, unresolvable);
    }

    #[test]
    fn new_cves_of_tracked_applications_are_listed_one_per_line() {
        let config = Config::default();
        let entry = |cve: &str, application: &str, cvss: Option<f64>, kev: bool| TrackedEntry {
            cve_id: cve.to_string(),
            application: application.to_string(),
            version: Some("1.2".to_string()),
            cvss,
            kev,
            description: None,
        };
        let notification = Notification {
            id: 1,
            name: "team".into(),
            kind: "slack".into(),
            target: String::new(),
            events: vec![TRACKED_EVENT.into()],
            min_cvss: None,
            enabled: true,
            scope: "project".into(),
            config: json!({}),
        };
        let mut d = TrackedDispatch {
            notification,
            org: "acme".into(),
            project: "infra".into(),
            entries: vec![entry("CVE-2024-0001", "nginx", Some(9.8), true), entry("CVE-2024-0002", "odd\n<!channel>", None, false)],
        };
        let base = config.web.base_url.trim_end_matches('/').to_string();
        let text = tracked_summary(&config, &d);
        assert_eq!(
            text,
            format!(
                "[acme/infra] 2 new CVE(s) affecting tracked applications, to review\n\
                 - CVE-2024-0001 (CVSS 9.8, known exploited) — nginx 1.2 — {base}/cve/CVE-2024-0001\n\
                 - CVE-2024-0002 — odd<!channel> 1.2 — {base}/cve/CVE-2024-0002\n"
            )
        );
        assert!(slack_plain(&text).contains("odd&lt;!channel&gt;"));
        let payload = tracked_payload(&config, &d);
        assert_eq!((payload["event"].as_str(), payload["entries"][0]["application"].as_str()), (Some("tracked"), Some("nginx")));
        assert_eq!(payload["entries"][1]["cvss"], serde_json::Value::Null);

        // Beyond what a message lists, the rest is counted
        d.entries = (0..MAX_LISTED + 2).map(|i| entry(&format!("CVE-2024-{i:04}"), "nginx", None, false)).collect();
        let text = tracked_summary(&config, &d);
        assert_eq!(text.lines().count(), MAX_LISTED + 2);
        assert!(text.ends_with("… and 2 more\n"));
    }

    #[test]
    fn expiring_acceptances_are_told_in_two_parts() {
        let config = Config::default();
        let notice = |cve: &str, until: &str| AcceptanceNotice {
            cve_id: cve.to_string(),
            application: "nginx".to_string(),
            version: None,
            cvss: Some(7.5),
            kev: false,
            until: until.to_string(),
            justification: Some("isolated network".to_string()),
        };
        let notification = Notification {
            id: 1,
            name: "team".into(),
            kind: "webhook".into(),
            target: String::new(),
            events: vec![ACCEPTANCE_EVENT.into()],
            min_cvss: None,
            enabled: true,
            scope: "project".into(),
            config: json!({}),
        };
        let mut d = AcceptanceDispatch {
            notification,
            org: "acme".into(),
            project: "infra".into(),
            expired: vec![notice("CVE-2024-0001", "2026-05-31")],
            expiring: vec![notice("CVE-2024-0002", "2026-06-10")],
        };
        let base = config.web.base_url.trim_end_matches('/').to_string();
        assert_eq!(
            acceptance_summary(&config, &d),
            format!(
                "[acme/infra] Accepted risks to evaluate again\n\
                 1 expired, back to review:\n\
                 - CVE-2024-0001 (CVSS 7.5) — nginx — accepted until 2026-05-31 — {base}/cve/CVE-2024-0001\n\
                 1 ending within 14 days:\n\
                 - CVE-2024-0002 (CVSS 7.5) — nginx — accepted until 2026-06-10 — {base}/cve/CVE-2024-0002\n"
            )
        );
        let payload = acceptance_payload(&config, &d);
        assert_eq!(payload["event"], "acceptance");
        assert_eq!(payload["expired"][0]["accepted_until"], "2026-05-31");
        assert_eq!(payload["expiring"][0]["justification"], "isolated network");
        // A part with nothing in it is not announced
        d.expired.clear();
        assert!(!acceptance_summary(&config, &d).contains("expired"));
    }

    #[test]
    fn the_digest_of_the_deadlines_is_one_message_for_every_project() {
        use crate::db::ProjectDeadlines;
        let config = Config::default();
        let item = |cve: &str, app: &str, due: &str, late: i64, left: i64| DeadlineItem {
            cve_id: cve.to_string(),
            application: app.to_string(),
            version: Some("1.0".to_string()),
            cvss: Some(9.8),
            kev: false,
            due_at: due.to_string(),
            overdue_days: late,
            days_left: left,
        };
        let notification = Notification {
            id: 1,
            name: "everyone".into(),
            kind: "slack".into(),
            target: String::new(),
            events: vec![OVERDUE_EVENT.into()],
            min_cvss: None,
            enabled: true,
            scope: "instance".into(),
            config: json!({}),
        };
        let mut d = OverdueDigest {
            notification,
            projects: vec![
                ProjectDeadlines {
                    organization: "acme".into(),
                    project: "infra".into(),
                    overdue: vec![item("CVE-2024-0001", "widget", "2026-11-17", 13, -13)],
                    due_soon: vec![],
                },
                ProjectDeadlines {
                    organization: "acme".into(),
                    project: "web".into(),
                    overdue: vec![item("CVE-2024-0004", "gadget", "2026-11-27", 3, -3)],
                    due_soon: vec![item("CVE-2024-0003", "gadget", "2026-12-02", 0, 2), item("CVE-2024-0005", "gadget", "2026-11-30", 0, 0)],
                },
            ],
        };
        let base = config.web.base_url.trim_end_matches('/').to_string();
        assert_eq!(
            overdue_summary(&config, &d),
            format!(
                "2 entries past their deadline, 2 due within 3 days\n\n\
                 [acme/infra] 1 overdue\n\
                 - CVE-2024-0001 (CVSS 9.8) — widget 1.0 — 13 day(s) overdue, was due 2026-11-17 — {base}/cve/CVE-2024-0001\n\n\
                 [acme/web] 1 overdue, 2 due soon\n\
                 - CVE-2024-0004 (CVSS 9.8) — gadget 1.0 — 3 day(s) overdue, was due 2026-11-27 — {base}/cve/CVE-2024-0004\n\
                 - CVE-2024-0003 (CVSS 9.8) — gadget 1.0 — due in 2 day(s), 2026-12-02 — {base}/cve/CVE-2024-0003\n\
                 - CVE-2024-0005 (CVSS 9.8) — gadget 1.0 — due today — {base}/cve/CVE-2024-0005\n"
            )
        );
        let payload = overdue_payload(&config, &d);
        assert_eq!((payload["event"].as_str(), payload["overdue"].as_i64(), payload["due_soon"].as_i64()), (Some("overdue"), Some(2), Some(2)));
        assert_eq!(payload["projects"][1]["project"], "web");
        assert_eq!(payload["projects"][0]["overdue"][0]["overdue_days"], 13);
        // A long digest stays one message: the entries beyond the limit are counted, project by project
        d.projects[0].overdue = (0..MAX_LISTED + 5).map(|n| item(&format!("CVE-2024-1{n:03}"), "widget", "2026-11-17", 13, -13)).collect();
        let long = overdue_summary(&config, &d);
        assert!(long.contains("[acme/infra] 35 overdue") && long.contains("… and 5 more\n\n[acme/web] 1 overdue, 2 due soon\n… and 3 more\n"), "{long}");
    }

    #[test]
    fn a_destination_that_keeps_failing_is_left_alone_for_a_while() {
        let start = std::time::Instant::now();
        let later = |seconds: u64| start + Duration::from_secs(seconds);
        // Identifiers no other test uses
        let (dead, fine) = (-4_001, -4_002);
        let mut attempts = 0;
        let mut fail = |at| deliver_at(dead, at, || { attempts += 1; Err(anyhow!("refused")) });
        // Three failures in a row, each really tried
        for second in 0..3 {
            assert_eq!(fail(later(second)).unwrap_err().to_string(), "refused");
        }
        // Then it is not tried at all for a quarter of an hour
        let paused = fail(later(60)).unwrap_err().to_string();
        assert!(paused.starts_with("left alone for 15 minutes"), "{paused}");
        assert!(fail(later(14 * 60)).is_err());
        // After the pause it is tried again; one more failure pauses it again
        assert_eq!(fail(later(16 * 60)).unwrap_err().to_string(), "refused");
        assert!(fail(later(17 * 60)).unwrap_err().to_string().starts_with("left alone"));
        assert_eq!(attempts, 4);
        // A success forgets the failures; another destination never noticed
        assert!(deliver_at(dead, later(40 * 60), || Ok(())).is_ok());
        assert_eq!(deliver_at(dead, later(41 * 60), || Err(anyhow!("refused"))).unwrap_err().to_string(), "refused");
        assert!(deliver_at(fine, later(1), || Ok(())).is_ok());
    }

    #[test]
    fn private_targets_can_be_allowed() {
        let mut config = Config::default();
        config.web.allow_private_webhooks = true;
        assert!(check_webhook_url(&config, "http://127.0.0.1:9000/hook").is_ok());
        assert!(check_webhook_url(&config, "ftp://127.0.0.1/").is_err());
    }

    /// #113: the sends of a batch do not wait for one another
    #[test]
    fn a_batch_is_sent_a_few_at_once_and_reports_in_order() {
        let batch: Vec<i64> = (9_000..9_016).collect();
        let started = std::time::Instant::now();
        let outcomes = deliver_all(&batch, |id| *id, |_| None, |id| {
            std::thread::sleep(Duration::from_millis(100));
            if id % 2 == 0 { Ok(()) } else { bail!("refused {id}") }
        });
        assert!(started.elapsed() < Duration::from_millis(1_000), "sixteen sends of 0.1 s took {:?}", started.elapsed());
        assert_eq!(outcomes.len(), 16);
        for (id, outcome) in batch.iter().zip(&outcomes) {
            match outcome {
                Ok(()) => assert_eq!(id % 2, 0),
                Err(e) => assert_eq!(e.to_string(), format!("refused {id}")),
            }
        }
        assert!(deliver_all(&[] as &[i64], |id| *id, |_| None, |_| Ok(())).is_empty());
    }

    #[test]
    fn the_messages_of_one_destination_follow_one_another() {
        let busy = std::sync::atomic::AtomicBool::new(false);
        let order = std::sync::Mutex::new(Vec::new());
        let batch: Vec<u32> = (0..6).collect();
        let outcomes = deliver_all(&batch, |_| 9_100, |_| None, |n| {
            assert!(!busy.swap(true, std::sync::atomic::Ordering::SeqCst), "two messages to one destination at once");
            std::thread::sleep(Duration::from_millis(10));
            order.lock().unwrap().push(*n);
            busy.store(false, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        });
        assert!(outcomes.iter().all(Result::is_ok));
        assert_eq!(*order.lock().unwrap(), batch);
    }

    /// #113: what one organization can cost a batch is bounded
    #[test]
    fn the_sends_of_an_organization_that_keeps_failing_are_left_out_of_the_batch() {
        // (destination, organization): forty destinations of "hostile" that never answer,
        // four of "acme" that do, and four of the instance that fail too
        let mut batch: Vec<(i64, Option<&str>)> = (9_200..9_240).map(|id| (id, Some("hostile"))).collect();
        batch.extend((9_240..9_244).map(|id| (id, Some("acme"))));
        batch.extend((9_244..9_252).map(|id| (id, None)));
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let outcomes = deliver_all(
            &batch,
            |(id, _)| *id,
            |(_, owner)| owner.map(String::from),
            |(_, owner)| {
                if *owner == Some("acme") {
                    return Ok(());
                }
                attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(20));
                bail!("no answer")
            },
        );
        let of = |name: Option<&str>| batch.iter().zip(&outcomes).filter(|((_, owner), _)| *owner == name).map(|(_, o)| o).collect::<Vec<_>>();
        assert!(of(Some("acme")).iter().all(|o| o.is_ok()), "the others are sent");
        let hostile = of(Some("hostile"));
        let tried = hostile.iter().filter(|o| o.as_ref().is_err_and(|e| e.to_string() == "no answer")).count();
        let left_out = hostile.iter().filter(|o| o.as_ref().is_err_and(|e| e.to_string().contains("left out of this batch"))).count();
        // A few more than the bound may have started before it was reached, never all forty
        assert!((FAILURES_OF_AN_OWNER as usize..=FAILURES_OF_AN_OWNER as usize + SENDS_AT_ONCE).contains(&tried), "{tried} tried");
        assert_eq!(tried + left_out, 40);
        // The destinations of the instance are its administrators' own: each is tried
        assert!(of(None).iter().all(|o| o.as_ref().is_err_and(|e| e.to_string() == "no answer")));
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), tried + 8);
    }

    #[test]
    fn a_literal_address_resolves_without_a_name_server() {
        assert_eq!(resolve("127.0.0.1", 25).unwrap(), vec!["127.0.0.1:25".parse::<SocketAddr>().unwrap()]);
    }
}
