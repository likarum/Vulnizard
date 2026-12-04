# Web interface

`vulnizard serve` turns the same binary and SQLite database into a self-hosted
vulnerability monitoring platform, with no external service (no PostgreSQL,
Redis, Airflow or JS build): pages are compiled into the binary and the
scheduler runs in-process.

![A tour of the interface on demonstration data: Overview, Vulnerabilities, Overdue, Applications, History, Audit and Projects](tour.gif)

```bash
vulnizard sync                      # initial import (once)
vulnizard serve                     # http://127.0.0.1:8000
vulnizard setup-code                # code asked by the setup page at first visit
# or, without the page: vulnizard user create alice --admin
```

The navigation has two visibly separate sides. The Overview says when the database was last
synchronized; administrators start a sync from *Admin → Sources*:

In the header, the actions are icons: day or night colors, administration, your
account, log out. When the window is too narrow for the views to hold on one line, they fold with the CVE
database behind the three-line button, which unrolls them as a menu over the page.

- **My products** — what you run and follow. A project selector (all projects `*` by default)
  filters every view:
  - *Overview*: the executive figures, and nothing else. How many vulnerabilities are **open**
    (still to review; one CVE on one application counts for one), in total and by severity
    (critical, high, medium, low, no score); how many of them are **overdue** on their remediation
    deadline, in total and by severity; the **average lateness** of the overdue ones and the
    **worst** one, in days past the deadline; the **average time to resolve**, in total and by
    severity. *Resolved* means decided — closed, not applicable or risk accepted — and the time
    runs from the detection to that decision; the average is over the decisions taken during the
    last 90 days (30, 90 or 365 on request) that still stand, so one reopened since does not
    count, and one taken before its application was removed does. The severity is the one the
    CVE has today. A figure with nothing to measure shows a dash, never a zero. Each count leads
    to the list of what it counts. The same figures are drawn above the table: open by
    severity, in time or overdue, average time to resolve, resolutions of the period
  - *Vulnerabilities*: CVEs affecting the deployed versions. Those still to review are listed
    first (the default filter), the most severe at the top; the other filters list those overdue
    and those already decided. *By application* gives one line per application instead — the
    CVE with the highest score, how many others, the known exploited and the overdue ones — and is the default
    above a hundred entries; the name of an application opens its CVEs. The decisions are icons, named by their tooltip:
    **Close** once fixed, **accept the risk** with a justification, or mark **not applicable**.
    *Close* is offered for applications added by hand only: one reported by a collector closes
    by itself when the version reported is no longer affected (asked all the same, it is refused
    and written in the security log).
    A risk can be accepted **until a day**: the day after, the entry goes back to review by
    itself (the history names `expiry`), so that the risk is evaluated again; without a day it
    holds until someone decides otherwise. A risk already accepted can be accepted again, which
    changes the day.
    The *Due* column says how long is left to decide — "in 12 days", "today", or a red
    "overdue by 5 days" — and sorts; the dates are in its tooltip. An entry is due a number of
    days after its **detection**, according to the severity its CVE has today (7 days for
    critical, 30 for high, 90 for medium, 180 for low by default; a CVE without a score follows
    the medium delay), or after the delay of exploited CVEs (CISA KEV, 14 days) when that is
    shorter. Any decision stops the clock: a decided entry is never overdue. An entry reopened is
    due at its first deadline again, and changing the version of the application moves nothing.
    The delays are set for the instance and may be replaced by an organization (see
    *Administration*); with all projects shown, each entry follows those of its organization.
    The list can be narrowed to one application (`&app=<name>`) and to one severity
    (`&severity=critical|high|medium|low|none`), which is how the figures of the other views
    lead to it; the narrowing is said above the list, with a link showing everything again
  - *Overdue*: what is late and where. By application: how many overdue vulnerabilities, their
    average and worst lateness, the worst first; each row leads to the overdue entries of that
    application, in its project. Over time: today's overdue vulnerabilities by week of detection
    and by week of deadline — a batch that arrived at once is one tall week — and how many were
    overdue at the end of each day of the last 30, 90 or 365 days, entries removed since
    included — a period without triage is a line that keeps climbing. Each chart has its
    figures in a table under it
  - *Applications*: what you run and in which version (rescanned after every sync; changing the
    version closes the CVEs it fixes, and an entry still to review that no longer matches after a
    source corrected its data is set aside as not applicable). The name is the product name of
    the CVE database, matched exactly (case and separators aside: `home_assistant` is
    `home-assistant`, `podman` is not `podman_desktop`; with a vendor, the products of that vendor
    named after the application count too, as `nginx_open_source` for `nginx`); a package ecosystem (Go, npm, PyPI,
    crates.io, Maven) also matches the advisories of the package of that name, at the version.
    When the sources disagree on a CVE, the one that gives versions decides; a CVE for which
    no source gives any version matches every version (better a false alert than a missed one)
    and is marked *version not given* in the list to review: read it before deciding.
    An application marked *unknown to the sources* has no CVE recorded under its name at any
    version, which is not the same as having none at its version. When the advisories of a
    package ecosystem know a package of that name — the package itself or the last part of its
    path, `gatus` for `github.com/TwiN/gatus` — a button next to the mark offers to follow them:
    it attaches the application to that ecosystem and scans it again. Check that the package is
    the software you run before you click; nothing is attached otherwise. The *Version* field of
    each line is saved by the disk at its end; the disk at the head of the column, or Enter in a
    field, saves every version that was changed. Then the **inventory sources** of the project and the checklist of
    what they discovered (see *Collecting what is deployed*)
  - *Machines* (beta, while the inventory is open): the machines that enrolled with
    `vulnizard-collector` — those waiting for approval, those that deliver, the enrollment tokens
    and how to enroll one. See [Collecting what is deployed](inventory.md).
  - *Subscriptions*: vendors or products whose every CVE change you follow, without a version:
    the changes go into the daily reports and the notifications. An application, with its
    version, feeds the list of vulnerabilities instead
  - Applications and subscriptions are added with the **+** button at the top of their view. With
    all projects shown, the form asks for the project, among those you may manage
  - *History*: over 30/90/365 days, the CVEs to review at the end of each day **by severity**
    (critical, high, medium, low, no score, stacked; the severity is the one each CVE has today,
    not the one it had that day), the accepted risks as a line of their own, the figures of both
    in a table under them, and the daily activity (new, accepted, closed). Then the state of
    every tracked CVE **at any past date**: click a day in a chart, or pick it in the date field.
    A past state is marked as such, with a link back to today. The state of the day shown is also
    drawn: with all projects, to review by project and by severity (each project its own color)
    and every tracked CVE by project and status; for a single project, by severity, by status and
    by application
  - *Audit*: who decided what, when and why — accepted risks first
  - *Settings* (per project): the project's own notification **destinations** (email with its own
    SMTP server, ntfy, Slack, webhook) in one table: a row per destination, a checkbox
    per event type, a minimum CVSS, saved together. A new destination starts with every event
    checked; one with no event checked sends nothing. Besides the changes of the CVEs the
    project is subscribed to, one event type is the **new CVEs of the tracked applications**:
    what a synchronization finds affecting an application of the project leaves once, with the
    application and its version (a webhook receives `"event": "tracked"` and the `entries`).
    Another is the **accepted risks that reach their end**: a reminder 14 days before the day
    a risk was accepted until, and a message when it has expired and is back to review
    (`"event": "acceptance"`, with `expiring` and `expired`).
    And the **deadlines**: once a day (from 07:00 UTC), a destination receives one message with
    every entry to review that is past its remediation deadline, and those due within 3 days,
    in all the projects it covers — one message a day whatever the number of entries,
    applications and projects, a heading per project, for as long as something is late or
    close; nothing when nothing is (`"event": "overdue"`, with `projects`, each with its
    `overdue` and `due_soon`). The minimum CVSS of the destination applies. A digest that
    could not be delivered is tried again within the hour.
    Destinations of the organization or of the
    instance also receive the project's notifications: they are managed by their administrators
    and are not shown here. Members with a right on the project only, and the invitations
    pending for it: a name typed there is invited, and gets the role when the person accepts
    (see [Administration](administration.md#users-roles-and-single-sign-on))
- **CVE database** — reference information: CVEs (keyword, CVE-ID, vendor, product, CVSS, CWE,
  KEV, personal tags) with their change history, vendors & products, weaknesses
- **Background scheduler**: periodic incremental sync, then reports, watchlist rescan and
  notifications (`web.sync_interval_minutes`). The NVD, Vulnrichment and OSV read only what
  changed since the last run (OSV reads its whole archives, about 290 MB, the first time and once
  a month). The other sources download one file each (2 to 11 MB; 85 MB for the Debian advisories, 70 MB for those of Ubuntu, each fetched only if an inventory reports that distribution)
  and only when it changed upstream; they are asked at most every 6 h (KEV), 12 h (Exploit-DB,
  distribution advisories) or 24 h (EPSS, Metasploit, Nuclei), whatever the interval. *Admin → Sources*
  shows it per source; "Sync now" there asks at once, without waiting, and "Sync all now" starts a cycle
- **Read-only REST API** under `/api` (`Authorization: Bearer <token>` created in *Settings*, or HTTP Basic):
  `/api/cve`, `/api/cve/{id}`, `/api/vendors`, `/api/vendors/{vendor}/products`, `/api/weaknesses`,
  `/api/organizations`, `/api/organizations/{org}/projects[/{project}[/reports[/{day}]]]`,
  `/api/organizations/{org}/projects/{project}/watchlist` (the tracked CVEs of a project,
  200 per page: `?status=untreated|accepted|treated|not_applicable`, `?overdue=1` for the entries
  to review past their deadline, most overdue first, `?page=`; an entry to review carries `due_at`
  (a day, UTC), `days_left` (negative once overdue) and `overdue_days`, a decided one
  `resolved_in_days`, from its detection to the decision),
  `/api/summary` and `/api/organizations/{org}/projects/{project}/summary` (the figures of the
  *Overview*, for every project the account holds a role on, executive included — `?org=` keeps
  those of one organization — or for one project; `/api/summary/projects` lists those projects
  (`org`, `project`, `role`); `?days=` sets the period of the resolution figures, 1 to 365, 90 by
  default. Figures only, no CVE and no name:
  `{ as_of, open, overdue, overdue_days: { avg, max }, period_days, resolved, resolved_avg_days }`,
  where `open`, `overdue`, `resolved` and `resolved_avg_days` each hold `total`, `critical`,
  `high`, `medium`, `low` and `none` (no score); an average over nothing is `null`),
  `/api/organizations/{org}/audit` and `/api/security-log` (signed log exports, see *Administration*)

Charts are SVG rendered by the server; the charts over time come with their figures in a table.
The JavaScript shipped is a handful of small same-origin
files: passkeys, filters that apply while typing, and the
color theme. Every list can be sorted (click a column header, click again to reverse) and
filtered with its search box; everything works without JavaScript except passkeys
and the choice of a theme.

*Settings* (your account) has a menu of **color themes** (Classic, Forest, Plum, Sand, Dracula, Nord, Noctis,
High contrast), and the header a **day / night** button (a moon or a sun). The choice is kept in the browser, not in the account: another browser
starts from the default. Until the button is used, day or night follows the system setting, and
keeps following it; without JavaScript the page is Classic and follows the system setting too.
Severity badges and marks keep the same colors in every theme.

**Beta features.** A feature that passed its tests but was not tried against the real thing
yet — a real identity provider, a real mail server, months of use — carries a **beta** badge.
The badge is a link: it opens a new issue on GitHub, already filled with the feature and the
version (nothing of the instance is put in it). The same list, with the same link, is given by
`GET /api/beta` and by the `beta` field of the MCP tool `database_status`.

---
[← Back to the README](../README.md)
