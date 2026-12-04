# MCP server

Vulnizard exposes its data to AI assistants through the
[Model Context Protocol](https://modelcontextprotocol.io), in two ways sharing the same tools.

**Over HTTP**, from the running server (enable it in *Admin → MCP*). The assistant authenticates with
a user's API token and acts **as that user**: it only sees that user's organizations and has that
user's role.

```bash
claude mcp add --transport http vulnizard https://vulnizard.example.org/mcp \
  --header "Authorization: Bearer <api token>"
```

**Locally over stdio**, on the machine holding the database, without the web server and with full
access to every project. There is no account there: what is changed this way is recorded in the
audit under the name `mcp-stdio` (over HTTP, under the account of the token):

```bash
claude mcp add vulnizard -- /path/to/vulnizard --db /path/to/vulnizard.db mcp
```

Read tools: `search_cves`, `get_cve`, `list_vendors`, `list_products`, `list_weaknesses`,
`list_projects`, `list_reports`, `get_report`, `list_applications`, `list_watchlist`, `get_evolution`,
`get_summary`, `get_state_at`, `get_audit_log`, `list_inventory`, `list_machines`, `list_notifications`,
`get_security_log` (administrators; each entry has a `level`, and `level` narrows to that level and
above), `database_status`.

`set_cve_status` refuses `treated` for an application reported by a collector: its entry closes when
the reported version is no longer affected. An archived project is read, never written.

**Machines** (inventory, beta): `list_machines` gives the machines of an organization (with
`asked_project`, the project their enrollment token was made for, when it names one) —
waiting, approved, revoked — with the fingerprint of their key. With write access, `approve_machine`
puts a waiting machine into a project, `refuse_machine` removes its request and `revoke_machine`
refuses an approved one for good. All four need the permission to manage machines (owner, editor,
or a composed role that has it). `approve_machine` takes the fingerprint the machine printed and
approves nothing when it is not the one Vulnizard holds: approving is vouching for that key.
Enrollment tokens are created in the web interface only.

`get_summary` gives the figures of the *Overview* and nothing else — no CVE, no application, no
name — for one project (`org`, `project`), for every project the caller holds a role on (no
argument), or for those of one organization (`org` alone; an organization the caller holds nothing
in gives figures of nothing). An account that only holds the **executive** role is offered this
tool and `list_projects` (the names of its projects, marked `summary_only`) and no other: the rest
is neither listed nor callable. Where an account is executive of one project and reads others,
`list_projects` marks the former `summary_only` and every other tool treats it as unknown. As of today: `open` (entries to review) and `overdue` (those past their
remediation deadline), each with a `total` and a count per severity (`critical`, `high`, `medium`,
`low`, `none` for CVEs without a score; the severity is the one the CVE has today), and
`overdue_days` (`avg` and `max` days past the deadline). Over the last `period_days` days (`days`,
1 to 365, 90 by default): `resolved`, the entries decided then (closed, not applicable or risk
accepted) whose decision still stands, and `resolved_avg_days`, the average number of days from
their detection to that decision. An average over nothing is `null`, never 0. The REST API answers
the same at `/api/summary`.

`get_evolution` gives one object per day; `open_by_severity` splits its `open` (entries to review
at the end of the day) into five counts, in this order: critical, high, medium, low, no score. The
severity is the one each CVE has today.

`list_watchlist` and `get_audit_log` answer one page at a time: `{ total, offset, limit, entries }`
(`events` for the audit log), 50 entries or 100 events by default and 500 at most; pass `offset` for
the next page. An entry of `list_watchlist` is one short line by default (`cve_id`, `application`,
`version`, `org`, `project`, `status`, `cvss`, `kev`, `detected`, and its deadline); `detail: full`
gives every field, with the CVE description cut after 200 characters (`get_cve` gives it whole).
In the short form a field that does not apply is left out: no `kev` or `version_unknown` means
false; no `cvss`, `due_at`, `days_left`, `overdue_days`, `resolved_in_days` or `accepted_until`
means there is none.
A `limit` outside 1 to 500 is refused. The `application` filter of `list_watchlist` matches the name
whatever its case. An entry to review carries its remediation deadline: `due_at` (a day, UTC),
`days_left` (negative once overdue) and `overdue_days`; a decided one carries `resolved_in_days`
(from its detection to the decision). `overdue: true` keeps the entries to review that are past
their deadline, most overdue first. `get_state_at` answers one page with the `total`, like `list_watchlist`, and gives `due_at` and `overdue_days` (as of that
day) for the entries that were to review then. The delays are those of the organization of each
project (see *Administration*).
`get_audit_log` lists every decision by default (`decision: accepted` keeps the accepted risks only); `event: detected`, `removed` or `all` adds the entries a
scan brought in and those that left with their application. `database_status` gives the version of
the software, the `commit` it was built from, its `channel` when it is a build made before a release
(`staging`), the version of the database schema, and under `beta` the features that were not tried
against the real thing yet, each with a `report` link that opens a filled GitHub issue. In `list_applications`, `source` is `manual` for an
application added by hand and `inventory` for one brought by an inventory source.
`list_notifications` gives the destinations of the project with what each sends: `destination`,
`kind`, `scope` (`project`), `events` (none = it sends nothing), `min_cvss`, `enabled`. Instance
administrators and the local operator also get the destinations of the organization and of the
instance (`scope` `organization` or `instance`), which receive the project's notifications too.
The target of a destination (address, URL, topic) is never returned.

Write tools (off by default: *Admin → MCP* for HTTP, `--allow-write` for stdio): `create_project`,
`subscribe`, `unsubscribe`, `add_application`, `update_application_version`, `choose_components`
(monitor or ignore discovered components), `delete_inventory_source` (by its name; what only it
reported stops being tracked, and a machine that fed it waits for approval again), `request_sync` (administrators, HTTP only) and
`set_cve_status` (close, accept a risk with a justification, mark not applicable; `until` gives
the last day an acceptance holds, after which the entry goes back to review). Decisions made
through MCP are recorded in the audit history under the user's name. The entries of
`list_watchlist` carry `accepted_until` when their acceptance has an end.

---
[← Back to the README](../README.md)
