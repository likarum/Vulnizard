# Changelog

All notable changes to Vulnizard. Versions follow [semantic versioning](https://semver.org);
before 1.0, a minor version may change behaviour.

## Unreleased

### Upgrade notes

- **The inventory is open by default** (it was closed unless `[inventory] enabled = true`): the
  pages *Machines*, the inventory sources, their endpoints and their MCP tools are there after the
  upgrade, marked beta. Nothing is collected until an owner or editor creates a source or an
  enrollment token. To keep it closed, set `[inventory] enabled = false`. The inventory sources
  now carry the beta mark, as the machines do (`inventory` in `database_status` and `/api/beta`).
- **Schema v48**: a machine may wait to take the place of an approved one (one column, two
  indexes). Immediate.
- **Schema v47**: a source keeps a component per version of a name (the table of components is
  built again). Immediate.
- **Schema v46**: an index on what reports an application. Immediate.
- **Schema v45**: an enrollment token is kept sealed with the key of the instance and may name a
  project (two columns). Immediate. A token created by a staging build before v45 is known by its
  hash only: it still enrolls, but is not shown again.
- **Schema v44, from v43**: two tables (machines, enrollment tokens); the sets of permissions hold
  an eighth one, so the table of composed roles and the views of the rights are rebuilt. Immediate.
- The roles **owner** and **editor** gain the permission *manage machines*: who may write in an
  organization lets machines enroll, approves and revokes them. A composed role that held the
  permissions of one of them is no longer shown under its name: it does not hold the new one
  until it is ticked.
- **The collector is a package of its own** (`collector/` in the sources, built with
  `cargo build -p vulnizard-collector`); the container image and the Nix package still carry it.
  Built on its own, it uses no library of the system (TLS by rustls).

### Added

- **A machine whose key was lost takes its place back** (#174). A machine that enrolls under the
  name of an approved one, with another key, is no longer refused: it waits, marked as asking to
  replace that key, and changes nothing until someone approves it. Approving revokes the key it
  replaces and keeps the inventory source, its project and what was decided there. One at a time;
  the name of a machine that still waits stays refused. MCP: `replaces_key` in `list_machines`.
  A machine approved after a revocation takes over the source the revoked one left in the
  project, where the approval failed on a source of the same name.
- **The collector package keeps the key of the machine when it is purged** (#174), so that
  `apt purge '~o'` does not cost an enrollment: installed again, the package delivers as before.
  To forget a machine, remove `/var/lib/vulnizard-collector` and revoke it.
- **The service of a machine that is not enrolled is skipped**, where it failed (#174).
- **An instance says what build it runs.** `--version`, the footer and the MCP tool
  `database_status` (`commit`, `channel`) give the commit the binary was built from; the Nix flake
  passes it by itself, a Docker build takes `--build-arg VULNIZARD_COMMIT=…`. The branch `staging`
  carries a version marked as such (`0.3.11-staging`), and an instance running one shows a
  **staging** mark next to its name to who is signed in. The CI refuses such a version on `main`.
- **Machines enroll, wait for approval and deliver signed** (#160, #162; part of the inventory,
  beta). `vulnizard-collector enroll` generates an Ed25519 key that never leaves the
  machine and asks to be approved with an **enrollment token** of an organization, which gives
  nothing but the right to wait. Who may *manage machines* compares the fingerprint and approves
  the machine into a project, which creates the inventory source it feeds; nothing a machine
  sends is kept before that, and a machine never appears in a project by itself. Each delivery is
  signed with the identifier of the machine, the time, a counter that only grows and the hash of
  the body: a wrong signature, a time too far from now or a counter already used is refused, so a
  delivery cannot be changed or sent twice and a copied machine shows. A name already held by
  another key in the organization is refused. Revocation is explicit and final for the key; a
  reinstalled machine enrolls again with a new one. Enrollment, approval, revocation and every
  refusal are written in the security log.
- **Permission "manage machines"**, held by the owner and editor roles and available to composed
  roles, on an organization or on a project. Machines are a view of the products, *Machines*, in
  the menu line of *My products*: it follows the project selector and shows what waits, what
  delivers, the enrollment tokens, and the commands to type on a machine to enroll it (with the
  address of the instance and the collector of the version that runs). The machines that wait
  are a table, there when none does: one is approved or refused with the buttons of its line,
  several by ticking them, each into the project its token asked unless another is named. Who manages the machines of an organization decides for all of them; who manages
  those of a project only creates tokens for it, approves into it the machines those tokens
  enrolled, and revokes the machines that deliver to it. A reader of a project sees the machines
  that deliver to it.
- **A machine installed and enrolled in one line**: in the view *Machines*, a button creates an
  enrollment token valid ten minutes, for the organization or the project chosen, and fills the
  frame under it with the command to paste on the machine as root, beside a button that copies
  it: it installs the collector of the version that runs and asks to be approved. The token is
  made when the button is pressed, never by opening the page, and can be pasted on several
  machines until it expires; each machine still waits for approval. The steps with a token that
  is typed are folded under it, and the second one makes its token (an hour) in a frame with the
  buttons that show and copy it. An enrollment token now lives ten minutes to thirty days (it
  was an hour at least).
- **Nothing to type on a machine after its enrollment**: the first delivery is started by the
  enrollment and waits for the approval (`vulnizard-collector --wait-approval`, the option the
  packaged service runs with), so the inventory arrives within a minute of it. It no longer takes
  `systemctl start vulnizard-collector.service`, or waiting for the timer.
- **An inventory source deleted by MCP** (#166): `delete_inventory_source`, with write access and
  the permission to manage the project, as in the *Applications* view.
- **The kernel a machine reports is the one that runs** (#168). The dpkg collector reported the
  source `linux` for kernel headers and tools, so those left from an earlier release raised every
  kernel advisory fixed since, and it reported the kernel image under its signed source
  (`linux-signed-amd64`), which has no advisories: the kernel in service was never judged. Only
  kernel images count now, under the source the advisories name, and when the kernel that runs is
  one of them it is the only one reported. Machines must run the collector of this version; their
  next delivery replaces what they reported.
- **Every installed version of a package is judged** (#167). When binary packages built from
  different versions of one source are installed together (a library of an earlier release never
  removed, beside the current one), the dpkg collector reported one of them, whichever came
  first: the old one raised advisories against a package whose current version is fixed, or the
  current one hid the old library. The collector reports each version, and a source keeps a
  component per version: each is a tracked application of its own, as two machines of a group at
  different versions already were. A version that appears beside another is monitored or
  ignored as its name already is. Machines must run the collector of this version.
- **Vulnerabilities by application**: the list to review (and the overdue one) can be read by
  application — one line each with the CVE of the highest score, how many others there are, the
  known exploited and the overdue ones, the ones that matter most first — and is by itself above a hundred entries: an
  upgrade closes the entries of a package together. The name opens its CVEs, where decisions are
  taken; *By CVE* gives the list as it was (`by=app`, `by=cve`).
- **The package of the collector says how old packages are removed**: at its first installation,
  where `unattended-upgrades` does not remove unused dependencies, it suggests the setting and
  links to *Keeping a machine clean* in the inventory documentation.
- **An upgrade of packages is delivered when it is over**: the package of the collector watches
  the list of installed packages (`vulnizard-collector.path`) and starts a delivery when it
  changes. The collector waits until dpkg has been quiet for two minutes (`--settle 120`), so a
  long upgrade is delivered once. It took the next run of the timer, up to six hours. Turned on
  by the enrollment, and by the upgrade of the package on a machine already enrolled.
- **The documentation is in the wiki**: <https://github.com/likarum/Vulnizard/wiki>, one page per
  subject. The `docs/*.md` files are gone, and the links of the README and of the collector
  package lead to the wiki.
- **The vulnerabilities of a machine**: in the Machines view, the name of an approved machine
  opens the vulnerabilities of what it reports (`machine=` narrows the Vulnerabilities view, by
  application or by CVE).
- **Overview, Resolved**: the bars of what was resolved are drawn in the colour of what is
  closed. They had the colours of the severities, which read as what is left.
- **Buttons of the Machines view are icons** (make, copy, show, approve, refuse, revoke, remove),
  named in their title, and the mark *beta* carries the icon of a link that opens elsewhere.
- **Enrollment tokens are read again and made for a project.** Where machines are managed, a
  token that still enrolls is listed hidden, with a button that shows it and one that copies it;
  it is kept sealed with the key of the instance, and no longer shown once expired. A token can be
  made for a project of the organization: the machine still waits for approval, with that project
  proposed to who approves (`asked_project` in `list_machines`).
- **A Machine column in the lists of vulnerabilities**, when an application is reported by
  machines or other inventory sources: the first two names, the others in the title; it sorts and
  filters. With both the machine and the project shown, the description gives its place (the page
  of the CVE has it). `list_watchlist` gives `machines` too.
- **Machines by MCP**: `list_machines`, and with write access `approve_machine` (which must state
  the fingerprint that was compared), `refuse_machine` and `revoke_machine`, for who may manage
  the machines of the organization; present when the inventory is enabled.
- **Ubuntu** (#163): the collector names the release as Canonical does (`Ubuntu:24.04:LTS`), and
  the advisories come from the export Canonical publishes (70 MB, against 900 MB for OSV's copy),
  read as it is decompressed. Only the releases that are reported are kept, without the Pro
  archives, and of the kernels only the ones installed somewhere. The advisories of a
  distribution are no longer fetched unless an inventory reports packages of it.
- **A Debian package and an installer for the collector** (#165): one static binary, a service
  with no privilege and its timer, `vulnizard-collector-enroll` to enroll as root without `sudo`
  (the token is asked without being shown and is never an argument), and `install-collector.sh`,
  which checks the package against the checksums of the release. Built for amd64 and arm64 and
  attached to each release.
- **A mark beside the name when a machine waits for approval** (#161): every member of the
  organization sees it with the count; who may approve is led to the page. A new notification
  event, *Machine waiting for approval*, is sent by the destinations of the organization and of
  the instance that have it ticked. New destinations send it; existing ones do not until ticked.
- **A machine that stopped delivering is a defect of the instance** (#164): after
  `[inventory] machine_silent_days` days (7 by default, 0 to disable), shown beside the name and
  written in the security log like the other defects, over when it delivers again.
- **The collector runs no program and needs no privilege for Debian packages** (#162): it reads
  the dpkg status file, which anyone may read, and reports the version of the *source* package
  even when a binary package has its own numbering. `--ca-file` trusts the authority of an
  internal PKI. A hardened systemd unit and timer are in `packaging/` (the Debian package is #165).

### Changed

- The collector with the token of a source created by hand works as before
  (`VULNIZARD_TOKEN=… --server …`); without a token it delivers as the enrolled machine.

## 0.3.10

### Upgrade notes

- **Schema v43, from v42**: one column on the projects (archived since), two on the notification
  destinations (failing since, last error), and the views of the rights are rebuilt. Immediate.

### Added

- **Archive a project, delete it from the Projects page** (#151). Who may delete a project now
  finds both actions on the *Projects* page; each asks, in a confirmation over the page, to type
  the name of the project. An archived project is read-only: it is still read by the same
  accounts, nobody changes anything in it (web, API, MCP), it is left out of the rescans, refuses
  the reports of its collectors, its accepted risks do not expire and it sends no digest.
  Unarchiving brings it back as it was. Archiving and unarchiving are written in the security log.
- **A warning beside the name when something is failing** (#157): no synchronization completed
  for more than 24 hours, a source whose last synchronization failed, a notification destination
  that failed three times in a row. Every signed-in account sees the sign; administrators are led
  to *Admin → Status*, which says what. Each defect is written in the security log when it
  appears and when it is over.
- **A level on each line of the security log** (#158): error, warning, info (debug exists and
  nothing uses it yet). Shown in the page, which narrows to a level and above and to one kind of
  event, and by the MCP tool `get_security_log` (`level`, `event`). The kind of event is what each
  line stores. The level comes from the kind of event: older lines have one too,
  and the chain and the signed export are unchanged.

### Changed

- **Passkeys are named in the settings** (#150). "Two-step sign-in" becomes "Passkeys and
  two-step sign-in", with one line and one link for passkeys ("Add a passkey") and one for the
  authenticator app; on the page itself, passkeys come first.
- **Vulnerabilities are listed the most severe first by default** (#153), instead of the known
  exploited ones first; at the same score, the known exploited ones still lead.
- **The decisions on a vulnerability are icons** (#154): Close, Accept risk, Not applicable,
  Reopen, each named by its tooltip and for assistive tools.
- **"Close" is for applications added by hand** (#155). For an application reported by a
  collector it is no longer offered: the entry closes when the reported version is no longer
  affected. "Accept risk" and "Not applicable" stay. Asked all the same (web, MCP), closing is
  refused and the attempt is written in the security log. Entries already closed stay closed.
- The README shows a tour of the interface instead of a screenshot (#152).

### Known limits

- A notification destination is seen failing by the server that sends: a failure is forgotten if
  the server restarts before its third failure in a row.
- The level of a line is not in the signed export of the security log.

## 0.3.9

No schema change (v42).

### Changed

- **The day/night button shows its symbol alone** (#145): a moon or a sun, without the
  word. Its name stays for the tooltip and for assistive tools.
- **The color theme is chosen in the settings of the user** (#146), section *Appearance*,
  and no longer in the header of every page. It is still kept in the browser, not in the
  account; the day/night button stays in the header.
- **The synchronization status is on the Overview, the button on the page of the sources**
  (#147). "Database synced … ago" left the header for the top of the Overview. Administrators
  start a cycle with "Sync all now" in *Admin → Sources*, next to the buttons of each source;
  it waits while a synchronization runs.
- **Overview, "Open: in time or overdue": the remediation delay beside each severity**
  (#148), as in "Critical · 7 d". A CVE without a score follows the medium delay. Over
  organizations that set different delays, the row gives both ends ("14–30 d").

## 0.3.8

No schema change (v42).

### Changed

- **History, Overdue, Audit and the MCP tools `get_state_at` and `get_evolution` no longer
  keep a line per entry** (#129). The history is read one entry at a time and counted on
  the way: a view keeps a line per day, the counts of its tiles and charts, and the 500
  rows it shows, whatever the number of entries. The page of `get_state_at` is counted,
  ordered and cut by the database. On a history of 700,000 entries and a million events,
  a view takes 4 s instead of 6 to 7, and the memory of the server stays under 40 MB where
  it went up to 2.7 GB after five pages. The pages and the answers are the same, to the
  byte, on a history written in the order of its days.
- Under the list of the Audit view, the line that says how many rows are shown reads
  "Showing 500 of N": the rows are the most recent only in the default order.

### Fixed

- **The curves of History and `get_evolution` on events not written in the order of their
  days.** The stock of a day was read after the last event written that day, so events
  written later with an earlier date (a database assembled from several) were counted on
  days they did not belong to. The stock of a day is now what the events dated up to that
  day give.

### Known limits

- The time of these views, and of the figures of the Overview, still grows with the history:
  about 4 s and 3 s for 700,000 entries. A history of more than 50,000 events is still read
  by four requests at once, the others being asked to come back.

## 0.3.7

### Upgrade notes

- **Schema v42, from v35.** v36 adds two columns and an index to the audit events (a moment on
  a large history); v37 re-hashes the stored recovery codes; v38 and v39 add columns and a
  table for single sign-on and password resets (immediate); v40 rebuilds the six small tables
  that hold a role and the access views, which now give sets of permissions instead of a
  rank; v41 adds the triggers that keep the audit events as they were written; v42 seals the stored
  secrets again, each at its place (immediate). The log says
  when each step ends and how long it took, and when the upgrade is over (#130). Going back
  is restoring the copy taken before.
- **Single sign-on checks the signature of the ID token** against the keys the provider
  publishes. A provider whose metadata names keys that do not sign its tokens, or keys of an
  algorithm other than RS256/384/512, PS256/384/512, ES256 or ES384, no longer signs anyone
  in: check a sign-in through each provider after the upgrade.
- **The `role` of an API or MCP answer** is still `owner`, `editor`, `viewer` or `executive`
  for those; for an account whose roles add up to something else it is a text such as
  `custom (view, triage)`.
- **The audit events can no longer be changed or removed in the database** (triggers). A
  script that rewrote `watchlist_events` by hand is refused; deleting an organization still
  removes its history.
- **Audit exports written by 0.3.7 are checked with 0.3.7**: an event may carry two new
  fields, hashed in the chain where they are set. Events written before verify as they did,
  and so do earlier exports.
- **SMTP on port 25 with a username and a password now requires TLS** (STARTTLS). A relay that
  does not offer it stops receiving until the port or the credentials are changed.
- **Dependencies with a known advisory were updated** (33 reported by `cargo audit`), among
  them the SQLite binding, the signature library of the log exports and the archive reader.
  Exports signed by an earlier version verify with this one, and the other way round.
- **A database upgraded to v42 is no longer read by an earlier version**: its secrets are
  sealed with their place, which earlier versions do not know.
- `list_watchlist` (MCP) answers short entries by default; `detail: full` gives the former ones.

### Added

- **What was not tried against the real thing is marked beta.** Single sign-on (signature
  check, GitHub, sign-out at the provider, two factors required), the password reset by
  e-mail and the suspension of unused accounts passed their tests against doubles, not
  against a real identity provider, a real mail server or months of use. Each carries a
  "beta" badge in the web interface, whose link opens a GitHub issue filled with the feature
  and the version; `GET /api/beta` and the `beta` field of the MCP tool `database_status`
  list them with the same link.
- **Sealed secrets are bound to where they are stored** (#124). A second-factor seed is sealed
  with its account, the other secrets with their column: moved elsewhere by someone who
  writes the database without the key, a value is refused instead of being read there.
- **An entry found again keeps its deadline** (#124). When an application is removed — or
  left out of an inventory — and added again, a CVE that was still to review is not a new
  detection: the entry keeps the day it was first detected, so a late entry stays late. The
  audit record says so (`since`). What had been decided comes back as a new detection.
- **The end of an acceptance is a field of the audit record** (`until`), signed with the rest
  (#124). It was text appended to the justification, where a typed "(until …)" could not be
  told from it. The pages show it as before.
- **Limits of accounts and organizations** (#124), set in *Admin → Notifications → Delivery*
  with those of a project: organizations an account may own (20), projects an organization
  may hold (200), API tokens an account may hold (20).
- **Changes of the remediation delays are listed on the page of the organization** (#124):
  when, what, by whom — its own and those of the instance, which apply to it too.
- **Single sign-on** (#8, #20):
  - the **signature of the ID token** is checked against the keys the provider publishes;
  - **signing out** goes on to the provider when it publishes where a session is closed;
  - **GitHub** and GitHub Enterprise Server sign in (OAuth 2.0, the identity read from the API);
  - a provider can be **required to assert two factors** (`amr` holding `mfa`, an `acr` listed
    for it, or two-factor authentication on at GitHub);
  - **passwords can be refused** on the whole instance, by an administrator signed in through
    a provider; `vulnizard user password-sign-in on` allows them again.
- **Roles composed of permissions** (#5). A role is a set of permissions — read, decide on
  CVEs, manage projects, delete a project, manage members, delete the organization, on top of
  the figures every role sees. The four built-in roles are four such sets; an administrator
  composes others for the instance (*Admin → Roles*), and whoever manages the members of an
  organization composes others for it, on its page. A composed role is given wherever a role
  is: members and invitations, *Admin → Users*, provisioned groups, the default role of a
  sign-on provider. What an account holds through several roles adds up. Nobody composes or
  gives more than they hold, nor changes the role of someone who holds more; a role of an
  organization gives nothing elsewhere; a role still given cannot be removed.
- **The acts of administration are in the security log** (#4): accounts created, the
  administrator right given or removed, roles given, changed or removed at each level,
  organizations and projects created or deleted, sign-on providers, provisioning tokens and
  group roles, API tokens created or removed, and the settings of the instance (sources,
  synchronization interval, NVD key set or removed, MCP). Who, about whom, what — never a
  secret.
- **The audit of decisions refuses changes in the database** (#21): once written and linked,
  an event cannot be changed, and it is only removed with its whole organization. A change
  already showed (chain, signed exports); it is now refused, as in the security log.
- **Slow request headers are cut** (#21): a client that does not finish the headers of a
  request within 15 seconds is closed by the server itself, without relying on the reverse
  proxy in front.
- **An application the sources do not know is offered the package that bears its name** (#7):
  in *Applications*, next to *unknown to the sources*, a button per package the advisories of
  the ecosystems (Go, npm, PyPI, crates.io, Maven) know under that name — the package itself
  or the last part of its path, `gatus` for `github.com/TwiN/gatus`. One click attaches the
  application to that ecosystem and scans it again. Nothing is attached without that click.
- **Password reset by e-mail** (#40), on an instance with a mail server (`[smtp]`) and a
  public address (`web.base_url`): *Forgot your password?* on the sign-in page sends a link
  to the address of the account, good once and for 30 minutes. Asking answers the same
  whether the account exists or not. Using the link replaces the password, closes the
  sessions and revokes the API tokens; it opens no session, so two-step sign-in is still
  asked. Accounts without an address, suspended, or of a sign-on provider get nothing.
- **Unused accounts are suspended** (#89), after a number of months set in *Admin → Users* (0,
  the default: never). Used means a sign-in, a session still open, an API token used (API or
  MCP) or a change by an administrator. Accounts of a sign-on provider or of provisioning are
  left to it; the last administrator is never suspended. A suspended account loses its API
  tokens, and the security log says why it was suspended.
- An invitation says when the organization **requires two-step sign-in** (#124).
- An account confined to the figures (executive) can **leave** an organization, from its
  settings (#124).

### Changed

- **The Overview draws its figures** (#136): what is open by severity, what is in time and
  what is overdue, the average time to resolve and the resolutions of the period, as four
  charts above the table. They show nothing the figures do not say and read nothing more, so
  an executive sees them too; the charts over time stay in *History*.
- **Icons in the header** (#137): Admin, the account, Log out and Sync now are icons; each
  keeps its name as a tooltip and for screen readers (the account one says whose it is).
- **Applications: a disk to update, a bin to remove, and every version at once** (#142): the
  two actions are icons at the end of the line, the update first. The disk of a line saves its
  version; the one at the head of the column, or Enter in a field, saves every version that
  was changed. Nothing is written when one of them is refused.
- **A window too narrow for the menu folds it** (#138): when the views do not hold on one
  line with the organization and project menus, they go with the CVE database behind a
  three-line button and unroll as one vertical menu over the page. The two menus stay in
  place. Without JavaScript nothing folds: the menu takes the lines it needs.

- **The setup page stays open until an administrator can sign in** (#124). With single
  sign-on declared in the configuration file, a first account created by the provider used to
  close the setup with nobody to administer the instance; the setup code still protects it.
- **Recovery codes are stored under a keyed hash** (#124): the table alone no longer allows
  them to be searched for. The codes already given keep working.
- **Setting up an authenticator**: the key shown waits ten minutes for its first code (#124).
- **Second step of the sign-in**: an attempt is counted before the answer is looked at, so
  answers sent together cannot exceed the limit (#124).
- The default role of an SSO provider of the instance is no longer given to an account that
  already holds a right through a provisioned group (#124).
- Bulk monitoring of inventory components counts as one of the few scans people may run at
  once; the last use of a token is written at most once a minute (#124).
- **Log exports are sent as the log is read** (#129): the server holds a few parts of the
  answer at most, whatever the size of the log, through the pages and through the API. The
  JSON has one entry per line. A reading that fails cuts the download short: the document is
  then incomplete and unsigned, and does not verify.
- **The history of a project gains at most 100,000 events a day through its applications**
  (#129): adding, removing or changing the version of an application writes an event per
  matching CVE, and nothing bounded how fast a history could be made to grow. Past that
  bound these changes wait until the next day; synchronizations and decisions never do.
- **The integrity of the audit on the page of an organization** is checked from where the
  last check stopped, and from the first entry again every ten minutes (#129): the page no
  longer reads the whole history each time.
- `list_watchlist` (MCP) is compact by default (#131): about 250 characters an entry instead
  of 650, without the description nor the internal identifiers. A field that does not apply is
  left out (#141): no `kev` means it is not in the KEV, no `due_at` means no deadline.
- **A start no longer counts two large tables** (#140): the check that fills the table of
  affected products looked at every row of it and of the CVEs at each start, several seconds
  during which the server did not listen, and which the log of an upgrade counted in its total
  without naming them. It now stops at the first row.
- **Notifications of a batch are sent eight destinations at once** (#113): a destination that
  does not answer no longer makes every organization wait for its timeout. The messages of one
  destination still follow one another. Resolving the name of a destination has five seconds.
  Once five sends of one organization have failed in a batch, its sends not made yet are left
  out of that batch and the log says so: what one organization can cost the others is bounded.
  Destinations of the instance are not held to this.
- An account holds at most 20 tags on one CVE and 5,000 in all (#124).
- The continuous integration reports the advisories known against the dependencies
  (`cargo audit`), without blocking a change (#124).
- The base images of the container file are pinned by digest (#124); the file says how to
  refresh them.
- The actions of the CI are pinned to a commit (#124).

## 0.3.6

### Added

- **Deadlines are notified** (#127). A new event type, *Deadline passed or close*: once a day
  (from 07:00 UTC) a destination receives **one message** listing every entry to review that
  is past its remediation deadline and those due within 3 days, in all the projects it
  covers, a heading per project — never one message per application or per project. It
  comes every day for as long as something is late or close, and not at all otherwise; what
  is already overdue at the upgrade is in the first one. The minimum CVSS of the destination
  applies; a webhook receives `"event": "overdue"`. Destinations that send the new CVEs of
  tracked applications get the event checked by the upgrade (schema v35); the others are
  left as they are.

### Changed

- **Administration actions on an account are separate** (#132). 0.3.5 made a password reset
  also remove the second factors: these are different operations, and each is now its own
  action, on the page of the account and on the command line, recorded in the security log
  under its own name: reset the password (the password only), remove the authenticator,
  remove the passkeys, reset everything (a new password, and every second factor, session
  and token removed), suspend and resume. The page of an account says when it has passkeys,
  which still sign in after a password reset. New commands: `vulnizard user
  remove-authenticator`, `remove-passkeys`, `reset`, `suspend`, `resume`; `user passwd`
  resets the password only again. "Disable" is now called "Suspend": accounts are never
  deleted.
- **The limits of a project are settings of the instance** (#133): how many notification
  destinations it may own and how many subscriptions it may hold (20 and 500 unless changed)
  are set in *Admin → Notifications → Delivery*. A change is written to the security log;
  what a project already holds beyond a lowered limit stays.
- `vulnizard log verify` requires `--key` (#134): an export carries its own key, so without
  the fingerprint shown by the instance nothing says who signed it. 0.3.5 answered with
  status 2 in that case; the command no longer runs without it.

## 0.3.5

Fixes from the second security audit (0.3.2), continued.

### Changed

- **A password reset by an administrator removes the second factors of the account**
  (#118), from the administration page and with `vulnizard user passwd`. A passkey signs
  in by itself: one registered by whoever knew the old password survived the reset. The
  account signs in with the new password and enrols again if two-step sign-in is required.
  Changing one's own password in Settings is unchanged.
- A project owns at most 20 notification destinations (#113). Those it already has stay.

### Fixed

- **A version changed and changed back left its CVEs closed** (#111). An upgrade past the
  fix closes the CVEs that no longer affect the application; back at the vulnerable
  version (a rollback, or an inventory that reported a wrong version once), nothing
  reopened them, and they counted as resolved. An entry closed by a version change is now
  to review again as soon as its CVE affects the version the application is at, whether
  the version comes back or the sources are corrected. A CVE a person closed stays closed.
- **A "not applicable" set by the rescan was copied to an affected version** (#112). When
  the sources narrow a range, the rescan sets aside the entries that no longer match; an
  inventory moving one machine of a group to a version that is affected copied that onto
  the new entry, for good. Only decisions are carried over now, and an entry carried that
  way by an earlier version comes back to review at the next rescan.
- **One destination could hold the notifications of everyone** (#113). Sends leave one
  after the other for all organizations. An e-mail now has 45 seconds in all (a mail
  server accepting the connection on port 465 and staying silent held the scheduler
  without limit), and a destination that fails three times in a row is left alone for 15
  minutes.
- **One client could keep password sign-in busy for everyone** (#117) by trying a new
  username each time: nothing counted its attempts across usernames. A client now holds
  at most 8 of the 36 places where passwords are checked.

- **History, Overdue, Audit and three MCP tools no longer hold the history in memory**
  (#110). The events are read one at a time: a view keeps a line per day and an event or
  a track per entry, so its memory no longer grows with the age of the instance. The
  Audit view no longer reads detections at all, and MCP `get_audit_log` is paged by the
  database. What these views keep still grows with the number of entries ever tracked: a
  history of more than 50,000 events is read by four requests at once, the others being
  asked to come back.
- **Matching applications to CVEs read the whole table of affected products** (#116),
  three times per application at every rescan, for every organization. The compared name
  is now stored and indexed (schema v34): 0.003 s instead of 0.8 s on a database of
  430,000 CVEs. The upgrade fills the new columns, a few seconds on such a database.
- **Attaching a CVE change to the subscribed projects visited every subscription of the
  instance** (#115), inside the writing transaction that ends a synchronization. It is
  read through an index now, and a project holds at most 500 subscriptions.

### Smaller points of the audit (#124)

- `vulnizard log verify` without `--key` no longer answers OK: it says `SIGNER NOT VERIFIED`
  and ends with status 2, since an export re-signed with any key passed.
- Behind a reverse proxy that adds its own `X-Forwarded-For` line (HAProxy), the address
  of a client was read from the line the client sent. An entry of `web.trusted_proxies`
  that is not an IP address is reported at startup instead of being silently ignored.
- The default role of an SSO provider no longer replaces a role already recorded; an SSO
  identity is no longer linked to a disabled provisioned account.
- An organization keeps an owner who can sign in: disabled accounts no longer count.
  Removing a member from an organization removes their roles on its projects too.
- Resetting two-step sign-in revokes the API tokens of the account as well; a sign-in
  begun with the old password no longer finishes after a password change.
- The organization page said that requiring a second factor left the rest of an account
  unaffected, the opposite of what it does since 0.3.0.
- Notification targets: a proxy named in the environment is no longer used (it resolved
  the name itself, past the address check), and more reserved ranges are refused (local
  NAT64, IPv4-translated, site-local, Teredo, documentation).
- Git inventory: the GitHub kind only accepts `https://github.com/…` (the token of another
  forge was sent to GitHub), and an unreadable file is no longer quoted in the error.
- MCP: the tools that remove something or decide on a CVE are announced as destructive, so
  that a client asks before calling them.
- A project description is bounded on the server as in the form; an out-of-range date in
  the History view no longer fails.
- The command line removes control characters from the text it prints; the collector no
  longer follows redirects; a key file readable by other accounts is reported; what a
  source archive expands to is bounded.

## 0.3.4

Fixes from the second security audit (0.3.2), continued.

### Security

- **The tracked CVEs of a project were read whole before one page was answered** (#109).
  `GET /api/organizations/{org}/projects/{project}/watchlist` and MCP `list_watchlist`
  loaded every entry with its description, then kept a page: on a project of 200,000
  entries one request by a reader cost about 1 GB of memory, and a few at once could
  exhaust the machine. The page is now cut by the database (0.1 s and a few megabytes on
  the same project). MCP `list_watchlist` over several projects lists the most recent
  entries first, all projects together.
- **The figures and the organization page loaded the whole decision history** (#110, in
  part). The Overview, `/api/summary`, MCP `get_summary` and the integrity check of the
  organization page read every event of the history into memory at each view: with a
  million events, 1 to 2.7 GB per view. The figures are now counted from one short line
  per entry answered by the database, and the chain is followed one event at a time: a few
  megabytes whatever the history. The History, Overdue and Audit views, and MCP
  `get_evolution`, `get_state_at` and `get_audit_log`, still read the history whole.

## 0.3.3

Fixes from the second security audit (0.3.2).

### Security

- **Bash completion evaluated names read from the database** (#119). The names of
  applications, projects and CVE ids were handed to `compgen -W`, which expands its word
  list as the shell does: a name holding `$(…)` ran in the shell of whoever pressed TAB.
  Only the projects of the command-line `default` user in `./vulnizard.db` were read, and
  zsh was not affected. Names are now offered as literal words. Generate the script again
  (`vulnizard completions generate bash`).
- **Listing the CVEs of a source read the whole table without limit** (#114). Since 0.1.1
  only a few keyword searches run at once; the `source` filter escaped that limit for the
  sources no index serves (Vulnrichment, OSV, Exploit-DB, Metasploit, Nuclei), so about a
  hundred simultaneous requests from any account made every page answer "busy". These
  lists now take the same few places, and MCP `search_cves`, `list_vendors` and
  `list_weaknesses` stop at page 500 like the web.
- The name `expiry`, under which accepted risks go back to review, could be taken as a
  username, and that account's decisions then read like the automatic process in the
  audit export (#120). It is reserved, and a test now checks that every name an automatic
  change is recorded under is.
- "New probable service" messages reached Slack without escaping, with component names
  reported by machines: a name could ping `@channel` or carry a disguised link (#123).
  Every Slack message is now plain text.

### Fixed

- **Review of accepted risks** (#121). A decision taken while the hourly review ran
  (closed, or accepted for longer) could be overwritten by the expiry; the entry is now
  read again when it is written. An error on one entry no longer stops the review nor
  loses the messages about the others.
- A risk accepted for exactly 14 days was recalled at the next review (#122).
- **Rescan after a synchronization** (#116, in part). An error on one application stopped
  the rescan of the following ones, and the new CVEs already found were never notified.
  Each application is now rescanned on its own.

## 0.3.2

### Added

- **A new CVE affecting a tracked application is notified** (#2). Until now it entered the
  list to review without any message: only the changes of the subscriptions were sent. It is
  a new event type of the destinations, "New CVE on a tracked application", sent by the
  destinations covering the project, at or above their minimum CVSS, with the application
  and its version; a webhook receives `"event": "tracked"` and the `entries`. Only what a
  synchronization finds is sent, not what matches an application when it is added or when
  its version changes. Destinations that send "New CVE" send the new event after the
  upgrade; the others are left as they were (schema v32).
- **A risk can be accepted until a day** (#3). The acceptance form has an optional date, MCP
  `set_cve_status` an `until` argument and `vulnizard watch status` an `--until` option. The
  day after, the entry goes back to review by itself, under the name `expiry` in the audit
  history, which also says until when each risk was accepted. A new event type of the
  destinations, "Accepted risk expiring or expired", sends a reminder 14 days before the end
  and a message once the entry is back to review (`"event": "acceptance"` for a webhook).
  A risk already accepted can be accepted again to move or remove its end; lists and
  `list_watchlist` show the day (`accepted_until`). A risk accepted without a day holds as
  before, and so do the acceptances already recorded (schema v33).

### Fixed

- An OSV advisory was dropped whole when one of its entries named no package and only gave
  commit ranges, as the OSV format allows (#107). Its other packages are read again.

## 0.3.1

### Fixed

- **"database is locked" and an error 500 once per sync cycle** (#99). At the end of a cycle
  the catalog of vendors and products was counted again inside one writing transaction,
  which held the database for as long as the count lasted (30 seconds and more on a modest
  machine): a request that had to write during it gave up. The count is now done aside and
  only the differences are written, which takes a fraction of a second.
- MCP `get_state_at` stopped at 500 entries without saying so (#104). It answers one page
  (`entries`, 100 by default) with `total`, `offset` and `limit`.
- **The address of a webhook or of an ntfy topic was shown in the lists of destinations**
  (#105), although it is a secret. Pages now show the service only (`https://host/…`).

## 0.3.0

### Added

- **Remediation deadlines** (#68). A delay in days per CVSS severity (critical 7, high 30,
  medium 90, low 180 by default) and one for exploited CVEs (CISA KEV, 14), which wins when
  it is shorter; a CVE without a score follows the medium delay. Set for the instance in
  Administration → Deadlines; the owners of an organization may replace any of them for its
  projects. The clock starts when the entry is detected and any decision (closed, not
  applicable, accepted risk) stops it. The Vulnerabilities view has a sortable "Due" column
  and an "Overdue" filter. MCP `list_watchlist` and the new REST
  `GET /api/organizations/{org}/projects/{project}/watchlist` give `due_at`, `days_left`
  and `overdue_days`, and can list the overdue entries only. Schema v29, automatic.
- **Invitations** (#10). Adding a member to an organization or a project by name no longer
  grants a role at once, and no longer says whether the name exists: it records an
  invitation, valid 14 days, which the person accepts or declines after signing in (a mark in
  the header, a section in Settings). An account created after the invitation can never take
  it. Changing the role of someone already in the list still applies at once, and so do the
  rights given from Administration → Users. Schema v30, automatic.

- **An "Overdue" view** (#77): the vulnerabilities past their deadline by application
  (number, average and worst lateness, each row opening the list narrowed to it), by week of
  detection and of deadline, and their number day by day, to tell a batch that arrived at
  once from a period without triage. The Vulnerabilities list can be narrowed by application
  and by severity.
- **History: open vulnerabilities by severity, day by day** (#69), stacked, with the accepted
  risks as a separate line; the severity is the one each CVE has today. MCP `get_evolution`
  gives the same breakdown per day.
- **An "executive" role** (#79), below viewer: it reads the Overview of what it holds (an
  organization, a project or the whole instance) and nothing else. Vulnerabilities,
  applications, history, audit, settings, the CVE database, every other page, API endpoint
  and MCP tool refuse it; `get_summary` and the summary endpoints are what it may call. It is
  given where the other roles are. An account that also holds viewer or more somewhere
  keeps, there, what that role gives. Schema v31, automatic.
- **Slack: the form gives the way to the webhook address** (#102): a link that opens Slack
  with the app already described (name, incoming webhooks on), the steps that follow, and
  the logo as a PNG to upload as the app's icon. Slack takes the name and the icon of a
  webhook from the app, not from the messages.
- MCP `get_summary` and REST `GET /api/summary` (and `…/projects/{project}/summary`): the
  figures of the Overview, without any CVE or application name.

### Changed

- **The Overview shows figures only** (#75): open vulnerabilities and overdue ones, by
  severity; average and worst lateness of the overdue ones; average time to resolve, by
  severity, over the last 30, 90 or 365 days. "Resolved" is any decision (closed, not
  applicable, accepted risk), counted from the detection. Each count opens the list behind
  it. The charts moved to History, which now follows the day shown; "To review first" and
  "Latest changes" are gone from the Overview (they are the Vulnerabilities list in its
  default order, and "Changes on subscribed products" in History).
- **An organization that requires two-step sign-in holds its members to it.** A member
  without a second factor used to keep the rest of their account and only lose that
  organization; they now can do nothing but set one up once signed in, as when the instance
  requires it. They can no longer leave the organization instead.
- A KEV or NVD answer that lacks a field Vulnizard does not use is no longer refused (#11).

## 0.2.6

The sources are asked for much less. With the default settings an instance downloaded about
800 MB a day; it now downloads a few hundred kilobytes on an ordinary day.

### Changed

- **OSV: only the advisories that changed are fetched.** Each of the five ecosystems was
  downloaded whole every 12 hours (about 290 MB in all). The whole archives are now read
  once; after that a run reads the top of the list of changed advisories that OSV publishes
  and fetches those only (a few to a few hundred small files). The archives are read again
  once a month, when more than 2,000 advisories changed at once, and on `sync --full`.
  **The first run after the upgrade reads the archives once** (schema v25, automatic).
- **A file that did not change is not downloaded again.** KEV, EPSS, Exploit-DB, Metasploit,
  Nuclei and the Debian advisories send back the fingerprint and the date the server gave
  last time; a server that still has the same file answers with nothing. This holds for
  "Sync now" too. Such a run shows as "unchanged upstream, nothing downloaded". After an
  upgrade each file is read once more, since a release may read it differently.
- EPSS is asked once a day instead of twice: it is published once a day.
- **The sources page says how often each source downloads, and what.** It said "enabled
  sources are synchronized at every cycle", which is only true of the NVD. Each source now
  shows its delay and what one download fetches, and the page warns that "Sync now" does not
  wait for that delay.
- The sources announce the real version (`vulnizard/0.2.6`) instead of `vulnizard/0.1`.
- **"To review" is now "Vulnerabilities".** The view shows every tracked vulnerability, not
  only those to review; "To review" remains its default filter. The old address
  (`view=review`) still works.
- **"Evolution" is now "History", and going back in time is visible.** The view says that a
  day of a chart is a link, a day shows as one under the pointer, and a card gives the day
  shown, with previous and next day, a date field, and, on a past day, a "Past state" mark
  and a way back to today. The old address (`view=evolution`) still works.
- **Administration → Users: the actions on the checked users are a toolbar above the list**,
  greyed out until a user is checked. Without JavaScript they stay usable and the server
  refuses an action without a selection, as before.
- Colours of the severity badges and tags were adjusted for contrast (the "medium" badge was
  white on amber, 2.8:1; it is now 8.3:1), in every theme, by day and by night.
- **A destination of the instance receives the notifications of every project, by itself**
  (#95); one of an organization, those of its projects. No project has to pick it any more.
  What it sends (event types, minimum CVSS, instance events, enabled or not) is set on the
  destination, behind the gear in Administration → Notifications → Destinations; a new
  destination has everything checked. Projects no longer see or set these destinations.
  **At the upgrade every existing destination of the instance or of an organization starts
  receiving everything for every project it covers**, and the per-project choices that
  pointed at it are discarded: review them with the gear. A destination with no event
  checked sends nothing (it used to mean "all"). Schema v27, automatic, no way back
  without a backup.
- **Project settings: notifications are one table** (#96), one destination of the project
  per row, one checkbox per event type and the minimum CVSS, saved together. A project
  destination that notified nothing before stays silent.
- MCP `list_notifications`: each entry carries its `scope`; destinations of the instance and
  of organizations are listed to instance administrators only.
- **Sources page: how often a source downloads and what** is in a bubble opened by a small
  "i" (pointer, keyboard, touch) instead of a paragraph under "enabled" (#94).

### Removed

- **Browser notifications (Web Push) are removed** (#101): the destination type, the
  "Browser notifications" box of the settings, the service worker and the `web.push_contact`
  option (ignored if still set). **At the upgrade the destinations of that type are deleted**
  with the registered browsers (schema v28, automatic, no way back without a backup).
  E-mail, ntfy, Slack and webhook destinations are unchanged. Whoever starts a manual sync
  is no longer told personally when it ends; destinations that receive instance events are.

### Added

- **An organization menu in the "My products" bar** (#97), for an account that sees
  projects of several organizations: it narrows the project menu and every "All projects"
  view to one organization. It only narrows what the account already sees.
- **A "+" button adds an application or a subscription from the page.** It sits at the top
  of the Applications and Subscriptions views and opens the form in place, without
  JavaScript too. On "All projects" the form asks for the project, among those the user may
  manage; the right is checked on the server for the project received. An empty list of
  subscriptions now says what a subscription is and how it differs from a tracked
  application.
- **Colour themes and a day/night button**, in the header of every page: Classic, Forest,
  Plum, Sand, Dracula, Nord, Noctis and High contrast. The choice is kept by the browser; without one, day or night
  follows the system. Without JavaScript the page is Classic and follows the system.

### Fixed

- **Withdrawn advisories were still counted.** An advisory that OSV marks as withdrawn kept
  giving its packages and versions to its CVE. On a real database this removes or corrects
  about 300 package entries, among them packages wrongly shown as affected in every version.
- **Packages of another ecosystem were filed under the wrong one.** An advisory that names
  an npm package and a Maven package was read with the npm archive and both were recorded as
  npm packages (about 1,500 entries on a real database, some from ecosystems that are not
  followed at all). Each package is now recorded with its own ecosystem only.
- An ecosystem of OSV that could not be read no longer passes silently: the run is recorded
  as failed, names the ecosystem, and the next cycle reads it again from the same point.
- **"Added" counted every CVE a run read** (#82). A run showed "174 added, 0 updated" when
  most of these CVEs were already known, and KEV, EPSS, Exploit-DB, Metasploit and Nuclei
  showed the size of their whole file as "added" each time. A run now counts apart the CVEs
  it made known, those of which something changed, and those it read again and found as
  they were, in the history of runs, on the sources page and in the logs. A CVE found as it
  was is no longer written again. Runs recorded before the upgrade keep their old figures
  (schema v26, automatic). Vulnrichment counted as "added" the CVEs it could not find.
- **Reading the KEV catalog replaced the description the NVD gave** (#92) with the catalog's
  own wording, every time, and recorded it as a change of the CVE; the NVD then put its text
  back at the next modification. The catalog now describes only a CVE nobody described yet.
  CVEs of the catalog already stored keep the catalog's wording until the NVD modifies them
  or the history is read again (`sync --source nvd --full`).
- A failed run now records the cause of the failure, not only "cannot fetch <source>".
- **The vulnerabilities list was wider than the window** (#90): at 1280 px on "All projects"
  the page was 1463 px wide and the action buttons were cut. Both lists (to review, decided)
  now fit any width; long names wrap or are cut with the full text under the pointer.
- **"Used by: 0 of 3 projects available to all"** (#87) is gone: the list of destinations
  says what each one covers and what it sends.
- **Other lists were wider than the window between 760 and 1200 px** (#93): applications,
  history, audit, project settings, CVE list, and most administration pages. No page scrolls
  sideways any more. Eight lists with many columns (history, audit, recent syncs, users,
  notifications of all projects, destinations, sign-in providers, inventory sources) scroll
  inside their own box below about 1000 px. Columns now have set widths, so tables look
  somewhat different on wide screens too.
- Action buttons of a list are aligned to the right, as the pages always asked.
- **After an upgrade a page could run with the scripts of the release before** for an hour.
  Scripts and the stylesheet are now checked at each use.
- **"database is locked" and an error 500 during a synchronization** (#99). An operation
  that read and then wrote was refused at once when the synchronization had written in
  between. Such operations now wait their turn.
- MCP `get_audit_log` without a filter returned the accepted risks only, which looked like
  an empty log (#100). It returns every decision; `decision: accepted` keeps the former
  answer.

## 0.2.5

### Changed

- MCP: the answers of every tool are written as compact JSON instead of indented JSON. Same
  content, about a quarter lighter: a default page of `list_watchlist` was still heavy for a
  client.

### Fixed

- MCP: a `limit` or an `offset` out of bounds on `list_watchlist` and `get_audit_log` is
  refused, with the bounds in the message. It was silently brought back within them
  (`limit: 0` gave one item, `limit: 501` gave 500), so the caller believed it got what it
  asked for.
- MCP: the `application` filter of `list_watchlist` matches the name whatever its case
  (`Tinyauth` found nothing for `tinyauth`).

## 0.2.4

### Changed

- **On a phone, a table is one card per row.** Below 760 px tables no longer scroll sideways
  inside their box, which hid most columns and squeezed long texts into rows several screens
  tall: each row is a card, its short cells on shared lines, each named after its column, and
  the list to review puts the score beside the CVE. Without JavaScript the cards are shown
  without the column names. The desktop layout is unchanged.
- **MCP: `list_watchlist` and `get_audit_log` answer one page.** Both returned everything at
  once (a few hundred events were more than a client could read) as a bare list. They now
  return `{ total, offset, limit, entries }` (`events` for the audit log), 50 entries or 100
  events by default and 500 at most, with `limit` and `offset` to go through the rest; in the
  list, a CVE description is cut after 200 characters (`get_cve` gives it whole). **A client that
  read the bare list must read `entries` / `events` instead.** `list_watchlist` can also be
  limited to one `application`.
- **MCP: `list_watchlist` names the organization, not an account.** Each entry carried a
  `username` field holding the account that created the project. It is replaced by
  `organization`, the organization the project belongs to.

### Added

- MCP: `database_status` gives the `version` of the software and the `schema_version` of the
  database, so that a client can check an upgrade.
- MCP: each event of `get_audit_log` carries the `version` of the application and its kind
  (`event`); with `event: detected`, `removed` or `all` the log also lists the entries a scan
  added and those that left with their application.
- MCP: `list_applications` says where each application comes from (`source`: `manual` or
  `inventory`).

### Fixed

- On a phone, the notification settings of a project were wider than the screen: a list of
  destinations with a long name, and the group of event checkboxes, made the form as wide as
  their content. A field no longer widens its form, and each checkbox sits on one line with
  its text (on a desktop too).
- A refused call to the API or to MCP over HTTP (401) announced HTTP Basic only. It now
  announces `Bearer` first, then `Basic`: a token is the way meant for programs, and the only
  one left once the account has a second factor.

## 0.2.3

### Fixed

- **An advisory that names a fix was read as "no fix".** When several entries of an advisory
  name the same package, their ranges are put one after the other (`>=0 <X >=0`); the last one
  made the whole advisory say "affected, no fix", which since 0.2.1 wins over "up to 5.0.2
  included" of the NVD. CVEs fixed long before came back to review.
- **Go pseudo-versions are no longer compared with versions.** A fix given as
  `1.0.1-20260311144920-9eb2d33064b7` names a commit and says nothing of where the releases
  stand: 5.2.0 was "after" it and 0.9 "before" it, both by accident. A fix named this way now
  counts as a fix whatever the version: the application is not matched, unless another source
  places its version in an affected range. An application older than that commit is therefore
  not alerted by such an advisory alone.

## 0.2.2

### Fixed

- **The *update* field of a CPE was ignored**: the NVD writes sudo 1.9.17p2 as `sudo:1.9.17:p2`,
  and only `1.9.17` was compared. An application on 1.9.17p2 did not match a CVE listing that
  exact CPE (missed alert), and an application on 5.16.9 matched a flaw of `5.16:rc1` only
  (false alert). The whole version is now compared. No new import is needed.
- **The priority of an entry now follows the score of its CVE.** It was computed once, when the
  entry was created: an entry created before the CVE had a CVSS score stayed "low". It is
  recomputed at every scan.

## 0.2.1

### Fixed

- **"Up to 5.2 included" no longer wins over an advisory saying no fix exists.** Since 0.2.0 a
  source that gives versions decides against one that says "every version". An included end
  names the last version known to be affected, not a fix (the NVD often writes the latest
  release of the day there): it is still enough when nothing else is said, but an application
  past it is kept when a package advisory declares the package affected without a fix. The entry
  is marked *version not given*. An excluded end ("before 5.2"), which names the fix, decides as
  before.
- **A vendor also matches its `<name>_project` form.** The NVD names many vendors that way
  (`sudo_project`) where the CISA KEV catalog writes `sudo`: an application declared with the
  vendor `sudo` only saw the KEV records.

## 0.2.0

### Things to know before upgrading

- The database moves to schema v24 at first start (the existing log entries are chained, version
  ranges record whether their bounds are included). Back it up first; an older version does not
  open it afterwards.
- **The first synchronization after the upgrade reads the whole history of the NVD again**: about
  half an hour without an NVD API key, a few minutes with one, during which the other sources
  wait. It goes on where it stopped if it is interrupted. An instance installed with the former
  default only knew the last six months of the NVD: expect many applications to get their first
  matches (no notification is sent for them: notifications follow subscriptions, not
  tracked applications). `sync.history_months` limits the history again (0, the
  new default, reads everything).
- **An application now matches the product of its exact name** (case and separators aside), no
  longer every product whose name contains it: `nginx` no longer matches `ingress-nginx` or
  `nginxui`. When the vendor is given, the products of that vendor named after the application
  count too (`nginx_open_source`, `nginx_plus` for `nginx` of `f5`): give the vendor, or declare
  such a variant as an application of its own. The vendor is no longer a part of a name either:
  give it as the CVE database writes it (`f5`, not `f5 networks`).
- New passwords need 15 characters (10 before) and easy ones are refused. Existing passwords
  keep working until they are changed.
- With open registration, the first account is no longer the administrator for whoever registers
  first: it takes the setup code (see below) or the command line. Existing instances, which have
  accounts, are not affected.
- The Nuclei templates source is not enabled on an existing instance: *Admin → Vulnerability
  sources*.
- After the first synchronization, entries still to review that no longer match their
  application are set aside as *not applicable* by the system (see *Fixed*): expect the list to
  shrink. The audit records each of them.
- What is changed through MCP over stdio is recorded under the name `mcp-stdio` (`mcp` before);
  entries already written keep `mcp`.

### Added

- **Password rules follow NIST SP 800-63B rev. 4**: at least 15 characters, no composition rule,
  and a refusal of what is guessed first (repetitions, the alphabet or a keyboard row, very
  common words, the username). Same rules wherever a password is chosen, command line included.
- **First-run setup page.** While no account exists, the instance leads to `/setup`, which
  creates the administrator for whoever holds a one-time setup code. The code is written in the
  server log at start and printed by `vulnizard setup-code`: it proves access to the server, so
  the page cannot be used by whoever reaches the instance first. The code is random and changes
  at every start of the server while no account exists. Wrong codes are limited per address, and
  the page is gone for good once an account exists. `vulnizard user create --admin` still works,
  for automated deployments.
- **Logs that show tampering.** The security log and the audit of decisions are chained, entry
  after entry, and export as signed JSON (and CSV for reading) from their pages and from the API
  (`/api/security-log`, `/api/organizations/{org}/audit`). `vulnizard log verify <file>` checks an
  export offline. MCP gains `get_security_log` for administrators.
- **Nuclei templates** as a source (`nuclei`): a CVE page, `vulnizard info`, the API and MCP say
  when a ready-made detection template exists, with a link to it. A template is a check, not an
  exploit. Not enabled by default on an existing instance: *Admin → Vulnerability sources*.
- **CVEs by source**: the CVE list narrows to the CVEs a source has data on (web filter,
  `?source=` in the API, `source` in MCP `search_cves`, `search --from-source` on the command
  line), and a CVE page names its sources. Which source wrote what is not recorded: it is told
  from the fields only that source fills.
- **Applications unknown to the sources are told apart**: the list of applications, the API and
  MCP (`known_cves`) say how many CVEs the sources hold under the name of an application at any
  version. Zero means the name is unknown (wrong name, or software the NVD does not describe),
  not that the version is safe. The web form now takes the package ecosystem, as MCP and the
  command line did.
- **Entries kept without a version are marked.** When no source gives the versions a CVE
  affects (`*` or `-` in the NVD, an advisory without a range), the application is still matched
  out of caution; the entry now says *version not given* in the lists to review, and
  `version_unknown` in MCP `list_watchlist`: read the CVE before deciding. The mark goes when a
  source gives the versions.
- A page footer: links to the source, the disclaimer and the issue tracker; the version, for
  signed-in users only.
- **A layout for phones**: below 760 px the navigation, forms and tables fit the screen.
- **Synchronizations cannot be requested over and over**: a source already waiting, running, or
  started less than `web.min_manual_sync_minutes` ago (5 by default) is not synchronized again,
  from the web or through MCP, and the answer says so.
- `web.push_contact`: the contact given to browser push services.

### Fixed

- **An application declared with an ecosystem (Go, npm, crates.io, PyPI, Maven) was matched
  without its version**, and with every package whose name contained its own: n8n 3.1.0 got
  168 CVEs, most of them fixed long before or belonging to other packages. The version is now
  checked against the ranges of the advisory, the package must be the application itself (or the
  last part of its path, `traefik` for `github.com/traefik/traefik/v3`), and a Go module of
  another major version is left out. Ranges given as Git commits are no longer read as versions,
  and the ranges of an advisory are updated when it is corrected (they were kept as first seen).
- **Versions with a letter were compared without it**: OpenSSL 1.0.1f was not matched by a flaw
  fixed in 1.0.1g. Pre-releases (`-rc1`, `b2`) now come before their release.
- A product recorded as affected *from* a version, without an end, matched older versions too.
- **The NVD was only read six months back by default**, so older CVEs existed only as records
  left by CISA KEV or EPSS, without version ranges: such a record matched every version
  (Heartbleed for OpenSSL 3.x), and most applications matched nothing. The whole history is now
  read, once, without recording it as changes of the CVEs; requests respect the rate of the NVD
  and a refusal is tried again instead of failing the run.
- **"Up to 1.4 included" was read as "before 1.4"** (and "after 1.2" as "from 1.2"): the last
  affected version of such a range was not matched. Each bound now records whether it is
  included; the NVD is read again once to fill it in.
- **Product names were matched as substrings**: `docker` matched `mailcow-dockerized`, `podman`
  matched `podman_desktop`. The product is now the application itself, case and separators aside
  (`home_assistant` now matches `home-assistant`, which it did not); with a vendor, the products
  of that vendor named after it are kept (`nginx_open_source` for `nginx`). The vendor is
  compared the same way: `openssl` is not `openssl.js_project`.
- **A source that gives versions now wins over one that says "every version".** For one CVE, the
  NVD and a package advisory often disagree: one gives a range, the other was left at "all
  versions, no fix" or gives no version at all. The precise one decides; "every version" only
  matches when no source says more. A Go module of an earlier major line that was fixed counts
  as fixed for the lines that followed.
- `search --version` compared versions as text (`3.7.16` before `3.7.3`, `10.0` before `9.0`); it
  now uses the same comparison as tracked applications, and works without `--product`.
- **Entries no longer matching stayed to review for ever.** After each synchronization (and with
  `watch scan`), an entry still to review whose CVE no longer matches the application, because a
  source corrected its data, is set aside as *not applicable* with a comment saying so, and
  comes back if it matches again. Decisions taken by a person are never changed.
- `/push/inbox` answered an empty list without a session; it now refuses. Found by a new test
  that reads every route from the source and calls each one with five methods and five kinds
  of missing or forged credentials: nothing but sign-in pages and static files may answer.
- **Signed out, a page no longer shows the menus, the state of the last synchronization or the
  "Sync now" button.** The pages behind them already required a session; the header did not.
- **Sources that skipped a cycle were never synchronized again.** A source that found itself up
  to date was recorded as synchronized, which pushed its next download back at every cycle: CISA
  KEV, EPSS, OSV, Exploit-DB and Metasploit stopped being refreshed while the server ran.
- **NVD**: a full import left one day out every hundred days, and a period that could not be read
  was skipped silently. Periods are now contiguous and an unreadable one fails the run, which is
  then tried again from the same date.
- **Vulnrichment**: after a long interruption only the first hundred changes were read, and
  changes that could not be read were ignored; both now trigger a full read.
- The product filter of the CVE list did nothing without a vendor (web, API, MCP).
- Browser notifications: the test says what is missing (no browser registered, or the push
  service refusing) instead of "sent to 0 of your browsers"; enabling reports the real error.
- *Admin → Notifications* shows how many projects a shared destination serves instead of a bare
  count of rules.

### Changed

- A source asked for by name (its button, MCP `request_sync` with a source, `sync --source`) runs
  even if it was synchronized recently.

### Also in this release (prepared as 0.1.3, never published separately)

- The key that encrypts the stored secrets can come from a secret manager: `VULNIZARD_KEY_FILE`,
  a systemd credential, or the new NixOS option `services.vulnizard.keyFile` (sops-nix, agenix).
- `vulnizard key path` and `vulnizard key export` tell where the key is and print it for a backup;
  *Admin → Status* shows where it is. It is not downloadable from the web interface.
- Docker: the image has a `/keys` directory for a separate key volume (commented example in
  `docker-compose.yml`).
- The old enrichment plan file is removed from the repository; what remains of it is tracked as
  an issue.

## 0.1.2 — first public release

No functional change from 0.1.1. The repository is published with a fresh history; issue numbers
start again from 1.

## 0.1.1 — security release

Fixes for the findings of the first security audit of 0.1.0. Upgrading is recommended for
everyone. The database is migrated at first start (schema v21): **back it up before upgrading**.

### Things to know before upgrading

- **A key file appears next to the database** (`<database>.key`). It encrypts the secrets stored
  in the database. Keep it and back it up apart from the database: without it, second factors
  must be reset and stored passwords, client secrets and tokens entered again.
- **Nothing is readable without signing in any more**: the CVE, vendor and weakness pages now
  require a session, like the rest.
- **Creating an API token asks for the password again.**
- **A project's email destination needs its own SMTP server.** Sending through the server of the
  instance is reserved to destinations created by an administrator. Existing destinations keep
  working.
- **An organization requiring two-step sign-in** no longer confines its members' whole account:
  members without a second factor cannot open that organization, and nothing else changes for
  them. Turning the requirement on needs a second factor of one's own.
- **Behind a reverse proxy**, make it send `X-Forwarded-For`: failed sign-ins are now counted per
  client address. A proxy on the same machine is trusted; name any other one in
  `web.trusted_proxies`.
- **The migration rewrites the database file** once, to erase the secrets that were stored in
  clear: on a large database the first start takes a few minutes and needs free disk space of
  about the size of the database. Backups taken before this release still hold those secrets in
  clear: delete them, or change the secrets.
- **A database that holds encrypted secrets does not start without its key file.**
- `vulnizard-collector` refuses to send its token over plain `http` (except to the local machine).
- Accounts provisioned by SCIM for an organization or a project get a local name marked with it
  (`jdoe.o3`, `jdoe.p7`); existing accounts keep their name.

### Security

- **High** — An application named `%`, `_` or a single letter matched about every CVE and created
  one entry per CVE, filling the disk. Names are now matched literally, need two letters or
  digits, and a name matching more than 20,000 CVEs is refused; a project holds at most 10,000
  applications and 200,000 CVE entries, and four such scans run at once.
- **High** — A keyword search read every CVE description, and each concurrent request held a
  thread: a small burst exhausted memory. Keywords need three characters, four keyword searches
  run at once, and the server answers "busy" beyond 128 requests in flight. Request bodies are
  read under a time limit before a request counts.
- The secret target (webhook URL, topic) of a destination shared by the instance or an
  organization was shown to the projects using it.
- The owner of any organization could add an account without its consent, require two-step
  sign-in, and lock that account — an administrator included — out of everything.
- A project owner could make the instance send mail, under its sender address, to any
  recipient.
- Ten wrong passwords locked an account for everyone, its owner included; a username shaped like
  an internal counter could lock someone's second step. Failures are counted per client address
  and account, with a higher limit per account across all clients; a browser that already signed
  in to the account is not affected by that limit.
- Filling the table of failed sign-ins unlocked every account at once.
- Anyone could fill the table of pending SSO sign-ins and block SSO for ten minutes. Starting a
  sign-in is now counted per client, and a full table makes room.
- SCIM could re-enable an account an administrator had disabled.
- A SCIM token of a project could take a plain local username before its real holder.
- `vulnizard-collector` accepted an `http://` server and sent its token in clear.
- Secrets stored in the database (second-factor seeds, SMTP passwords, webhook URLs, SSO client
  secrets, Git tokens) are encrypted at rest.

### Hardening

- Pages are served with `Cache-Control: no-store`; the database files are readable by their owner
  only; a warning is logged when listening beyond the machine without HTTPS.
- A destination's own SMTP server is connected at the address that was checked.
- MCP over HTTP accepts a browser `Origin` only if it is the public URL of the instance, and tells
  assistants that tool results are data, not instructions.
- Five browsers per account for notifications, each called with a 5 s timeout.
- Accounts holding a role on the whole instance are listed in a project only to those who manage
  its members. (partly: adding a member still tells whether the username exists)
- Anyone can leave an organization they were added to.

### Not fixed in this release

- An account can still be locked for clients that never signed in to it (the API with a
  password, a new browser) by 100 wrong passwords in ten minutes from several addresses. Use API
  tokens for programs.
- Slow clients are not timed out by the server itself: run it behind a reverse proxy.
- The history of decisions is not append-only at the database level, and deleting an organization
  deletes its history (documented behaviour).
- ID token signature verification through JWKS — the token comes from the provider's token
  endpoint over TLS, which OpenID Connect accepts.

## 0.1.0

First release: web interface (projects, applications, triage, subscriptions, notifications,
evolution, audit, CVE database), sign-in (passwords, OpenID Connect, SCIM, authenticator app,
passkeys, recovery codes), MCP server, read-only REST API, Docker image and NixOS module.
Inventory collection is present as a preview, off by default.
