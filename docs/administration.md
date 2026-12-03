# Administration, users and sign-in

## Administration

Administrators manage the instance from the *Admin* menu; settings saved there override the
configuration file and apply without restart.

- **Vulnerability sources**: enable or disable NVD, CISA KEV, EPSS, Vulnrichment, OSV, Exploit-DB,
  Metasploit and Nuclei templates; see the last run of each and sync one on demand — the page shows which sources are
  waiting, running or done, and refreshes until the sync ends; set the sync interval and the NVD API key
- **Notifications**, in three tabs: *Per project* (for each project, the destinations receiving its
  notifications, with a test), *Destinations* (every destination, of the instance, an
  organization or a project) and *Delivery* (whether targets may be on a private network).
  What a destination belongs to decides what it receives, by itself: a destination of the
  **instance** gets the notifications of every project, one of an **organization** those of its
  projects, one of a **project** those of that project. No project has to pick it. The **gear** of
  a destination opens what it sends: the event types (all checked on a new destination), a minimum
  CVSS (none by default), enabled or not, and for a destination of the instance the instance
  events (a manual synchronization finished)
- **Deadlines**: the remediation delays, in days from the detection of an entry: one per severity
  (critical 7, high 30, medium 90, low 180 by default) and one for the CVEs known to be exploited
  (CISA KEV, 14), which applies when it is shorter than the delay of the severity. A CVE without a
  score follows the medium delay. Each is a whole number of days from 1 to 3650. The **owners of an
  organization** may replace any of them for its projects, on the page of the organization
  (*Remediation deadlines*): a field left empty follows the instance, and keeps following it when
  the instance changes. Deadlines are computed when they are read, from the severity the CVE has
  then: changing a delay applies at once to every entry still to review. Every change, of the
  instance or of an organization, is written to the security log with its author
- **MCP**: turn on the MCP endpoint of the server, choose whether assistants may modify data, and see
  the list of tools
- **Users** and **Single sign-on**: see below

## Users, roles and single sign-on

- **Administrators** manage the instance and its accounts in *Admin → Users*: create (the form asks
  for the rights at once), disable/enable, reset passwords, act on several users at a time. A disabled
  account loses its sessions, API tokens and logins at once; the last enabled administrator cannot be removed.
- **Rights exist at three levels** — the whole instance, an organization (all its projects) or a single
  project — with the same four built-in roles, and those you compose (below). What an account
  holds through several roles adds up:

  | Role | Figures of the Overview | Read | Decide on CVEs | Manage applications, subscriptions, notifications, inventory | Manage members, delete, manage machines |
  |---|---|---|---|---|---|
  | owner | ✓ | ✓ | ✓ | ✓ | ✓ |
  | editor | ✓ | ✓ | ✓ | ✓ | |
  | viewer | ✓ | ✓ | | | |
  | executive | ✓ | | | | |

  **Executive** gives the *Overview* of what it is held on — a project, every project of an
  organization and "all projects" of it, or the whole instance — and nothing else: the figures
  without a link to a list, the choice of the period, and the project and organization menus
  limited to what is held. Vulnerabilities, Overdue, Applications, Subscriptions, History, Audit,
  the settings of a project, its members, notifications, reports and exports, the pages of an
  organization and every form are refused, as they are to someone without the right; so is every
  address of them typed by hand. It is given where the other roles are (*Admin → Users*, the member
  forms through an invitation, the default role of a sign-on provider, the role of a provisioned
  group), by who may give viewer there.

  **Composed roles.** A role is a set of permissions: the figures (every role has them), read,
  decide on CVEs, manage projects and applications, delete a project, manage members, delete the
  organization, manage machines (the inventory preview). Besides the four built-in sets, an administrator composes roles for the whole
  instance in *Admin → Roles*, and whoever manages the members of an organization composes roles
  for that organization and its projects on its page — a role that decides without managing, one
  that manages members and nothing else, and so on. A composed role is given wherever a built-in
  one is: in the member forms and their invitations, in *Admin → Users*, to a provisioned group,
  as the default role of a sign-on provider.
  - A role of an organization gives nothing outside of it; giving it elsewhere is refused.
  - **Nobody composes or gives more than they hold**, and nobody changes or removes the role of
    someone who holds more: managing members is not a way above one's own role. Administrators of
    the instance are not held to this.
  - Changing a composed role changes at once what its holders may do. A role still given cannot
    be removed: give another one first. Both are written in the security log.
  - An organization keeps at least one member with the built-in role *owner*.
  - Where a page shows what you hold and it is none of the built-in roles, it says what it adds
    up to: `custom (view, triage)`. The API answers the same text in `role`.

  - An account **whose every role is executive** — or, composed, only sees the figures — is confined to the Overview: it also loses the
    *CVE database* (CVEs, vendors, weaknesses), cannot create an organization or a project, and
    keeps its own *Settings* (password, two-step sign-in, API tokens, invitations) and signing out.
    Its Overview still says when the database was last synchronized. An administrator is never
    confined.
  - An account that is executive in one place and **viewer or more in another** keeps there what
    that role gives there, and has the CVE database as soon as one role above executive exists. Where
    it is executive it only has the Overview. At "all projects", the figures count every project it
    holds a role on; the lists show those it reads.
  - Through the **REST API**, a confined account gets `/api/summary`,
    `/api/organizations/{org}/projects/{project}/summary` and `/api/summary/projects` (the names
    those figures go with); every other endpoint answers 403. Through **MCP** over HTTP it is
    offered `get_summary` and `list_projects` (names only) — the other tools are not listed to it
    and answer "Unknown tool".

  A right on one project gives nothing outside it: its holder does not see the other projects of the
  organization, and a project owner only manages the members of that project.

  The decision history (audit) is append-only and survives the deletion of a project; only deleting
  the whole organization removes it.

- **Members are invited.** Whoever manages the members of an organization or of a project types a
  name and a role. Nothing is granted then: an **invitation** is recorded, and the page answers the
  same thing whether an account bears the name or not. The person finds the invitation after signing
  in (a mark in the page header, and *Settings → Invitations*), sees who invites them, to what and
  with which role, and **accepts or declines**. Accepting gives exactly that role, at that level.
  - The organization's page and the project's settings list the pending invitations — the name as
    typed, the role, who invited, the dates — and cancel them. An invitation that is declined, or
    that expired, is simply no longer in the list.
  - An invitation lasts **14 days**; an organization or a project holds at most 50 pending ones.
    Inviting the same name again replaces the former invitation.
  - It is void — not shown to the invited person, not acceptable — as soon as whoever made it is
    disabled or no longer manages the members there, and it goes with its organization or project.
  - The name of someone already in the list of members changes their role at once, as it shows them
    anyway.
  - Administrators, who see every account, still give rights directly in *Admin → Users*.

- **SSO (OpenID Connect)**: any number of providers, added by an administrator in
  *Admin → Single sign-on* — your own identity provider (Pocket-ID, Keycloak, Authentik, Entra ID…)
  or a public one such as Google or GitLab.com. Each provider gets a button on the login page and
  its own redirect URI, `<web.base_url>/auth/oidc/<identifier>/callback`.
  - Accounts are created at the first sign-in (optional), administrators can follow a provider group.
  - **Allowed email domains** restrict who may sign in (verified emails only); they are mandatory
    to create accounts from a public provider, where anybody can register.
  - An existing local account is only linked when asked (exact `preferred_username`, never an
    administrator or disabled account).
  - SSO sessions last 12 hours: a change at the provider applies at the next sign-in, and does not
    revoke API tokens or a local password — disable the account in *Admin → Users* to cut access at once.
  - A provider belongs to the **instance**, an **organization** or a **project**, with a default role
    given at the first sign-in. Accounts coming from a scoped provider can only hold rights inside that
    scope and can never be administrators.
  - A provider can also be declared in the configuration file (`[oidc]`, see `config.example.toml`).
  - **The signature of the ID token is checked** against the keys the provider publishes
    (`jwks_uri`), on top of its issuer, audience, expiry and nonce. A provider that publishes no keys
    is still accepted, for what its token endpoint answers over TLS, and the log says so.
  - **Signing out** of a session opened by a provider goes on to the provider, when it publishes
    where a session is closed (`end_session_endpoint`); the session is closed here in any case.
  - **GitHub** (and GitHub Enterprise Server) is not OpenID Connect: add it with the kind *GitHub*.
    The identity is read from its API: the account is bound to the numeric id (a renamed login stays
    the same account), the address is the primary verified one, and the organizations the token may
    list are its groups (scope `read:org`). `github.com` is a public provider: allowed email domains
    are required to create accounts.
  - **Two factors asserted by the provider** (optional, per provider): a sign-in is refused unless
    the ID token carries `"mfa"` in `amr`, or an `acr` listed for the provider; with GitHub, unless the
    account has two-factor authentication on. Off by default: many providers say nothing.
  - **Refusing passwords**: in *Admin → Single sign-on*, an administrator signed in through a
    provider of the instance can refuse the sign-in with a password on the whole instance. The
    sign-in page then only shows the providers and the passkey, nobody registers with a password, and
    the API takes tokens only. Sessions already open stay. `vulnizard user password-sign-in on`, on the
    server, allows passwords again when the provider is lost.

- **SCIM 2.0** (`<web.base_url>/scim/v2`): your identity provider creates, updates and deactivates
  accounts and groups (Users, Groups, PATCH, filters, pagination). Tokens are created in
  *Admin → Single sign-on → Provisioning* and are scoped like providers; a group is given a role on
  the instance, an organization or a project.

Projects created with the CLI (`vulnizard project …`) live in the `default`
organization, which administrators can open from the UI.

Security defaults: the server listens on loopback only, self-registration is
off (`web.allow_registration`), webhooks cannot target private addresses
(`web.allow_private_webhooks`), logins are throttled per username, and changing
a password revokes sessions and API tokens.

**What an administrator does to an account.** Each action is one operation, on the page of
the account (*Admin → Users*) and on the command line, and each is recorded in the security log
under its own name:

| Action | What it does | Command |
|---|---|---|
| Reset the password | The password only; sessions and API tokens are revoked. Second factors are kept: a passkey still signs in without the password, and the page says so. | `vulnizard user passwd <name>` |
| Remove the authenticator | The authenticator app and its recovery codes. | `vulnizard user remove-authenticator <name>` |
| Remove the passkeys | Every passkey of the account. | `vulnizard user remove-passkeys <name>` |
| Reset everything | A new password, and every second factor, session and API token removed: the account starts over. | `vulnizard user reset <name>` |
| Suspend, resume | The account can no longer sign in, and its sessions and tokens stop working. Nothing of it is deleted: accounts are never deleted. | `vulnizard user suspend <name>`, `resume` |

After a compromise, "reset everything" is the one that puts out whoever held the account.

**Password reset by e-mail.** With a mail server in the configuration file (`[smtp]`) and
`web.base_url` set, the sign-in page offers *Forgot your password?*. The link goes to the address
of the account, works once and for 30 minutes, and is kept as a hash. Asking answers the same
whether an account matches or not, and one account is sent at most three links an hour. Using the
link replaces the password, closes the sessions and revokes the API tokens of the account, and is
written in the security log; it opens no session, so a second factor is still asked at the next
sign-in. Nothing is sent to an account without an address, to a suspended account, to an account
of a sign-on provider, or when the address is shared by several accounts: an administrator resets
those (*Admin → Users*, or `vulnizard user passwd <name>`).

**Unused accounts.** *Admin → Users* sets a number of months after which an account that was not
used is suspended (0, the default: never). Used means a sign-in, a session still open, an API
token used through the API or the MCP, or a change of the account by an administrator. Accounts of
a sign-on provider or of provisioning are left to it, and the last administrator able to sign in is
never suspended. The suspension removes the API tokens of the account and is written in the
security log; resuming the account gives it the whole delay again. The review runs every hour.

Behind a reverse proxy with HTTPS, set `web.secure_cookies = true` and
`web.base_url`; the proxy must forward the original `Host` header.

**Usernames and invitations.** Adding a member does not tell whether a username exists: the
answer, the page and the work done are the same for an account, for a disabled account and for a
name nobody bears, and the security log records the name as typed, not an account. An invitation
belongs to the account that bore the name **when it was made**, by its identifier: an account
created afterwards with that name — by registration, single sign-on or SCIM — never sees it and
cannot accept it, and an invitation to a name nobody bore is never claimable; it expires. (Usernames
are never renamed; a SCIM `userName` change does not change the name used here.) An account that
comes from a project or an organization cannot accept a role outside it, and the invitation
says nothing of that either. What a manager can still learn: an invitation that is **accepted**
shows the new member, and one that is **declined** leaves the list before its expiry — both are
decisions of the invited person. And where self-registration is open, the registration form tells
anybody whether a name is taken.

## Passwords

- A new password has **at least 15 characters** (NIST SP 800-63B rev. 4, for a password that may
  be the only factor). There is no composition rule and no expiry.
- Passwords that are guessed first are refused whatever their length: the same few characters
  repeated, the alphabet or a keyboard row, very common words with digits around them
  (`passwordpassword1`), and the username with little else. The check is a built-in list of
  common words and a few rules; it runs offline and is not a database of leaked passwords.
- The rules apply when a password is chosen (setup, registration, change, creation or reset by an
  administrator, command line). Passwords chosen before stay valid until they are changed.
- **There is no password reset by email.** A lost password is reset by an administrator
  (*Admin → Users*) or on the server with `vulnizard user passwd <name>`; for the only
  administrator, the command line is the only way.

## Passkeys and two-step sign-in

Accounts that sign in with a password can add passkeys and a second step (*Settings → Passkeys and
two-step sign-in*, which names each with its own link):

- an **authenticator app** (TOTP codes), set up by scanning a QR code;
- **passkeys and security keys** (WebAuthn), as many as needed. A passkey also **signs in on its
  own** from the login page, without username or password: it requires the device and its PIN or
  biometrics, so it counts for both steps. Old security keys that cannot store accounts only serve
  as second step;
- ten single-use **recovery codes**, given with the first factor and renewable. They are stored
  under a hash keyed with the key of the instance.

Setting up an authenticator app asks for the password, and the key shown waits ten minutes for
its first code: after that the setup starts again.

It can be **required**:

- for the **whole instance** (*Admin → Users*): an account without a second factor can do nothing
  but set one up, and cannot remove its last one;
- for **one organization** (its page, by whoever manages its members and has a second factor
  themselves): a member without a second factor is held like under the requirement of the
  instance: once signed in they can do nothing but set one up, whatever else their account
  gives. The organization also stays closed to them through the API and the MCP. Accounts
  that are not members of it are not concerned.

- Passkeys are bound to the host of `web.base_url`: browsers only allow them over HTTPS (or on
  `localhost`), never on a bare IP address. Otherwise only the authenticator app is offered.
- Accounts that only sign in through SSO are not concerned: their second step belongs to the
  identity provider. A provider can be set to refuse a sign-in it does not say was made with two
  factors (see single sign-on above).
- API tokens are not asked for a second step, but creating one asks for the password again.
  Signing in to the API with a password (HTTP Basic) is refused once a second factor is set or
  required by the instance.
- Wrong passwords are counted per client address: someone failing on purpose locks themselves
  out, not the account's owner. Behind a reverse proxy, make it send `X-Forwarded-For`.
  An account also stops accepting passwords after 100 wrong ones in ten minutes, whatever the
  addresses they come from, until those ten minutes are over: this stops a guess spread over
  many addresses. A browser that
  already signed in to the account still gets in; a client that never did (the API with a
  password, a new browser) waits. This is a choice: the lock is short, and the alternative
  leaves spread guessing unbounded.
- Lost device and no recovery code: an administrator removes the authenticator or the passkeys
  from the page of the account, or `vulnizard user remove-authenticator <username>` /
  `remove-passkeys` on the server (`reset-mfa` removes both, closes the sessions and revokes the
  tokens).
- Every change is recorded (*Admin → Security log*, and on the account's own page): factor set up or
  removed, recovery codes generated or used, lock after too many wrong answers, reset, change of
  the requirement. Invitations are recorded there too: sent, accepted, declined, cancelled.
  Entries cannot be changed or removed.
- The same log holds the **acts of administration**: accounts created (in the interface and on
  the server), the administrator right given or removed, roles given, changed or removed at the
  instance, on an organization or on a project, roles composed or removed, organizations and
  projects created or deleted, sign-on providers saved, disabled or deleted, provisioning tokens
  and the roles of provisioned groups, API tokens created or removed, password resets, accounts
  suspended for not being used, and the settings of the instance (sources, synchronization
  interval, NVD key set or removed, MCP, limits, deadlines, passwords refused). An entry says who
  did it, about whom, and what changed; a key, a secret or a token is never written there.

## Logs that show tampering

Two logs are chained: the **security log** (one chain for the instance) and the **audit of
decisions** (one chain per organization). Each entry stores a hash of its content and of the
previous entry, so changing, removing or reordering an entry breaks the chain from there on. The
pages (*Admin → Security log*, and an organization's page) say whether the chain is intact.

Each line of the security log has a **level**: *error* for a defect of the instance, *warning* for
what weakens an account or was refused (a second factor reset, a recovery code used, an account
suspended, an administrator right given, a closing by hand refused), *info* for the rest; *debug*
exists and nothing uses it yet. The level comes from the kind of event: nothing is stored with the
line, so older lines have one too and the chain is unchanged (the signed export does not carry it).
The page and the MCP tool `get_security_log` narrow to a level and above, and to one kind of event
(the name each line stores: `defect_found`, `close_refused`, `right_changed`…); the two combine.

## Defects of the instance

A warning sign beside *Vulnizard*, at the top of every page, says that something is failing:

- no synchronization completed for more than 24 hours (or none ever);
- a source whose last synchronization failed;
- a notification destination that failed three times in a row, until it answers again.

Every signed-in account sees the sign. Only administrators are told what is wrong: for them it
leads to *Admin → Status*, which lists the defects. Each defect is written in the security log
when it appears (*error*) and when it is over (*info*), within about twenty seconds.

## Archived projects

On the *Projects* page, who may delete a project may also **archive** it. Both ask, in a
confirmation over the page, to type the name of the project. An archived project is **read-only**:

- its lists, figures, history and audit stay readable, by the same accounts;
- nobody decides on its vulnerabilities, adds or changes anything in it (web, API, MCP);
- it is left out of the rescans (no new vulnerability, none closed), it refuses the reports of
  its collectors, its accepted risks do not expire and it sends no digest.

**Unarchive** (same page, same right) brings it back as it was; the next synchronization
rescans it. Archiving and unarchiving are written in the security log.

Both export as **signed JSON** — from the page, from the API (`/api/security-log`,
`/api/organizations/{org}/audit`) — and as CSV for reading. The JSON carries every entry, the last
hash and a signature by a key of the instance. Anyone can check it, offline:

```bash
vulnizard log verify vulnizard-security-log-2026-11-21.json --key 9960a4d6b9b1ce90
```

The key fingerprint is the one the page shows. The check fails if a field was changed, an entry
removed or inserted, the order changed, or if another key signed. `--key` is required: an export
carries its own key, so a file consistent with itself proves nothing about who signed it. The
command ends with status 0 when the export is verified, 1 when it is not.

**What this proves, and what it does not.** It proves that an export is what the instance signed
and that nothing was altered in between. It does not protect against whoever controls the server:
they hold the signing key and could rewrite a log and sign it again. The defence is to **keep
exports elsewhere** (or have them fetched regularly through the API): a later export must begin
with the same entries and the same hashes, and a rewrite shows as soon as two exports disagree.
Deleting an organization deletes its audit.

---
[← Back to the README](../README.md)
