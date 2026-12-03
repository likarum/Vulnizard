# Collecting what is deployed (preview)

> **Preview — not part of the first release.** This feature is closed by default: the interface shows
> it greyed out, and its endpoints and MCP tools answer "not found". To try it, set
> `[inventory] enabled = true` in the configuration file.

Instead of typing versions by hand, a project can have **inventory sources** (*Applications* view):

- **Pushed by a collector** — the source has a token that can do one thing: deliver the inventory of
  that source (`POST /api/inventory`). Vulnizard reads nothing on your infrastructure.
- **A machine that enrolled** *(beta)* — the machine has a key of its own and signs what it delivers;
  someone approves it into the project. See [Machines](#machines) below.
- **A file in a Git repository** — Vulnizard downloads **one file** over HTTPS at each sync (Forgejo,
  Gitea, GitHub, GitLab, or a direct URL), with an optional read-only token. It never clones the
  repository, reads nothing else and never writes.

The inventory is either `{"components":[{"name":"nginx","version":"1.30.6","vendor":"f5","exposed":true}]}`
or a CycloneDX JSON SBOM. Each delivery replaces the previous list of the source.

**Groups.** A source belongs to a group — a tag shared by the sources that are triaged together.
Ten identical web servers in the group `web` show each package once ("2 sources", "10 sources"), and
a decision on a CVE (close, accept the risk, not applicable) holds for the whole group; the same
package can be accepted for `web` and still to review for `db`. When one machine of a group is
upgraded before the others, both versions are shown until the last one follows. Without a group, a
source is its own group.

**System packages.** Machines send only the list "package, version, release" (a few kilobytes); no
scanner and no vulnerability database is installed on them. Vulnizard decides on the server, with
the distribution's own advisories and version ordering — distributions backport fixes, so upstream
version ranges would be wrong. Debian is supported (source *Distribution advisories*, fetched from
OSV as soon as an inventory reports Debian packages). A source can **monitor everything it reports**,
so that the packages of a machine do not have to be ticked one by one; packages with nothing to
review stay hidden in the *Applications* view.

Discovered components appear in a **checklist**, most likely to matter first: exposed on the network,
well-known service (ssh, nginx…), product with a CVE history. Ticked components become tracked
applications that follow the source (a new version closes the CVEs it fixes, a removed component
stops being tracked). A **new probable service** is announced through the destinations
that receive the project's notifications and send the event *New probable service discovered*.

Any tool producing a CycloneDX JSON SBOM can feed a source, for instance
[Syft](https://github.com/anchore/syft) (`syft <image or dir> -o cyclonedx-json`),
[Trivy](https://github.com/aquasecurity/trivy) or, on NixOS, [sbomnix](https://github.com/tiiuae/sbomnix).
They list every package they find; mark what listens on the network with the component property
`vulnizard:exposed = true`.

`vulnizard-collector` is the minimal alternative: a separate small binary that collects **only what its configuration lists**
and sends names and versions, nothing else (unknown configuration keys are refused):

```toml
[[collect]]
type = "images"                        # image = "…" references in these files
files = ["hosts/*/services/*.nix"]

[[collect]]
type = "dpkg"                          # installed Debian packages: source package + version

[[collect]]
type = "listening"                     # programs listening on a non-loopback address → exposed

[[collect]]
type = "command"                       # JSON {"name": "version"} or a list of components
run = ["my-inventory-script"]

[filter]
include = ["nginx", "open*"]           # optional allow-list
exclude = ["internal-*"]

[rename]                               # collected name → name in the CVE database
sshd = "openssh"
[vendor]
openssh = "openbsd"
```

The `dpkg` collector reads `/var/lib/dpkg/status`, which anyone may read: it runs no program and
needs no privilege. It reports the *source* package and its version, as advisories are published —
also for a binary package that has its own numbering. `listening` runs `ss` and only sees the
programs of other users with privileges the packaged service does not have: leave it out there, the
well-known services are recognised by their name on the server.

```bash
vulnizard-collector --config collector.toml --dry-run            # show what would be sent
vulnizard-collector --config collector.toml --output inv.json    # write the file of a Git source
VULNIZARD_TOKEN=… vulnizard-collector --config collector.toml --server https://vulnizard.example.org
```

## Machines

*(beta — tried on a test instance, never on a fleet)*

A machine that runs the collector can have an identity of its own instead of sharing the token of
a source. What it is built to guarantee:

- **It only ever sends.** The collector opens no port, and nothing the server answers is acted on:
  no command, no configuration, no update comes back. A compromised server cannot make a machine
  do anything.
- **It knows only what it must.** The name of the machine, its release, and the source packages
  with their version. `--dry-run` prints exactly what would leave.
- **No privilege.** The packaged service (`packaging/`) runs as a user of its own with no
  capability, a read-only system, no home, no device.
- **A key that never leaves.** `enroll` generates an Ed25519 key on the machine. The server holds
  the public half only: a copy of its database lets nobody deliver as a machine.
- **Nobody takes the place of a machine.** Each delivery is signed with the identifier of the
  machine, the time, a counter that only grows and the hash of the body. A changed body, a wrong
  key, a time too far from now or a counter already used is refused and written in the security
  log. A name already held by another key in the organization is refused.
- **Nothing appears by itself.** A machine waits until someone approves it into a project; nothing
  it sends is kept before that.

**1. An enrollment token** — in the organization, *Machines → Create an enrollment token* (needs
the permission *manage machines*, which the owner role holds). It expires (an hour to thirty days),
can be removed, and gives nothing but the right to ask: it reads nothing and delivers nothing.

**2. On the machine**

```bash
VULNIZARD_ENROLLMENT_TOKEN=… vulnizard-collector enroll --server https://vulnizard.example.org
vulnizard-collector fingerprint       # prints the fingerprint again
```

The key and the identity are kept in `/var/lib/vulnizard-collector` (`--state-dir`), readable by
the user of the collector only. The token is not kept. `--name` gives another name than the host
name; `--ca-file` trusts the certificate authority of an internal PKI. The server must be reached
over HTTPS.

**3. Approval** — the machine shows in *Machines* of the organization, and a mark beside
"Vulnizard" tells every member that a machine waits. Destinations that send the event *Machine
waiting for approval* are told. Compare the fingerprint with the one the machine printed, then
choose the project, the group (machines of a group are triaged together) and whether everything
it reports is monitored. This creates the inventory source of the machine in the project.

**4. Deliveries** — the timer runs `vulnizard-collector --config …` four times a day. Until the
machine is approved, the collector says so and nothing is kept.

**Revoking** a machine refuses its deliveries and its key for good; what it reported stays in the
project until its inventory source is deleted there. A machine that was reinstalled, or whose key
may have been copied, is revoked, then enrolls again with `enroll --new-key`. Deleting the
inventory source of a machine in its project sends the machine back to waiting.

A machine that delivered nothing for `[inventory] machine_silent_days` days (7 by default) is a
defect of the instance, shown beside the name like the others.

---
[← Back to the README](../README.md)
