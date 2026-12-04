# Collecting what is deployed (beta)

> **Beta.** This feature is open by default. An instance that does not want it sets
> `[inventory] enabled = false` in the configuration file: the interface then shows it greyed out,
> and its endpoints and MCP tools answer "not found".

Instead of typing versions by hand, a project can have **inventory sources** (*Applications* view):

- **Pushed by a collector** — the source has a token that can do one thing: deliver the inventory of
  that source (`POST /api/inventory`). Vulnizard reads nothing on your infrastructure.
- **A machine that enrolled** *(beta)* — the machine has a key of its own and signs what it delivers;
  someone approves it into the project. See [Machines](#machines) below.
- **A file in a Git repository** — Vulnizard downloads **one file** over HTTPS at each sync (Forgejo,
  Gitea, GitHub, GitLab, or a direct URL), with an optional read-only token. It never clones the
  repository, reads nothing else and never writes.

The inventory is either `{"components":[{"name":"nginx","version":"1.30.6","vendor":"f5","exposed":true}]}`
or a CycloneDX JSON SBOM. Each delivery replaces the previous list of the source. A name may come
in several versions (a library of an earlier release left beside the current one): each version is
a component of its own, judged apart.

**Groups.** A source belongs to a group — a tag shared by the sources that are triaged together.
Ten identical web servers in the group `web` show each package once ("2 sources", "10 sources"), and
a decision on a CVE (close, accept the risk, not applicable) holds for the whole group; the same
package can be accepted for `web` and still to review for `db`. When one machine of a group is
upgraded before the others, both versions are shown until the last one follows. Without a group, a
source is its own group.

**System packages.** Machines send only the list "package, version, release" (a few kilobytes); no
scanner and no vulnerability database is installed on them. Vulnizard decides on the server, with
the distribution's own advisories and version ordering — distributions backport fixes, so upstream
version ranges would be wrong. **Debian** (11 and later) and **Ubuntu** (the releases in standard
support, without the Pro archives) are supported: the source *Distribution advisories* fetches
those of a distribution as soon as an inventory reports packages of it, and never before — Debian's
from OSV (about 85 MB), Ubuntu's from Canonical (about 70 MB, read in half a minute). Of Ubuntu,
only the releases that are reported are kept, and of its kernels (some two hundred source
packages, nine advisories out of ten) only the ones that are installed somewhere: a new release or
a new kernel in an inventory has the advisories read again at once. A source can **monitor everything it reports**,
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
type = "dpkg"                          # installed packages of Debian or Ubuntu: source package + version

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
also for a binary package that has its own numbering — once per version when packages built from
several versions of a source are installed, since installed is all dpkg says: whether the old
library is still loaded by something cannot be read without privilege. Of what the kernel sources build, only the
kernel counts, and only the one that runs (as `uname -r` names it) when it is an installed
package: headers and tools left from an earlier release are no kernel, and a newer kernel
installed but not booted protects nothing. It is reported under the source the advisories name
(`linux`, `linux-hwe-6.8`…), not under the signed source that wraps it. In a container, whose
kernel is the host's, no kernel is reported unless an image is installed in it. `listening` runs `ss` and only sees the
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
- **No privilege.** The package runs it as a user of its own with no capability, a read-only
  system, no home, no device. Nothing of the procedure needs `sudo`: the package is installed by
  root as any package is, and the enrollment switches by itself to the user of the collector.
- **Nothing to pull in.** One static binary with no library of the system (TLS by rustls, with
  the certificate authorities of the system): the same package installs on any Debian or Ubuntu
  and depends on `ca-certificates` only.
- **A key that never leaves.** `enroll` generates an Ed25519 key on the machine. The server holds
  the public half only: a copy of its database lets nobody deliver as a machine.
- **Nobody takes the place of a machine.** Each delivery is signed with the identifier of the
  machine, the time, a counter that only grows and the hash of the body. A changed body, a wrong
  key, a time too far from now or a counter already used is refused and written in the security
  log. A name already held by another key in the organization is refused.
- **Nothing appears by itself.** A machine waits until someone approves it into a project; nothing
  it sends is kept before that.

**1. An enrollment token** — in the view *Machines* of the products (the menu line of *My products*,
which follows the project selector), *Create an enrollment token*. It takes the permission *manage
machines*, which the owner and editor roles hold, on the organization or on a project:

- made **for an organization**, by who manages its machines: the project is chosen at approval;
- made **for a project**, by who manages the machines of that project (its organization is not
  needed): the machines that enroll with it still wait for approval, with that project proposed.

It expires (ten minutes to thirty days), can be removed, and gives nothing but the right to ask: it reads
nothing and delivers nothing. While it enrolls, the token is listed in that view hidden, with a
button that shows it and one that copies it (it is kept sealed with the key of the instance, and no
longer shown once expired). The same view shows the commands below with the address of your instance
and the collector of its version (*Enroll a machine*).

**In one line.** In the same view, under *Enroll a machine*, the button beside the organization or
project you choose creates a token valid ten minutes and fills the frame under it with one command
to paste on the machine, as root: it does the steps 1 and 2 below with the collector of the version of
your instance. The token is created when the button is pressed, and the same command can be pasted
on several machines until it expires; each of them still waits for approval (step 3). The token is
written in that command, so it stays in the shell history of the machine: it is worth nothing once
expired, and only ever lets a machine ask. Step by step (folded under the command), the token is
typed and written nowhere; the second step makes one, valid an hour.

**2. On the machine** (Debian or Ubuntu, amd64 or arm64), as root:

```bash
# The package of the release, checked against the checksums of the release…
curl -fsSL https://github.com/likarum/Vulnizard/releases/latest/download/install-collector.sh | sh
# …or by hand: download vulnizard-collector_amd64.deb from the release, then
apt install ./vulnizard-collector_amd64.deb

vulnizard-collector-enroll https://vulnizard.example.org    # asks the token, without showing it
```

`install-collector.sh` is forty lines to read first: it downloads the package and `SHA256SUMS`
over HTTPS, refuses a package that is not the one listed, and installs it.
`sh -s -- https://vulnizard.example.org` after the pipe enrolls in the same go;
`VULNIZARD_COLLECTOR_VERSION` names a release, `VULNIZARD_COLLECTOR_BASE_URL` a mirror of yours.
The package creates the user `vulnizard-collector`, its directory, the service and its timer
(off until the machine enrolls), and `/etc/vulnizard-collector/collector.toml`, which lists what
is collected: the installed packages.

`vulnizard-collector-enroll` generates the key as the user of the collector, asks to be approved,
prints the fingerprint and turns the timer on. The token is read on the terminal, on the standard
input or in `$VULNIZARD_ENROLLMENT_TOKEN` — never as an argument — and is not kept. `--name` gives
another name than the host name; `--ca-file /path/ca.pem` trusts the certificate authority of an
internal PKI, for the enrollment and for every delivery after it (the file must stay readable by
the user of the collector; an authority installed in the system needs nothing). The server must
be reached over HTTPS. `vulnizard-collector fingerprint` prints the fingerprint again.

The key and the identity are kept in `/var/lib/vulnizard-collector` (`--state-dir`), readable by
the user of the collector only. Without the package (another init system, a container), the same
is done by hand: `vulnizard-collector enroll --server https://… --token-stdin` as the user that
will deliver, then `vulnizard-collector --config collector.toml` on a schedule.

**3. Approval** — the machine shows in the view *Machines*, to who manages the machines of its
organization or of the project its token was made for (who manages a project only approves into
that project), and a mark beside "Vulnizard" tells every member that a machine waits. Destinations that send the event *Machine
waiting for approval* are told. Compare the fingerprint with the one the machine printed, then
choose the project (by default the one its token asked), the group (machines of a group are
triaged together) and whether everything it reports is monitored, and approve it with the button
of its line — or tick several machines and approve or refuse them together. This creates the inventory source of the machine in the project.

**4. Deliveries** — nothing more is typed on the machine. The enrollment starts the first delivery,
which waits for the approval (`--wait-approval`: it asks again every minute for an hour, then
every ten minutes, a day at most) and leaves within a minute of it; nothing is kept before. After
that the timer runs `vulnizard-collector --config …` four times a day.

Removing the package stops the timer; purging it (`apt purge vulnizard-collector`) erases the key:
revoke the machine in Vulnizard.

**Revoking** a machine refuses its deliveries and its key for good; what it reported stays in the
project until its inventory source is deleted there. A machine that was reinstalled, or whose key
may have been copied, is revoked, then enrolls again with `enroll --new-key`. Deleting the
inventory source of a machine in its project sends the machine back to waiting.

### Keeping a machine clean

Everything installed is reported and judged, whether something still uses it or not: that cannot
be read without privilege. A machine upgraded from release to release keeps what nothing removes —
libraries whose package changed name with their ABI (`libssl1.1` beside `libssl3`), headers of
kernels long gone. They no longer receive fixes, stay loadable, and each raises its own entries.
Removing them is the fix; Debian and Ubuntu have what it takes, and none of it runs by itself for
what earlier releases left:

- **What nothing needs any more** — `apt autoremove --purge` removes the dependencies installed
  automatically that nothing depends on, old kernels and their headers included.
  `unattended-upgrades` does it at each run. In `/etc/apt/apt.conf.d/50unattended-upgrades`, the
  file the package installs, both lines are there commented out (`//`): uncomment them and set

  ```
  Unattended-Upgrade::Remove-Unused-Dependencies "true";
  Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";   // already the default
  ```

  `apt-config dump | grep Remove-Unused` shows what is in force.

  The package of the collector suggests it at its first installation when it is not set.
- **What no repository provides any more** — `apt list '~o'` lists the packages that are in no
  configured repository: what earlier releases left, and what was installed from a file. The
  release notes of Debian ask to purge them after each upgrade of release (`apt purge '~o'`).
  Read the list first: **the collector itself is in it** when it was installed from its `.deb`,
  and purging it erases the key of the machine.
- **What is still held** — `apt rdepends --installed <package>` names what keeps an old package:
  another leftover goes with it; a program still in use is to upgrade or replace first.

At the next delivery, what was removed leaves the inventory and its entries close by themselves.

A machine that delivered nothing for `[inventory] machine_silent_days` days (7 by default) is a
defect of the instance, shown beside the name like the others.

---
[← Back to the README](../README.md)
