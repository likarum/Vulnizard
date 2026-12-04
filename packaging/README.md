# The collector on a machine

`vulnizard-collector` reads the list of installed packages (name and version, nothing else) and
delivers it to a Vulnizard server, signed with a key generated on the machine. The whole
procedure is in [the wiki](https://github.com/likarum/Vulnizard/wiki/Machines).

As root (no `sudo` is needed anywhere), on Debian or Ubuntu:

```bash
apt install ./vulnizard-collector_amd64.deb
vulnizard-collector-enroll https://vulnizard.example.org    # asks the enrollment token
# compare the fingerprint it prints with the one Vulnizard shows and approve the machine there:
# the inventory leaves by itself within a minute, then four times a day
```

What the package installs:

| | |
|---|---|
| `/usr/bin/vulnizard-collector` | the collector, one static binary |
| `/usr/sbin/vulnizard-collector-enroll` | enrolls the machine: switches to the user of the collector, turns the timer on |
| `/etc/vulnizard-collector/collector.toml` | what is collected; `vulnizard-collector --config … --dry-run` prints what would leave |
| `vulnizard-collector.service`, `.timer` | one delivery four times a day; the first one waits for the approval |
| `vulnizard-collector.path` | one delivery when the installed packages change, two minutes after dpkg went quiet |
| user `vulnizard-collector`, `/var/lib/vulnizard-collector` | owns the key, the identity and the counter of the machine, and nothing else |

The service runs as that user with no capability, a read-only system, no home, no device, and
the network as its only way out (`systemd-analyze security vulnizard-collector.service`). It
reads `/var/lib/dpkg/status`, which anyone may read, and runs no program.

Removing or purging the package keeps the key of the machine in `/var/lib/vulnizard-collector`:
installed again, it delivers as the same machine. To forget the machine, remove that directory
and revoke the machine in Vulnizard.

## Building the package

```bash
# A static binary (musl), then the package; dpkg-deb is the only tool needed
cargo build --release --locked -p vulnizard-collector --target x86_64-unknown-linux-musl
packaging/build-deb.sh target/x86_64-unknown-linux-musl/release/vulnizard-collector 0.4.0 amd64 dist
```

The release workflow does this for amd64 and arm64 and attaches the packages, `SHA256SUMS` and
`install-collector.sh` to the release.
