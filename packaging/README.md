# Installing the collector on a machine

What a package for Debian will install (see issue #165); until then, by hand:

```bash
install -m 0755 vulnizard-collector /usr/bin/vulnizard-collector
install -D -m 0644 collector.toml /etc/vulnizard-collector/collector.toml
install -m 0644 vulnizard-collector.service vulnizard-collector.timer /etc/systemd/system/
install -m 0644 vulnizard-collector.sysusers /usr/lib/sysusers.d/vulnizard-collector.conf
systemd-sysusers && systemctl daemon-reload
install -d -m 0700 -o vulnizard-collector -g vulnizard-collector /var/lib/vulnizard-collector

# Enroll as the user of the collector: the key is generated here and never leaves
sudo -u vulnizard-collector env VULNIZARD_ENROLLMENT_TOKEN=<token> \
    vulnizard-collector enroll --server https://vulnizard.example.org
# Once approved in Vulnizard (compare the fingerprint):
systemctl enable --now vulnizard-collector.timer
```

The service runs as a user of its own with no capability, a read-only
system, no home, no device, and the network as its only way out
(`systemd-analyze security vulnizard-collector.service`). It reads
`/var/lib/dpkg/status`, which anyone may read, and runs no program.
