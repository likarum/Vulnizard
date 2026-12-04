#!/bin/sh
# Builds the Debian package of the collector from a binary already built.
#
#   packaging/build-deb.sh <binary> <version> <amd64|arm64> <output directory>
#
# The binary is expected static (target *-linux-musl): the package then
# installs on any Debian or Ubuntu, and depends on nothing but the
# certificate authorities of the system.
set -eu

[ $# -eq 4 ] || { echo "usage: $0 <binary> <version> <amd64|arm64> <output directory>" >&2; exit 2; }
binary=$1 version=$2 arch=$3 out=$4
# A version made before its release (0.3.11-staging) sorts before that release
# for dpkg only when written with a tilde: a hyphen would make it a later revision
version=$(printf '%s' "$version" | tr - '~')
here=$(cd "$(dirname "$0")" && pwd)
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT

install -D -m 0755 "$binary" "$root/usr/bin/vulnizard-collector"
install -D -m 0755 "$here/vulnizard-collector-enroll" "$root/usr/sbin/vulnizard-collector-enroll"
install -D -m 0644 "$here/collector.toml" "$root/etc/vulnizard-collector/collector.toml"
install -D -m 0644 "$here/vulnizard-collector.service" "$root/usr/lib/systemd/system/vulnizard-collector.service"
install -D -m 0644 "$here/vulnizard-collector.timer" "$root/usr/lib/systemd/system/vulnizard-collector.timer"
install -D -m 0644 "$here/vulnizard-collector.path" "$root/usr/lib/systemd/system/vulnizard-collector.path"
install -D -m 0644 "$here/vulnizard-collector.sysusers" "$root/usr/lib/sysusers.d/vulnizard-collector.conf"
install -D -m 0644 "$here/README.md" "$root/usr/share/doc/vulnizard-collector/README.md"
install -D -m 0644 "$here/../LICENSE" "$root/usr/share/doc/vulnizard-collector/copyright"

chmod 0755 "$root"
size=$(du -sk "$root" | cut -f1)
install -d -m 0755 "$root/DEBIAN"
install -m 0755 "$here/debian/postinst" "$here/debian/prerm" "$here/debian/postrm" "$root/DEBIAN/"
echo /etc/vulnizard-collector/collector.toml > "$root/DEBIAN/conffiles"
cat > "$root/DEBIAN/control" <<CONTROL
Package: vulnizard-collector
Version: $version
Architecture: $arch
Maintainer: likarum <likarum@users.noreply.github.com>
Installed-Size: $size
Depends: ca-certificates
Recommends: systemd
Section: admin
Priority: optional
Homepage: https://github.com/likarum/Vulnizard
Description: Tells a Vulnizard server which packages are installed
 Reads the list of installed packages (name and version, nothing else) and
 delivers it to a Vulnizard server, signed with a key generated on this
 machine. Runs four times a day as a user of its own, with no privilege and
 a read-only system; it only ever sends, and acts on nothing the server
 answers.
CONTROL

mkdir -p "$out"
# Files belong to root whoever builds; the same content gives the same package
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$here" log -1 --format=%ct 2>/dev/null || date +%s)} \
    dpkg-deb --root-owner-group -Zxz --build "$root" "$out/vulnizard-collector_$arch.deb" >/dev/null
echo "$out/vulnizard-collector_$arch.deb"
