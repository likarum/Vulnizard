#!/bin/sh
# Installs the Vulnizard collector on a Debian or Ubuntu machine, as root:
#
#   curl -fsSL https://github.com/likarum/Vulnizard/releases/latest/download/install-collector.sh | sh
#   curl -fsSL …/install-collector.sh | sh -s -- https://vulnizard.example.org     # and enroll
#
# It downloads the package of the release and the list of checksums, checks
# the one against the other, and installs the package. Nothing else: read it
# before running it.
#
#   VULNIZARD_COLLECTOR_VERSION=0.4.0     a given release instead of the latest (0.4.1-staging: a pre-release)
#   VULNIZARD_COLLECTOR_BASE_URL=https://…  another place holding the same files (a mirror of yours)
set -eu

# Everything is in a function called on the last line: a download that was
# cut runs nothing
main() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "error: to be run as root" >&2
        exit 1
    fi
    command -v dpkg >/dev/null 2>&1 || { echo "error: this installer is for Debian and Ubuntu (no dpkg here)" >&2; exit 1; }
    arch=$(dpkg --print-architecture)
    case $arch in
        amd64 | arm64) ;;
        *) echo "error: no package for $arch (amd64 and arm64 are built)" >&2; exit 1 ;;
    esac

    if [ -n "${VULNIZARD_COLLECTOR_BASE_URL:-}" ]; then
        base=${VULNIZARD_COLLECTOR_BASE_URL%/}
    elif [ -n "${VULNIZARD_COLLECTOR_VERSION:-}" ]; then
        base=https://github.com/likarum/Vulnizard/releases/download/v${VULNIZARD_COLLECTOR_VERSION#v}
    else
        base=https://github.com/likarum/Vulnizard/releases/latest/download
    fi
    case $base in
        https://*) ;;
        *) echo "error: the package is only fetched over https" >&2; exit 1 ;;
    esac

    if command -v curl >/dev/null 2>&1; then
        fetch() { curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"; }
    elif command -v wget >/dev/null 2>&1; then
        fetch() { wget -q --https-only -O "$2" "$1"; }
    else
        echo "error: curl or wget is needed" >&2
        exit 1
    fi

    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    deb=vulnizard-collector_$arch.deb
    echo "Fetching $base/$deb"
    fetch "$base/$deb" "$tmp/$deb"
    fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
    # The package must be the one the release lists
    (cd "$tmp" && grep " $deb\$" SHA256SUMS > expected && [ -s expected ] && sha256sum -c expected >/dev/null) || {
        echo "error: $deb is not the file SHA256SUMS lists: nothing was installed" >&2
        exit 1
    }
    # _apt reads the package: it must be able to
    chmod 0755 "$tmp" && chmod 0644 "$tmp/$deb"
    if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y "$tmp/$deb"
    else
        dpkg -i "$tmp/$deb"
    fi

    if [ $# -ge 1 ]; then
        # The script itself came on the standard input: the token is asked on the terminal
        if [ -n "${VULNIZARD_ENROLLMENT_TOKEN:-}" ]; then
            vulnizard-collector-enroll "$@"
        elif [ -r /dev/tty ]; then
            vulnizard-collector-enroll "$@" </dev/tty
        else
            echo "No terminal to ask the enrollment token: run vulnizard-collector-enroll $1"
        fi
    else
        echo "Installed. Enroll this machine with: vulnizard-collector-enroll https://<your Vulnizard>"
    fi
}

main "$@"
