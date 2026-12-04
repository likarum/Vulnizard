<p align="center"><img src="src/web/logo.svg" width="110" alt="Vulnizard logo"></p>

# Vulnizard

Self-hosted vulnerability tracking in a single binary. Follow the CVEs that affect what you run,
decide what to do about each one, and keep the trace of who decided what.

> **Disclaimer.** Vulnizard is largely written by an AI coding assistant under human direction and
> has had no independent security audit. It comes with no warranty and no liability of any kind, its
> data can be wrong or incomplete, it has not been tested at scale, several features were never
> tried against the real third-party service, and it should not be exposed to the Internet. Read
> the full [disclaimer](DISCLAIMER.md) and [what has been tested](https://github.com/likarum/Vulnizard/wiki/What-has-been-tested).

![A tour of the interface on demonstration data: Overview, Vulnerabilities, Overdue, Applications, History, Audit and Projects](docs/tour.gif)

## Why

Vulnizard comes from two problems met in practice:

- **No light self-hosted option.** The existing tools need a database server, a queue, workers.
  Vulnizard is one binary and one SQLite file, and stays small in memory.
- **The "SSO tax".** Hosted products keep single sign-on and two-step sign-in for their expensive
  plans, out of reach of small companies that still need this bare minimum. Here they are part of
  the tool.

It is also meant for AI assistants: the same data and the same rights through MCP.

## Web interface

- **Projects** grouped in organizations, with roles (owner, editor, viewer, and executive: the
  figures of the Overview only) at instance, organization or project level
- **Applications** you run, with their version: the CVEs affecting that version are listed
- **Triage**: close, accept the risk with a justification, or mark not applicable
- **Subscriptions** to vendors and products, with daily reports of what changed
- **Notifications** by email, ntfy, Slack or webhook, per project, filtered by event and CVSS
- **History and audit**: charts over time, state at any past date, who decided what and why
- **CVE database** to browse: search, vendors, products, weaknesses, change history, personal tags
- **Sources**: NVD, CISA KEV, EPSS, CISA Vulnrichment (SSVC), OSV, Exploit-DB, Metasploit, Nuclei templates —
  synchronized in the background, on a schedule you set
- **Sign-in**: passwords, OpenID Connect (SSO), SCIM provisioning, authenticator app, passkeys,
  recovery codes; two-step sign-in can be required
- **Logs that show tampering**: the security log and the audit of decisions are chained and export
  as signed files anyone can verify offline

Details: [web interface](https://github.com/likarum/Vulnizard/wiki/Web-interface) · [administration](https://github.com/likarum/Vulnizard/wiki/Administration) · [accounts and sign-in](https://github.com/likarum/Vulnizard/wiki/Accounts-and-sign-in)

## MCP server

- **Same tools over HTTP or stdio** for AI assistants ([Model Context Protocol](https://modelcontextprotocol.io))
- **Acts as a user**: over HTTP the assistant has that user's organizations and role, nothing more
- **Read**: search CVEs, projects, applications, what is to review, reports, evolution, audit
- **Write** (off by default): track an application, change its version, subscribe, record a decision
- **Traced**: decisions made by an assistant are in the audit under the user's name

Details: [MCP server](https://github.com/likarum/Vulnizard/wiki/MCP-server)

## Also

- **Read-only REST API** with personal tokens
- **Command line** to synchronize, search and print CVEs without the web server
- **Inventory collection** (beta): machines report what they run instead of
  typing versions by hand — [details](https://github.com/likarum/Vulnizard/wiki/Inventory-sources)

## Quick start

At first start the address shows a setup page that creates the administrator. It asks for a
one-time **setup code**, written in the server log and printed by `vulnizard setup-code`, so that
only someone with access to the server can use it. (`vulnizard user create <name> --admin` does
the same from the command line.)

**Docker**

```bash
docker compose up -d
docker compose exec vulnizard vulnizard setup-code   # then open http://localhost:8000
```

**NixOS** (flake)

```nix
imports = [ inputs.vulnizard.nixosModules.default ];
services.vulnizard = { enable = true; baseUrl = "https://vulnizard.example.org"; };
```

```bash
sudo vulnizard-admin setup-code
```

**From source**

```bash
cargo build --release
./target/release/vulnizard serve        # http://127.0.0.1:8000, the setup code is in its output
```

The first import of the CVE database starts by itself and takes a while. Then open the address,
sign in, and add what you run. Reverse proxy, HTTPS and settings: [deployment](https://github.com/likarum/Vulnizard/wiki/Deployment-and-configuration).

## Documentation

The documentation is in the [wiki](https://github.com/likarum/Vulnizard/wiki):

- [Installation](https://github.com/likarum/Vulnizard/wiki/Installation)
- [Web interface](https://github.com/likarum/Vulnizard/wiki/Web-interface) and [triage](https://github.com/likarum/Vulnizard/wiki/Applications-and-triage)
- [Administration](https://github.com/likarum/Vulnizard/wiki/Administration) and [deployment](https://github.com/likarum/Vulnizard/wiki/Deployment-and-configuration)
- [MCP server](https://github.com/likarum/Vulnizard/wiki/MCP-server), [REST API](https://github.com/likarum/Vulnizard/wiki/REST-API) and [command line](https://github.com/likarum/Vulnizard/wiki/Command-line)
- [Inventory collection (beta)](https://github.com/likarum/Vulnizard/wiki/Inventory-sources): [collector](https://github.com/likarum/Vulnizard/wiki/Collector) and [machines](https://github.com/likarum/Vulnizard/wiki/Machines)
- [What has been tested](https://github.com/likarum/Vulnizard/wiki/What-has-been-tested): how far each feature was really verified

## Project

- What changed: [changelog](CHANGELOG.md)
- Planned work: [issues](https://github.com/likarum/Vulnizard/issues)
- Next (0.2): [signed and exportable logs](https://github.com/likarum/Vulnizard/issues/1), so that a change to the audit or security log can be detected
- Reporting a vulnerability: [SECURITY.md](SECURITY.md)
- License: [MIT](LICENSE) — and read the [disclaimer](DISCLAIMER.md)
