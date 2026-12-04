//! vulnizard-collector — a small, explicit inventory collector.
//!
//! It gathers the name and version of what is deployed and delivers the list
//! to Vulnizard. It collects **only what its configuration lists** and sends
//! nothing else: no file content, no environment. `--dry-run` prints exactly
//! what would leave the machine.
//!
//! It only ever sends. Nothing the server answers is acted on: no command,
//! no configuration, no update comes back.
//!
//! A machine has an identity of its own (#162): `enroll` generates an Ed25519
//! key that never leaves it, and asks to be approved under the name of the
//! machine. Once someone approved it, each delivery is signed with that key.
//!
//! ```text
//! vulnizard-collector --config collector.toml --dry-run          # show
//! vulnizard-collector --config collector.toml --output inv.json  # write a file (Git source)
//! vulnizard-collector enroll --server https://vulnizard.example.org --token-stdin
//! vulnizard-collector fingerprint                                # what to compare before approving
//! vulnizard-collector --config collector.toml                    # deliver, signed
//! ```
//!
//! A source created by hand keeps its token:
//! `VULNIZARD_TOKEN=… vulnizard-collector --config collector.toml --server https://…`.

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use ring::signature::KeyPair;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

// What a machine signs, shared with the server
#[allow(dead_code)]
#[path = "../../src/machine_proto.rs"]
mod machine_proto;
use machine_proto as proto;

#[derive(Parser)]
#[command(name = "vulnizard-collector", version, about = "Collects the names and versions of what is deployed, for Vulnizard")]
struct Cli {
    #[command(subcommand)]
    action: Option<Action>,

    /// Configuration listing what to collect
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Vulnizard URL. Not needed once the machine is enrolled: it delivers where it enrolled
    #[arg(long)]
    server: Option<String>,

    /// Where the key and the identity of this machine are kept
    #[arg(long, global = true, default_value = "/var/lib/vulnizard-collector")]
    state_dir: PathBuf,

    /// Certificate authority to trust besides those of the system (PEM), for an internal PKI
    #[arg(long, global = true)]
    ca_file: Option<PathBuf>,

    /// Environment variable holding the token of the inventory source
    #[arg(long, default_value = "VULNIZARD_TOKEN")]
    token_env: String,

    /// Print what would be sent, and send nothing
    #[arg(long)]
    dry_run: bool,

    /// While the machine waits for approval, try again (every minute for an
    /// hour, then every ten minutes, a day at most) instead of leaving: the
    /// inventory is delivered as soon as someone approves it
    #[arg(long)]
    wait_approval: bool,

    /// Wait until the list of installed packages has not changed for this
    /// many seconds (ten minutes at most) before reading it: started while
    /// packages are being upgraded, the collector delivers once, when it is over
    #[arg(long, default_value_t = 0, value_name = "SECONDS")]
    settle: u64,

    /// Write the inventory to a file instead of sending it
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Action {
    /// Generates the key of this machine and asks Vulnizard to approve it
    Enroll {
        /// Vulnizard URL
        #[arg(long)]
        server: String,
        /// Name of the machine (default: its host name)
        #[arg(long)]
        name: Option<String>,
        /// Environment variable holding the enrollment token (it is not kept)
        #[arg(long, default_value = "VULNIZARD_ENROLLMENT_TOKEN")]
        token_env: String,
        /// Read the enrollment token on the standard input instead
        #[arg(long)]
        token_stdin: bool,
        /// Replace the key and the identity already there (after a revocation)
        #[arg(long)]
        new_key: bool,
    },
    /// Prints the fingerprint of the key of this machine, to compare before approving it
    Fingerprint,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Component {
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ecosystem: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    exposed: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    collect: Vec<Collector>,
    #[serde(default)]
    filter: Filter,
    /// Collected name -> name known by the CVE database
    #[serde(default)]
    rename: BTreeMap<String, String>,
    /// Component name -> vendor known by the CVE database
    #[serde(default)]
    vendor: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
enum Collector {
    /// Container image references found in the given files (`image = "…"` / `image: …`)
    Images { files: Vec<String> },
    /// Output of a command you choose: a JSON object `{"name": "version"}` or a list of components
    Command { run: Vec<String> },
    /// Installed packages of Debian or Ubuntu: source package and version,
    /// nothing else. Read from the dpkg status file, which anyone may read:
    /// no program is run. `release` overrides the detected one (e.g.
    /// "Debian:12", "Ubuntu:24.04:LTS").
    Dpkg {
        #[serde(default)]
        release: Option<String>,
        #[serde(default)]
        status_file: Option<PathBuf>,
    },
    /// Programs listening on a non-loopback address are marked as exposed
    Listening,
    /// Components written by hand
    Static { components: Vec<Component> },
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Filter {
    /// When set, only the names matching one of these patterns are sent
    #[serde(default)]
    include: Vec<String>,
    /// Names matching one of these patterns are never sent
    #[serde(default)]
    exclude: Vec<String>,
}

/// `registry/owner/name:tag@sha256:…` -> (name, owner, version)
fn parse_image(reference: &str) -> Option<Component> {
    let without_digest = reference.split('@').next()?;
    let (path, tag) = match without_digest.rsplit_once(':') {
        // A colon before the last slash is a registry port, not a tag
        Some((path, tag)) if !tag.contains('/') => (path, Some(tag)),
        _ => (without_digest, None),
    };
    let mut segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let name = segments.pop()?.to_lowercase();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
        return None;
    }
    // The owner, unless it is the registry host
    let vendor = segments
        .pop()
        .filter(|s| !s.contains('.') && !s.contains(':') && *s != "library")
        .map(str::to_lowercase);
    let version = tag
        .filter(|t| !matches!(*t, "latest" | "stable" | "main" | "master"))
        .map(|t| t.trim_start_matches('v').to_string());
    Some(Component {
        name,
        version,
        vendor,
        ..Default::default()
    })
}

fn collect_images(patterns: &[String]) -> Result<Vec<Component>> {
    let image = regex::Regex::new(r#"(?m)^\s*image\s*[=:]\s*["']?([A-Za-z0-9][A-Za-z0-9._/:@-]+)"#)?;
    let mut out = Vec::new();
    for pattern in patterns {
        for path in glob::glob(pattern).with_context(|| format!("invalid file pattern: {pattern}"))?.flatten() {
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            for capture in image.captures_iter(&text) {
                if let Some(component) = parse_image(&capture[1]) {
                    out.push(component);
                }
            }
        }
    }
    Ok(out)
}

fn collect_command(argv: &[String]) -> Result<Vec<Component>> {
    let (program, args) = argv.split_first().ok_or_else(|| anyhow!("a command collector needs a program"))?;
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("cannot run {program}"))?;
    if !output.status.success() {
        bail!("{program} failed: {}", String::from_utf8_lossy(&output.stderr).trim());
    }
    parse_command_output(&String::from_utf8_lossy(&output.stdout))
}

fn parse_command_output(stdout: &str) -> Result<Vec<Component>> {
    let value: serde_json::Value = serde_json::from_str(stdout).context("the command did not print JSON")?;
    match value {
        serde_json::Value::Object(map) => Ok(map
            .into_iter()
            .map(|(name, version)| Component {
                name,
                version: version.as_str().map(String::from),
                ..Default::default()
            })
            .collect()),
        list @ serde_json::Value::Array(_) => Ok(serde_json::from_value(list).context("invalid component in the command output")?),
        _ => bail!("the command must print a JSON object or list"),
    }
}

/// The release as the advisories of the distribution name it, from the
/// content of /etc/os-release: "Debian:12", "Ubuntu:24.04:LTS", "Ubuntu:25.10"
fn distro_release(os_release: &str) -> Result<String> {
    let field = |key: &str| {
        os_release
            .lines()
            .find_map(|line| line.strip_prefix(key).and_then(|rest| rest.strip_prefix('=')))
            .map(|value| value.trim().trim_matches('"').to_string())
    };
    let number = |version: &str, dots: usize| {
        let parts: Vec<&str> = version.split('.').collect();
        parts.len() == dots + 1 && parts.iter().all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
    };
    match (field("ID").as_deref(), field("VERSION_ID")) {
        (Some("debian"), Some(version)) if number(&version, 0) => Ok(format!("Debian:{version}")),
        (Some("debian"), _) => bail!("this Debian has no release number (testing/unstable): set `release = \"Debian:14\"` in the dpkg collector"),
        // Canonical names its long-term releases apart: VERSION="24.04.3 LTS (Noble Numbat)"
        (Some("ubuntu"), Some(version)) if number(&version, 1) => {
            let lts = field("VERSION").is_some_and(|name| name.split_whitespace().any(|word| word == "LTS"));
            Ok(format!("Ubuntu:{version}{}", if lts { ":LTS" } else { "" }))
        }
        (Some("ubuntu"), _) => bail!("this Ubuntu has no release number: set `release = \"Ubuntu:24.04:LTS\"` in the dpkg collector"),
        (other, _) => bail!(
            "the dpkg collector knows Debian and Ubuntu (found: {}); set `release` to name the one whose advisories apply",
            other.unwrap_or("unknown")
        ),
    }
}

/// The source the advisories name for a kernel image: the signed sources
/// (`linux-signed-amd64` on Debian, `linux-signed`, `linux-signed-hwe-6.8`
/// on Ubuntu) only wrap the kernel built from `linux`, `linux-hwe-6.8`…
fn kernel_source(source: &str, release: &str) -> String {
    match source.strip_prefix("linux-signed") {
        // Debian names the architecture after it; Ubuntu the flavour, kept
        Some(_) if release.starts_with("Debian") => "linux".to_string(),
        Some(rest) => format!("linux{rest}"),
        None => source.to_string(),
    }
}

/// Binary packages only the kernel sources build: headers, modules, tools.
/// None of them is a kernel that runs.
fn built_from_a_kernel(package: &str) -> bool {
    package == "linux-libc-dev"
        || ["linux-image-", "linux-headers-", "linux-modules-", "linux-kbuild-", "linux-tools-", "linux-cloud-tools-", "linux-buildinfo-"]
            .iter()
            .any(|prefix| package.starts_with(prefix))
}

/// The release of the kernel a `linux-image-…` package installs
/// (`linux-image-6.12.57+deb13-amd64`, `linux-image-unsigned-6.8.0-45-generic`,
/// `linux-image-6.1.0-28-amd64-unsigned`)
fn image_release(package: &str) -> Option<&str> {
    let release = package.strip_prefix("linux-image-")?;
    Some(release.strip_prefix("unsigned-").unwrap_or(release).trim_end_matches("-unsigned"))
}

/// Installed packages from the dpkg status file (`/var/lib/dpkg/status`).
/// Advisories are published per **source** package and source version:
/// binary packages built from the same source version collapse into one component,
/// and a binary that has its own version numbering is reported with the
/// version of its source (`Source: lvm2 (2.03.16-2)`).
///
/// Of what the kernel sources build, only the kernel counts: headers and
/// tools left from an earlier release are no kernel. It is reported under
/// the source the advisories name, and when the kernel that runs
/// (`running`, as `uname -r` says it) is one of the installed images, it is
/// the only one reported: a newer one installed and not booted protects nothing.
fn parse_dpkg_status(status: &str, release: &str, running: Option<&str>) -> Vec<Component> {
    let mut out: Vec<Component> = Vec::new();
    // Kernel images: (source the advisories name, version, release of the kernel)
    let mut images: Vec<(String, String, String)> = Vec::new();
    let mut kernel_sources: Vec<String> = vec!["linux".to_string()];
    let mut others: Vec<(String, String)> = Vec::new();
    for stanza in status.split("\n\n") {
        let field = |name: &str| {
            stanza
                .lines()
                .find_map(|line| line.strip_prefix(name).and_then(|rest| rest.strip_prefix(':')))
                .map(str::trim)
                .filter(|value| !value.is_empty())
        };
        // "install ok installed", "hold ok installed": what is unpacked and configured.
        // Removed-but-configured packages are not running code.
        if field("Status").and_then(|status| status.split_whitespace().nth(2)) != Some("installed") {
            continue;
        }
        let (Some(package), Some(version)) = (field("Package"), field("Version")) else {
            continue;
        };
        let (name, source_version) = match field("Source") {
            Some(source) => match source.split_once(' ') {
                Some((name, rest)) => (name, rest.trim().trim_start_matches('(').trim_end_matches(')').trim()),
                None => (source, version),
            },
            // Rebuilt without a change of source (`+b7`): the source version is the one before the mark
            None => (package, version.rsplit_once("+b").filter(|(_, n)| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit())).map_or(version, |(base, _)| base)),
        };
        if name.is_empty() || source_version.is_empty() {
            continue;
        }
        // The packages that only name a kernel to install (`linux-image-amd64`, `linux-generic`) are not one
        let meta = name.starts_with("linux-meta") || name == "linux-base" || name == "linux-firmware";
        if built_from_a_kernel(package) && !meta {
            let source = kernel_source(name, release);
            if !kernel_sources.contains(&source) {
                kernel_sources.push(source.clone());
            }
            // A kernel release starts with a digit: `linux-image-amd64` only depends on one
            if let Some(kernel) = image_release(package).filter(|kernel| kernel.starts_with(|c: char| c.is_ascii_digit())) {
                // A signed source numbers itself apart (6.12.57+1): the image carries the version of the kernel
                let version = if name.starts_with("linux-signed") { version } else { source_version };
                images.push((source, version.to_string(), kernel.to_string()));
            }
            continue;
        }
        others.push((name.to_string(), source_version.to_string()));
    }
    if let Some(running) = running {
        if images.iter().any(|(_, _, kernel)| kernel == running) {
            images.retain(|(_, _, kernel)| kernel == running);
        }
    }
    // What else a kernel source builds (`linux-doc`, `linux-perf`) is no kernel either
    others.retain(|(name, _)| !kernel_sources.contains(&kernel_source(name, release)));
    for (name, version) in images.into_iter().map(|(name, version, _)| (name, version)).chain(others) {
        // A source installed in several versions (a library of an earlier release beside
        // the current one) is reported once per version: each is judged
        if out.iter().any(|c| c.name == name && c.version.as_deref() == Some(version.as_str())) {
            continue;
        }
        out.push(Component { name, version: Some(version), ecosystem: Some(release.to_string()), ..Default::default() });
    }
    out
}

/// The release of the kernel that runs, as `uname -r` gives it. Asked to
/// the kernel itself: the packaged service sees nothing of `/proc/sys`.
fn running_kernel() -> Option<String> {
    let mut name = std::mem::MaybeUninit::<libc::utsname>::zeroed();
    // SAFETY: uname fills the structure it is given, which is zeroed and large enough by definition
    let filled = unsafe { libc::uname(name.as_mut_ptr()) } == 0;
    if !filled {
        return None;
    }
    // SAFETY: filled by the kernel above, and zeroed before: every field ends with a NUL
    let name = unsafe { name.assume_init() };
    let release = unsafe { std::ffi::CStr::from_ptr(name.release.as_ptr()) };
    release.to_str().ok().map(str::to_string).filter(|release| !release.is_empty())
}

const DPKG_STATUS: &str = "/var/lib/dpkg/status";

fn collect_dpkg(release: Option<&str>, status_file: Option<&Path>) -> Result<Vec<Component>> {
    let release = match release {
        Some(release) => release.to_string(),
        None => distro_release(&std::fs::read_to_string("/etc/os-release").context("cannot read /etc/os-release")?)?,
    };
    let path = status_file.unwrap_or(Path::new(DPKG_STATUS));
    let status = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(parse_dpkg_status(&status, &release, running_kernel().as_deref()))
}

/// Names of the programs listening on a non-loopback address (`ss -H -ltnp`)
fn parse_listening(ss_output: &str) -> Vec<String> {
    let process = regex::Regex::new(r#"users:\(\("([^"]+)""#).expect("valid regex");
    let mut names = Vec::new();
    for line in ss_output.lines() {
        let Some(local) = line.split_whitespace().nth(3) else {
            continue;
        };
        let address = local.rsplit_once(':').map(|(a, _)| a).unwrap_or(local);
        let loopback = address.starts_with("127.") || address == "[::1]" || address == "localhost";
        if loopback {
            continue;
        }
        if let Some(capture) = process.captures(line) {
            let name = capture[1].to_lowercase();
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

fn collect_listening() -> Result<Vec<String>> {
    let output = Command::new("ss").args(["-H", "-ltnp"]).output().context("cannot run ss")?;
    Ok(parse_listening(&String::from_utf8_lossy(&output.stdout)))
}

fn matches_any(patterns: &[String], name: &str) -> bool {
    patterns
        .iter()
        .any(|p| glob::Pattern::new(p).map(|pattern| pattern.matches(name)).unwrap_or(false))
}

/// Applies renames, vendors and filters, and merges duplicates
fn finalize(config: &Config, collected: Vec<Component>, listening: &[String]) -> Vec<Component> {
    // By name, one component per version reported
    let mut merged: BTreeMap<String, Vec<Component>> = BTreeMap::new();
    for mut component in collected {
        let original = component.name.to_lowercase();
        component.name = config.rename.get(&original).cloned().unwrap_or(original.clone());
        if listening.contains(&original) || listening.contains(&component.name) {
            component.exposed = true;
        }
        if component.vendor.is_none() {
            component.vendor = config.vendor.get(&component.name).cloned();
        }
        if let Some(vendor) = config.vendor.get(&component.name) {
            component.vendor = Some(vendor.clone());
        }
        let known = merged.entry(component.name.clone()).or_default();
        // Same component seen twice: keep what each occurrence knows. One seen without
        // a version (a listening program) is the one seen with it, not another
        let same = known.iter().position(|k| k.version == component.version || k.version.is_none() || component.version.is_none());
        match same {
            Some(at) => {
                let existing = &mut known[at];
                existing.version = existing.version.take().or(component.version);
                existing.vendor = existing.vendor.take().or(component.vendor);
                existing.ecosystem = existing.ecosystem.take().or(component.ecosystem);
                existing.exposed |= component.exposed;
            }
            None => known.push(component),
        }
    }
    // What listens does under every version of its name
    for versions in merged.values_mut() {
        let exposed = versions.iter().any(|c| c.exposed);
        versions.iter_mut().for_each(|c| c.exposed = exposed);
    }
    // A listening program not otherwise collected is still worth reporting
    for name in listening {
        let name = config.rename.get(name).cloned().unwrap_or_else(|| name.clone());
        merged.entry(name.clone()).or_insert_with(|| {
            vec![Component {
                vendor: config.vendor.get(&name).cloned(),
                name,
                exposed: true,
                ..Default::default()
            }]
        });
    }
    merged
        .into_values()
        .flatten()
        .filter(|c| config.filter.include.is_empty() || matches_any(&config.filter.include, &c.name))
        .filter(|c| !matches_any(&config.filter.exclude, &c.name))
        .collect()
}

/// What was collected, as it is sent: the components and, for a machine,
/// what it runs (its release and the version of this collector)
fn inventory_body(components: &[Component], release: Option<&str>) -> Result<String> {
    let mut body = serde_json::json!({ "collector": env!("CARGO_PKG_VERSION"), "components": components });
    if let Some(release) = release {
        body["release"] = release.into();
    }
    Ok(serde_json::to_string_pretty(&body)?)
}

/// How long a list of packages that keeps changing is waited for
const SETTLE_AT_MOST: std::time::Duration = std::time::Duration::from_secs(600);

/// How long to wait before a file last written `age` ago has been still for `settle`
fn still_to_wait(age: std::time::Duration, settle: std::time::Duration) -> Option<std::time::Duration> {
    settle.checked_sub(age).filter(|left| !left.is_zero())
}

/// Waits until the file has not been written for `settle`. A file that
/// cannot be read is not waited for: reading it will say why.
fn wait_until_still(path: &Path, settle: std::time::Duration) {
    let started = std::time::Instant::now();
    while started.elapsed() < SETTLE_AT_MOST {
        let age = std::fs::metadata(path).and_then(|meta| meta.modified()).ok().and_then(|written| written.elapsed().ok());
        match age.and_then(|age| still_to_wait(age, settle)) {
            Some(left) => std::thread::sleep(left.min(SETTLE_AT_MOST - started.elapsed().min(SETTLE_AT_MOST)) + std::time::Duration::from_millis(100)),
            None => return,
        }
    }
}

fn collect(path: &Path, settle: std::time::Duration) -> Result<(Vec<Component>, Option<String>)> {
    let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let config: Config = toml::from_str(&text).context("invalid configuration")?;
    if config.collect.is_empty() {
        bail!("the configuration lists nothing to collect");
    }

    let mut collected = Vec::new();
    let mut listening = Vec::new();
    for collector in &config.collect {
        match collector {
            Collector::Images { files } => collected.extend(collect_images(files)?),
            Collector::Command { run } => collected.extend(collect_command(run)?),
            Collector::Dpkg { release, status_file } => {
                wait_until_still(status_file.as_deref().unwrap_or(Path::new(DPKG_STATUS)), settle);
                collected.extend(collect_dpkg(release.as_deref(), status_file.as_deref())?)
            }
            Collector::Listening => listening = collect_listening()?,
            Collector::Static { components } => collected.extend(components.iter().cloned()),
        }
    }
    // The release of the system packages, when some were collected
    let release = collected.iter().find_map(|c| c.ecosystem.clone().filter(|e| e.contains(':')));
    Ok((finalize(&config, collected, &listening), release))
}

// ---------- the identity of the machine ----------

/// What the machine keeps once enrolled; the key is in a file of its own
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Identity {
    server: String,
    /// Identifier the server gave at enrollment
    machine: String,
    name: String,
    /// Certificate authority given at enrollment (`--ca-file`): deliveries trust the same
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ca_file: Option<PathBuf>,
}

struct State<'a> {
    dir: &'a Path,
}

impl State<'_> {
    fn key_path(&self) -> PathBuf {
        self.dir.join("key.pk8")
    }
    fn identity_path(&self) -> PathBuf {
        self.dir.join("machine.json")
    }
    fn counter_path(&self) -> PathBuf {
        self.dir.join("counter")
    }

    /// Writes a file readable by this user only, in one move: a file is
    /// never left half written
    fn write(&self, path: &Path, content: &[u8]) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::fs::DirBuilderExt;
        if !self.dir.exists() {
            // Nobody else looks into it
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(self.dir).with_context(|| format!("cannot create {}", self.dir.display()))?;
        }
        let temporary = path.with_extension("tmp");
        let _ = std::fs::remove_file(&temporary);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .with_context(|| format!("cannot write in {}", self.dir.display()))?;
        file.write_all(content)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        Ok(())
    }

    fn key(&self) -> Result<Option<ring::signature::Ed25519KeyPair>> {
        let path = self.key_path();
        if !path.exists() {
            return Ok(None);
        }
        let pkcs8 = std::fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
        let key = ring::signature::Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| anyhow!("{} is not a key of this collector", path.display()))?;
        Ok(Some(key))
    }

    /// The key of the machine, generated here the first time. It never leaves.
    fn key_or_new(&self) -> Result<ring::signature::Ed25519KeyPair> {
        if let Some(key) = self.key()? {
            return Ok(key);
        }
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).map_err(|_| anyhow!("cannot generate a key"))?;
        self.write(&self.key_path(), pkcs8.as_ref())?;
        self.key()?.ok_or_else(|| anyhow!("the key that was just written cannot be read"))
    }

    fn identity(&self) -> Result<Option<Identity>> {
        let path = self.identity_path();
        if !path.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
        Ok(Some(serde_json::from_str(&text).with_context(|| format!("{} is not readable", path.display()))?))
    }

    /// The counter of the next delivery, written before it is used: a
    /// counter is never used twice, even if the delivery is cut
    fn next_counter(&self) -> Result<u64> {
        let path = self.counter_path();
        let last: u64 = match std::fs::read_to_string(&path) {
            Ok(text) => text.trim().parse().with_context(|| format!("{} is not a counter", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        let next = last + 1;
        self.write(&path, next.to_string().as_bytes())?;
        Ok(next)
    }
}

fn host_name() -> Result<String> {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").context("cannot read the host name: give one with --name")?;
    Ok(name.trim().to_lowercase())
}

fn http_client(ca_file: Option<&Path>) -> Result<reqwest::blocking::Client> {
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        // A redirect would send what is delivered to another address
        .redirect(reqwest::redirect::Policy::none());
    if let Some(path) = ca_file {
        let pem = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem).context("--ca-file is not a PEM certificate")?);
    }
    Ok(builder.build()?)
}

fn sent(request: reqwest::blocking::RequestBuilder) -> Result<(reqwest::StatusCode, serde_json::Value)> {
    let response = request.send().map_err(|e| anyhow!("cannot reach the server: {}", e.without_url()))?;
    let status = response.status();
    // What the server answers is only ever shown: nothing in it is acted on
    let answer = response.text().unwrap_or_default();
    Ok((status, serde_json::from_str(&answer).unwrap_or(serde_json::Value::Null)))
}

fn said(answer: &serde_json::Value) -> &str {
    answer.get("error").and_then(serde_json::Value::as_str).unwrap_or("no reason given")
}

/// Where the enrollment token is read. Never an argument: those are seen by
/// every user of the machine.
enum TokenFrom<'a> {
    Env(&'a str),
    Stdin,
}

impl TokenFrom<'_> {
    fn read(&self) -> Result<String> {
        let token = match self {
            TokenFrom::Env(name) => std::env::var(name).map_err(|_| anyhow!("the enrollment token is expected in ${name} (or on the standard input with --token-stdin)"))?,
            TokenFrom::Stdin => {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).context("cannot read the enrollment token")?;
                line
            }
        };
        let token = token.trim().to_string();
        if token.is_empty() {
            bail!("the enrollment token is empty");
        }
        Ok(token)
    }
}

fn enroll(cli: &Cli, server: &str, name: Option<&str>, token: TokenFrom, new_key: bool) -> Result<()> {
    check_server_url(server)?;
    let server = server.trim_end_matches('/');
    let state = State { dir: &cli.state_dir };
    if new_key {
        for path in [state.key_path(), state.identity_path(), state.counter_path()] {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("cannot remove {}", path.display())),
            }
        }
    } else if let Some(identity) = state.identity()? {
        let key = state.key()?.ok_or_else(|| anyhow!("this machine is enrolled but its key is gone: enroll again with --new-key"))?;
        println!("Already enrolled as '{}' at {}.", identity.name, identity.server);
        println!("Fingerprint: {}", proto::fingerprint(key.public_key().as_ref()));
        return Ok(());
    }
    let name = match name {
        Some(name) => name.to_lowercase(),
        None => host_name()?,
    };
    if !proto::valid_name(&name) {
        bail!("'{name}' cannot be the name of a machine: letters, digits, '-', '.' and '_', 64 at most (give one with --name)");
    }
    let token = token.read()?;
    // The authority given now is the one deliveries will trust: checked before anything is kept
    let ca_file = match cli.ca_file.as_deref() {
        Some(path) => Some(std::fs::canonicalize(path).with_context(|| format!("cannot read {}", path.display()))?),
        None => None,
    };
    let client = http_client(ca_file.as_deref())?;
    let key = state.key_or_new()?;
    let public_key = proto::encode(key.public_key().as_ref());
    let timestamp = chrono::Utc::now().timestamp();
    let signature = key.sign(&proto::enroll_message(&name, &public_key, timestamp));
    let release = std::fs::read_to_string("/etc/os-release").ok().and_then(|text| distro_release(&text).ok());
    let request = serde_json::json!({
        "name": name,
        "public_key": public_key,
        "timestamp": timestamp,
        "signature": proto::encode(signature.as_ref()),
        "release": release,
        "collector": env!("CARGO_PKG_VERSION"),
    });
    let (status, answer) = sent(
        client
            .post(format!("{server}/api/machines/enroll"))
            .bearer_auth(&token)
            .header("Content-Type", "application/json")
            .body(request.to_string()),
    )?;
    if !status.is_success() {
        bail!("the server refused the enrollment (HTTP {status}): {}", said(&answer));
    }
    let machine = answer.get("machine").and_then(serde_json::Value::as_str).ok_or_else(|| anyhow!("the server did not name the machine"))?;
    let identity = Identity { server: server.to_string(), machine: machine.to_string(), name: name.clone(), ca_file };
    state.write(&state.identity_path(), serde_json::to_string_pretty(&identity)?.as_bytes())?;
    println!("Enrolled as '{name}' at {server}: waiting for approval.");
    println!("Fingerprint: {}", proto::fingerprint(key.public_key().as_ref()));
    println!("Whoever approves this machine compares this fingerprint with the one Vulnizard shows.");
    Ok(())
}

fn fingerprint(cli: &Cli) -> Result<()> {
    let state = State { dir: &cli.state_dir };
    let key = state.key()?.ok_or_else(|| anyhow!("this machine has no key yet: enroll it first"))?;
    println!("{}", proto::fingerprint(key.public_key().as_ref()));
    Ok(())
}

/// Delivers as the enrolled machine: the body signed with its key
/// How long a machine that waits for approval is tried again, and how often
const WAIT_APPROVAL: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

fn retry_delay(waited: std::time::Duration) -> std::time::Duration {
    std::time::Duration::from_secs(if waited.as_secs() < 3600 { 60 } else { 600 })
}

/// Delivers as the enrolled machine. With `--wait-approval`, a machine that
/// still waits is tried again until it is approved or a day has passed.
fn deliver_signed(cli: &Cli, state: &State, identity: &Identity, body: String, count: usize) -> Result<()> {
    let started = std::time::Instant::now();
    loop {
        if deliver_once(cli, state, identity, body.clone(), count)? {
            return Ok(());
        }
        let waited = started.elapsed();
        if !cli.wait_approval || waited >= WAIT_APPROVAL {
            return Ok(());
        }
        std::thread::sleep(retry_delay(waited));
    }
}

/// One signed delivery: true when it was kept, false when the machine still
/// waits for approval
fn deliver_once(cli: &Cli, state: &State, identity: &Identity, body: String, count: usize) -> Result<bool> {
    if let Some(server) = cli.server.as_deref() {
        if server.trim_end_matches('/') != identity.server {
            bail!("this machine is enrolled at {}: it delivers nowhere else", identity.server);
        }
    }
    check_server_url(&identity.server)?;
    let key = state.key()?.ok_or_else(|| anyhow!("this machine is enrolled but its key is gone: enroll again with --new-key"))?;
    let counter = state.next_counter()?;
    let timestamp = chrono::Utc::now().timestamp();
    let signature = key.sign(&proto::delivery_message(&identity.machine, timestamp, counter, body.as_bytes()));
    let (status, answer) = sent(
        http_client(cli.ca_file.as_deref().or(identity.ca_file.as_deref()))?
            .post(format!("{}/api/machines/inventory", identity.server))
            .header(proto::HEADER_MACHINE, &identity.machine)
            .header(proto::HEADER_TIMESTAMP, timestamp.to_string())
            .header(proto::HEADER_COUNTER, counter.to_string())
            .header(proto::HEADER_SIGNATURE, proto::encode(signature.as_ref()))
            .header("Content-Type", "application/json")
            .body(body),
    )?;
    if status.is_success() {
        eprintln!("{count} component(s) sent: {answer}");
        return Ok(true);
    }
    // Not a failure of this machine: someone has yet to approve it
    if answer.get("state").and_then(serde_json::Value::as_str) == Some("pending") {
        eprintln!(
            "'{}' still waits for approval at {} (fingerprint {}): nothing was kept.",
            identity.name,
            identity.server,
            proto::fingerprint(key.public_key().as_ref())
        );
        return Ok(false);
    }
    bail!("the server refused the inventory (HTTP {status}): {}", said(&answer));
}

fn run(cli: &Cli) -> Result<()> {
    match &cli.action {
        Some(Action::Enroll { server, name, token_env, token_stdin, new_key }) => {
            let token = if *token_stdin { TokenFrom::Stdin } else { TokenFrom::Env(token_env) };
            return enroll(cli, server, name.as_deref(), token, *new_key);
        }
        Some(Action::Fingerprint) => return fingerprint(cli),
        None => {}
    }
    let config = cli.config.as_deref().ok_or_else(|| anyhow!("--config is required: it lists what to collect"))?;
    let (components, release) = collect(config, std::time::Duration::from_secs(cli.settle))?;
    let body = inventory_body(&components, release.as_deref())?;

    if cli.dry_run {
        println!("{body}");
        eprintln!("{} component(s) would be sent; nothing was sent.", components.len());
        return Ok(());
    }
    if let Some(path) = &cli.output {
        std::fs::write(path, format!("{body}\n")).with_context(|| format!("cannot write {}", path.display()))?;
        eprintln!("{} component(s) written to {}", components.len(), path.display());
        return Ok(());
    }
    // The token of a source created by hand, when one is given; else the identity of the machine
    let token = std::env::var(&cli.token_env).ok().filter(|token| !token.trim().is_empty());
    let state = State { dir: &cli.state_dir };
    let Some(token) = token else {
        let identity = state
            .identity()?
            .ok_or_else(|| anyhow!("this machine is not enrolled (run `vulnizard-collector enroll`), and ${} holds no token of a source", cli.token_env))?;
        return deliver_signed(cli, &state, &identity, body, components.len());
    };
    let server = cli
        .server
        .as_deref()
        .ok_or_else(|| anyhow!("--server is required (or use --dry-run / --output)"))?;
    check_server_url(server)?;
    let (status, answer) = sent(
        http_client(cli.ca_file.as_deref())?
            .post(format!("{}/api/inventory", server.trim_end_matches('/')))
            .bearer_auth(token.trim())
            .header("Content-Type", "application/json")
            .body(body),
    )?;
    if !status.is_success() {
        bail!("the server refused the inventory (HTTP {status}): {}", said(&answer));
    }
    eprintln!("{} component(s) sent: {answer}", components.len());
    Ok(())
}

fn main() {
    if let Err(e) = run(&Cli::parse()) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

/// What is sent travels over https only, except to this very machine (a
/// local reverse proxy or a test instance): a token would be read on the
/// way, and an inventory tells what to attack.
fn check_server_url(server: &str) -> Result<()> {
    let url = reqwest::Url::parse(server).map_err(|_| anyhow!("--server is not a valid URL"))?;
    let local = match url.host() {
        Some(url::Host::Domain(name)) => name == "localhost" || name.ends_with(".localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match url.scheme() {
        "https" => Ok(()),
        "http" if local => Ok(()),
        "http" => bail!("the server must be reached over https: what is sent would travel in clear"),
        _ => bail!("--server must be an https URL"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(reference: &str) -> (String, Option<String>, Option<String>) {
        let c = parse_image(reference).unwrap();
        (c.name, c.vendor, c.version)
    }

    #[test]
    fn image_references_give_name_owner_and_version() {
        assert_eq!(image("vaultwarden/server:1.37.4"), ("server".into(), Some("vaultwarden".into()), Some("1.37.4".into())));
        assert_eq!(
            image("ghcr.io/pocket-id/pocket-id:v2.19.0@sha256:f7299b41ed76"),
            ("pocket-id".into(), Some("pocket-id".into()), Some("2.19.0".into()))
        );
        assert_eq!(image("eclipse-mosquitto:2.0.22"), ("eclipse-mosquitto".into(), None, Some("2.0.22".into())));
        assert_eq!(image("codeberg.org/forgejo/forgejo:17"), ("forgejo".into(), Some("forgejo".into()), Some("17".into())));
        // No usable version in a rolling tag; a registry port is not a tag
        assert_eq!(image("nousresearch/hermes-agent:latest").2, None);
        assert_eq!(image("registry.example.org:5000/team/app"), ("app".into(), Some("team".into()), None));
        assert_eq!(image("docker.io/library/nginx:1.30").1, None);
    }

    #[test]
    fn only_non_loopback_listeners_are_exposed() {
        let ss = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))\n\
                  LISTEN 0 511 [::]:443 [::]:* users:((\"nginx\",pid=900,fd=6),(\"nginx\",pid=901,fd=6))\n\
                  LISTEN 0 128 127.0.0.1:631 0.0.0.0:* users:((\"cupsd\",pid=77,fd=7))\n\
                  LISTEN 0 128 [::1]:5432 [::]:* users:((\"postgres\",pid=5,fd=5))\n\
                  LISTEN 0 128 10.0.0.5:8080 0.0.0.0:*\n";
        assert_eq!(parse_listening(ss), ["sshd", "nginx"]);
    }

    #[test]
    fn nothing_but_the_listed_names_leaves_the_machine() {
        let config: Config = toml::from_str(
            r#"
            [[collect]]
            type = "static"
            components = [{ name = "placeholder" }]
            [filter]
            include = ["open*", "nginx", "dnsserver"]
            exclude = ["openssl"]
            [rename]
            sshd = "openssh"
            dns-server = "dnsserver"
            [vendor]
            openssh = "openbsd"
            "#,
        )
        .unwrap();
        let collected = vec![
            Component { name: "dns-server".into(), version: Some("15.6.2".into()), vendor: Some("technitium".into()), ..Default::default() },
            Component { name: "openssl".into(), version: Some("3.4".into()), ..Default::default() },
            Component { name: "secret-internal-tool".into(), version: Some("1".into()), ..Default::default() },
            Component { name: "nginx".into(), ..Default::default() },
            Component { name: "nginx".into(), version: Some("1.30.6".into()), ..Default::default() },
        ];
        let sent = finalize(&config, collected, &["sshd".to_string(), "nginx".to_string()]);
        let summary: Vec<(String, Option<String>, Option<String>, bool)> =
            sent.iter().map(|c| (c.name.clone(), c.version.clone(), c.vendor.clone(), c.exposed)).collect();
        assert_eq!(
            summary,
            vec![
                ("dnsserver".into(), Some("15.6.2".into()), Some("technitium".into()), false),
                ("nginx".into(), Some("1.30.6".into()), None, true),
                // A listening program with no known version is still reported, renamed
                ("openssh".into(), None, Some("openbsd".into()), true),
            ]
        );
        // Unknown keys are refused rather than silently ignored
        assert!(toml::from_str::<Config>("[[collect]]\ntype = \"everything\"").is_err());
        assert!(toml::from_str::<Config>("upload_files = true").is_err());
    }

    #[test]
    fn command_output_is_a_map_or_a_list() {
        let map = parse_command_output(r#"{"nginx":"1.30.6","openssh":"10.6p2"}"#).unwrap();
        assert_eq!(map.len(), 2);
        assert!(map.iter().any(|c| c.name == "nginx" && c.version.as_deref() == Some("1.30.6")));
        let list = parse_command_output(r#"[{"name":"mongodb","version":"8.0.34","exposed":true}]"#).unwrap();
        assert!(list[0].exposed);
        assert!(parse_command_output("plain text").is_err());
        assert!(parse_command_output("42").is_err());
    }

    #[test]
    fn dpkg_gives_source_packages_of_what_is_installed() {
        let status = "Package: openssh-client\nStatus: install ok installed\nSource: openssh\nVersion: 1:9.2p1-2+deb12u3\nDescription: secure shell\n client\n\n\
                      Package: openssh-server\nStatus: install ok installed\nSource: openssh\nVersion: 1:9.2p1-2+deb12u3\n\n\
                      Package: libc6\nStatus: hold ok installed\nSource: glibc\nVersion: 2.36-9+deb12u9\n\n\
                      Package: dmsetup\nStatus: install ok installed\nSource: lvm2 (2.03.16-2)\nVersion: 2:1.02.185-2\n\n\
                      Package: bash\nStatus: install ok installed\nVersion: 5.2.15-2+b7\n\n\
                      Package: nginx\nStatus: deinstall ok config-files\nVersion: 1.22.1-9\n\n\
                      broken stanza\n";
        let components = parse_dpkg_status(status, "Debian:12", None);
        let summary: Vec<(&str, Option<&str>, Option<&str>)> =
            components.iter().map(|c| (c.name.as_str(), c.version.as_deref(), c.ecosystem.as_deref())).collect();
        assert_eq!(
            summary,
            [
                // openssh-client and openssh-server are one source package
                ("openssh", Some("1:9.2p1-2+deb12u3"), Some("Debian:12")),
                // a package on hold is installed all the same
                ("glibc", Some("2.36-9+deb12u9"), Some("Debian:12")),
                // a binary numbered on its own is reported with the version of its source
                ("lvm2", Some("2.03.16-2"), Some("Debian:12")),
                // rebuilt without a change of source: the mark of the rebuild is not part of the source version
                ("bash", Some("5.2.15-2"), Some("Debian:12")),
            ]
        );
        assert_eq!(distro_release("PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nVERSION_ID=\"12\"\nID=debian\n").unwrap(), "Debian:12");
        assert!(distro_release("ID=debian\nVERSION_CODENAME=forky\n").is_err());
        // Ubuntu: the release as Canonical's advisories name it, long-term or not
        let noble = "PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.3 LTS (Noble Numbat)\"\nID=ubuntu\nID_LIKE=debian\n";
        assert_eq!(distro_release(noble).unwrap(), "Ubuntu:24.04:LTS");
        assert_eq!(distro_release("ID=ubuntu\nVERSION_ID=\"25.10\"\nVERSION=\"25.10 (Questing Quokka)\"\n").unwrap(), "Ubuntu:25.10");
        assert!(distro_release("ID=ubuntu\nVERSION_ID=\"24\"\n").is_err());
        // A derivative is not guessed: its advisories are not those of what it derives from
        assert!(distro_release("ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22\"\n").is_err());
        // The epoch and the Debian revision survive the final filtering
        let config: Config = toml::from_str("[[collect]]\ntype = \"dpkg\"\n[filter]\ninclude = [\"openssh\"]").unwrap();
        let sent = finalize(&config, components, &[]);
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].version.as_deref(), sent[0].ecosystem.as_deref()), (Some("1:9.2p1-2+deb12u3"), Some("Debian:12")));
    }

    #[test]
    fn of_the_kernel_sources_only_the_kernel_that_runs_is_reported() {
        let pkg = |package: &str, source: &str, version: &str| format!("Package: {package}\nStatus: install ok installed\nSource: {source}\nVersion: {version}\n\n");
        // Debian: headers left from an earlier release, the libc headers, two images built from the signed source
        let debian = [
            pkg("linux-headers-5.10.0-28-amd64", "linux", "5.10.209-2"),
            pkg("linux-kbuild-5.10", "linux", "5.10.209-2"),
            pkg("linux-libc-dev", "linux", "6.12.57-1"),
            pkg("linux-image-6.12.48+deb13-amd64", "linux-signed-amd64 (6.12.48+1)", "6.12.48-1"),
            pkg("linux-image-6.12.57+deb13-amd64", "linux-signed-amd64 (6.12.57+1)", "6.12.57-1"),
            pkg("linux-image-amd64", "linux-signed-amd64 (6.12.57+1)", "6.12.57-1"),
            pkg("linux-base", "linux-base", "4.12"),
            pkg("bash", "bash", "5.2.37-2"),
        ]
        .concat();
        let seen = |status: &str, release: &str, running: Option<&str>| -> Vec<(String, String)> {
            parse_dpkg_status(status, release, running).into_iter().map(|c| (c.name, c.version.unwrap())).collect()
        };
        let pair = |name: &str, version: &str| (name.to_string(), version.to_string());
        // The kernel that runs, under the source the advisories name, with the version of the kernel
        assert_eq!(
            seen(&debian, "Debian:13", Some("6.12.48+deb13-amd64")),
            [pair("linux", "6.12.48-1"), pair("linux-base", "4.12"), pair("bash", "5.2.37-2")]
        );
        assert_eq!(seen(&debian, "Debian:13", Some("6.12.57+deb13-amd64"))[0], pair("linux", "6.12.57-1"));
        // A kernel that is not of this machine (a container): the installed images, never the headers
        assert_eq!(seen(&debian, "Debian:13", Some("6.8.0-45-generic"))[0], pair("linux", "6.12.48-1"));
        // A library of an earlier release left beside the current one: both versions leave, each once
        let libs = [pkg("libssl1.1", "openssl", "1.1.1w-0+deb11u1"), pkg("libssl3t64", "openssl", "3.5.1-1"), pkg("openssl", "openssl", "3.5.1-1")].concat();
        assert_eq!(seen(&libs, "Debian:13", None), [pair("openssl", "1.1.1w-0+deb11u1"), pair("openssl", "3.5.1-1")]);
        let config: Config = toml::from_str("[[collect]]\ntype = \"dpkg\"\n[[collect]]\ntype = \"listening\"").unwrap();
        let sent = finalize(&config, parse_dpkg_status(&libs, "Debian:13", None), &["openssl".to_string()]);
        assert_eq!(sent.iter().map(|c| (c.version.as_deref().unwrap(), c.exposed)).collect::<Vec<_>>(), [("1.1.1w-0+deb11u1", true), ("3.5.1-1", true)]);
        // Headers alone are no kernel: nothing is reported for it
        let headers = [pkg("linux-libc-dev", "linux", "6.12.57-1"), pkg("linux-headers-5.10.0-28-amd64", "linux", "5.10.209-2"), pkg("linux-doc", "linux", "6.12.57-1")].concat();
        assert!(seen(&headers, "Debian:13", Some("6.12.57+deb13-amd64")).is_empty());
        // Ubuntu: the flavour of a signed source is kept, the unsigned image is the same kernel
        let ubuntu = [
            pkg("linux-image-6.8.0-45-generic", "linux-signed (6.8.0-45.45)", "6.8.0-45.45"),
            pkg("linux-modules-6.8.0-45-generic", "linux", "6.8.0-45.45"),
            pkg("linux-image-unsigned-6.11.0-29-generic", "linux-hwe-6.11", "6.11.0-29.29~24.04.1"),
            pkg("linux-headers-6.11.0-29-generic", "linux-hwe-6.11", "6.11.0-29.29~24.04.1"),
            pkg("linux-image-generic", "linux-meta", "6.8.0-45.45"),
            pkg("linux-firmware", "linux-firmware", "20240318"),
        ]
        .concat();
        assert_eq!(
            seen(&ubuntu, "Ubuntu:24.04:LTS", Some("6.11.0-29-generic")),
            [pair("linux-hwe-6.11", "6.11.0-29.29~24.04.1"), pair("linux-meta", "6.8.0-45.45"), pair("linux-firmware", "20240318")]
        );
        assert_eq!(seen(&ubuntu, "Ubuntu:24.04:LTS", Some("6.8.0-45-generic"))[0], pair("linux", "6.8.0-45.45"));
        assert_eq!(kernel_source("linux-signed-hwe-6.8", "Ubuntu:24.04:LTS"), "linux-hwe-6.8");
        // Started while packages change, the collector reads the list once it has been still long enough
        let secs = std::time::Duration::from_secs;
        assert_eq!(still_to_wait(secs(10), secs(120)), Some(secs(110)));
        assert_eq!(still_to_wait(secs(120), secs(120)), None);
        assert_eq!(still_to_wait(secs(3600), secs(120)), None);
        assert_eq!(still_to_wait(secs(5), secs(0)), None);
        let dir = tempfile::TempDir::new().unwrap();
        let status = dir.path().join("status");
        std::fs::write(&status, "x").unwrap();
        let begun = std::time::Instant::now();
        wait_until_still(&status, secs(1));
        assert!(begun.elapsed() >= std::time::Duration::from_millis(900) && begun.elapsed() < secs(5));
        wait_until_still(&dir.path().join("absent"), secs(60)); // nothing to wait for
        assert!(begun.elapsed() < secs(5));
        // The kernel answers its own release
        assert!(running_kernel().is_some_and(|release| release.starts_with(|c: char| c.is_ascii_digit())));
    }

    #[test]
    fn the_machine_keeps_its_key_and_never_uses_a_counter_twice() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let state = State { dir: &dir.path().join("state") };
        assert!(state.key().unwrap().is_none() && state.identity().unwrap().is_none());
        // The key is generated once, readable by its owner only, and is the same afterwards
        let key = state.key_or_new().unwrap();
        let again = state.key_or_new().unwrap();
        assert_eq!(key.public_key().as_ref(), again.public_key().as_ref());
        assert_eq!(std::fs::metadata(state.key_path()).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(proto::fingerprint(key.public_key().as_ref()).starts_with("SHA256:"));
        // What it signs is what the server verifies, and nothing else
        let body = br#"{"components":[]}"#;
        let signature = key.sign(&proto::delivery_message("m1", 1700000000, 7, body));
        let verifies = |machine: &str, counter: u64, body: &[u8]| {
            proto::verify(key.public_key().as_ref(), &proto::delivery_message(machine, 1700000000, counter, body), signature.as_ref())
        };
        assert!(verifies("m1", 7, body));
        assert!(!verifies("m2", 7, body) && !verifies("m1", 8, body) && !verifies("m1", 7, b"{}"));
        // Counters only grow, across runs
        assert_eq!((state.next_counter().unwrap(), state.next_counter().unwrap()), (1, 2));
        assert_eq!(State { dir: &dir.path().join("state") }.next_counter().unwrap(), 3);
        std::fs::write(state.counter_path(), "not a number").unwrap();
        assert!(state.next_counter().is_err());
        // The identity survives being written and read
        let identity = Identity { server: "https://vulnizard.example.org".into(), machine: "m1".into(), name: "web01".into(), ca_file: None };
        state.write(&state.identity_path(), serde_json::to_string(&identity).unwrap().as_bytes()).unwrap();
        assert_eq!(state.identity().unwrap(), Some(identity));
        // Names a machine may have
        for name in ["web01", "db-1.example.org", "a_b"] {
            assert!(proto::valid_name(name), "{name}");
        }
        for name in ["", "Web01", "web 01", "-web", "web/01", &"a".repeat(65)] {
            assert!(!proto::valid_name(name), "{name}");
        }
    }

    #[test]
    fn the_token_only_leaves_over_https_or_to_this_machine() {
        for ok in ["https://vulnizard.example.org", "https://10.0.0.5:8443/", "http://localhost:8000", "http://127.0.0.1:8000", "http://[::1]:8000"] {
            assert!(check_server_url(ok).is_ok(), "{ok}");
        }
        for refused in ["http://vulnizard.example.org", "http://10.0.0.5:8000", "ftp://example.org", "vulnizard.example.org", ""] {
            assert!(check_server_url(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_collector_carries_the_number_of_the_server() {
        // One release, one number: the package of a release installs the collector of that release
        let server = include_str!("../../Cargo.toml");
        let version = server.lines().find_map(|line| line.strip_prefix("version = ")).unwrap().trim_matches('"');
        assert_eq!(version, env!("CARGO_PKG_VERSION"));
    }
}
