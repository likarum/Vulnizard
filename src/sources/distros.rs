//! Advisories of Linux distributions: Debian's from OSV's export, Ubuntu's
//! from the export Canonical publishes itself (OSV's copy of it is ten times
//! heavier).
//!
//! They say, for each release ("Debian:12", "Ubuntu:24.04:LTS") and source
//! package, which version fixes a CVE. They are what decides whether a
//! system package reported by an inventory source is vulnerable (see
//! `db::distro`). The advisories of a distribution are only fetched once an
//! inventory reports packages of it.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::io::Read;
use std::time::Duration;

use crate::db::{Database, DistroAdvisory};
use crate::sources::{CveSource, SyncOptions, SyncResult};

/// How an export is packed
#[derive(Clone, Copy)]
enum Packing {
    /// One zip of OSV records
    Zip,
    /// One tar.xz of OSV records, read as it comes
    TarXz,
}

struct Distro {
    family: &'static str,
    url: &'static str,
    packing: Packing,
}

const DISTROS: &[Distro] = &[
    Distro { family: "Debian", url: "https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip", packing: Packing::Zip },
    Distro { family: "Ubuntu", url: "https://security-metadata.canonical.com/osv/osv-all.tar.xz", packing: Packing::TarXz },
];

/// Oldest release of Debian kept
const DEBIAN_OLDEST: u32 = 11;

/// An export larger than this is refused
const MAX_EXPORT_BYTES: u64 = 1024 * 1024 * 1024;

/// What a compressed export may expand to (Ubuntu's is 13 GB of JSON in 70 MB)
const MAX_EXPANDED_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Largest entry of a source archive accepted once decompressed: the record
/// of a kernel CVE of Ubuntu lists every binary of every flavour, 14 MB
const MAX_ENTRY_BYTES: u64 = 32 * 1024 * 1024;

/// Memory the xz decoder may use for its dictionary
const XZ_MEMORY_KB: u32 = 256 * 1024;

/// What is kept of an export
pub struct Kept {
    family: &'static str,
    /// Releases and kernels reported by inventories, for a family that is not kept whole
    wanted: Vec<(String, Option<String>)>,
}

impl Kept {
    pub fn of(db: &Database, family: &'static str) -> Result<Self> {
        Ok(Self { family, wanted: db.distro_wanted(family)? })
    }

    fn keeps(&self, ecosystem: &str, package: &str) -> bool {
        let Some(release) = ecosystem.strip_prefix(self.family).and_then(|r| r.strip_prefix(':')) else {
            return false;
        };
        match self.family {
            "Debian" => release.parse::<u32>().is_ok_and(|r| r >= DEBIAN_OLDEST),
            // "Ubuntu:24.04:LTS" as reported, never "Ubuntu:Pro:…" which is another archive;
            // and of the kernels only the ones that are installed somewhere
            _ => {
                let has = |package: Option<&str>| self.wanted.iter().any(|(e, p)| e == ecosystem && p.as_deref() == package);
                has(None) && (!crate::db::is_kernel_package(package) || has(Some(package)))
            }
        }
    }
}

pub struct DistrosSource {
    client: reqwest::blocking::Client,
}

impl DistrosSource {
    pub fn new() -> Self {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(1800))
            .user_agent(super::USER_AGENT)
            .build()
            .expect("Failed to create HTTP client");
        Self { client }
    }

    /// The advisories of a family, unless the export is the one already read
    fn fetch(&self, db: &Database, opts: &SyncOptions, distro: &Distro, kept: &Kept) -> Result<Option<(Vec<DistroAdvisory>, super::Mark)>> {
        let family = distro.family;
        let Some(download) = super::download_if_changed(&self.client, db, &format!("distros.{family}"), distro.url, opts)? else {
            return Ok(None);
        };
        let mark = download.mark;
        let compressed = download.response.take(MAX_EXPORT_BYTES + 1);
        let advisories = match distro.packing {
            Packing::Zip => read_zip(compressed, kept),
            Packing::TarXz => read_tar_xz(compressed, kept),
        }
        .with_context(|| format!("the {family} advisories could not be read"))?;
        Ok(Some((advisories, mark)))
    }
}

fn read_zip(mut compressed: impl Read, kept: &Kept) -> Result<Vec<DistroAdvisory>> {
    let mut data = Vec::new();
    compressed.read_to_end(&mut data).context("the download was cut")?;
    if data.len() as u64 > MAX_EXPORT_BYTES {
        bail!("the export is larger than expected");
    }
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(data))?;
    let mut advisories = Vec::new();
    let mut content = String::new();
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        if !file.name().is_ok_and(|name| name.ends_with(".json")) {
            continue;
        }
        content.clear();
        // One advisory is a few kilobytes: an entry that expands far beyond is skipped
        if (&mut file).take(MAX_ENTRY_BYTES + 1).read_to_string(&mut content).is_err() || content.len() as u64 > MAX_ENTRY_BYTES {
            continue;
        }
        advisories.extend(parse_record(&content, kept));
    }
    Ok(advisories)
}

/// Reads the records of a tar.xz as it is decompressed: nothing is written
/// to disk and no more than one record is held at a time. Only the per-CVE
/// records are opened; the others are skipped by their name.
fn read_tar_xz(compressed: impl Read, kept: &Kept) -> Result<Vec<DistroAdvisory>> {
    let expanded = lzma_rust2::XzReader::new_mem_limit(std::io::BufReader::with_capacity(1 << 16, compressed), false, XZ_MEMORY_KB);
    read_tar(expanded.take(MAX_EXPANDED_BYTES), kept)
}

fn read_tar(expanded: impl Read, kept: &Kept) -> Result<Vec<DistroAdvisory>> {
    let prefix = format!("{}-CVE-", kept.family.to_uppercase());
    let mut archive = tar::Archive::new(expanded);
    let mut advisories = Vec::new();
    let mut content = String::new();
    let mut records = 0usize;
    for entry in archive.entries()? {
        let mut entry = entry.context("the archive is damaged, or larger than expected")?;
        let wanted = entry.header().entry_type().is_file()
            && entry.path().ok().and_then(|path| path.file_name().map(|name| name.to_string_lossy().into_owned())).is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".json"));
        if !wanted || entry.size() > MAX_ENTRY_BYTES {
            continue;
        }
        content.clear();
        entry.read_to_string(&mut content).context("the archive is damaged")?;
        advisories.extend(parse_record(&content, kept));
        records += 1;
    }
    if records == 0 {
        bail!("no advisory in the export: its layout changed");
    }
    Ok(advisories)
}

/// Reads one OSV record. Only the per-CVE records of the distribution's
/// security tracker are used (`DEBIAN-CVE-2024-6387`, `UBUNTU-CVE-2024-6387`):
/// they are the authority on which version of which release fixes the CVE.
pub fn parse_record(json: &str, kept: &Kept) -> Vec<DistroAdvisory> {
    let Ok(record) = serde_json::from_str::<Record>(json) else {
        return Vec::new();
    };
    let prefix = format!("{}-", kept.family.to_uppercase());
    let Some(cve_id) = record.id.strip_prefix(&prefix).filter(|id| id.starts_with("CVE-")) else {
        return Vec::new();
    };
    // Ubuntu rates the CVE, not each package: "negligible", "low"… "critical"
    let rated = record.severity.iter().find(|s| s.kind == "Ubuntu").and_then(|s| s.score.clone());
    let mut out = Vec::new();
    for affected in record.affected {
        if !kept.keeps(&affected.package.ecosystem, &affected.package.name) {
            continue;
        }
        let urgency = affected.ecosystem_specific.and_then(|s| s.urgency).or_else(|| rated.clone());
        for range in affected.ranges.iter().filter(|r| r.kind == "ECOSYSTEM") {
            // Events come as introduced [fixed] introduced [fixed]…
            let mut introduced: Option<String> = None;
            let mut push = |introduced: String, fixed: Option<String>| {
                out.push(DistroAdvisory {
                    ecosystem: affected.package.ecosystem.clone(),
                    package: affected.package.name.clone(),
                    cve_id: cve_id.to_string(),
                    introduced,
                    fixed,
                    urgency: urgency.clone(),
                    details: record.details.clone(),
                    published: record.published.clone(),
                });
            };
            for event in &range.events {
                if let Some(start) = &event.introduced {
                    if let Some(open) = introduced.replace(start.clone()) {
                        push(open, None);
                    }
                } else if let Some(fixed) = &event.fixed {
                    push(introduced.take().unwrap_or_else(|| "0".into()), Some(fixed.clone()));
                }
            }
            if let Some(open) = introduced {
                push(open, None);
            }
        }
    }
    out
}

impl CveSource for DistrosSource {
    fn sync(&self, db: &Database, opts: &SyncOptions) -> Result<SyncResult> {
        let mut result = SyncResult::default();
        // Only useful once an inventory reports system packages, and only for their distribution
        let mut reported = Vec::new();
        for distro in DISTROS {
            if db.has_distro_components(distro.family)? {
                reported.push((distro, db.distro_advisories_missing(distro.family)?));
            }
        }
        if reported.is_empty() {
            println!("━━━ Distributions: Skipped (no inventory reports system packages) ━━━");
            return Ok(SyncResult::skipped());
        }
        if opts.may_skip_if_fresh() {
            if let Some(last) = opts.last_sync {
                let hours = (chrono::Utc::now() - last).num_hours();
                if hours < super::min_hours("distros") && reported.iter().all(|(_, missing)| !missing) {
                    println!("━━━ Distributions: Skipped (last sync {hours}h ago) ━━━");
                    return Ok(SyncResult::skipped());
                }
            }
        }
        let mut unchanged = 0;
        let families = reported.len();
        for (distro, missing) in reported {
            let family = distro.family;
            println!("━━━ Distributions: fetching {family} advisories ━━━");
            // An export that is still the one read last time is only worth reading again if
            // what it gave was lost, or was kept for other releases than the ones reported now
            let opts = if missing { opts.clone().force_full() } else { opts.clone() };
            let stored = Kept::of(db, family).and_then(|kept| match self.fetch(db, &opts, distro, &kept)? {
                Some((advisories, mark)) => {
                    let count = db.replace_distro_advisories(family, &advisories)?;
                    db.set_distro_wanted(family, &kept.wanted)?;
                    mark.remember(db)?;
                    Ok(Some(count))
                }
                None => Ok(None),
            });
            match stored {
                Ok(Some(count)) => {
                    tracing::info!("{family}: {count} advisories");
                    result.updated += count as i64;
                }
                Ok(None) => {
                    println!("  unchanged since the last run");
                    unchanged += 1;
                }
                Err(e) => {
                    tracing::warn!("{family} advisories failed: {e:#}");
                    result.errors += 1;
                }
            }
        }
        if result.errors > 0 && result.updated == 0 {
            bail!("no distribution advisories could be fetched");
        }
        if unchanged == families {
            return Ok(SyncResult::unchanged());
        }
        Ok(result)
    }
}

#[derive(Debug, Deserialize)]
struct Record {
    id: String,
    #[serde(default)]
    details: Option<String>,
    #[serde(default)]
    published: Option<String>,
    #[serde(default)]
    affected: Vec<Affected>,
    #[serde(default)]
    severity: Vec<Severity>,
}

#[derive(Debug, Deserialize)]
struct Severity {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    score: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Affected {
    package: Package,
    #[serde(default)]
    ranges: Vec<Range>,
    #[serde(default)]
    ecosystem_specific: Option<Specific>,
}

#[derive(Debug, Deserialize)]
struct Package {
    name: String,
    #[serde(default)]
    ecosystem: String,
}

#[derive(Debug, Deserialize)]
struct Range {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    events: Vec<Event>,
}

#[derive(Debug, Deserialize)]
struct Event {
    introduced: Option<String>,
    fixed: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Specific {
    #[serde(default)]
    urgency: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debian_tracker_records_give_the_fixed_version_per_release() {
        // Shape of https://api.osv.dev/v1/vulns/DEBIAN-CVE-2024-6387
        let record = r#"{
          "id": "DEBIAN-CVE-2024-6387", "details": "A security regression was discovered in sshd.",
          "published": "2024-07-01T13:15:06.467Z", "upstream": ["CVE-2024-6387"],
          "affected": [
            {"package": {"name": "openssh", "ecosystem": "Debian:10"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]},
            {"package": {"name": "openssh", "ecosystem": "Debian:12", "purl": "pkg:deb/debian/openssh?arch=source&distro=bookworm"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.2p1-2+deb12u3"}]}],
             "versions": ["1:9.2p1-2"], "ecosystem_specific": {"urgency": "not yet assigned"}},
            {"package": {"name": "openssh", "ecosystem": "Debian:13"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]},
                        {"type": "GIT", "events": [{"introduced": "abc"}]}],
             "ecosystem_specific": {"urgency": "unimportant"}}
          ]}"#;
        let debian = Kept { family: "Debian", wanted: Vec::new() };
        let advisories = parse_record(record, &debian);
        let summary: Vec<(&str, &str, Option<&str>, Option<&str>)> = advisories
            .iter()
            .map(|a| (a.ecosystem.as_str(), a.introduced.as_str(), a.fixed.as_deref(), a.urgency.as_deref()))
            .collect();
        assert_eq!(
            summary,
            [
                ("Debian:12", "0", Some("1:9.2p1-2+deb12u3"), Some("not yet assigned")),
                // No fixed version yet on this release
                ("Debian:13", "0", None, Some("unimportant")),
            ]
        );
        assert!(advisories.iter().all(|a| a.cve_id == "CVE-2024-6387" && a.package == "openssh"));
        assert_eq!(advisories[0].details.as_deref(), Some("A security regression was discovered in sshd."));
        // Announcements (DSA, DLA) repeat the tracker and are not used; garbage is ignored
        assert!(parse_record(&record.replace("DEBIAN-CVE-2024-6387", "DSA-5724-1"), &debian).is_empty());
        assert!(parse_record("not json", &debian).is_empty());
    }

    fn ubuntu(wanted: &[(&str, Option<&str>)]) -> Kept {
        Kept { family: "Ubuntu", wanted: wanted.iter().map(|(e, p)| (e.to_string(), p.map(str::to_string))).collect() }
    }

    /// Shape of the records of https://security-metadata.canonical.com/osv/
    fn ubuntu_record(id: &str, package: &str) -> String {
        let affected = |ecosystem: &str, events: &str| {
            format!(r#"{{"package": {{"ecosystem": "{ecosystem}", "name": "{package}"}}, "ranges": [{{"type": "ECOSYSTEM", "events": [{events}]}}],
                 "ecosystem_specific": {{"binaries": [{{"binary_name": "x", "binary_version": "1"}}], "availability": "No subscription required"}}}}"#)
        };
        format!(
            r#"{{"schema_version": "1.9.2", "id": "{id}", "details": "A race in sshd.", "upstream": ["CVE-2024-6387"], "published": "2024-07-01T00:00:00Z",
               "severity": [{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N", "source": "NVD"}}, {{"type": "Ubuntu", "score": "high", "source": "SELF"}}],
               "affected": [{}, {}, {}, {}]}}"#,
            affected("Ubuntu:22.04:LTS", r#"{"introduced": "0"}, {"fixed": "1:8.9p1-3ubuntu0.10"}"#),
            affected("Ubuntu:24.04:LTS", r#"{"introduced": "0"}, {"fixed": "1:9.6p1-3ubuntu13.3"}"#),
            affected("Ubuntu:25.10", r#"{"introduced": "0"}"#),
            affected("Ubuntu:Pro:24.04:LTS", r#"{"introduced": "0"}, {"fixed": "1:9.6p1-3ubuntu13.3+esm1"}"#),
        )
    }

    #[test]
    fn ubuntu_records_are_kept_for_the_releases_and_the_kernels_that_are_reported() {
        let record = ubuntu_record("UBUNTU-CVE-2024-6387", "openssh");
        let summary = |kept: &Kept, record: &str| -> Vec<(String, Option<String>, Option<String>)> {
            parse_record(record, kept).into_iter().map(|a| (a.ecosystem, a.fixed, a.urgency)).collect()
        };
        // The release that is reported, under the name the inventory gives it; never the archive of Pro
        assert_eq!(
            summary(&ubuntu(&[("Ubuntu:24.04:LTS", None), ("Ubuntu:25.10", None)]), &record),
            [
                ("Ubuntu:24.04:LTS".to_string(), Some("1:9.6p1-3ubuntu13.3".to_string()), Some("high".to_string())),
                ("Ubuntu:25.10".to_string(), None, Some("high".to_string())),
            ]
        );
        assert!(summary(&ubuntu(&[]), &record).is_empty());
        assert!(summary(&ubuntu(&[("Ubuntu:Pro:24.04:LTS", None)]), &record).len() == 1);
        // A kernel flavour is kept where it is installed, and only there
        let kernel = ubuntu_record("UBUNTU-CVE-2024-6387", "linux-aws");
        assert!(summary(&ubuntu(&[("Ubuntu:24.04:LTS", None), ("Ubuntu:22.04:LTS", None), ("Ubuntu:22.04:LTS", Some("linux-aws"))]), &kernel)
            .iter()
            .map(|(e, _, _)| e.as_str())
            .eq(["Ubuntu:22.04:LTS"]));
        // The notices (USN) repeat the tracker and are not used
        assert!(parse_record(&ubuntu_record("USN-6859-1", "openssh"), &ubuntu(&[("Ubuntu:24.04:LTS", None)])).is_empty());
        let parsed = parse_record(&record, &ubuntu(&[("Ubuntu:24.04:LTS", None)]));
        assert_eq!((parsed[0].cve_id.as_str(), parsed[0].package.as_str(), parsed[0].details.as_deref()), ("CVE-2024-6387", "openssh", Some("A race in sshd.")));
    }

    #[test]
    fn a_tar_of_records_is_read_as_it_comes_and_only_its_cve_records() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut add = |path: &str, content: &str| {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, path, content.as_bytes()).unwrap();
        };
        add("osv/cve/2024/UBUNTU-CVE-2024-6387.json", &ubuntu_record("UBUNTU-CVE-2024-6387", "openssh"));
        add("osv/cve/2024/UBUNTU-CVE-2024-0001.json", "not json");
        add("osv/usn/USN-6859-1.json", &ubuntu_record("UBUNTU-CVE-2024-9999", "openssh"));
        add("osv/cve/2024/README", "UBUNTU-CVE");
        let tar = builder.into_inner().unwrap();
        let kept = ubuntu(&[("Ubuntu:24.04:LTS", None)]);
        let advisories = read_tar(&tar[..], &kept).unwrap();
        assert!(advisories.len() == 1 && advisories[0].cve_id == "CVE-2024-6387");
        // An archive with no record of the tracker is a layout that changed, not an empty distribution
        let mut other = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(2);
        header.set_cksum();
        other.append_data(&mut header, "osv/readme.txt", &b"hi"[..]).unwrap();
        assert!(read_tar(&other.into_inner().unwrap()[..], &kept).is_err());
        assert!(read_tar_xz(&b"not xz"[..], &kept).is_err());
    }

    #[test]
    fn a_distribution_is_fetched_when_reported_and_ubuntu_again_when_a_release_or_a_kernel_appears() {
        let db = Database::open_in_memory().unwrap();
        let owner = db.create_account("owner", None, "h", false).unwrap();
        let org = db.create_org("acme", owner).unwrap();
        let project = db.create_org_project(org, owner, "infra", None).unwrap();
        let source = db.create_inventory_source(project, "web01", "web", "push", &serde_json::json!({}), None).unwrap();
        let source = &db.inventory_source(source).unwrap().unwrap();
        let component = |name: &str, ecosystem: &str| crate::db::Component { name: name.into(), version: Some("1".into()), ecosystem: Some(ecosystem.into()), ..Default::default() };
        assert!(!db.distro_advisories_missing("Ubuntu").unwrap() && !db.distro_advisories_missing("Debian").unwrap());
        db.ingest_inventory(source, &[component("openssh", "Ubuntu:24.04:LTS")]).unwrap();
        // Ubuntu is reported, Debian is not: only Ubuntu is missing
        assert!(db.distro_advisories_missing("Ubuntu").unwrap() && !db.distro_advisories_missing("Debian").unwrap());
        let kept = Kept::of(&db, "Ubuntu").unwrap();
        assert_eq!(kept.wanted, [("Ubuntu:24.04:LTS".to_string(), None)]);
        db.replace_distro_advisories("Ubuntu", &parse_record(&ubuntu_record("UBUNTU-CVE-2024-6387", "openssh"), &kept)).unwrap();
        db.set_distro_wanted("Ubuntu", &kept.wanted).unwrap();
        assert!(!db.distro_advisories_missing("Ubuntu").unwrap());
        assert_eq!(db.distro_cves("Ubuntu:24.04:LTS", "openssh", "1:9.6p1-3ubuntu13.2").unwrap(), ["CVE-2024-6387"]);
        assert!(db.distro_cves("Ubuntu:24.04:LTS", "openssh", "1:9.6p1-3ubuntu13.3").unwrap().is_empty());
        // Replacing those of Ubuntu leaves the ones of Debian
        db.replace_distro_advisories("Debian", &[]).unwrap();
        assert_eq!(db.distro_cves("Ubuntu:24.04:LTS", "openssh", "1").unwrap().len(), 1);
        // A kernel that was not kept, then another release: what is stored no longer answers
        db.ingest_inventory(source, &[component("openssh", "Ubuntu:24.04:LTS"), component("linux-aws", "Ubuntu:24.04:LTS")]).unwrap();
        assert!(db.distro_advisories_missing("Ubuntu").unwrap());
        let kept = Kept::of(&db, "Ubuntu").unwrap();
        assert!(kept.keeps("Ubuntu:24.04:LTS", "linux-aws") && !kept.keeps("Ubuntu:24.04:LTS", "linux-azure") && !kept.keeps("Ubuntu:22.04:LTS", "openssh"));
        db.set_distro_wanted("Ubuntu", &kept.wanted).unwrap();
        assert!(!db.distro_advisories_missing("Ubuntu").unwrap());
        db.ingest_inventory(source, &[component("openssh", "Debian:12")]).unwrap();
        // Ubuntu is no longer reported: nothing of it is fetched any more
        assert!(db.distro_advisories_missing("Debian").unwrap() && !db.distro_advisories_missing("Ubuntu").unwrap());
    }

    /// Network test against the real export: `cargo test -- --ignored real_ubuntu --nocapture`
    #[test]
    #[ignore]
    fn real_ubuntu_export_is_ingested() {
        let db = Database::open_in_memory().unwrap();
        let kept = ubuntu(&[("Ubuntu:24.04:LTS", None), ("Ubuntu:22.04:LTS", None), ("Ubuntu:24.04:LTS", Some("linux"))]);
        let started = std::time::Instant::now();
        let (advisories, _) = DistrosSource::new().fetch(&db, &SyncOptions::new(0), &DISTROS[1], &kept).unwrap().unwrap();
        println!("parsed {} advisories in {:?}", advisories.len(), started.elapsed());
        let started = std::time::Instant::now();
        db.replace_distro_advisories("Ubuntu", &advisories).unwrap();
        println!("stored in {:?}", started.elapsed());
        assert!(db.distro_cves("Ubuntu:24.04:LTS", "openssh", "1:9.6p1-3ubuntu13.2").unwrap().contains(&"CVE-2024-6387".to_string()));
        assert!(!db.distro_cves("Ubuntu:24.04:LTS", "openssh", "1:9.6p1-3ubuntu13.3").unwrap().contains(&"CVE-2024-6387".to_string()));
        assert!(!db.distro_cves("Ubuntu:24.04:LTS", "linux", "6.8.0-1.1").unwrap().is_empty());
        assert!(db.distro_cves("Ubuntu:24.04:LTS", "linux-aws", "6.8.0-1.1").unwrap().is_empty());
    }

    /// Network test against the real export: `cargo test -- --ignored real_debian`
    #[test]
    #[ignore]
    fn real_debian_export_is_ingested() {
        let db = Database::open_in_memory().unwrap();
        let started = std::time::Instant::now();
        let kept = Kept { family: "Debian", wanted: Vec::new() };
        let (advisories, _) = DistrosSource::new().fetch(&db, &SyncOptions::new(0), &DISTROS[0], &kept).unwrap().unwrap();
        println!("parsed {} advisories in {:?}", advisories.len(), started.elapsed());
        let started = std::time::Instant::now();
        db.replace_distro_advisories("Debian", &advisories).unwrap();
        println!("stored in {:?}", started.elapsed());
        for (release, version) in [("Debian:12", "1:9.2p1-2+deb12u2"), ("Debian:12", "1:9.2p1-2+deb12u3"), ("Debian:12", "1:9.2p1-2+deb12u99")] {
            let cves = db.distro_cves(release, "openssh", version).unwrap();
            println!("openssh {version} on {release}: {} CVEs, regreSSHion: {}", cves.len(), cves.contains(&"CVE-2024-6387".to_string()));
        }
        let releases: Vec<(String, i64)> = {
            let mut stmt = db.conn().prepare("SELECT ecosystem, COUNT(*) FROM distro_advisories GROUP BY 1 ORDER BY 1").unwrap();
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<std::result::Result<Vec<_>, _>>().unwrap();
            rows
        };
        println!("{releases:?}");
        assert!(db.distro_cves("Debian:12", "openssh", "1:9.2p1-2+deb12u2").unwrap().contains(&"CVE-2024-6387".to_string()));
        assert!(!db.distro_cves("Debian:12", "openssh", "1:9.2p1-2+deb12u3").unwrap().contains(&"CVE-2024-6387".to_string()));
    }
}
