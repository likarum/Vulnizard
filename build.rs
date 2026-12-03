//! Tells the build which commit it is made of, so that an instance can say
//! exactly what it runs: `VULNIZARD_COMMIT` when the builder gives it (Nix and
//! Docker build without the repository), the checked-out commit otherwise,
//! nothing when neither is known.
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=VULNIZARD_COMMIT");
    // A missing path would rebuild every time: only those that exist
    for path in [".git/HEAD", ".git/logs/HEAD"] {
        if std::path::Path::new(path).exists() {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    let given = std::env::var("VULNIZARD_COMMIT").ok().filter(|commit| !commit.trim().is_empty());
    let commit = given.or_else(checked_out).map(|commit| clean(&commit)).unwrap_or_default();
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let long = if commit.is_empty() { version } else { format!("{version} ({commit})") };
    println!("cargo:rustc-env=VULNIZARD_BUILD_COMMIT={commit}");
    println!("cargo:rustc-env=VULNIZARD_VERSION_LONG={long}");
}

fn checked_out() -> Option<String> {
    let output = Command::new("git").args(["rev-parse", "--short=7", "HEAD"]).output().ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// What a commit is written with and nothing else: it ends up in pages
fn clean(commit: &str) -> String {
    commit.trim().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(24).collect()
}
