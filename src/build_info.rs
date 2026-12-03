//! What this binary is: its version, the commit it was built from, and
//! whether it is a published version or a build made before one.

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Version and commit, as `--version` prints them
pub const LONG: &str = env!("VULNIZARD_VERSION_LONG");

/// The commit the build was made from, when the builder knew it (`build.rs`)
pub fn commit() -> Option<&'static str> {
    Some(env!("VULNIZARD_BUILD_COMMIT")).filter(|commit| !commit.is_empty())
}

/// What a version is called before it is published: `staging` in
/// `0.3.11-staging`. A published version has none.
pub fn channel() -> Option<&'static str> {
    channel_of(VERSION)
}

fn channel_of(version: &str) -> Option<&str> {
    version.split_once('-').map(|(_, channel)| channel).filter(|channel| !channel.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_before_its_release_says_so() {
        assert_eq!(channel_of("0.3.11-staging"), Some("staging"));
        assert_eq!(channel_of("0.3.11"), None);
        assert_eq!(channel_of("0.3.11-"), None);
        // The long form carries the version, and the commit when the build knew it
        assert!(LONG.starts_with(VERSION));
        assert_eq!(LONG == VERSION, commit().is_none());
        if let Some(commit) = commit() {
            assert!(LONG.ends_with(&format!("({commit})")));
        }
    }
}
