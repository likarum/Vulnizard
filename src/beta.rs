//! What ships without having been tried against the real thing.
//!
//! A feature listed here passed its tests, with what it talks to played by a
//! double: no real identity provider, no real mail server, no instance that
//! ran for months. It is marked "beta" wherever it shows — a badge in the web
//! interface, `GET /api/beta`, the `beta` field of the MCP tool
//! `database_status` — with a link that opens a GitHub issue already filled
//! with the feature and the version.
//!
//! A feature leaves this list when it was seen working where it is meant to.

use serde_json::{json, Value};

const NEW_ISSUE: &str = "https://github.com/likarum/Vulnizard/issues/new";

pub struct Feature {
    pub key: &'static str,
    pub name: &'static str,
    /// What was not tried
    pub untested: &'static str,
}

pub const SSO: Feature = Feature {
    key: "sso",
    name: "Single sign-on: signature of the ID token, GitHub, sign-out at the provider, two factors required",
    untested: "never tried against a real identity provider",
};

pub const PASSWORD_RESET: Feature = Feature {
    key: "password-reset",
    name: "Password reset by e-mail",
    untested: "never tried with a real mail server",
};

pub const INACTIVITY: Feature = Feature {
    key: "inactivity",
    name: "Suspension of accounts that are no longer used",
    untested: "never watched on an instance over months",
};

pub const MACHINES: Feature = Feature {
    key: "machines",
    name: "Machines that enroll and deliver their own inventory",
    untested: "never run on a fleet of real machines",
};

pub const INVENTORY: Feature = Feature {
    key: "inventory",
    name: "Inventory sources: what a collector pushes or a file in a Git repository lists, distribution advisories",
    untested: "tried on a few test machines only, never on a real inventory over time",
};

pub const ALL: &[&Feature] = &[&SSO, &PASSWORD_RESET, &INACTIVITY, &MACHINES, &INVENTORY];

impl Feature {
    /// A new issue on the public repository, filled with what the software
    /// knows and is not private: the feature and the version. Nothing of the
    /// instance (its address, its accounts) goes in the link.
    pub fn issue_url(&self) -> String {
        let title = format!("[beta] {}: ", self.name);
        let body = format!(
            "**Feature (beta):** {} (`{}`)\n**Version:** {}\n\n**What happened**\n\n\n**What was expected**\n\n\n**Steps to reproduce**\n\n\n\
             _This repository is public: no secret, token, host name or internal address in this report._\n",
            self.name,
            self.key,
            env!("CARGO_PKG_VERSION"),
        );
        let mut url = url::Url::parse(NEW_ISSUE).expect("a constant URL");
        url.query_pairs_mut().append_pair("labels", "bug,beta").append_pair("title", &title).append_pair("body", &body);
        url.into()
    }

    pub fn as_json(&self) -> Value {
        json!({ "feature": self.key, "name": self.name, "untested": self.untested, "report": self.issue_url() })
    }
}

/// Every beta feature, as the API and the MCP server give them
pub fn list() -> Value {
    Value::Array(ALL.iter().map(|feature| feature.as_json()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_issue_of_a_beta_feature_is_filled_with_the_feature_and_the_version() {
        for feature in ALL {
            let url = url::Url::parse(&feature.issue_url()).unwrap();
            assert_eq!((url.host_str(), url.path()), (Some("github.com"), "/likarum/Vulnizard/issues/new"));
            let pairs: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
            assert_eq!(pairs["labels"], "bug,beta");
            assert!(pairs["title"].starts_with("[beta] ") && pairs["title"].contains(feature.name));
            assert!(pairs["body"].contains(feature.key) && pairs["body"].contains(env!("CARGO_PKG_VERSION")));
        }
        // Keys name one feature each
        let mut keys: Vec<_> = ALL.iter().map(|f| f.key).collect();
        keys.dedup();
        assert_eq!(keys.len(), ALL.len());
        assert_eq!(list().as_array().unwrap().len(), ALL.len());
    }
}
