//! The parts of an OSV record needed to decide whether a version is affected.
use semver::Version;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub(crate) struct Record {
    pub id: String,
    pub modified: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub details: Option<String>,
    #[serde(default)]
    pub withdrawn: Option<String>,
    #[serde(default)]
    pub affected: Vec<Affected>,
    #[serde(default)]
    pub database_specific: Option<Specific>,
}

#[derive(Deserialize)]
pub(crate) struct Specific {
    #[serde(default)]
    pub severity: Option<serde_json::Value>,
}

#[derive(Deserialize)]
pub(crate) struct Affected {
    #[serde(default)]
    pub package: Option<Named>,
    #[serde(flatten)]
    pub versions: Versions,
}

#[derive(Deserialize)]
pub(crate) struct Named {
    pub name: String,
    pub ecosystem: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct Versions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ranges: Option<Vec<Range>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Range {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub events: Vec<Event>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct Event {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introduced: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_affected: Option<String>,
}

/// Accepts `v1.2`, `1.2.3.4` and similar. Extra number parts are dropped.
fn version(s: &str) -> Option<Version> {
    let s = s.trim_start_matches('v');
    if let Ok(v) = Version::parse(s) {
        return Some(v);
    }
    let mut parts = s.split('.').map(|p| p.parse::<u64>().ok());
    let major = parts.next()??;
    let minor = parts.next().unwrap_or(Some(0))?;
    let patch = parts.next().unwrap_or(Some(0))?;
    Some(Version::new(major, minor, patch))
}

impl Range {
    fn contains(&self, v: &Version) -> bool {
        // Events come as pairs: introduced, then fixed or last_affected.
        let mut inside = false;
        for e in &self.events {
            if let Some(from) = &e.introduced {
                inside = from == "0" || version(from).is_some_and(|f| *v >= f);
            } else if let Some(end) = &e.fixed {
                if inside && version(end).is_none_or(|f| *v < f) {
                    return true;
                }
                inside = false;
            } else if let Some(last) = &e.last_affected {
                if inside && version(last).is_none_or(|l| *v <= l) {
                    return true;
                }
                inside = false;
            }
        }
        inside
    }

    fn everything(&self) -> bool {
        matches!(&self.events[..], [Event { introduced: Some(i), fixed: None, last_affected: None }] if i == "0")
    }
}

impl Versions {
    pub fn affects(&self, v: &str) -> bool {
        let bare = |s: &str| s.trim_start_matches('v').to_string();
        let listed = self.versions.as_deref().unwrap_or(&[]);
        if listed.iter().any(|l| bare(l) == bare(v)) {
            return true;
        }
        self.ranges.iter().flatten().any(|r| match r.kind.as_str() {
            "GIT" => false,
            _ if r.everything() => true,
            // Version order differs between ecosystems, so a full list is trusted over a guess.
            "ECOSYSTEM" if !listed.is_empty() => false,
            _ => version(v).is_some_and(|v| r.contains(&v)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn affected(json: &str) -> Versions {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn ranges_listed_versions_and_everything() {
        let a = affected(
            r#"{"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"},{"introduced":"5.0.0"},{"last_affected":"5.1.0"}]}]}"#,
        );
        for (v, hit) in [
            ("4.17.20", true),
            ("4.17.21", false),
            ("5.1.0", true),
            ("5.1.1", false),
            ("4.17.21-rc.1", true),
        ] {
            assert_eq!(a.affects(v), hit, "{v}");
        }
        let a = affected(r#"{"versions":["v8.0.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"8.0.0"},{"fixed":"8.22.1"}]}]}"#);
        assert!(a.affects("8.0.0") && a.affects("v8.0.0") && !a.affects("8.1.0"));
        let a = affected(r#"{"versions":null,"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}"#);
        assert!(a.affects("0.0.1") && a.affects("not-a-version"));
        assert!(!affected(r#"{"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]}"#).affects("1.0.0"));
    }
}
