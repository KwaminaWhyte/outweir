//! Checks the packages named in lockfiles, and the ones the system has installed, against public lists of
//! malicious and vulnerable versions.
//! Lists are downloaded whole and matched here, so nobody learns which packages are in use.
mod advisory;
mod compare;
mod database;
mod download;
mod fedora;
mod lockfile;
mod system;

use std::{collections::HashSet, path::PathBuf};

use anyhow::Result;

pub use database::Database;
pub use lockfile::{Lockfile, find, walk};
pub use system::{Distro, Family, Outdated, System};

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Ecosystem {
    Npm,
    PyPI,
    Cargo,
    Composer,
    Go,
    /// Packages that came with the operating system.
    System(Distro),
}

impl Ecosystem {
    /// The name OSV uses.
    pub fn osv(&self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::PyPI => "PyPI",
            Self::Cargo => "crates.io",
            Self::Composer => "Packagist",
            Self::Go => "Go",
            Self::System(d) => d.family.osv(),
        }
    }

    /// What our own copy is filed under. Only this machine's version of a distro is kept.
    fn key(&self) -> String {
        match self {
            Self::System(d) => format!("{} {}", d.family.osv(), d.version),
            _ => self.osv().into(),
        }
    }

    fn is(&self, ecosystem: &str) -> bool {
        match self {
            Self::System(d) => d.is(ecosystem),
            _ => ecosystem == self.osv(),
        }
    }

    /// Whether the record with this ID is worth keeping.
    fn wants(&self, id: &str) -> bool {
        match self {
            Self::System(d) => d.family.notices().iter().any(|p| id.starts_with(p)),
            _ => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Package {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
}

/// Worst first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Made to do harm.
    Malicious,
    /// A bug that attackers are known to use.
    Exploited,
    Critical,
    High,
    /// The distro sent an update without saying how serious the problem is.
    Unrated,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub package: Package,
    pub id: String,
    pub summary: String,
    pub files: Vec<PathBuf>,
}

pub fn check(db: &Database, locks: &[Lockfile]) -> Result<Vec<Finding>> {
    let mut seen = HashSet::new();
    let mut out: Vec<Finding> = vec![];
    for p in locks.iter().flat_map(|l| &l.packages) {
        if !seen.insert(p) {
            continue;
        }
        let mut hits = db.advisories(p)?;
        if hits.is_empty() {
            continue;
        }
        let listed = locks.iter().filter(|l| l.packages.binary_search(p).is_ok());
        let files: Vec<PathBuf> = listed.map(|l| l.path.clone()).collect();
        hits.sort_by_key(|a| a.level);
        // The same problem is often listed under several IDs.
        let mut told: HashSet<String> = HashSet::new();
        let mut malicious = false;
        for a in hits {
            let ids: Vec<String> = a.aliases.iter().chain([&a.id]).cloned().collect();
            // Once a package is known to be malicious, its bugs don't matter.
            let repeat = malicious || ids.iter().any(|i| told.contains(i));
            malicious |= a.level == Level::Malicious;
            told.extend(ids);
            if !repeat {
                out.push(Finding {
                    level: a.level,
                    package: p.clone(),
                    id: a.id,
                    summary: a.summary,
                    files: files.clone(),
                });
            }
        }
    }
    out.sort_by(|a, b| (a.level, &a.package).cmp(&(b.level, &b.package)));
    Ok(out)
}
