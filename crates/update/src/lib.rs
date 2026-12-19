//! Signed updates. A release list names each package file with its size and checksum. A release key signs the list,
//! and a root key that is kept offline signs the short list of release keys, so a stolen release key can be replaced
//! without touching the programs already installed.
mod fetch;
mod sign;

use anyhow::{Context, Result, bail, ensure};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use fetch::{download, read};
pub use sign::{describe, new_key, sign_keys, sign_release};

/// The root keys of official releases. To replace one, list the new key beside it for a release or two first.
pub const ROOT_KEYS: &[&str] = &["1130b1ec70e01b8dbbbee9385fcea19a9dc56de86e27e4a6513d8432d709f079"];

// A signature made for one kind of list can't be passed off as the other.
const FOR_KEYS: &str = "outweir release keys\n";
const FOR_RELEASE: &str = "outweir release\n";

/// What the server holds. Each list is kept as the exact text that was signed.
#[derive(Serialize, Deserialize)]
pub struct Signed {
    pub keys: String,
    pub keys_signature: String,
    pub release: String,
    pub release_signature: String,
}

#[derive(Serialize, Deserialize)]
pub struct Keys {
    /// Grows with every new list, so an old one can't be brought back.
    pub sequence: u64,
    /// Seconds since 1970.
    pub expires: u64,
    pub release_keys: Vec<String>,
}

#[derive(Serialize, Deserialize)]
pub struct Release {
    pub version: String,
    pub sequence: u64,
    pub expires: u64,
    /// The part of all machines, out of 100, that is offered this release so far.
    pub share: u8,
    pub files: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    /// `outweir` or `outweir-desktop`.
    pub package: String,
    /// `deb` or `rpm`.
    pub kind: String,
    /// As Rust names it: `aarch64` or `x86_64`.
    pub arch: String,
    pub size: u64,
    pub sha256: String,
}

/// The newest lists this machine has accepted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Seen {
    pub keys: u64,
    pub release: u64,
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn signed_by(keys: &[String], purpose: &str, text: &str, signature: &str) -> bool {
    let Some(signature) = unhex(signature) else { return false };
    let message = [purpose, text].concat();
    keys.iter()
        .filter_map(|k| unhex(k))
        .any(|k| UnparsedPublicKey::new(&ED25519, k).verify(message.as_bytes(), &signature).is_ok())
}

/// Checks what a server sent. Nothing in it is believed before its signature has been checked.
pub fn verify(text: &str, roots: &[String], seen: Seen, now: u64) -> Result<(Release, Seen)> {
    ensure!(!roots.is_empty(), "there is no root key to check updates against");
    let signed: Signed = serde_json::from_str(text).context("the release list can't be read")?;
    ensure!(
        signed_by(roots, FOR_KEYS, &signed.keys, &signed.keys_signature),
        "the list of release keys isn't signed by a root key"
    );
    let keys: Keys = serde_json::from_str(&signed.keys).context("the list of release keys can't be read")?;
    ensure!(keys.expires > now, "the list of release keys has expired");
    ensure!(
        keys.sequence >= seen.keys,
        "the list of release keys is older than one this machine has seen"
    );
    ensure!(
        signed_by(&keys.release_keys, FOR_RELEASE, &signed.release, &signed.release_signature),
        "the release list isn't signed by a current release key"
    );
    let release: Release = serde_json::from_str(&signed.release).context("the release list can't be read")?;
    // Without this, a server could hide a newer release by serving an old list for ever.
    ensure!(
        release.expires > now,
        "the release list has expired, so a newer one may be held back"
    );
    ensure!(
        release.sequence >= seen.release,
        "the release list is older than one this machine has seen"
    );
    ensure!(release.share <= 100, "the release list has a share over 100");
    semver::Version::parse(&release.version).context("the release list has a bad version")?;
    for f in &release.files {
        let plain = f.name.chars().all(|c| c.is_ascii_alphanumeric() || "._+~-".contains(c));
        ensure!(
            plain && !f.name.starts_with('.') && !f.name.is_empty(),
            "the release list has a bad file name"
        );
        ensure!(
            unhex(&f.sha256).is_some_and(|h| h.len() == 32),
            "the release list has a bad checksum"
        );
    }
    let seen = Seen {
        keys: keys.sequence,
        release: release.sequence,
    };
    Ok((release, seen))
}

impl Release {
    /// An older or equal version is never installed, however well it is signed.
    pub fn newer_than(&self, installed: &str) -> Result<bool> {
        let installed = semver::Version::parse(installed).context("this program has a bad version")?;
        Ok(semver::Version::parse(&self.version)? > installed)
    }

    /// Whether a release that is going out in stages has reached this machine. The answer for one machine changes
    /// with each version, so the same machines aren't always first.
    pub fn reached(&self, machine: &str) -> bool {
        let hash = Sha256::digest(format!("{machine}\n{}", self.version));
        let place = u64::from_be_bytes([hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7]]) % 100;
        place < u64::from(self.share)
    }

    pub fn file(&self, package: &str, kind: &str, arch: &str) -> Result<&Entry> {
        let mut found = self
            .files
            .iter()
            .filter(|f| f.package == package && f.kind == kind && f.arch == arch);
        match (found.next(), found.next()) {
            (Some(f), None) => Ok(f),
            (None, _) => bail!("release {} has no {kind} package of {package} for {arch}", self.version),
            _ => bail!("release {} lists two {kind} packages of {package} for {arch}", self.version),
        }
    }
}

#[cfg(test)]
mod tests;
