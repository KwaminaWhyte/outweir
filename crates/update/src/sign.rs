//! For whoever publishes Outweir: making keys and signing lists.
use std::{io::Read, path::Path};

use anyhow::{Context, Result, anyhow, bail};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use sha2::{Digest, Sha256};

use crate::{Entry, FOR_KEYS, FOR_RELEASE, Keys, Release, Signed, hex, unhex};

/// Returns the private key and the public key.
pub fn new_key() -> Result<(String, String)> {
    let made = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| anyhow!("cannot make a key"))?;
    Ok((hex(made.as_ref()), hex(pair(&hex(made.as_ref()))?.public_key().as_ref())))
}

fn pair(private: &str) -> Result<Ed25519KeyPair> {
    let bytes = unhex(private.trim()).context("that isn't a key file made by `outweir release key`")?;
    Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| anyhow!("that isn't a key file made by `outweir release key`"))
}

fn sign(private: &str, purpose: &str, text: &str) -> Result<String> {
    Ok(hex(pair(private)?.sign([purpose, text].concat().as_bytes()).as_ref()))
}

/// Done with the root key, away from the network. Returns the list and its signature.
pub fn sign_keys(root: &str, keys: &Keys) -> Result<(String, String)> {
    let text = serde_json::to_string(keys)?;
    let signature = sign(root, FOR_KEYS, &text)?;
    Ok((text, signature))
}

/// Returns the file to serve as `release.json`.
pub fn sign_release(key: &str, keys: (String, String), release: &Release) -> Result<String> {
    let text = serde_json::to_string(release)?;
    Ok(serde_json::to_string(&Signed {
        release_signature: sign(key, FOR_RELEASE, &text)?,
        release: text,
        keys: keys.0,
        keys_signature: keys.1,
    })?)
}

/// Reads a package file as built by `packaging/linux/build.sh`.
pub fn describe(path: &Path) -> Result<Entry> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("the file needs a plain name")?
        .to_string();
    let kind = match path.extension().and_then(|e| e.to_str()) {
        Some(k @ ("deb" | "rpm")) => k.to_string(),
        _ => bail!("{name} is neither a deb nor an rpm"),
    };
    let arch = if name.contains("arm64") || name.contains("aarch64") {
        "aarch64"
    } else if name.contains("amd64") || name.contains("x86_64") {
        "x86_64"
    } else {
        bail!("{name} doesn't say which processor it is for")
    };
    let package = if name.starts_with("outweir-desktop") {
        "outweir-desktop"
    } else {
        "outweir"
    };
    let (mut file, mut hash, mut size) = (std::fs::File::open(path)?, Sha256::new(), 0);
    let mut part = vec![0; 1 << 16];
    loop {
        let n = file.read(&mut part)?;
        if n == 0 {
            break;
        }
        hash.update(&part[..n]);
        size += n as u64;
    }
    Ok(Entry {
        name,
        package: package.into(),
        kind,
        arch: arch.into(),
        size,
        sha256: hex(&hash.finalize()),
    })
}
