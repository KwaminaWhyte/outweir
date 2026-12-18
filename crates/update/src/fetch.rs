//! Downloads. What arrives is only trusted after its signature or checksum has been checked.
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};

use crate::{Entry, hex};

/// A release list is a few thousand bytes.
const MOST_LIST: u64 = 1 << 20;

fn get(url: &str) -> Result<ureq::Body> {
    // The signature protects what is sent, not who is asked or what they see. Plain HTTP is for trying this out.
    let local = ["http://127.0.0.1", "http://localhost"]
        .iter()
        .any(|l| url.strip_prefix(l).is_some_and(|rest| rest.starts_with([':', '/'])));
    ensure!(url.starts_with("https://") || local, "the update address must start with https://");
    let web = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_response(Some(Duration::from_secs(30)))
        .timeout_recv_body(Some(Duration::from_secs(600)))
        .build()
        .new_agent();
    let mut tries = 0;
    loop {
        match web.get(url).call() {
            // Under a rule by name, Outweir allows an address a moment after the lookup that gave it.
            Err(ureq::Error::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied && tries < 3 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(500));
            }
            other => return Ok(other.with_context(|| format!("cannot download {url}"))?.into_body()),
        }
    }
}

/// The signed release list kept at this address.
pub fn read(address: &str) -> Result<String> {
    let url = format!("{}/release.json", address.trim_end_matches('/'));
    get(&url)?
        .into_with_config()
        .limit(MOST_LIST)
        .read_to_string()
        .with_context(|| format!("cannot read {url}"))
}

/// Fetches one file of a release into a folder only root can write to. Nothing is left behind unless it matches the list.
pub fn download(address: &str, entry: &Entry, dir: &Path) -> Result<PathBuf> {
    let url = format!("{}/{}", address.trim_end_matches('/'), entry.name);
    let to = dir.join(&entry.name);
    let mut body = get(&url)?.into_with_config().limit(entry.size.saturating_add(1)).reader();
    let mut file = std::fs::File::create(&to)?;
    let (mut hash, mut size, mut part) = (Sha256::new(), 0, vec![0; 1 << 16]);
    let result = loop {
        match body.read(&mut part) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                hash.update(&part[..n]);
                size += n as u64;
                if let Err(e) = file.write_all(&part[..n]) {
                    break Err(e);
                }
            }
            Err(e) => break Err(e),
        }
    };
    let good = result.is_ok() && size == entry.size && hex(&hash.finalize()) == entry.sha256;
    if !good || file.flush().is_err() {
        let _ = std::fs::remove_file(&to);
        result.with_context(|| format!("cannot download {url}"))?;
        bail!("{} doesn't match its signed checksum, so it wasn't installed", entry.name);
    }
    Ok(to)
}
