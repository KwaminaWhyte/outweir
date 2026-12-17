//! The only code here that talks to the network. It sends no package names.
use std::{
    fs::File,
    io::{BufRead, BufReader, Seek, Write},
    path::Path,
    time::Duration,
};

use anyhow::{Context, Result, ensure};

use crate::{Ecosystem, advisory::Record};

const OSV: &str = "https://osv-vulnerabilities.storage.googleapis.com";
const MAX_DOWNLOAD: u64 = 2 << 30;
pub(crate) const MAX_RECORD: u64 = 32 << 20;
/// Past this many changes, one full download is quicker.
const MAX_CHANGES: usize = 1500;

pub(crate) fn full_list(eco: Ecosystem) -> String {
    format!("{OSV}/{}/all.zip", eco.osv())
}

fn web() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_response(Some(Duration::from_secs(30)))
        .timeout_recv_body(Some(Duration::from_secs(1800)))
        .build()
        .new_agent()
}

/// Returns None when the copy we have is still current.
pub(crate) fn file(url: &str, etag: Option<&str>, to: &Path) -> Result<Option<(File, String)>> {
    let mut request = web().get(url);
    if let Some(e) = etag {
        request = request.header("If-None-Match", e);
    }
    let reply = request.call().with_context(|| format!("cannot download {url}"))?;
    if reply.status() == 304 {
        return Ok(None);
    }
    let etag = reply
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let mut file = File::options().read(true).write(true).create(true).truncate(true).open(to)?;
    let mut body = reply.into_body().into_with_config().limit(MAX_DOWNLOAD).reader();
    std::io::copy(&mut body, &mut file)?;
    file.flush()?;
    file.rewind()?;
    Ok(Some((file, etag)))
}

/// The list is newest first, so reading stops at the first record we already have.
/// Returns None when there are too many to fetch one by one.
fn changes(list: impl BufRead, since: &str) -> Result<Option<Vec<(String, String)>>> {
    let mut out = vec![];
    for line in list.lines() {
        let line = line?;
        let Some((time, id)) = line.split_once(',') else { continue };
        if time <= since {
            break;
        }
        let plain = !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_:".contains(&b));
        ensure!(plain, "the change list has changed format");
        out.push((time.to_string(), id.to_string()));
        if out.len() > MAX_CHANGES {
            return Ok(None);
        }
    }
    Ok(Some(out))
}

pub(crate) struct Changes {
    pub records: Vec<Record>,
    /// False when the server sent an outdated or unreadable record, so the same changes must be asked for again.
    pub complete: bool,
}

/// Records changed after `since`, or None when a full download is needed instead.
pub(crate) fn changed(eco: Ecosystem, since: &str) -> Result<Option<Changes>> {
    let (web, folder) = (web(), format!("{OSV}/{}", eco.osv()));
    let reply = web
        .get(format!("{folder}/modified_id.csv"))
        .call()
        .context("cannot read the change list")?;
    let Some(list) = changes(BufReader::new(reply.into_body().into_reader()), since)? else {
        return Ok(None);
    };
    let mut out = Changes {
        records: vec![],
        complete: true,
    };
    for (time, id) in &list {
        let mut reply = web
            .get(format!("{folder}/{id}.json"))
            .call()
            .with_context(|| format!("cannot download {id}"))?;
        let text = reply.body_mut().with_config().limit(MAX_RECORD).read_to_string()?;
        match serde_json::from_str::<Record>(&text) {
            Ok(r) => {
                // Copies are cached for an hour, so a record can be older than the list that names it.
                out.complete &= r.modified >= *time;
                out.records.push(r);
            }
            Err(_) => out.complete = false,
        }
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_stop_at_what_is_known() {
        let list = "2026-03-03T00:00:00Z,MAL-3\n2026-03-02T00:00:00Z,GHSA-2\n2026-03-01T00:00:00Z,MAL-1\n";
        assert_eq!(
            changes(list.as_bytes(), "2026-03-01T00:00:00Z")
                .unwrap()
                .unwrap()
                .into_iter()
                .map(|c| c.1)
                .collect::<Vec<_>>(),
            ["MAL-3", "GHSA-2"]
        );
        assert!(changes("2026-03-03T00:00:00Z,../../x\n".as_bytes(), "").is_err());
        let many = "2026-03-03T00:00:00Z,MAL-3\n".repeat(MAX_CHANGES + 1);
        assert!(changes(many.as_bytes(), "").unwrap().is_none());
    }
}
