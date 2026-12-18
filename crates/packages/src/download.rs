//! The only code here that talks to the network. It sends no package names.
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
    time::Duration,
};

use anyhow::{Context, Result, ensure};

use crate::{Ecosystem, advisory::Record};

const OSV: &str = "https://osv-vulnerabilities.storage.googleapis.com";
const MAX_DOWNLOAD: u64 = 2 << 30;
pub(crate) const MAX_RECORD: u64 = 32 << 20;
/// Past this many changes, one full download is quicker.
fn most_changes(eco: &Ecosystem) -> usize {
    if matches!(eco, Ecosystem::System(_)) { 200 } else { 1500 }
}

fn folder(eco: &Ecosystem) -> String {
    format!("{OSV}/{}", eco.osv().replace(' ', "%20"))
}

pub(crate) fn full_list(eco: &Ecosystem) -> String {
    format!("{}/all.zip", folder(eco))
}

pub(crate) fn web() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_response(Some(Duration::from_secs(30)))
        .timeout_recv_body(Some(Duration::from_secs(1800)))
        .build()
        .new_agent()
}

/// Returns None when the copy we have is still current.
pub(crate) fn file(url: &str, etag: Option<&str>, to: &Path) -> Result<Option<(File, String)>> {
    let mut tries = 0;
    let reply = loop {
        let mut request = web().get(url);
        if let Some(e) = etag {
            request = request.header("If-None-Match", e);
        }
        match request.call() {
            // Under a rule by name, Outweir allows an address a moment after the lookup that gave it.
            Err(ureq::Error::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied && tries < 3 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(500));
            }
            other => break other.with_context(|| format!("cannot download {url}"))?,
        }
    };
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

const BLOCK: u64 = 4 << 20;

/// A file on the server, read in blocks as they are needed.
pub(crate) struct Remote {
    web: ureq::Agent,
    url: String,
    /// The file is replaced several times an hour. Mixing two versions would give nonsense, so that is an error.
    etag: String,
    size: u64,
    at: u64,
    block: Option<(u64, Vec<u8>)>,
}

impl Remote {
    pub fn open(url: &str) -> Result<Self> {
        let web = web();
        let reply = web.head(url).call().with_context(|| format!("cannot download {url}"))?;
        let header = |name: &str| reply.headers().get(name).and_then(|v| v.to_str().ok());
        let size = header("content-length")
            .and_then(|v| v.parse().ok())
            .context("the server sent no size")?;
        let etag = header("etag").context("the server sent no version")?.to_string();
        ensure!(size <= MAX_DOWNLOAD, "the list is too large");
        Ok(Self {
            web,
            url: url.into(),
            etag,
            size,
            at: 0,
            block: None,
        })
    }

    fn fetch(&self, start: u64) -> io::Result<Vec<u8>> {
        let end = (start + BLOCK).min(self.size);
        let request = self.web.get(&self.url).header("If-Match", &self.etag);
        let reply = request
            .header("Range", format!("bytes={start}-{}", end - 1))
            .call()
            .map_err(io::Error::other)?;
        if reply.status() != 206 {
            return Err(io::Error::other("the server can't send part of a file"));
        }
        let mut out = vec![];
        reply.into_body().into_reader().take(BLOCK).read_to_end(&mut out)?;
        if out.len() as u64 != end - start {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(out)
    }
}

impl Read for Remote {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        if self.at >= self.size {
            return Ok(0);
        }
        let start = self.at / BLOCK * BLOCK;
        let block = match self.block.take() {
            Some((s, b)) if s == start => b,
            _ => self.fetch(start)?,
        };
        let rest = &block[(self.at - start) as usize..];
        let n = rest.len().min(to.len());
        to[..n].copy_from_slice(&rest[..n]);
        self.at += n as u64;
        self.block = Some((start, block));
        Ok(n)
    }
}

impl Seek for Remote {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let at = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => self.size.checked_add_signed(n),
            SeekFrom::Current(n) => self.at.checked_add_signed(n),
        };
        self.at = at.ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.at)
    }
}

/// The list is newest first, so reading stops at the first record we already have.
/// Returns None when there are too many to fetch one by one.
fn changes(list: impl BufRead, since: &str, eco: &Ecosystem) -> Result<Option<Vec<(String, String)>>> {
    let mut out = vec![];
    for line in list.lines() {
        let line = line?;
        let Some((time, id)) = line.split_once(',') else { continue };
        if time <= since {
            break;
        }
        let plain = !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_:".contains(&b));
        ensure!(plain, "the change list has changed format");
        if !eco.wants(id) {
            continue;
        }
        out.push((time.to_string(), id.to_string()));
        if out.len() > most_changes(eco) {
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
pub(crate) fn changed(eco: &Ecosystem, since: &str) -> Result<Option<Changes>> {
    let (web, folder) = (web(), folder(eco));
    let reply = web
        .get(format!("{folder}/modified_id.csv"))
        .call()
        .context("cannot read the change list")?;
    let Some(list) = changes(BufReader::new(reply.into_body().into_reader()), since, eco)? else {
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
            changes(list.as_bytes(), "2026-03-01T00:00:00Z", &Ecosystem::Npm)
                .unwrap()
                .unwrap()
                .into_iter()
                .map(|c| c.1)
                .collect::<Vec<_>>(),
            ["MAL-3", "GHSA-2"]
        );
        assert!(changes("2026-03-03T00:00:00Z,../../x\n".as_bytes(), "", &Ecosystem::Npm).is_err());
        let many = "2026-03-03T00:00:00Z,MAL-3\n".repeat(1501);
        assert!(changes(many.as_bytes(), "", &Ecosystem::Npm).unwrap().is_none());
    }

    #[test]
    fn reads_parts_of_a_remote_file() {
        use std::net::TcpListener;
        let data: Vec<u8> = (0..BLOCK + 1000).map(|i| (i % 251) as u8).collect();
        let (server, sent) = (TcpListener::bind("127.0.0.1:0").unwrap(), data.clone());
        let url = format!("http://{}/all.zip", server.local_addr().unwrap());
        std::thread::spawn(move || {
            for c in server.incoming() {
                let mut c = c.unwrap();
                let lines = BufReader::new(c.try_clone().unwrap()).lines().map_while(Result::ok);
                let ask: Vec<String> = lines.take_while(|l| !l.is_empty()).map(|l| l.to_lowercase()).collect();
                let head = "connection: close\r\netag: \"a\"\r\ncontent-length";
                let Some(range) = ask.iter().find_map(|l| l.strip_prefix("range: bytes=")) else {
                    write!(c, "HTTP/1.1 200 OK\r\n{head}: {}\r\n\r\n", sent.len()).unwrap();
                    continue;
                };
                assert!(ask.contains(&"if-match: \"a\"".into()));
                let (from, to) = range.split_once('-').unwrap();
                let part = &sent[from.parse().unwrap()..=to.parse().unwrap()];
                write!(c, "HTTP/1.1 206 Partial Content\r\n{head}: {}\r\n\r\n", part.len()).unwrap();
                c.write_all(part).unwrap();
            }
        });
        let mut r = Remote::open(&url).unwrap();
        r.seek(SeekFrom::End(-1500)).unwrap();
        let mut tail = vec![];
        r.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, data[data.len() - 1500..]);
        r.rewind().unwrap();
        let mut start = [0; 10];
        r.read_exact(&mut start).unwrap();
        assert_eq!(start, data[..10]);
    }
}
