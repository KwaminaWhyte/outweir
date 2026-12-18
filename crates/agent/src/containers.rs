//! Finds containers through the Docker API, which Podman also speaks. Read only.
use std::{
    fs,
    io::{Read, Write},
    net::IpAddr,
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use serde_json::Value;

const MAX_REPLY: u64 = 16 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Container {
    id: String,
    names: Vec<String>,
    pub ips: Vec<IpAddr>,
}

impl Container {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn name(&self) -> Option<&str> {
        self.names.first().map(String::as_str)
    }

    /// `pattern` may end in `*`, for example `shop-api-*`.
    pub fn matches(&self, pattern: &str) -> bool {
        match pattern.strip_suffix('*') {
            Some(start) => self.names.iter().any(|n| n.starts_with(start)),
            None => self.names.iter().any(|n| n == pattern),
        }
    }

    /// The kernel's ID for everything running in this container. None when it is stopped.
    pub fn cgroup(&self, root: &Path) -> Option<u64> {
        let id = &self.id;
        let names = [format!("docker-{id}.scope"), format!("libpod-{id}.scope"), id.clone()];
        find(root, &names, 4)
    }
}

/// Only looks inside folders that root controls, so a user can't plant one with the same name.
pub fn find(dir: &Path, names: &[String], depth: u8) -> Option<u64> {
    if let Some(m) = names.iter().find_map(|n| fs::metadata(dir.join(n)).ok()) {
        return Some(m.ino());
    }
    if depth == 0 {
        return None;
    }
    let inside = fs::read_dir(dir).ok()?.flatten().filter(|e| {
        let name = e.file_name();
        let name = name.to_string_lossy();
        let kubernetes = ["kubepods", "burstable", "besteffort"].contains(&&*name);
        (name.ends_with(".slice") && !name.starts_with("user")) || name == "docker" || name == "libpod_parent" || kubernetes
    });
    inside.into_iter().find_map(|e| find(&e.path(), names, depth - 1))
}

fn read(list: &Value) -> Vec<Container> {
    let one = |c: &Value| {
        let names = c["Names"].as_array()?.iter().filter_map(Value::as_str);
        let networks = c["NetworkSettings"]["Networks"].as_object();
        let ips = networks.into_iter().flat_map(|n| n.values()).flat_map(|n| {
            let ip = |key: &str| n[key].as_str()?.parse::<IpAddr>().ok();
            [ip("IPAddress"), ip("GlobalIPv6Address")].into_iter().flatten()
        });
        let id = c["Id"].as_str()?;
        (id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())).then(|| Container {
            id: id.into(),
            names: names.map(|n| n.trim_start_matches('/').to_string()).collect(),
            ips: ips.collect(),
        })
    };
    list.as_array().into_iter().flatten().filter_map(one).collect()
}

fn ask(socket: &Path) -> Result<Vec<Container>> {
    let mut s = UnixStream::connect(socket)?;
    // The main loop waits for this, so it has to be short.
    s.set_read_timeout(Some(Duration::from_millis(500)))?;
    s.set_write_timeout(Some(Duration::from_millis(500)))?;
    // Version 1.0 keeps the reply in one piece. Stopped ones are included, to catch those about to start.
    s.write_all(b"GET /containers/json?all=1 HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
    let mut reply = String::new();
    s.take(MAX_REPLY).read_to_string(&mut reply)?;
    let (head, body) = reply.split_once("\r\n\r\n").context("not an HTTP reply")?;
    ensure!(head.split(' ').nth(1) == Some("200"), "unexpected answer");
    Ok(read(&serde_json::from_str(body)?))
}

/// Reads every engine that is running here.
pub fn list(sockets: &[PathBuf]) -> Result<Vec<Container>> {
    let mut out = vec![];
    let mut found = false;
    for s in sockets.iter().filter(|s| s.exists()) {
        out.extend(ask(s).with_context(|| format!("cannot list containers from {}", s.display()))?);
        found = true;
    }
    ensure!(found, "no container engine is running");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_names_and_addresses() {
        let id = "ab".repeat(32);
        let reply = serde_json::json!([
            {"Id": id, "Names": ["/shop-api-1"], "NetworkSettings": {"Networks": {
                "shop": {"IPAddress": "172.18.0.2", "GlobalIPv6Address": ""}, "web": {"IPAddress": "172.19.0.5"}}}},
            {"Id": "../../evil", "Names": ["/shop-api-2"]},
        ]);
        let found = read(&reply);
        assert_eq!(found.len(), 1, "an odd ID never becomes a path");
        assert_eq!(found[0].ips.len(), 2);
        assert!(found[0].matches("shop-api-1") && found[0].matches("shop-api-*"));
        assert!(!found[0].matches("shop-api") && !found[0].matches("api*"));
    }
}
