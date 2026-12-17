//! Turns names in the config into kernel identities. Repeated every few seconds,
//! because programs get upgraded and addresses change.
use std::{
    collections::HashMap,
    fs,
    io::Read,
    net::{IpAddr, ToSocketAddrs},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use sluice_model::{FileId, SecretFile};
use sluice_policy::{Config, parse_net};
use sluice_sensor_linux::{KernelConfig, KernelRule, Sensor, WatchedFile};

/// Old addresses stay allowed this long, since programs hold on to them.
const GRACE: Duration = Duration::from_secs(600);
const MAX_FILES: usize = 4000;

#[derive(Default)]
pub struct Resolver {
    hosts: HashMap<String, HashMap<IpAddr, Instant>>,
    next_lookup: Option<Instant>,
    file_ids: HashMap<PathBuf, u32>,
    pub files: HashMap<u32, SecretFile>,
}

fn nameservers() -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = vec![];
    for path in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
        let text = fs::read_to_string(path).unwrap_or_default();
        let found = text.lines().filter_map(|l| {
            l.trim()
                .strip_prefix("nameserver")?
                .trim()
                .split('%')
                .next()?
                .parse::<IpAddr>()
                .ok()
        });
        out.extend(found);
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// systemd nests templated units one slice deeper, so look for the folder by name.
fn unit_id(root: &Path, unit: &str) -> Option<u64> {
    fn find(dir: &Path, unit: &str, depth: u8) -> Option<u64> {
        let direct = dir.join(unit);
        if let Ok(m) = fs::metadata(&direct) {
            return Some(m.ino());
        }
        if depth == 0 {
            return None;
        }
        let slices = fs::read_dir(dir)
            .ok()?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".slice"));
        slices.into_iter().find_map(|e| find(&e.path(), unit, depth - 1))
    }
    find(root, unit, 3)
}

/// Names only: text before `=` in env-style files and section names in ini files.
fn key_names(path: &Path) -> Vec<String> {
    let mut text = String::new();
    if fs::File::open(path).and_then(|f| f.take(65536).read_to_string(&mut text)).is_err() {
        return vec![];
    }
    let valid = |s: &str| !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "_-. ".contains(c));
    let name = |l: &str| {
        let l = l.trim();
        let n = match l.strip_prefix('[') {
            Some(s) => s.strip_suffix(']')?.to_string(),
            None => l.strip_prefix("export ").unwrap_or(l).split_once('=')?.0.trim().to_string(),
        };
        valid(&n).then_some(n)
    };
    text.lines().filter_map(name).take(50).collect()
}

impl Resolver {
    fn lookup(&mut self, config: &Config, problems: &mut Vec<String>) {
        let now = Instant::now();
        let names: Vec<&String> = config.rule.iter().filter_map(|r| r.to.host.as_ref()).collect();
        let missing = names.iter().any(|n| !self.hosts.contains_key(*n));
        if missing || self.next_lookup.is_none_or(|t| t <= now) {
            for n in names {
                if let Ok(found) = (n.as_str(), 0).to_socket_addrs() {
                    self.hosts.entry(n.clone()).or_default().extend(found.map(|a| (a.ip(), now)));
                }
            }
            self.next_lookup = Some(now + Duration::from_secs(30));
        }
        for (name, ips) in &mut self.hosts {
            let newest = ips.values().max().copied();
            // Keep the last known answers if name lookups are failing altogether.
            ips.retain(|_, seen| newest.is_some_and(|n| n.duration_since(*seen) < GRACE));
            if ips.is_empty() {
                problems.push(format!("cannot look up {name}, so its rule allows nothing"));
            }
        }
        for r in &config.rule {
            if let Some(h) = r.to.host.as_ref().filter(|h| !self.hosts.contains_key(*h)) {
                problems.push(format!("cannot look up {h}, so rule \"{}\" allows nothing", r.name));
            }
        }
    }

    pub fn resolve(&mut self, config: &Config, sensor: &mut Sensor, cgroup: &Path) -> (KernelConfig, Vec<String>) {
        let mut problems = vec![];
        let mut out = KernelConfig {
            manage_ports: config.manage_ports.clone(),
            ..Default::default()
        };
        self.lookup(config, &mut problems);
        let open = |net, prefix, port| KernelRule {
            exe: None,
            unit: None,
            port,
            proto: None,
            net,
            prefix,
        };
        if config.allow_loopback {
            out.rules.push(open(IpAddr::from([127, 0, 0, 0]), 8, None));
            out.rules.push(open(IpAddr::from([0u16, 0, 0, 0, 0, 0, 0, 1]), 128, None));
        }
        if config.allow_resolvers {
            out.rules.extend(
                nameservers()
                    .into_iter()
                    .map(|ip| open(ip, if ip.is_ipv4() { 32 } else { 128 }, Some(53))),
            );
        }
        for r in &config.rule {
            let mut exe = None;
            if let Some(path) = &r.who.exe {
                match sensor.identify(path) {
                    Ok(id) => exe = Some(id),
                    Err(e) => {
                        problems.push(format!("rule \"{}\" is inactive: {e:#}", r.name));
                        continue;
                    }
                }
            }
            let mut unit = None;
            if let Some(name) = &r.who.unit {
                unit = unit_id(cgroup, name);
                if unit.is_none() {
                    problems.push(format!("rule \"{}\" is inactive: {name} is not running", r.name));
                    continue;
                }
            }
            let nets: Vec<(IpAddr, u8)> = match (&r.to.host, &r.to.net) {
                (Some(h), _) => self
                    .hosts
                    .get(h)
                    .into_iter()
                    .flatten()
                    .map(|(ip, _)| (*ip, if ip.is_ipv4() { 32 } else { 128 }))
                    .collect(),
                (_, Some(n)) => parse_net(n).into_iter().collect(),
                _ => vec![],
            };
            out.rules.extend(nets.into_iter().map(|(net, prefix)| KernelRule {
                exe,
                unit,
                port: r.to.port,
                proto: r.to.proto.map(|p| p as u8),
                net,
                prefix,
            }));
        }
        self.watches(config, sensor, &mut out, &mut problems);
        out.packet_ok = config.packet_programs.iter().filter_map(|p| sensor.identify(p).ok()).collect();
        (out, problems)
    }

    fn watches(&mut self, config: &Config, sensor: &mut Sensor, out: &mut KernelConfig, problems: &mut Vec<String>) {
        for (group, w) in config.watch.iter().enumerate() {
            let group = group as u32;
            let readers: Vec<FileId> = w.readers.iter().filter_map(|p| sensor.identify(p).ok()).collect();
            out.readers.extend(readers.into_iter().map(|id| (id, group)));
            for path in glob::glob(&w.path).into_iter().flatten().flatten() {
                let Ok(real) = fs::canonicalize(&path) else { continue };
                let Some(meta) = fs::metadata(&real).ok().filter(|m| m.is_file()) else {
                    continue;
                };
                if path.extension().is_some_and(|e| e == "pub") {
                    continue;
                }
                if out.watched.len() >= MAX_FILES {
                    problems.push(format!("more than {MAX_FILES} files match; the rest are not watched"));
                    return;
                }
                let next = self.file_ids.len() as u32 + 1;
                let file = *self.file_ids.entry(real.clone()).or_insert(next);
                let id = sensor.identify(&real).ok();
                let keys = key_names(&real);
                self.files.insert(
                    file,
                    SecretFile {
                        path: real.display().to_string(),
                        size: meta.len(),
                        keys,
                        decoy: w.decoy,
                    },
                );
                out.watched.push(WatchedFile {
                    path: real,
                    id,
                    file,
                    group,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_names_never_include_values() {
        let p = std::env::temp_dir().join(format!("sluice-keys-{}", std::process::id()));
        fs::write(
            &p,
            "[default]\naws_secret = hunter2\nexport API_KEY=hunter3\n# note\nhunter4\npass word!=x\n",
        )
        .unwrap();
        assert_eq!(key_names(&p), ["default", "aws_secret", "API_KEY"]);
        fs::remove_file(p).unwrap();
    }
}
