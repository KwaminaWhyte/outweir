//! Turns names in the config into kernel identities. Repeated every few seconds,
//! because programs get upgraded and addresses change.
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Read,
    net::{IpAddr, ToSocketAddrs},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::mpsc::{Receiver, Sender, channel},
    time::{Duration, Instant},
};

use outweir_model::{FileId, SecretFile, pod_matches};
use outweir_policy::{Config, Tail, Where, host_covers, parse_net};
use outweir_sensor_linux::{KernelConfig, KernelRule, Sensor, WatchedFile};

use crate::{
    Paths,
    containers::{self, Container},
    pods,
};

/// Old addresses stay allowed this long, since programs hold on to them.
const GRACE: Duration = Duration::from_secs(600);
/// How long an address heard for a rule like `*.example.com` stays allowed.
const WIDE_GRACE: Duration = Duration::from_secs(3600);
const MAX_FILES: usize = 4000;

/// Looks names up on its own thread, because a dead DNS server can take many seconds to give up on.
struct Lookups {
    ask: Sender<Vec<String>>,
    answer: Receiver<Option<(String, Vec<IpAddr>)>>,
    /// Batches still being looked up.
    waiting: u32,
}

impl Default for Lookups {
    fn default() -> Self {
        let (ask, names) = channel::<Vec<String>>();
        let (tx, answer) = channel();
        std::thread::spawn(move || {
            for batch in names {
                for n in batch {
                    let found = (n.as_str(), 0).to_socket_addrs();
                    let ips = found.map(|a| a.map(|a| a.ip()).collect()).unwrap_or_default();
                    if tx.send(Some((n, ips))).is_err() {
                        return;
                    }
                }
                // Marks the end of a batch.
                let _ = tx.send(None);
            }
        });
        Self { ask, answer, waiting: 0 }
    }
}

impl Lookups {
    fn ask(&mut self, names: Vec<String>) {
        if !names.is_empty() && self.ask.send(names).is_ok() {
            self.waiting += 1;
        }
    }

    fn answers(&mut self, patience: Duration) -> Vec<(String, Vec<IpAddr>)> {
        let end = Instant::now() + patience;
        let mut out = vec![];
        while self.waiting > 0 {
            match self.answer.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok(Some(a)) => out.push(a),
                Ok(None) => self.waiting -= 1,
                Err(_) => break,
            }
        }
        out
    }
}

#[derive(Default)]
pub struct Resolver {
    lookups: Lookups,
    hosts: HashMap<String, HashMap<IpAddr, Instant>>,
    next_lookup: Option<Instant>,
    file_ids: HashMap<PathBuf, u32>,
    /// The last list that could be read.
    containers: Vec<Container>,
    pub files: HashMap<u32, SecretFile>,
    /// Only answers from these are believed.
    pub servers: Vec<IpAddr>,
    /// Each rule by name as it last went to the kernel, without an address.
    by_host: Vec<(String, KernelRule)>,
    /// Files that run code later and exist, by what the kernel calls them.
    pub autorun_files: HashMap<FileId, String>,
    /// For each `autorun` entry in the config, the programs that may change its files.
    pub autorun_writers: Vec<Vec<FileId>>,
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
    /// Uses an answer some program just received, so a rule keeps up with a name whose addresses rotate.
    /// Returns the rules that the new addresses need. The program that asked may connect within microseconds, so these
    /// go to the kernel at once, ahead of the full refresh that follows.
    pub fn heard(&mut self, name: &str, ips: &[IpAddr]) -> Vec<KernelRule> {
        let now = Instant::now();
        let mut rules = vec![];
        for (host, known) in self.hosts.iter_mut().filter(|(host, _)| host_covers(host, name)) {
            for ip in ips.iter().filter(|ip| known.insert(**ip, now).is_none()) {
                let shapes = self.by_host.iter().filter(|(h, _)| h == host);
                rules.extend(shapes.map(|(_, r)| KernelRule {
                    net: *ip,
                    prefix: if ip.is_ipv4() { 32 } else { 128 },
                    ..*r
                }));
            }
        }
        rules
    }

    /// True for names the config already trusts, so their lookups aren't studied.
    pub fn expects(config: &Config, name: &str) -> bool {
        let under = |d: &String| name == d || name.strip_suffix(d.as_str()).is_some_and(|rest| rest.ends_with('.'));
        config.dns_ignore.iter().any(under) || config.rule.iter().filter_map(|r| r.to.host.as_ref()).any(|h| h == name)
    }

    fn lookup(&mut self, config: &Config, problems: &mut Vec<String>) {
        let names: HashSet<&String> = config.rule.iter().filter_map(|r| r.to.host.as_ref()).collect();
        self.hosts.retain(|n, _| names.contains(n));
        let mut new = false;
        for n in &names {
            // Listed even before an answer arrives, so `heard` can fill it in.
            new |= !self.hosts.contains_key(*n);
            self.hosts.entry((*n).clone()).or_default();
        }
        let now = Instant::now();
        if new || (self.lookups.waiting == 0 && self.next_lookup.is_none_or(|t| t <= now)) {
            // The names under a domain can't be listed, so those rules only learn from the lookups of other programs.
            self.lookups
                .ask(names.into_iter().filter(|n| !n.starts_with('*')).cloned().collect());
            self.next_lookup = Some(now + Duration::from_secs(30));
        }
        // New rules should work at once if DNS is healthy, but a dead server must not hold up the agent.
        let patience = if new { Duration::from_secs(3) } else { Duration::ZERO };
        for (name, ips) in self.lookups.answers(patience) {
            if let Some(known) = self.hosts.get_mut(&name) {
                known.extend(ips.into_iter().map(|ip| (ip, Instant::now())));
            }
        }
        for (name, ips) in &mut self.hosts {
            if name.starts_with('*') {
                // Nothing asks again for these, and a program may keep an answer for a while before it connects.
                ips.retain(|_, seen| seen.elapsed() < WIDE_GRACE);
                continue;
            }
            let newest = ips.values().max().copied();
            // Keep the last known answers if name lookups are failing altogether.
            ips.retain(|_, seen| newest.is_some_and(|n| n.duration_since(*seen) < GRACE));
            if ips.is_empty() {
                problems.push(format!("cannot look up {name}, so rules for it allow nothing yet"));
            }
        }
    }

    pub fn resolve(&mut self, config: &Config, sensor: &mut Sensor, paths: &Paths) -> (KernelConfig, Vec<String>) {
        let mut problems = vec![];
        let mut out = KernelConfig {
            manage_ports: config.manage_ports.clone(),
            watch_env: config.env.iter().any(|e| !e.names.is_empty()),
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
        self.servers = nameservers();
        if config.allow_resolvers {
            out.rules.extend(
                self.servers
                    .iter()
                    .map(|&ip| open(ip, if ip.is_ipv4() { 32 } else { 128 }, Some(53))),
            );
        }
        if config.rule.iter().any(|r| r.who.container.is_some() || r.to.container.is_some()) {
            match containers::list(&paths.engines) {
                Ok(c) => self.containers = c,
                Err(e) => problems.push(format!("container rules may be out of date: {e:#}")),
            }
        }
        let mut by_host = vec![];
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
            let mut units = vec![None];
            if let Some(name) = &r.who.unit {
                units = vec![unit_id(&paths.cgroup, name)];
                if units == [None] {
                    problems.push(format!("rule \"{}\" is inactive: {name} is not running", r.name));
                    continue;
                }
            }
            if let Some(name) = &r.who.container {
                let running = self.containers.iter().filter(|c| c.matches(name));
                units = running.filter_map(|c| c.cgroup(&paths.cgroup)).map(Some).collect();
                if units.is_empty() {
                    problems.push(format!("rule \"{}\" is inactive: container {name} is not running", r.name));
                }
            }
            if let Some(name) = &r.who.pod {
                let running = pods::list(&paths.pods).into_iter().filter(|p| pod_matches(name, &p.name));
                units = running.filter_map(|p| p.cgroup(&paths.cgroup)).map(Some).collect();
                if units.is_empty() {
                    problems.push(format!("rule \"{}\" is inactive: pod {name} is not running here", r.name));
                }
            }
            let whole = |ip: &IpAddr| (*ip, if ip.is_ipv4() { 32 } else { 128 });
            let nets: Vec<(IpAddr, u8)> = match &r.to {
                Where { host: Some(h), .. } => self.hosts.get(h).into_iter().flatten().map(|(ip, _)| whole(ip)).collect(),
                Where { net: Some(n), .. } => parse_net(n).into_iter().collect(),
                Where { container: Some(name), .. } => {
                    let targets = self.containers.iter().filter(|c| c.matches(name));
                    let ips: Vec<_> = targets.flat_map(|c| &c.ips).map(whole).collect();
                    if ips.is_empty() {
                        problems.push(format!("rule \"{}\" is inactive: container {name} has no address", r.name));
                    }
                    ips
                }
                _ => vec![],
            };
            if let Some(host) = &r.to.host {
                let blank = |&unit| KernelRule {
                    exe,
                    unit,
                    port: r.to.port,
                    proto: r.to.proto.map(|p| p as u8),
                    net: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    prefix: 0,
                };
                by_host.extend(units.iter().map(|u| (host.clone(), blank(u))));
            }
            for unit in units {
                out.rules.extend(nets.iter().map(|&(net, prefix)| KernelRule {
                    exe,
                    unit,
                    port: r.to.port,
                    proto: r.to.proto.map(|p| p as u8),
                    net,
                    prefix,
                }));
            }
        }
        self.by_host = by_host;
        self.watches(config, sensor, &mut out, &mut problems);
        self.autoruns(config, sensor, &mut out);
        out.packet_ok = config.packet_programs.iter().filter_map(|p| sensor.identify(p).ok()).collect();
        (out, problems)
    }

    fn autoruns(&mut self, config: &Config, sensor: &mut Sensor, out: &mut KernelConfig) {
        self.autorun_files.clear();
        self.autorun_writers.clear();
        for a in &config.autorun {
            let writers = a.writers.iter().filter_map(|p| sensor.identify(p).ok()).collect();
            self.autorun_writers.push(writers);
            let list = match a.tail() {
                Some(Tail::File(name)) => (&mut out.autorun_names, name),
                Some(Tail::Folder(name)) => (&mut out.autorun_dirs, name),
                None => continue,
            };
            if !list.0.iter().any(|n| n == list.1) {
                list.0.push(list.1.to_string());
            }
            // Searching every folder under a home would take too long, so those are known by name alone.
            if a.path.contains("**") {
                continue;
            }
            for path in glob::glob(&a.path).into_iter().flatten().flatten() {
                if self.autorun_files.len() >= MAX_FILES {
                    break;
                }
                if let Some(id) = path.is_file().then(|| sensor.identify(&path).ok()).flatten() {
                    self.autorun_files.insert(id, path.display().to_string());
                }
            }
        }
        out.autorun_names.sort();
        out.autorun_dirs.sort();
        out.autorun_files = self.autorun_files.keys().copied().collect();
        out.autorun_files.sort_by_key(|f| (f.dev, f.ino));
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
                    refuse: w.refuse,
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
        let p = std::env::temp_dir().join(format!("outweir-keys-{}", std::process::id()));
        fs::write(
            &p,
            "[default]\naws_secret = hunter2\nexport API_KEY=hunter3\n# note\nhunter4\npass word!=x\n",
        )
        .unwrap();
        assert_eq!(key_names(&p), ["default", "aws_secret", "API_KEY"]);
        fs::remove_file(p).unwrap();
    }
}
