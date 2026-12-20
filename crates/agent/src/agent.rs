//! The main loop. One thread owns the sensor, so rule changes can't race.
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError, mpsc::channel},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use outweir_alert::{Alert, SMS, channels};
use outweir_correlate::{Engine, Uploads};
use outweir_dns::{Names, Source, Tunnels};
use outweir_model::{Dest, Event, Incident, Kind, Mode, Severity, TRY_SECRET, suspect};
use outweir_policy::{Alerts, Config, Watch, suggest};
use outweir_protocol::{ExploitedPackage, Learned, MaliciousPackage, Request, Response, Status};
use outweir_sensor_linux::{DnsPacket, FileChange, HeldEnv, How, KernelConfig, KernelRule, Lost, Sensor};
use outweir_store::{Seen, Store};

use crate::{
    Paths,
    autorun::Mounts,
    places::Places,
    questions::Questions,
    resolve::Resolver,
    server::{self, Call},
};

const TICK: Duration = Duration::from_millis(50);
const REFRESH: Duration = Duration::from_secs(5);
const COUNT_UPLOADS: Duration = Duration::from_secs(10);
const SETTLE: Duration = Duration::from_millis(100);
/// Keeps one reply to a size the other side accepts.
const MAX_EXPORT: u32 = 5000;
/// Starts the ID of a warning about an outdated system package.
const OUTDATED: &str = "sys-";
const MAX_SEEN: usize = 10_000;
/// How long the made-up secret of `outweir try` stays watched.
const TRY_FOR: Duration = Duration::from_secs(60);
const TRY_TEXT: &str = "[default]\naws_secret_access_key = MADE-UP-FOR-OUTWEIR-TRY\n";

#[derive(Clone)]
struct Active {
    text: String,
    config: Config,
    /// Set by `outweir mode`, and wins over the file until the next `apply`.
    mode: Option<Mode>,
}

impl Active {
    fn mode(&self) -> Mode {
        self.mode.unwrap_or(self.config.mode)
    }

    fn with_rule(&self, rule: &str) -> Result<Self> {
        let text = format!("{}\n\n{rule}", self.text.trim_end());
        Ok(Self {
            config: Config::parse(&text)?,
            text,
            mode: self.mode,
        })
    }
}

struct Agent {
    paths: Paths,
    sensor: Sensor,
    resolver: Resolver,
    store: Store,
    engine: Engine,
    names: Names,
    places: Places,
    mounts: Mounts,
    tunnels: Tunnels,
    uploads: Uploads,
    questions: Questions,
    active: Active,
    /// What to return to, and when, unless the change is confirmed.
    undo: Option<(Active, Instant)>,
    pushed: KernelConfig,
    problems: Vec<String>,
    seen: HashMap<Seen, u64>,
    lost: Lost,
    alerts: Arc<Mutex<Alerts>>,
    /// When texts were queued in the last 24 hours.
    texts: RefCell<VecDeque<u64>>,
    machine: String,
    /// While `outweir try` runs.
    try_until: Option<Instant>,
    /// Next mark to hand a process found holding a secret in its environment.
    env_taint: u64,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let temp = path.with_extension("new");
    let _ = fs::remove_file(&temp);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    fs::rename(&temp, path)?;
    Ok(())
}

/// The variable names in an environment block, taking only the `KEY` before each `=`. Values are never read out.
fn env_names(blob: &[u8]) -> std::collections::HashSet<String> {
    blob.split(|&b| b == 0)
        .filter_map(|entry| {
            let eq = entry.iter().position(|&b| b == b'=')?;
            std::str::from_utf8(&entry[..eq]).ok().map(str::to_string)
        })
        .collect()
}

/// Addresses behind one name change often, so the name alone makes a readable list.
fn seen_as(d: Dest, name: Option<&str>) -> String {
    name.map_or_else(|| d.to_string(), |n| format!("{n}:{} ({})", d.port, d.protocol()))
}

fn open_packet_sockets() -> usize {
    fs::read_to_string("/proc/net/packet").map_or(0, |t| t.lines().count().saturating_sub(1))
}

pub fn run(paths: Paths) -> Result<()> {
    let text = fs::read_to_string(&paths.config).with_context(|| format!("cannot read {}", paths.config.display()))?;
    let config = Config::parse(&text).with_context(|| format!("{} is invalid", paths.config.display()))?;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&paths.state)?;
    let db = paths.state.join("outweir.db");
    let store = Store::open(&db)?;
    let mode = store.setting("mode")?.and_then(|m| serde_json::from_str(&m).ok());
    let active = Active { text, config, mode };
    let sensor = Sensor::load(&paths.pins, active.mode(), paths.lsm)?;
    let alerts = Arc::new(Mutex::new(active.config.alerts.clone()));
    let machine = fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap_or_default()
        .trim()
        .to_string();
    let uploads = Uploads::load(store.uploads()?);
    let questions = Questions::new(store.refused()?);
    let mut agent = Agent {
        paths,
        sensor,
        resolver: Resolver::default(),
        store,
        engine: Engine::default(),
        names: Names::default(),
        places: Places::default(),
        mounts: Mounts::default(),
        tunnels: Tunnels::default(),
        uploads,
        questions,
        active,
        undo: None,
        pushed: KernelConfig::default(),
        problems: vec![],
        seen: HashMap::new(),
        lost: Lost::default(),
        alerts: alerts.clone(),
        texts: RefCell::default(),
        machine,
        try_until: None,
        // Marks the agent sets for env-held secrets. The high bit keeps them clear of the kernel's time-based ids.
        env_taint: 1 << 63,
    };
    agent.refresh()?;
    agent.sensor.go_live(&agent.paths.cgroup)?;
    deliver(db, alerts);
    let (tx, calls) = channel();
    server::wake_on_events(agent.sensor.wakers()?, tx.clone());
    server::start(&agent.paths.socket, tx)?;
    server::ready();
    println!("outweird is running in {:?} mode", agent.active.mode());

    let (mut next_refresh, mut next_prune, mut next_count) = (Instant::now() + REFRESH, Instant::now(), Instant::now());
    let (mut last_refresh, mut again) = (Instant::now(), false);
    loop {
        let call = calls.recv_timeout(TICK);
        // Before answering, so a reply always reflects what has already happened.
        agent.drain();
        if agent.sensor.started() && agent.follows_groups() {
            // Soon, but never so often that someone making cgroups in a loop keeps the agent busy.
            next_refresh = next_refresh.min(last_refresh + SETTLE);
            again = true;
        }
        if let Ok(Call::Ask(request, reply)) = call {
            let answer = agent.handle(request).unwrap_or_else(|e| Response::Error(format!("{e:#}")));
            let _ = reply.send(answer);
        }
        if agent.undo.as_ref().is_some_and(|(_, at)| *at <= Instant::now()) {
            eprintln!("change was not confirmed, going back");
            report(agent.roll_back());
        }
        if next_refresh <= Instant::now() {
            last_refresh = Instant::now();
            // A container gets its address a moment after it starts.
            next_refresh = last_refresh
                + if std::mem::take(&mut again) {
                    Duration::from_secs(1)
                } else {
                    REFRESH
                };
            report(agent.refresh());
            report(agent.flush());
        }
        if next_count <= Instant::now() {
            next_count = Instant::now() + COUNT_UPLOADS;
            report(agent.count_uploads());
        }
        if next_prune <= Instant::now() {
            next_prune = Instant::now() + Duration::from_secs(3600);
            report(agent.store.prune(now()));
        }
    }
}

fn report(r: Result<()>) {
    if let Err(e) = r {
        eprintln!("{e:#}");
    }
}

/// Sends queued alerts from its own thread, so a slow mail server delays nothing else.
fn deliver(db: PathBuf, config: Arc<Mutex<Alerts>>) {
    std::thread::spawn(move || {
        loop {
            let pass = || -> Result<()> {
                let store = Store::open(&db)?;
                for q in store.due(now())? {
                    let alerts = config.lock().unwrap_or_else(PoisonError::into_inner).clone();
                    let alert: Alert = serde_json::from_str(&q.body)?;
                    match outweir_alert::send(&alerts, &q.channel, &alert) {
                        Ok(()) => store.sent(q.id)?,
                        Err(e) => store.retry(&q, &format!("{}: {e:#}", q.channel), now())?,
                    }
                }
                Ok(())
            };
            report(pass());
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

impl Agent {
    fn refresh(&mut self) -> Result<()> {
        if self.try_until.is_some_and(|until| until <= Instant::now()) {
            self.try_until = None;
        }
        let with_try;
        let mut config = &self.active.config;
        if self.try_until.is_some() {
            let mut more = config.clone();
            more.watch.push(Watch {
                path: self.paths.state.join(TRY_SECRET).display().to_string(),
                readers: vec![],
                decoy: false,
                refuse: false,
            });
            with_try = more;
            config = &with_try;
        }
        let (want, mut problems) = self.resolver.resolve(config, &mut self.sensor, &self.paths);
        if want != self.pushed {
            self.sensor.configure(&want)?;
            self.pushed = want;
        }
        if !self.sensor.lsm {
            problems.push("BPF LSM is off, so refused packet sockets end the program, and refused sends stall instead of failing".into());
            if self.active.config.watch.iter().any(|w| w.refuse) {
                problems.push("BPF LSM is off, so a program refused a secret file is ended instead of getting an error".into());
            }
        }
        if !self.sensor.waits && self.active.config.rule.iter().any(|r| r.to.host.is_some()) {
            problems.push(
                "This kernel is older than 5.17, so under a rule by name the first connection to an address can be refused if it comes within a moment of the lookup".into(),
            );
        }
        if !self.sensor.splice {
            problems.push(
                "This kernel can't show data moved between programs with `splice`, so a secret passed on that way isn't followed".into(),
            );
        }
        let packet = open_packet_sockets();
        if packet > 0 && self.active.mode() >= Mode::Ask {
            problems.push(format!("{packet} packet sockets were already open and are not controlled"));
        }
        self.problems = problems;
        Ok(())
    }

    /// True if a rule depends on a service or container, whose kernel ID changes with every start.
    fn follows_groups(&self) -> bool {
        let rules = &self.active.config.rule;
        rules
            .iter()
            .any(|r| r.who.unit.is_some() || r.who.container.is_some() || r.who.pod.is_some() || r.to.container.is_some())
    }

    fn drain(&mut self) {
        // Names first, so the connections that follow can be labelled.
        let mut packets = vec![];
        self.sensor.drain_dns(|p| packets.push(p));
        for p in packets {
            match self.on_dns(&p) {
                // Straight to the kernel, where the program that asked may already be waiting to connect. A full
                // refresh here would keep the next answer waiting.
                Ok(rules) if !rules.is_empty() => match self.sensor.allow(&rules) {
                    Ok(()) => self.pushed.rules.extend(rules),
                    Err(e) => eprintln!("{e:#}"),
                },
                Ok(_) => {}
                Err(e) => eprintln!("{e:#}"),
            }
        }
        let mut events = vec![];
        self.sensor.drain(|e| events.push(e));
        match self.sensor.lost() {
            Ok(lost) => {
                if lost.urgent > self.lost.urgent {
                    self.engine.events_lost();
                }
                self.lost = lost;
            }
            Err(e) => eprintln!("{e:#}"),
        }
        for mut e in events {
            e.domain = e.dest.and_then(|d| self.names.get(e.pid, d.ip)).map(str::to_string);
            // Approved traffic is only ever counted, so it needs no name.
            if !e.approved || e.taint != 0 {
                e.place = self.place(e.group, e.pid);
            }
            report(self.on_event(&e));
        }
        for c in self.sensor.changes() {
            report(self.on_change(&c));
        }
        let mut held = vec![];
        self.sensor.drain_env(|h| held.push(h));
        for h in held {
            report(self.on_held(&h));
        }
    }

    /// A process was found holding one or more watched secrets in its environment. It is marked, so its
    /// outbound traffic is controlled like a secret reader's, and the names are kept for the exposure report.
    fn on_held(&mut self, h: &HeldEnv) -> Result<()> {
        if self.active.config.env.is_empty() {
            return Ok(());
        }
        let present = env_names(&h.env);
        // Take what we need from the config so the sensor can be borrowed mutably below.
        let blocks: Vec<(Vec<String>, Vec<PathBuf>)> = self
            .active
            .config
            .env
            .iter()
            .map(|e| (e.names.clone(), e.holders.clone()))
            .collect();
        let exe = self.sensor.identify(Path::new(&format!("/proc/{}/exe", h.pid))).ok();
        let mut names: Vec<String> = vec![];
        for (block_names, holders) in &blocks {
            // A program meant to hold these is not marked for them.
            if exe.is_some() && holders.iter().any(|p| self.sensor.identify(p).ok() == exe) {
                continue;
            }
            for n in block_names {
                if present.contains(n.as_str()) && !names.contains(n) {
                    names.push(n.clone());
                }
            }
        }
        if names.is_empty() {
            return Ok(());
        }
        let taint = self.env_taint;
        self.env_taint = self.env_taint.wrapping_add(1).max(1 << 63);
        self.sensor.mark(h.pid, taint)?;
        let place = self.place(0, h.pid);
        let e = Event {
            kind: Kind::SecretRead,
            taint,
            pid: h.pid,
            ppid: 0,
            uid: 0,
            program: h.program.clone(),
            dest: None,
            domain: None,
            group: 0,
            place,
            bytes: 0,
            file: 0,
            denied: false,
            approved: false,
        };
        if let Some(change) = self.engine.on_env_held(&e, now(), &names) {
            self.record(&change.incident, change.alert)?;
        }
        Ok(())
    }

    /// A file with the name of one that runs code later was opened for writing or put in place.
    fn on_change(&mut self, c: &FileChange) -> Result<()> {
        let known = self.resolver.autorun_files.get(&c.file).filter(|_| c.how == How::Opened);
        let paths = match known {
            Some(path) => vec![path.clone()],
            None if c.whole => self.mounts.paths(c.file.dev, &format!("/{}", c.names.join("/"))),
            None => vec![],
        };
        let entries = &self.active.config.autorun;
        let hit = paths.iter().find_map(|p| Some((p, entries.iter().position(|a| a.covers(p))?)));
        let Some((path, entry)) = hit else { return Ok(()) };
        if self.resolver.autorun_writers.get(entry).is_some_and(|w| w.contains(&c.exe)) {
            return Ok(());
        }
        let how = match c.how {
            How::Opened => "was opened for writing",
            How::Moved => "was replaced by a file moved onto it",
            How::Linked => "was made as a link to another file",
        };
        let path = path.clone();
        let place = self.place(c.group, c.pid);
        let change = self.engine.on_autorun(&c.program, c.pid, place, &path, how, now());
        self.record(&change.incident, change.alert)
    }

    fn place(&mut self, group: u64, pid: u32) -> Option<String> {
        self.places
            .name(group, pid, &self.paths.cgroup, &self.paths.engines, &self.paths.pods)
    }

    /// Returns the rules for addresses that rules by name just gained.
    fn on_dns(&mut self, p: &DnsPacket) -> Result<Vec<KernelRule>> {
        // Over TCP, two length bytes come first.
        let message = outweir_dns::parse(if p.tcp { p.data.get(2..).unwrap_or(&[]) } else { &p.data });
        if !p.query {
            let Some(m) = message.filter(|m| m.answer && self.resolver.servers.contains(&p.server)) else {
                return Ok(vec![]);
            };
            for ip in &m.addresses {
                self.names.learn(p.pid, *ip, &m.name);
            }
            return Ok(self.resolver.heard(&m.name, &m.addresses));
        }
        let name = message.as_ref().map(|m| m.name.as_str());
        if name.is_some_and(|n| Resolver::expects(&self.active.config, n)) {
            return Ok(vec![]);
        }
        let who = if p.taint == 0 {
            Source::Program(p.program.clone())
        } else {
            Source::Marked(p.taint)
        };
        // A two-byte TCP segment is only the length prefix.
        let raw = if name.is_none() && p.data.len() > 2 {
            p.data.len() as u64
        } else {
            0
        };
        let Some(found) = self.tunnels.check(who, name, raw, now()) else {
            return Ok(vec![]);
        };
        if p.taint != 0 {
            self.sensor.stop_dns(p.taint)?;
        }
        self.on_event(&Event {
            kind: Kind::DnsTunnel,
            taint: p.taint,
            pid: p.pid,
            ppid: 0,
            uid: 0,
            program: p.program.clone(),
            dest: None,
            domain: Some(found.domain),
            group: 0,
            place: None,
            bytes: found.bytes,
            file: 0,
            denied: false,
            approved: false,
        })?;
        Ok(vec![])
    }

    fn on_event(&mut self, e: &Event) -> Result<()> {
        let place = match e.kind {
            Kind::Connect | Kind::Datagram if !e.approved => e.dest.map(|d| seen_as(d, e.domain.as_deref())),
            Kind::RawSocket | Kind::PacketSocket => Some(outweir_model::RAW_SOCKET.into()),
            _ => None,
        };
        if let Some(dest) = place {
            let key = Seen {
                program: e.program.clone(),
                place: e.place.clone().unwrap_or_default(),
                dest,
            };
            if self.seen.len() < MAX_SEEN || self.seen.contains_key(&key) {
                *self.seen.entry(key).or_default() += 1;
            }
        }
        if self.asks(e)? {
            return Ok(());
        }
        let files = &self.resolver.files;
        let Some(change) = self.engine.on_event(e, now(), |id| files.get(&id).cloned()) else {
            return Ok(());
        };
        self.record(&change.incident, change.alert)
    }

    /// Ask mode: turns a refusal into a question. False when it has to be reported as usual:
    /// after a secret was read, or where data was stolen to, a quick yes would be dangerous.
    fn asks(&mut self, e: &Event) -> Result<bool> {
        let Some(dest) = e.dest.filter(|_| e.denied && e.taint == 0 && self.active.mode() == Mode::Ask) else {
            return Ok(false);
        };
        let seen = Seen {
            program: e.program.clone(),
            place: e.place.clone().unwrap_or_default(),
            dest: seen_as(dest, e.domain.as_deref()),
        };
        if self.questions.repeats(&seen, now()) {
            return Ok(true);
        }
        if self.questions.full() || self.theft(&seen.dest)?.is_some() {
            return Ok(false);
        }
        self.questions.ask(&seen, now());
        Ok(true)
    }

    /// An open critical incident that reached this destination.
    fn theft(&self, dest: &str) -> Result<Option<String>> {
        let mut incidents = self.store.incidents(MAX_EXPORT)?;
        incidents.retain(|i| !i.resolved);
        Ok(suspect(&incidents, dest).map(|i| i.id.clone()))
    }

    fn answer(&mut self, id: &str, allow: bool) -> Result<Response> {
        if !allow {
            let seen = self.questions.refuse(id).context("that question is no longer open")?;
            self.store.refuse(&seen)?;
            return Ok(Response::Done("It stays blocked, and won't be asked again.".into()));
        }
        let q = self.questions.get(id).context("that question is no longer open")?.clone();
        if let Some(incident) = self.theft(&q.dest)? {
            bail!("data may have been stolen this way, so deal with incident {incident} first");
        }
        let rule = suggest(&q.program, &q.place, &q.dest)
            .filter(|s| s.off.is_none())
            .context("no safe rule can be written for this one")?;
        // The saved rules, which differ from the active ones while a change is being tried.
        let saved = self.undo.as_ref().map_or(&self.active, |(a, _)| a).with_rule(&rule.text())?;
        let on_disk = fs::read_to_string(&self.paths.config)?;
        let expected = self.undo.as_ref().map_or(&self.active, |(a, _)| a);
        ensure!(
            on_disk == expected.text,
            "{} was edited by hand. Run `outweir apply` on it first, so your edits aren't lost",
            self.paths.config.display()
        );
        let next = self.active.with_rule(&rule.text())?;
        self.activate(next)?;
        self.persist(&saved)?;
        if let Some((safe, _)) = &mut self.undo {
            *safe = saved;
        }
        Ok(Response::Done(format!("Allowed from now on, with the rule \"{}\".", rule.name)))
    }

    fn record(&self, incident: &Incident, alert: bool) -> Result<()> {
        // It was dealt with, and now it has happened again.
        let again = self.store.incident(&incident.id)?.is_some_and(|i| i.resolved);
        self.store.save_incident(incident)?;
        let alerts = &self.active.config.alerts;
        if !alert && !again {
            return Ok(());
        }
        for c in channels(alerts, incident.severity) {
            let mut alert = Alert::new(incident, &self.machine);
            if c == SMS {
                let Some(last) = self.text_allowed(now()) else { continue };
                alert.last_text = last;
            }
            self.store.queue(c, &serde_json::to_string(&alert)?, now())?;
        }
        Ok(())
    }

    /// None once the day's texts are used up. True for the last one.
    fn text_allowed(&self, now: u64) -> Option<bool> {
        let max = self.active.config.alerts.sms.as_ref()?.max_per_day;
        let mut texts = self.texts.borrow_mut();
        while texts.front().is_some_and(|t| now.saturating_sub(*t) >= 86_400) {
            texts.pop_front();
        }
        if texts.len() >= max {
            return None;
        }
        texts.push_back(now);
        Some(texts.len() == max)
    }

    fn count_uploads(&mut self) -> Result<()> {
        let limit = self.active.config.upload_alert_mb.saturating_mul(1 << 20);
        for u in self.sensor.uploads()? {
            let domain = self.names.get(u.pid, u.dest.ip).map(str::to_string);
            let dest = seen_as(u.dest, domain.as_deref());
            let Some(bytes) = self.uploads.add(&u.program, &dest, u.bytes, u.approved, limit, now()) else {
                continue;
            };
            let place = self.place(u.group, u.pid);
            self.on_event(&Event {
                kind: Kind::Upload,
                taint: 0,
                pid: u.pid,
                ppid: 0,
                uid: 0,
                program: u.program,
                dest: Some(u.dest),
                domain,
                group: u.group,
                place,
                bytes,
                file: 0,
                denied: false,
                approved: u.approved,
            })?;
        }
        self.store.save_uploads(&self.uploads.unsaved())
    }

    /// The same package is found again every day, but only alerts the first time.
    fn on_package(&self, p: &MaliciousPackage) -> Result<()> {
        let mut h = DefaultHasher::new();
        (&p.package, &p.files).hash(&mut h);
        let id = format!("pkg-{:012x}", h.finish() >> 16);
        let known = self.store.incident(&id)?;
        let fresh = known.is_none();
        let incident = Incident {
            id,
            started: known.map_or_else(now, |k| k.started),
            updated: now(),
            severity: Severity::Critical,
            title: format!("A known malicious package is installed: {}", p.package),
            programs: vec![],
            files: vec![],
            destinations: vec![],
            bytes_sent: 0,
            blocked: 0,
            exposure: None,
            advice: vec![
                format!("Listed in: {}", p.files.join(", ")),
                format!("Read what it does: https://osv.dev/vulnerability/{}", p.report),
                "Remove it, then replace every credential this machine could reach. It may already have run.".into(),
            ],
            places: vec![],
            resolved: false,
            incomplete: false,
        };
        self.record(&incident, fresh)
    }

    /// One warning for each outdated package, closed again once it has been updated.
    fn on_outdated(&self, list: &[ExploitedPackage]) -> Result<()> {
        let mut open = vec![];
        for p in list {
            let mut h = DefaultHasher::new();
            (&p.name, &p.version).hash(&mut h);
            let id = format!("{OUTDATED}{:012x}", h.finish() >> 16);
            open.push(id.clone());
            // Someone may have decided to live with it, so a known one is left as it is.
            if self.store.incident(&id)?.is_some() {
                continue;
            }
            let incident = Incident {
                id,
                started: now(),
                updated: now(),
                severity: Severity::Warning,
                title: format!("{} has a security hole that attackers are known to use", p.name),
                programs: vec![],
                files: vec![],
                destinations: vec![],
                bytes_sent: 0,
                blocked: 0,
                exposure: None,
                advice: vec![
                    format!("Installed: {}. Update to {} or newer.", p.version, p.fixed),
                    format!("Read more: https://osv.dev/vulnerability/{}", p.notice),
                    "This doesn't mean the machine was attacked.".into(),
                ],
                places: vec![],
                resolved: false,
                incomplete: false,
            };
            self.record(&incident, true)?;
        }
        for mut i in self.store.incidents(MAX_EXPORT)? {
            if i.id.starts_with(OUTDATED) && !i.resolved && !open.contains(&i.id) {
                i.resolved = true;
                self.store.save_incident(&i)?;
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        let seen = std::mem::take(&mut self.seen);
        self.store.observe(seen.iter(), now())
    }

    /// Makes a config live. The file on disk only changes once it is confirmed.
    fn activate(&mut self, next: Active) -> Result<()> {
        let old = std::mem::replace(&mut self.active, next);
        let result = self.refresh().and_then(|()| self.sensor.set_mode(self.active.mode()));
        if result.is_err() {
            self.active = old;
            self.refresh()?;
            self.sensor.set_mode(self.active.mode())?;
        }
        *self.alerts.lock().unwrap_or_else(PoisonError::into_inner) = self.active.config.alerts.clone();
        result
    }

    fn persist(&self, config: &Active) -> Result<()> {
        write_atomic(&self.paths.config, &config.text)?;
        let mode = config.mode.map(|m| serde_json::to_string(&m)).transpose()?;
        self.store.set("mode", mode.as_deref())
    }

    fn change(&mut self, next: Active, confirm_within: Option<u64>) -> Result<Response> {
        // A second change keeps the original safe point.
        let safe = self.undo.take().map_or_else(|| self.active.clone(), |(a, _)| a);
        if let Err(e) = self.activate(next) {
            return Err(e.context("nothing was changed"));
        }
        Ok(Response::Done(match confirm_within {
            Some(s) => {
                let s = s.clamp(1, 3600);
                self.undo = Some((safe, Instant::now() + Duration::from_secs(s)));
                format!("Active. Run `outweir confirm` within {s} seconds to keep it.")
            }
            None => {
                self.persist(&self.active)?;
                "Active and saved.".into()
            }
        }))
    }

    fn roll_back(&mut self) -> Result<()> {
        match self.undo.take() {
            Some((old, _)) => self.activate(old),
            None => Ok(()),
        }
    }

    fn handle(&mut self, request: Request) -> Result<Response> {
        Ok(match request {
            Request::Status => {
                let (unsent_alerts, alert_error) = self.store.unsent()?;
                if self.active.mode() != Mode::Ask {
                    self.questions.clear();
                }
                let rules = &self.active.config;
                let questions = self.questions.open(now(), |q| rules.covers(&q.program, &q.place, &q.dest));
                Response::Status(Status {
                    mode: self.active.mode(),
                    rules: self.active.config.rule.len(),
                    watched_files: self.pushed.watched.len(),
                    lost_events: self.lost.routine,
                    lost_urgent_events: self.lost.urgent,
                    limited_events: self.lost.limited,
                    unsent_alerts,
                    alert_error,
                    confirm_seconds_left: self
                        .undo
                        .as_ref()
                        .map(|(_, t)| t.saturating_duration_since(Instant::now()).as_secs()),
                    problems: self.problems.clone(),
                    questions,
                })
            }
            Request::Incidents => Response::Incidents(self.store.incidents(100)?),
            Request::Export => Response::Incidents(self.store.incidents(MAX_EXPORT)?),
            Request::Learned => {
                self.flush()?;
                let rows = self.store.observed()?;
                let incidents = self.store.incidents(MAX_EXPORT)?;
                Response::Learned(
                    rows.into_iter()
                        .filter(|(s, _)| !self.active.config.covers(&s.program, &s.place, &s.dest))
                        .map(|(s, count)| Learned {
                            incident: suspect(&incidents, &s.dest).map(|i| i.id.clone()),
                            refused: self.questions.refused(&s),
                            program: s.program,
                            place: s.place,
                            dest: s.dest,
                            count,
                        })
                        .collect(),
                )
            }
            Request::Config => Response::Config(self.active.text.clone()),
            Request::Apply { config, confirm_within } => {
                let parsed = Config::parse(&config)?;
                self.change(
                    Active {
                        text: config,
                        config: parsed,
                        mode: None,
                    },
                    confirm_within,
                )?
            }
            Request::Mode { mode, confirm_within } => self.change(
                Active {
                    mode: Some(mode),
                    ..self.active.clone()
                },
                confirm_within,
            )?,
            Request::Answer { id, allow } => self.answer(&id, allow)?,
            Request::Try => {
                let file = self.paths.state.join(TRY_SECRET);
                // Written once: a new file would be a different one to the kernel.
                if !file.is_file() {
                    write_atomic(&file, TRY_TEXT)?;
                }
                self.try_until = Some(Instant::now() + TRY_FOR);
                self.refresh()?;
                Response::Done(file.display().to_string())
            }
            Request::MaliciousPackage(p) => {
                self.on_package(&p)?;
                Response::Done("Recorded.".into())
            }
            Request::ExploitedPackages(list) => {
                self.on_outdated(&list)?;
                Response::Done("Recorded.".into())
            }
            Request::Resolve { id, resolved } => {
                let mut incident = self.store.incident(&id)?.context("no incident with that ID")?;
                incident.resolved = resolved;
                self.store.save_incident(&incident)?;
                Response::Done(if resolved { "Marked as dealt with." } else { "Open again." }.into())
            }
            Request::Confirm => {
                if self.undo.is_none() {
                    return Ok(Response::Error("nothing is waiting to be confirmed".into()));
                }
                self.persist(&self.active)?;
                self.undo = None;
                Response::Done("Saved.".into())
            }
            Request::Undo => {
                if self.undo.is_none() {
                    return Ok(Response::Error("nothing is waiting to be undone".into()));
                }
                self.roll_back()?;
                Response::Done("Went back to the previous rules.".into())
            }
        })
    }
}
