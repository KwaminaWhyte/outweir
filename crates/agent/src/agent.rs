//! The main loop. One thread owns the sensor, so rule changes can't race.
use std::{
    collections::HashMap,
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError, mpsc::channel},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use sluice_alert::{Alert, channels};
use sluice_correlate::Engine;
use sluice_model::{Event, Kind, Mode, Severity};
use sluice_policy::{Alerts, Config};
use sluice_protocol::{Learned, Request, Response, Status};
use sluice_sensor_linux::{KernelConfig, Lost, Sensor};
use sluice_store::{Seen, Store};

use crate::{Paths, resolve::Resolver, server};

const TICK: Duration = Duration::from_millis(50);
const REFRESH: Duration = Duration::from_secs(5);
const MAX_SEEN: usize = 10_000;

#[derive(Clone)]
struct Active {
    text: String,
    config: Config,
    /// Set by `sluice mode`, and wins over the file until the next `apply`.
    mode: Option<Mode>,
}

impl Active {
    fn mode(&self) -> Mode {
        self.mode.unwrap_or(self.config.mode)
    }
}

struct Agent {
    paths: Paths,
    sensor: Sensor,
    resolver: Resolver,
    store: Store,
    engine: Engine,
    active: Active,
    /// What to return to, and when, unless the change is confirmed.
    undo: Option<(Active, Instant)>,
    pushed: KernelConfig,
    problems: Vec<String>,
    seen: HashMap<Seen, u64>,
    lost: Lost,
    alerts: Arc<Mutex<Alerts>>,
    machine: String,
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

fn open_packet_sockets() -> usize {
    fs::read_to_string("/proc/net/packet").map_or(0, |t| t.lines().count().saturating_sub(1))
}

pub fn run(paths: Paths) -> Result<()> {
    let text = fs::read_to_string(&paths.config).with_context(|| format!("cannot read {}", paths.config.display()))?;
    let config = Config::parse(&text).with_context(|| format!("{} is invalid", paths.config.display()))?;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&paths.state)?;
    let db = paths.state.join("sluice.db");
    let store = Store::open(&db)?;
    let mode = store.setting("mode")?.and_then(|m| serde_json::from_str(&m).ok());
    let active = Active { text, config, mode };
    let sensor = Sensor::load(&paths.pins, active.mode(), paths.lsm)?;
    let alerts = Arc::new(Mutex::new(active.config.alerts.clone()));
    let machine = fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap_or_default()
        .trim()
        .to_string();
    let mut agent = Agent {
        paths,
        sensor,
        resolver: Resolver::default(),
        store,
        engine: Engine::default(),
        active,
        undo: None,
        pushed: KernelConfig::default(),
        problems: vec![],
        seen: HashMap::new(),
        lost: Lost::default(),
        alerts: alerts.clone(),
        machine,
    };
    agent.refresh()?;
    agent.sensor.go_live(&agent.paths.cgroup)?;
    deliver(db, alerts);
    let (tx, calls) = channel();
    server::start(&agent.paths.socket, tx)?;
    println!("sluiced is running in {:?} mode", agent.active.mode());

    let (mut next_refresh, mut next_prune) = (Instant::now() + REFRESH, Instant::now());
    loop {
        if let Ok((request, reply)) = calls.recv_timeout(TICK) {
            let answer = agent.handle(request).unwrap_or_else(|e| Response::Error(format!("{e:#}")));
            let _ = reply.send(answer);
        }
        agent.drain();
        if agent.undo.as_ref().is_some_and(|(_, at)| *at <= Instant::now()) {
            eprintln!("change was not confirmed, going back");
            report(agent.roll_back());
        }
        if next_refresh <= Instant::now() {
            next_refresh = Instant::now() + REFRESH;
            report(agent.refresh());
            report(agent.flush());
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
                    match sluice_alert::send(&alerts, &q.channel, &alert) {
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
        let (want, mut problems) = self.resolver.resolve(&self.active.config, &mut self.sensor, &self.paths.cgroup);
        if want != self.pushed {
            self.sensor.configure(&want)?;
            self.pushed = want;
        }
        if !self.sensor.lsm {
            problems.push("BPF LSM is off, so refused packet sockets end the program, and refused sends stall instead of failing".into());
        }
        let packet = open_packet_sockets();
        if packet > 0 && self.active.mode() >= Mode::Enforce {
            problems.push(format!("{packet} packet sockets were already open and are not controlled"));
        }
        self.problems = problems;
        Ok(())
    }

    fn drain(&mut self) {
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
        for e in events {
            report(self.on_event(&e));
        }
    }

    fn on_event(&mut self, e: &Event) -> Result<()> {
        if let Some(d) = e.dest.filter(|_| !e.approved && matches!(e.kind, Kind::Connect | Kind::Datagram)) {
            let key = Seen {
                program: e.program.clone(),
                dest: d.to_string(),
            };
            if self.seen.len() < MAX_SEEN || self.seen.contains_key(&key) {
                *self.seen.entry(key).or_default() += 1;
            }
        }
        let files = &self.resolver.files;
        let Some(change) = self.engine.on_event(e, now(), |id| files.get(&id).cloned()) else {
            return Ok(());
        };
        self.store.save_incident(&change.incident)?;
        let alerts = &self.active.config.alerts;
        if change.alert && change.incident.severity >= alerts.min_severity.unwrap_or(Severity::Warning) {
            let body = serde_json::to_string(&Alert::new(&change.incident, &self.machine))?;
            for c in channels(alerts) {
                self.store.queue(c, &body, now())?;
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

    fn persist(&self) -> Result<()> {
        write_atomic(&self.paths.config, &self.active.text)?;
        let mode = self.active.mode.map(|m| serde_json::to_string(&m)).transpose()?;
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
                format!("Active. Run `sluice confirm` within {s} seconds to keep it.")
            }
            None => {
                self.persist()?;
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
                })
            }
            Request::Incidents => Response::Incidents(self.store.incidents(100)?),
            Request::Learned => {
                self.flush()?;
                let rows = self.store.observed()?;
                Response::Learned(
                    rows.into_iter()
                        .map(|(s, count)| Learned {
                            program: s.program,
                            dest: s.dest,
                            count,
                        })
                        .collect(),
                )
            }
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
            Request::Confirm => {
                if self.undo.is_none() {
                    return Ok(Response::Error("nothing is waiting to be confirmed".into()));
                }
                self.persist()?;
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
