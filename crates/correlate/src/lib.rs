//! Turns events into incidents. Every incident can say why it exists.
mod uploads;

use std::collections::{BTreeMap, HashMap};

use outweir_model::{Event, Exposure, Incident, Kind, SecretFile, Severity};

pub use uploads::{KEEP_HOURS, Row, Uploads};

const MAX_OPEN: usize = 4096;
const MAX_LIST: usize = 50;
const TRY_ADVICE: &str = "This came from `outweir try`. Nothing real was read, so there is nothing to replace.";

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Key {
    Theft(u64),
    Blocked(String, String),
    Tunnel(String, String),
    Upload(String, String, u64),
    Refused(String, String),
    Autorun(String, String),
}

#[derive(Default)]
struct Reads {
    files: Vec<SecretFile>,
    programs: Vec<String>,
    places: Vec<String>,
}

#[derive(Default)]
pub struct Engine {
    reads: BTreeMap<u64, Reads>,
    open: HashMap<Key, Incident>,
    lost_urgent: bool,
}

#[derive(Debug, PartialEq)]
pub struct Change {
    pub incident: Incident,
    /// True for a new incident or one that got worse.
    pub alert: bool,
}

fn add(list: &mut Vec<String>, item: String) {
    if list.len() < MAX_LIST && !list.contains(&item) {
        list.push(item);
    }
}

fn add_place(list: &mut Vec<String>, e: &Event) {
    if let Some(p) = &e.place {
        add(list, p.clone());
    }
}

fn add_target(list: &mut Vec<String>, e: &Event) {
    match (e.dest, &e.domain) {
        (Some(d), name) => add(list, d.describe(name.as_deref())),
        (None, Some(domain)) => add(list, format!("{domain} (hidden in name lookups)")),
        _ => {}
    }
}

fn advice(path: &str) -> &'static str {
    let has = |s: &str| path.contains(s);
    if has("/.aws/") {
        "Deactivate the AWS access keys in this file, then create new ones."
    } else if has("/.ssh/") {
        "Remove this key from authorized_keys and Git hosts, then generate a new one."
    } else if has("/.kube/") {
        "Revoke this cluster credential and issue a new kubeconfig."
    } else if has(".npmrc") {
        "Revoke the npm token and check your packages for unexpected releases."
    } else if path.starts_with("environment variable ") {
        "Change this secret at the service that issued it, then update it everywhere the environment is set."
    } else {
        "Replace every credential in this file at the service that issued it."
    }
}

fn made_up(f: &SecretFile) -> bool {
    f.path.rsplit('/').next() == Some(outweir_model::TRY_SECRET)
}

/// `outweir try` reads only the made-up secret. That is shown as a test, and as a warning so nobody is woken by it.
fn label_test(i: &mut Incident) {
    if i.files.is_empty() || !i.files.iter().all(made_up) {
        return;
    }
    i.severity = Severity::Warning;
    i.title = format!("Test: {}", i.title);
    i.advice = vec![TRY_ADVICE.into()];
}

impl Engine {
    pub fn events_lost(&mut self) {
        self.lost_urgent = true;
    }

    pub fn on_event(&mut self, e: &Event, now: u64, file: impl Fn(u32) -> Option<SecretFile>) -> Option<Change> {
        if matches!(e.kind, Kind::SecretRead | Kind::CopyRead) {
            return self.on_read(e, now, file);
        }
        if e.taint == 0 {
            return match e.kind {
                Kind::DnsTunnel => Some(self.warn(
                    Key::Tunnel(e.program.clone(), e.domain.clone().unwrap_or_default()),
                    'd',
                    "A program may be sending data inside name lookups",
                    "If you trust this domain, add it to `dns_ignore` in the config.",
                    e,
                    now,
                )),
                Kind::Upload => {
                    let dest = e.domain.clone().or(e.dest.map(|d| d.to_string())).unwrap_or_default();
                    // One alert a day for the same program and destination.
                    Some(self.warn(
                        Key::Upload(e.program.clone(), dest, now / 86400),
                        'u',
                        "A program sent far more data than usual",
                        "If this is expected, nothing is needed: it becomes part of what is normal. If not, stop the program and check what it read.",
                        e,
                        now,
                    ))
                }
                _ if e.denied => self.on_plain_block(e, now),
                _ => None,
            };
        }
        if let Some(r) = self.reads.get_mut(&e.taint) {
            add(&mut r.programs, e.program.clone());
            add_place(&mut r.places, e);
        }
        // A rule covers this destination, so it isn't treated as theft.
        if e.approved {
            return None;
        }
        let key = Key::Theft(e.taint);
        let fresh = !self.open.contains_key(&key);
        let i = self.theft(e, now);
        let before = i.exposure;
        add(&mut i.programs, e.program.clone());
        add_place(&mut i.places, e);
        add_target(&mut i.destinations, e);
        if e.denied {
            i.blocked += 1;
            i.exposure = i.exposure.max(Some(Exposure::ReadSendBlocked));
        } else {
            if matches!(e.kind, Kind::Send | Kind::DnsTunnel) {
                i.bytes_sent += e.bytes;
            }
            let smallest = i.files.iter().map(|f| f.size).min().unwrap_or(1).max(1);
            let level = if i.bytes_sent >= smallest {
                Exposure::Likely
            } else {
                Exposure::Possible
            };
            i.exposure = i.exposure.max(Some(level));
        }
        i.title = match i.exposure {
            Some(Exposure::Likely) => "A program read a secret and sent data to an unapproved destination",
            Some(Exposure::Possible) => "A program read a secret and contacted an unapproved destination",
            _ => "A program read a secret, and its attempt to send data was blocked",
        }
        .into();
        label_test(i);
        Some(Change {
            alert: fresh || i.exposure > before,
            incident: i.clone(),
        })
    }

    /// A program that isn't one of a file's readers tried to open it, where the watch refuses that.
    fn on_refused(&mut self, e: &Event, now: u64, path: &str) -> Change {
        let key = Key::Refused(e.program.clone(), path.into());
        let mut change = self.warn(
            key.clone(),
            'r',
            "A program was refused a secret file",
            &format!(
                "{path}: only this file's `readers` may open it. If this program should, add it to them. If not, find out what started it."
            ),
            e,
            now,
        );
        if let Some(i) = self.open.get_mut(&key) {
            i.blocked += 1;
            change.incident = i.clone();
        }
        change
    }

    fn on_read(&mut self, e: &Event, now: u64, file: impl Fn(u32) -> Option<SecretFile>) -> Option<Change> {
        // Refused before it was marked, so there is no read to remember.
        if e.denied && e.taint == 0 {
            let path = file(e.file)?.path;
            return Some(self.on_refused(e, now, &path));
        }
        while self.reads.len() >= MAX_OPEN && !self.reads.contains_key(&e.taint) {
            self.reads.pop_first();
        }
        let r = self.reads.entry(e.taint).or_default();
        add(&mut r.programs, e.program.clone());
        add_place(&mut r.places, e);
        let found = (e.kind == Kind::SecretRead).then(|| file(e.file)).flatten()?;
        let decoy = found.decoy;
        if r.files.len() < MAX_LIST && !r.files.iter().any(|f| f.path == found.path) {
            r.files.push(found.clone());
        }
        // Without BPF LSM the program was ended as it opened the file. It stays marked, so the read is kept too.
        if e.denied {
            return Some(self.on_refused(e, now, &found.path));
        }
        if let Some(i) = self.open.get_mut(&Key::Theft(e.taint)) {
            if !i.files.contains(&found) && i.files.len() < MAX_LIST {
                if !made_up(&found) {
                    // A real secret after the made-up one: no longer a test.
                    i.severity = Severity::Critical;
                    i.advice.retain(|a| a != TRY_ADVICE);
                    i.advice.push(format!("{}: {}", found.path, advice(&found.path)));
                }
                i.files.push(found);
                i.updated = now;
                return Some(Change {
                    incident: i.clone(),
                    alert: false,
                });
            }
            return None;
        }
        if !decoy {
            return None;
        }
        let i = self.theft(e, now);
        i.title = "A program read a decoy secret that nothing should use".into();
        Some(Change {
            incident: i.clone(),
            alert: true,
        })
    }

    /// A process holds a secret kept in its environment, matched by name. Like a file read, this is a
    /// theft only once the process sends to an unapproved destination; here it records which names are
    /// at stake so a later report names them. `e.taint` is the mark the agent set on the process.
    pub fn on_env_held(&mut self, e: &Event, now: u64, names: &[String]) -> Option<Change> {
        while self.reads.len() >= MAX_OPEN && !self.reads.contains_key(&e.taint) {
            self.reads.pop_first();
        }
        let secrets: Vec<SecretFile> = names
            .iter()
            .map(|n| SecretFile {
                path: format!("environment variable {n}"),
                size: 0,
                keys: vec![n.clone()],
                decoy: false,
            })
            .collect();
        let r = self.reads.entry(e.taint).or_default();
        add(&mut r.programs, e.program.clone());
        add_place(&mut r.places, e);
        for s in &secrets {
            if r.files.len() < MAX_LIST && !r.files.iter().any(|f| f.path == s.path) {
                r.files.push(s.clone());
            }
        }
        // If a theft is already open for this mark, add the names and their rotation advice to it.
        if let Some(i) = self.open.get_mut(&Key::Theft(e.taint)) {
            let mut changed = false;
            for s in secrets {
                if i.files.len() < MAX_LIST && !i.files.iter().any(|f| f.path == s.path) {
                    i.advice.push(format!("{}: {}", s.path, advice(&s.path)));
                    i.files.push(s);
                    changed = true;
                }
            }
            if changed {
                i.updated = now;
                return Some(Change {
                    incident: i.clone(),
                    alert: false,
                });
            }
        }
        None
    }

    fn theft(&mut self, e: &Event, now: u64) -> &mut Incident {
        self.make_room();
        let empty = Reads::default();
        let reads = self.reads.get(&e.taint).unwrap_or(&empty);
        let lost = self.lost_urgent;
        let i = self.open.entry(Key::Theft(e.taint)).or_insert_with(|| Incident {
            id: format!("{now:x}-{:04x}", e.taint & 0xffff),
            started: now,
            updated: now,
            severity: Severity::Critical,
            title: String::new(),
            programs: reads.programs.clone(),
            files: reads.files.clone(),
            destinations: vec![],
            bytes_sent: 0,
            blocked: 0,
            exposure: None,
            advice: reads
                .files
                .iter()
                .filter(|f| !f.decoy)
                .map(|f| format!("{}: {}", f.path, advice(&f.path)))
                .collect(),
            places: reads.places.clone(),
            resolved: false,
            incomplete: reads.files.is_empty(),
        });
        i.updated = now;
        i.incomplete |= lost;
        i
    }

    fn on_plain_block(&mut self, e: &Event, now: u64) -> Option<Change> {
        let target = e
            .dest
            .map_or_else(|| outweir_model::RAW_SOCKET.to_string(), |d| d.describe(e.domain.as_deref()));
        let key = Key::Blocked(e.program.clone(), target.clone());
        let fresh = !self.open.contains_key(&key);
        self.make_room();
        let i = self.open.entry(key).or_insert_with(|| Incident {
            id: format!("{now:x}-b{:04x}", e.pid & 0xffff),
            started: now,
            updated: now,
            severity: Severity::Warning,
            title: "A connection without a rule was blocked".into(),
            programs: vec![e.program.clone()],
            files: vec![],
            destinations: vec![target],
            bytes_sent: 0,
            blocked: 0,
            exposure: None,
            advice: vec!["If this is expected, add a rule for it.".into()],
            places: vec![],
            resolved: false,
            incomplete: false,
        });
        i.blocked += 1;
        add_place(&mut i.places, e);
        i.updated = now;
        Some(Change {
            incident: i.clone(),
            alert: fresh,
        })
    }

    /// A program that isn't one of its writers opened or replaced a file that runs code later.
    /// `how` says which, because an open for writing doesn't prove a write.
    pub fn on_autorun(&mut self, program: &str, pid: u32, place: Option<String>, path: &str, how: &str, now: u64) -> Change {
        let key = Key::Autorun(program.into(), path.into());
        let fresh = !self.open.contains_key(&key);
        self.make_room();
        let i = self.open.entry(key).or_insert_with(|| Incident {
            id: format!("{now:x}-a{:04x}", pid & 0xffff),
            started: now,
            updated: now,
            severity: Severity::Warning,
            title: "A program may have changed a file that runs code later".into(),
            programs: vec![program.into()],
            files: vec![],
            destinations: vec![],
            bytes_sent: 0,
            blocked: 0,
            exposure: None,
            advice: vec![],
            places: vec![],
            resolved: false,
            incomplete: false,
        });
        let line = format!(
            "{path} {how}. It runs by itself later, so look at what it holds now. If this program is meant to change it, add it to that entry's `writers`."
        );
        add(&mut i.advice, line);
        if let Some(p) = place {
            add(&mut i.places, p);
        }
        i.updated = now;
        Change {
            incident: i.clone(),
            alert: fresh,
        }
    }

    /// `kind` keeps IDs from different detectors apart.
    fn warn(&mut self, key: Key, kind: char, title: &str, advice: &str, e: &Event, now: u64) -> Change {
        let fresh = !self.open.contains_key(&key);
        self.make_room();
        let i = self.open.entry(key).or_insert_with(|| Incident {
            id: format!("{now:x}-{kind}{:04x}", e.pid & 0xffff),
            started: now,
            updated: now,
            severity: Severity::Warning,
            title: title.into(),
            programs: vec![e.program.clone()],
            files: vec![],
            destinations: vec![],
            bytes_sent: 0,
            blocked: 0,
            exposure: None,
            advice: vec![advice.into()],
            places: vec![],
            resolved: false,
            incomplete: false,
        });
        add_place(&mut i.places, e);
        add_target(&mut i.destinations, e);
        i.bytes_sent += e.bytes;
        i.updated = now;
        Change {
            incident: i.clone(),
            alert: fresh,
        }
    }

    fn make_room(&mut self) {
        if self.open.len() < MAX_OPEN {
            return;
        }
        // Warnings leave before thefts, so a flood of blocks can't push out a real incident.
        let oldest = self
            .open
            .iter()
            .min_by_key(|(_, i)| (i.severity, i.updated))
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest {
            self.open.remove(&k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use outweir_model::Dest;

    fn event(kind: Kind, taint: u64, denied: bool, bytes: u64) -> Event {
        let dest = matches!(kind, Kind::Connect).then(|| Dest {
            ip: "203.0.113.4".parse().unwrap(),
            port: 443,
            proto: 6,
        });
        Event {
            kind,
            taint,
            pid: 9,
            ppid: 1,
            uid: 0,
            program: "/usr/bin/node x.js".into(),
            dest,
            domain: None,
            group: 0,
            place: None,
            bytes,
            file: 1,
            denied,
            approved: false,
        }
    }

    fn secret(decoy: bool) -> impl Fn(u32) -> Option<SecretFile> {
        move |_| {
            Some(SecretFile {
                path: "/root/.aws/credentials".into(),
                size: 100,
                keys: vec![],
                decoy,
            })
        }
    }

    #[test]
    fn a_refused_read_is_one_warning_for_each_program_and_file() {
        let mut g = Engine::default();
        let mut e = event(Kind::SecretRead, 0, true, 0);
        let c = g.on_event(&e, 1, secret(false)).unwrap();
        assert!(c.alert);
        assert_eq!((c.incident.severity, c.incident.blocked), (Severity::Warning, 1));
        assert!(c.incident.files.is_empty() && c.incident.advice[0].starts_with("/root/.aws/credentials: "));
        let c = g.on_event(&e, 2, secret(false)).unwrap();
        assert_eq!((c.alert, c.incident.blocked), (false, 2));
        // Ended instead of refused: it was marked, so what it does next still counts as theft.
        e.taint = 5;
        assert_eq!(g.on_event(&e, 3, secret(false)).unwrap().incident.blocked, 3);
        let c = g.on_event(&event(Kind::Connect, 5, true, 0), 4, secret(false)).unwrap();
        assert_eq!((c.incident.severity, c.incident.files.len()), (Severity::Critical, 1));
    }

    #[test]
    fn a_changed_autorun_file_is_one_warning_for_each_program_and_file() {
        let mut g = Engine::default();
        let c = g.on_autorun(
            "/usr/bin/node x.js",
            9,
            Some("api.service".into()),
            "/home/ama/.bashrc",
            "was opened for writing",
            1,
        );
        assert!(c.alert && c.incident.severity == Severity::Warning && c.incident.places == ["api.service"]);
        assert!(c.incident.advice[0].starts_with("/home/ama/.bashrc was opened for writing."));
        let c = g.on_autorun(
            "/usr/bin/node x.js",
            9,
            None,
            "/home/ama/.bashrc",
            "was replaced by a file moved onto it",
            2,
        );
        assert_eq!((c.alert, c.incident.advice.len()), (false, 2));
        assert!(
            g.on_autorun("/usr/bin/node x.js", 9, None, "/home/ama/.zshrc", "was opened for writing", 3)
                .alert
        );
    }

    #[test]
    fn a_read_alone_is_not_an_incident() {
        assert!(
            Engine::default()
                .on_event(&event(Kind::SecretRead, 5, false, 0), 1, secret(false))
                .is_none()
        );
    }

    #[test]
    fn blocked_then_leaked_gets_worse_and_alerts_twice() {
        let mut g = Engine::default();
        g.on_event(&event(Kind::SecretRead, 5, false, 0), 1, secret(false));
        let a = g.on_event(&event(Kind::Connect, 5, true, 0), 2, secret(false)).unwrap();
        assert!(a.alert && a.incident.exposure == Some(Exposure::ReadSendBlocked));
        assert!(a.incident.advice[0].contains("AWS"));
        assert!(!g.on_event(&event(Kind::Connect, 5, true, 0), 3, secret(false)).unwrap().alert);
        let b = g.on_event(&event(Kind::Send, 5, false, 500), 4, secret(false)).unwrap();
        assert!(b.alert && b.incident.exposure == Some(Exposure::Likely) && b.incident.id == a.incident.id);
    }

    #[test]
    fn too_few_bytes_is_only_possible() {
        let mut g = Engine::default();
        g.on_event(&event(Kind::SecretRead, 5, false, 0), 1, secret(false));
        let c = g.on_event(&event(Kind::Send, 5, false, 20), 2, secret(false)).unwrap();
        assert_eq!(c.incident.exposure, Some(Exposure::Possible));
    }

    #[test]
    fn decoy_read_alerts_at_once() {
        let c = Engine::default()
            .on_event(&event(Kind::SecretRead, 5, false, 0), 1, secret(true))
            .unwrap();
        assert!(c.alert && c.incident.severity == Severity::Critical);
    }

    #[test]
    fn a_flood_of_blocks_cannot_evict_a_theft() {
        let mut g = Engine::default();
        g.on_event(&event(Kind::SecretRead, 5, false, 0), 1, secret(false));
        g.on_event(&event(Kind::Connect, 5, true, 0), 1, secret(false));
        for n in 0..MAX_OPEN + 50 {
            let mut e = event(Kind::Connect, 0, true, 0);
            e.program = format!("/tmp/{n}");
            g.on_event(&e, 2, secret(false));
        }
        assert!(g.open.len() <= MAX_OPEN && g.open.contains_key(&Key::Theft(5)));
    }
}
