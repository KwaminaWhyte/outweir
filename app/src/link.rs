//! Keeps one machine's picture up to date from a background thread.
use std::{
    sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel},
    time::Duration,
};

use anyhow::{Result, bail};
use futures::channel::mpsc::UnboundedSender;
use sluice_client::{Client, Target};
use sluice_model::{Incident, Mode};
use sluice_policy::Config;
use sluice_protocol::{Learned, Request, Response, Status};

/// Long enough to notice a mistake, short enough to get back into a server it cut off.
const TRIAL: u64 = 300;

#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub status: Status,
    /// Newest first.
    pub incidents: Vec<Incident>,
    pub learned: Vec<Learned>,
    pub config: String,
}

impl Snapshot {
    /// The incident that stops `dest` from being allowed. None once it is dealt with.
    pub fn theft(&self, dest: &str) -> Option<&str> {
        let id = self.learned.iter().find(|l| l.dest == dest)?.incident.as_deref()?;
        // One too old to be in the list counts as open.
        let resolved = self.incidents.iter().any(|i| i.id == id && i.resolved);
        (!resolved).then_some(id)
    }
}

#[derive(Debug, PartialEq)]
pub enum Job {
    Mode(Mode),
    /// Replaces the whole config.
    Apply(String),
    /// Adds rules to whatever the config is by then.
    Add(String),
    Keep,
    Undo,
    /// Marks an incident as dealt with, or opens it again.
    Resolve(String, bool),
    /// Ask mode: allow it from now on, or keep blocking it.
    Answer(String, bool),
}

pub enum News {
    Data(Box<Snapshot>),
    /// The machine can't be reached, and why.
    Lost(String),
    /// What came of a job.
    Did(Result<(), String>),
}

fn ask(client: &mut Client, request: &Request) -> Result<Response> {
    match client.call(request)? {
        Response::Error(e) => bail!(e),
        reply => Ok(reply),
    }
}

fn snapshot(client: &mut Client) -> Result<Snapshot> {
    let Response::Status(status) = ask(client, &Request::Status)? else {
        bail!("unexpected answer")
    };
    let Response::Incidents(mut incidents) = ask(client, &Request::Incidents)? else {
        bail!("unexpected answer")
    };
    let Response::Learned(learned) = ask(client, &Request::Learned)? else {
        bail!("unexpected answer")
    };
    let Response::Config(config) = ask(client, &Request::Config)? else {
        bail!("unexpected answer")
    };
    incidents.sort_by_key(|i| (i.resolved, std::cmp::Reverse(i.updated)));
    Ok(Snapshot {
        status,
        incidents,
        learned,
        config,
    })
}

fn perform(client: &mut Client, job: Job) -> Result<()> {
    let request = match job {
        Job::Keep => Request::Confirm,
        Job::Undo => Request::Undo,
        Job::Answer(id, allow) => Request::Answer { id, allow },
        Job::Resolve(id, resolved) => Request::Resolve { id, resolved },
        // A break-in is no time for a countdown.
        Job::Mode(mode) => Request::Mode {
            mode,
            confirm_within: (mode != Mode::Isolate).then_some(TRIAL),
        },
        Job::Apply(config) => Request::Apply {
            config,
            confirm_within: Some(TRIAL),
        },
        Job::Add(rules) => {
            let Response::Config(old) = ask(client, &Request::Config)? else {
                bail!("unexpected answer")
            };
            let config = format!("{}\n\n{rules}", old.trim_end());
            Config::parse(&config)?;
            Request::Apply {
                config,
                confirm_within: Some(TRIAL),
            }
        }
    };
    ask(client, &request)?;
    Ok(())
}

fn run(id: usize, target: Target, jobs: &Receiver<Job>, out: &UnboundedSender<(usize, News)>) {
    let usual = Duration::from_secs(if matches!(target, Target::Local(_)) { 2 } else { 4 });
    let mut client = Client::new(target);
    let (mut last, mut wait) = (None, usual);
    loop {
        let news = match snapshot(&mut client) {
            Ok(s) => {
                wait = usual;
                (last.as_ref() != Some(&s)).then(|| {
                    last = Some(s.clone());
                    News::Data(Box::new(s))
                })
            }
            Err(e) => {
                last = None;
                wait = (wait * 2).min(Duration::from_secs(30));
                Some(News::Lost(format!("{e:#}")))
            }
        };
        if news.is_some_and(|n| out.unbounded_send((id, n)).is_err()) {
            return;
        }
        let did = match jobs.recv_timeout(wait) {
            Ok(job) => perform(&mut client, job),
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        let news = News::Did(did.map_err(|e| format!("{e:#}")));
        if out.unbounded_send((id, news)).is_err() {
            return;
        }
    }
}

/// Starts the thread for one machine. Tests pass their own.
pub type Start = fn(usize, Target, UnboundedSender<(usize, News)>) -> Sender<Job>;

/// Ends when the returned sender is dropped.
pub fn start(id: usize, target: Target, out: UnboundedSender<(usize, News)>) -> Sender<Job> {
    let (tx, rx) = channel();
    std::thread::spawn(move || run(id, target, &rx, &out));
    tx
}
