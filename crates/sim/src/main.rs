//! Pretends to be an agent, so the app can be built and tested on any machine.
//! Usage: outweir-sim SOCKET [busy|empty|trouble]
use std::{
    collections::HashSet,
    io::{BufRead, BufReader, Write},
    os::unix::net::{UnixListener, UnixStream},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use outweir_model::{Mode, suspect};
use outweir_policy::{Config, suggest};
use outweir_protocol::{Learned, Request, Response, Status};
use outweir_sim::Story;

struct Sim {
    story: Story,
    started: Instant,
    mode: Mode,
    config: String,
    resolved: HashSet<String>,
    /// Destinations answered with no.
    refused: HashSet<String>,
    undo: Option<(Mode, String, Instant)>,
}

impl Sim {
    fn change(&mut self, mode: Mode, config: String, within: Option<u64>) -> Response {
        let old = (self.mode, std::mem::replace(&mut self.config, config));
        self.mode = mode;
        let Some(s) = within else {
            self.undo = None;
            return Response::Done("Active and saved.".into());
        };
        // As in the agent, a second change keeps the original safe point.
        let (mode, config) = self.undo.take().map_or(old, |(m, c, _)| (m, c));
        self.undo = Some((mode, config, Instant::now() + Duration::from_secs(s)));
        Response::Done(format!("Active. Run `outweir confirm` within {s} seconds to keep it."))
    }

    fn go_back(&mut self) {
        if let Some((mode, config, _)) = self.undo.take() {
            (self.mode, self.config) = (mode, config);
        }
    }

    fn answer(&mut self, request: Request) -> Result<Response> {
        if self.undo.as_ref().is_some_and(|(_, _, at)| *at <= Instant::now()) {
            self.go_back();
        }
        let age = self.started.elapsed().as_secs();
        let config = Config::parse(&self.config)?;
        Ok(match request {
            Request::Status => Response::Status(Status {
                mode: self.mode,
                rules: config.rule.len(),
                watched_files: if self.story == Story::Empty { 0 } else { 14 },
                lost_events: 0,
                lost_urgent_events: 0,
                limited_events: 0,
                unsent_alerts: u32::from(self.story == Story::Trouble) * 3,
                alert_error: (self.story == Story::Trouble).then(|| "email: connection refused by smtp.example.com:465".into()),
                confirm_seconds_left: self
                    .undo
                    .as_ref()
                    .map(|(_, _, at)| at.saturating_duration_since(Instant::now()).as_secs()),
                problems: self.story.problems(),
                questions: if self.mode == Mode::Ask {
                    let mut list = self.story.questions(age);
                    list.retain(|q| !self.refused.contains(&q.dest) && !config.covers(&q.program, &q.place, &q.dest));
                    list
                } else {
                    vec![]
                },
            }),
            Request::Incidents | Request::Export => {
                let mut list = self.story.incidents(age);
                list.iter_mut().for_each(|i| i.resolved = self.resolved.contains(&i.id));
                Response::Incidents(list)
            }
            Request::Resolve { id, resolved: true } => {
                self.resolved.insert(id);
                Response::Done("Marked as dealt with.".into())
            }
            Request::Resolve { id, .. } => {
                self.resolved.remove(&id);
                Response::Done("Open again.".into())
            }
            Request::Learned => {
                let incidents = self.story.incidents(age);
                let row = |(program, place, dest, count): (&str, &str, &str, u64)| Learned {
                    program: program.into(),
                    place: place.into(),
                    dest: dest.into(),
                    count: count + age * count / 400,
                    incident: suspect(&incidents, dest).map(|i| i.id.clone()),
                    refused: self.refused.contains(dest),
                };
                Response::Learned(
                    self.story
                        .learned()
                        .iter()
                        .copied()
                        .filter(|(p, l, d, _)| !config.covers(p, l, d))
                        .map(row)
                        .collect(),
                )
            }
            Request::Config => Response::Config(self.config.clone()),
            Request::Apply { config, confirm_within } => {
                let mode = Config::parse(&config)?.mode;
                self.change(mode, config, confirm_within)
            }
            Request::Mode { mode, confirm_within } => self.change(mode, self.config.clone(), confirm_within),
            Request::Confirm if self.undo.take().is_some() => Response::Done("Saved.".into()),
            Request::Undo if self.undo.is_some() => {
                self.go_back();
                Response::Done("Went back to the previous rules.".into())
            }
            Request::Confirm | Request::Undo => Response::Error("nothing is waiting".into()),
            Request::Answer { id, allow } => {
                let list = self.story.questions(u64::MAX);
                let q = list.iter().find(|q| q.id == id).context("that question is no longer open")?;
                if allow {
                    let rule = suggest(&q.program, &q.place, &q.dest).context("no safe rule can be written for this one")?;
                    self.config = format!("{}\n\n{}", self.config.trim_end(), rule.text());
                } else {
                    self.refused.insert(q.dest.clone());
                }
                Response::Done("Done.".into())
            }
            Request::MaliciousPackage(_) | Request::ExploitedPackages(_) => Response::Done("Recorded.".into()),
            Request::Try => Response::Error("the simulator has no agent to try".into()),
        })
    }
}

fn serve(mut stream: UnixStream, sim: &Mutex<Sim>) -> Result<()> {
    let mut line = String::new();
    BufReader::new(stream.try_clone()?).read_line(&mut line)?;
    let mut sim = sim.lock().unwrap_or_else(PoisonError::into_inner);
    let reply = serde_json::from_str(&line).map_err(anyhow::Error::from).and_then(|r| sim.answer(r));
    let mut out = serde_json::to_vec(&reply.unwrap_or_else(|e| Response::Error(format!("{e:#}"))))?;
    out.push(b'\n');
    Ok(stream.write_all(&out)?)
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let socket = args.next().context("usage: outweir-sim SOCKET [busy|empty|trouble]")?;
    let story = Story::named(args.next().as_deref().unwrap_or("busy"))?;
    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)?;
    let sim = Arc::new(Mutex::new(Sim {
        mode: story.mode(),
        config: story.config().into(),
        story,
        started: Instant::now(),
        resolved: HashSet::new(),
        refused: HashSet::new(),
        undo: None,
    }));
    println!("pretending to be an agent on {socket}");
    for stream in listener.incoming().flatten() {
        if let Err(e) = serve(stream, &sim) {
            eprintln!("{e:#}");
        }
    }
    Ok(())
}
