//! `outweir`: talks to the agent on this machine, and checks packages without it.
// `println!` panics when the reader has gone, as in `outweir packages | head`. These stop quietly instead.
macro_rules! print {
    ($($arg:tt)*) => { $crate::out(format_args!($($arg)*), false) };
}
macro_rules! println {
    ($($arg:tt)*) => { $crate::out(format_args!($($arg)*), true) };
}

mod ai;
mod packages;
mod secrets;
mod suggest;
mod trial;
mod update;

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use outweir_client::{call_local, relay};
use outweir_model::{Incident, Mode, Severity};
use outweir_protocol::{Question, Request, Response, SOCKET, Status};

pub const CONFIG: &str = "/etc/outweir/outweir.toml";
const HELP: &str = "\
outweir status              What is protected, and any problems
outweir incidents           Recent incidents
outweir show ID             What was read, where it went, what to rotate
outweir resolve ID          Mark it as dealt with. New activity opens it again.
outweir export              Every incident as JSON, for your records
outweir explain ID          Ask your AI provider about an incident. Shows what is sent first.
outweir learned             Destinations seen without a rule
outweir suggest [--ai]      Turn those into rules for you to review, and list unwatched secret files
outweir mode MODE [--now]   learn, guard, ask, enforce or isolate
outweir questions           What Ask mode is blocking until you decide
outweir allow ID            Allow it from now on, by adding a rule
outweir refuse ID           Keep blocking it, and don't ask again
outweir apply FILE [--now]  Try a new config
outweir config              Show the config in use
outweir confirm             Keep the last change
outweir undo                Go back
outweir try                 See a block happen, with a made-up secret and an address that nothing answers
outweir packages [DIR]      Look for malicious and vulnerable packages. Needs no agent.
                            --system checks what apt or dnf installed instead
                            --all lists minor problems too
outweir update [--install]  Look for a newer Outweir and check its signatures. --install replaces this one.

Changes undo themselves after 5 minutes unless confirmed. --now skips that.
Isolating takes effect at once and is kept.";

fn out(text: std::fmt::Arguments, line: bool) {
    use std::io::Write;
    let mut to = std::io::stdout().lock();
    let done = to.write_fmt(text).and_then(|()| if line { to.write_all(b"\n") } else { Ok(()) });
    match done {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => std::process::exit(0),
        Err(e) => {
            eprintln!("outweir: can't write the output: {e}");
            std::process::exit(1)
        }
    }
}

fn socket() -> PathBuf {
    std::env::var_os("OUTWEIR_SOCKET").map_or_else(|| SOCKET.into(), PathBuf::from)
}

fn call(request: &Request) -> Result<Response> {
    call_local(&socket(), request)
}

fn level(i: &Incident) -> &'static str {
    if i.severity == Severity::Critical { "CRITICAL" } else { "warning" }
}

fn status(s: &Status) {
    println!("Mode      {:?}", s.mode);
    println!("Rules     {}", s.rules);
    println!("Watching  {} files", s.watched_files);
    if s.lost_events + s.lost_urgent_events > 0 {
        println!(
            "Lost      {} events, {} of them urgent",
            s.lost_events + s.lost_urgent_events,
            s.lost_urgent_events
        );
    }
    if s.limited_events > 0 {
        println!("Skipped   {} events from programs making too many at once", s.limited_events);
    }
    if s.unsent_alerts > 0 {
        println!("Alerts    {} unsent. {}", s.unsent_alerts, s.alert_error.as_deref().unwrap_or(""));
    }
    if let Some(n) = s.confirm_seconds_left {
        println!("Pending   undoes itself in {n} s unless you run `outweir confirm`");
    }
    if !s.questions.is_empty() {
        println!("Waiting   {} blocked until you answer. See `outweir questions`.", s.questions.len());
    }
    for p in &s.problems {
        println!("Problem   {p}");
    }
}

fn questions(list: &[Question]) {
    if list.is_empty() {
        println!("Nothing is waiting for an answer.");
    }
    for q in list {
        let place = if q.place.is_empty() {
            String::new()
        } else {
            format!(" in {}", q.place)
        };
        println!("{:<12} {}{place}  ->  {}  ({} tries)", q.id, q.program, q.dest, q.count);
        if let Some(why) = &q.cannot {
            println!("{:<12} {why}", "");
        }
    }
}

fn main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("packages") => return packages::run(&args[1..]),
        Some("update") => return update::run(&args[1..]),
        Some("release") => return update::release(&args[1..]),
        // The app runs this on a server, through SSH.
        Some("rpc") => return relay(&socket(), std::io::stdin().lock(), std::io::stdout().lock()),
        Some(ai::WORKER) => return ai::worker(),
        Some("try") => return trial::run(),
        Some(trial::ACT) => return trial::act(&args[1..]),
        _ => {}
    }
    let mut flag = |name: &str| args.iter().position(|a| a == name).map(|i| args.remove(i)).is_some();
    let (yes, with_ai) = (flag("--yes"), flag("--ai"));
    let now = args.iter().position(|a| a == "--now").map(|i| args.remove(i)).is_some();
    let confirm_within = (!now).then_some(300);
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let request = match words[..] {
        ["status"] | ["questions"] => Request::Status,
        ["incidents"] | ["show" | "explain", _] => Request::Incidents,
        ["export"] => Request::Export,
        ["learned"] | ["suggest"] => Request::Learned,
        ["mode", m] => {
            let mode: Mode = serde_json::from_value(m.into()).context("the modes are learn, guard, ask, enforce and isolate")?;
            Request::Mode {
                mode,
                confirm_within: confirm_within.filter(|_| mode != Mode::Isolate),
            }
        }
        ["apply", file] => Request::Apply {
            config: std::fs::read_to_string(file)?,
            confirm_within,
        },
        ["allow" | "refuse", id] => Request::Answer {
            id: id.into(),
            allow: words[0] == "allow",
        },
        ["confirm"] => Request::Confirm,
        ["undo"] => Request::Undo,
        ["config"] => Request::Config,
        ["resolve" | "reopen", id] => Request::Resolve {
            id: id.into(),
            resolved: words[0] == "resolve",
        },
        _ => {
            println!("{HELP}");
            return Ok(());
        }
    };
    match call(&request)? {
        Response::Status(s) if words[..] == ["questions"] => questions(&s.questions),
        Response::Status(s) => status(&s),
        Response::Incidents(list) => match words[..] {
            ["show", id] => print!("{}", list.iter().find(|i| i.id == id).context("no incident with that ID")?.report()),
            ["explain", id] => ai::explain(list.iter().find(|i| i.id == id).context("no incident with that ID")?, yes)?,
            ["export"] => println!("{}", serde_json::to_string_pretty(&list)?),
            _ if list.is_empty() => println!("No incidents."),
            _ => list.iter().for_each(|i| {
                println!(
                    "{:<9} {:<16} {:<18} {}{}",
                    level(i),
                    i.id,
                    i.result(),
                    i.title,
                    if i.resolved { " (dealt with)" } else { "" }
                )
            }),
        },
        Response::Learned(list) if list.is_empty() => println!("Nothing yet. Every connection so far has a rule."),
        Response::Learned(list) if words[..] == ["suggest"] => suggest::print(&list, with_ai, yes)?,
        Response::Learned(list) => list.iter().for_each(|l| println!("{:>7}  {}  ->  {}", l.count, l.who(), l.dest)),
        Response::Config(text) => print!("{text}"),
        Response::Done(text) => println!("{text}"),
        Response::Error(e) => bail!(e),
    }
    Ok(())
}
