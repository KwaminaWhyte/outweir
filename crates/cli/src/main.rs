//! `sluice`: talks to the agent on this machine, and checks packages without it.
mod ai;
mod packages;
mod suggest;

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use sluice_client::{call_local, relay};
use sluice_model::{Exposure, Incident, Mode, Severity};
use sluice_protocol::{Request, Response, SOCKET, Status};

pub const CONFIG: &str = "/etc/sluice/sluice.toml";
const HELP: &str = "\
sluice status              What is protected, and any problems
sluice incidents           Recent incidents
sluice show ID             What was read, where it went, what to rotate
sluice explain ID          Ask your AI provider about an incident. Shows what is sent first.
sluice learned             Destinations seen without a rule
sluice suggest [--ai]      Turn those into rules for you to review
sluice mode MODE [--now]   learn, guard, enforce or isolate
sluice apply FILE [--now]  Try a new config
sluice config              Show the config in use
sluice confirm             Keep the last change
sluice undo                Go back
sluice packages [DIR]      Look for malicious and vulnerable packages. Needs no agent.
                           --all lists minor problems too

Changes undo themselves after 5 minutes unless confirmed. --now skips that.
Isolating takes effect at once and is kept.";

fn socket() -> PathBuf {
    std::env::var_os("SLUICE_SOCKET").map_or_else(|| SOCKET.into(), PathBuf::from)
}

fn call(request: &Request) -> Result<Response> {
    call_local(&socket(), request)
}

fn exposure(i: &Incident) -> &'static str {
    match i.exposure {
        Some(Exposure::Likely) => "Likely exposed",
        Some(Exposure::Possible) => "Possibly exposed",
        Some(Exposure::ReadSendBlocked) => "Read, send blocked",
        None => "No known secret",
    }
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
        println!("Pending   undoes itself in {n} s unless you run `sluice confirm`");
    }
    for p in &s.problems {
        println!("Problem   {p}");
    }
}

fn show(i: &Incident) {
    println!("{}  {}\n{}\n", level(i), i.id, i.title);
    if i.incomplete {
        println!("Some events are missing, so this may not be the full picture.\n");
    }
    println!("Result    {}", exposure(i));
    println!(
        "Sent      {}{} bytes{}, {} attempts blocked",
        if i.bytes_sent > 0 { "at least " } else { "" },
        i.bytes_sent,
        if i.files.is_empty() { "" } else { " after the read" },
        i.blocked
    );
    i.programs.iter().for_each(|p| println!("Program   {p}"));
    i.destinations.iter().for_each(|d| println!("To        {d}"));
    for f in &i.files {
        let keys = if f.keys.is_empty() {
            String::new()
        } else {
            format!(" ({})", f.keys.join(", "))
        };
        println!("Read      {}{keys}{}", f.path, if f.decoy { " [decoy]" } else { "" });
    }
    if !i.advice.is_empty() {
        println!("\nWhat to do");
        i.advice.iter().for_each(|a| println!("  {a}"));
    }
}

fn main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("packages") => return packages::run(&args[1..]),
        // The app runs this on a server, through SSH.
        Some("rpc") => return relay(&socket(), std::io::stdin().lock(), std::io::stdout().lock()),
        Some(ai::WORKER) => return ai::worker(),
        _ => {}
    }
    let mut flag = |name: &str| args.iter().position(|a| a == name).map(|i| args.remove(i)).is_some();
    let (yes, with_ai) = (flag("--yes"), flag("--ai"));
    let now = args.iter().position(|a| a == "--now").map(|i| args.remove(i)).is_some();
    let confirm_within = (!now).then_some(300);
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let request = match words[..] {
        ["status"] => Request::Status,
        ["incidents"] | ["show" | "explain", _] => Request::Incidents,
        ["learned"] | ["suggest"] => Request::Learned,
        ["mode", m] => {
            let mode: Mode = serde_json::from_value(m.into()).context("the modes are learn, guard, enforce and isolate")?;
            Request::Mode {
                mode,
                confirm_within: confirm_within.filter(|_| mode != Mode::Isolate),
            }
        }
        ["apply", file] => Request::Apply {
            config: std::fs::read_to_string(file)?,
            confirm_within,
        },
        ["confirm"] => Request::Confirm,
        ["undo"] => Request::Undo,
        ["config"] => Request::Config,
        _ => {
            println!("{HELP}");
            return Ok(());
        }
    };
    match call(&request)? {
        Response::Status(s) => status(&s),
        Response::Incidents(list) => match words[..] {
            ["show", id] => show(list.iter().find(|i| i.id == id).context("no incident with that ID")?),
            ["explain", id] => ai::explain(list.iter().find(|i| i.id == id).context("no incident with that ID")?, yes)?,
            _ if list.is_empty() => println!("No incidents."),
            _ => list
                .iter()
                .for_each(|i| println!("{:<9} {:<16} {:<18} {}", level(i), i.id, exposure(i), i.title)),
        },
        Response::Learned(list) if list.is_empty() => println!("Nothing yet. Every connection so far has a rule."),
        Response::Learned(list) if words[..] == ["suggest"] => suggest::print(&list, with_ai, yes)?,
        Response::Learned(list) => list.iter().for_each(|l| println!("{:>7}  {}  ->  {}", l.count, l.program, l.dest)),
        Response::Config(text) => print!("{text}"),
        Response::Done(text) => println!("{text}"),
        Response::Error(e) => bail!(e),
    }
    Ok(())
}
