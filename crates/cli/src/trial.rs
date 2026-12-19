//! `outweir try`: shows protection working, with a made-up secret and an address that nothing answers.
use std::{
    net::{SocketAddr, TcpStream},
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use outweir_model::{Incident, Mode, TRY_SECRET};
use outweir_protocol::{Request, Response};

/// In a range kept for examples (RFC 5737), so nothing is there to receive anything.
const NOWHERE: &str = "192.0.2.1:9";
/// Starts the helper that does the reading. Not for people to type.
pub const ACT: &str = "try-act";
const REFUSED: i32 = 0;
const LET_THROUGH: i32 = 3;

/// The helper: reads the made-up secret, then tries to connect out. It is the one that gets marked, so the
/// program the user started can still talk to the agent afterwards.
pub fn act(args: &[String]) -> Result<()> {
    let file = args.first().context("the file to read")?;
    let secret = std::fs::read(file).with_context(|| format!("cannot read {file}"))?;
    drop(secret);
    let to: SocketAddr = NOWHERE.parse()?;
    let refused = TcpStream::connect_timeout(&to, Duration::from_secs(2)).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
    std::process::exit(if refused { REFUSED } else { LET_THROUGH })
}

fn recorded(file: &str, since: u64) -> Result<Option<Incident>> {
    let Response::Incidents(list) = super::call(&Request::Incidents)? else {
        bail!("the agent gave an unexpected answer");
    };
    let name = |path: &str| path.rsplit('/').next() == Some(TRY_SECRET);
    Ok(list
        .into_iter()
        .find(|i| i.updated >= since && name(file) && i.files.iter().any(|f| name(&f.path))))
}

pub fn run() -> Result<()> {
    let Response::Status(status) = super::call(&Request::Status)? else {
        bail!("the agent gave an unexpected answer");
    };
    let file = match super::call(&Request::Try)? {
        Response::Done(file) => file,
        Response::Error(e) => bail!(e),
        _ => bail!("the agent gave an unexpected answer"),
    };
    let since = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    println!("A program reads a made-up secret, {file},");
    println!("then tries to connect to {NOWHERE}, an address that nothing answers.\n");
    let code = Command::new(std::env::current_exe()?)
        .args([ACT, &file])
        .status()
        .context("cannot start the helper")?
        .code();
    let refused = match code {
        Some(REFUSED) => true,
        Some(LET_THROUGH) => false,
        _ => bail!("the helper could not read the made-up secret"),
    };
    let mut incident = None;
    for _ in 0..50 {
        incident = recorded(&file, since)?;
        if incident.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    match (refused, incident) {
        (true, Some(i)) => {
            println!("Outweir refused the connection and recorded it as {}.", i.id);
            println!("It is marked as a test, so it is a warning and nothing needs replacing.");
            println!(
                "\nSee it with `outweir show {0}`, then put it away with `outweir resolve {0}`.",
                i.id
            );
        }
        (false, Some(i)) if status.mode == Mode::Learn => {
            println!(
                "Learn mode blocks nothing, so the connection was let through. Outweir recorded it as {}.",
                i.id
            );
            println!("In guard mode it would have been refused: `outweir mode guard`.");
            println!(
                "\nSee it with `outweir show {0}`, then put it away with `outweir resolve {0}`.",
                i.id
            );
        }
        (false, Some(i)) => {
            println!("The connection was not refused, but Outweir recorded it as {}.", i.id);
            println!("`outweir status` lists anything that makes protection weaker.");
        }
        (true, None) => bail!("the connection was refused, but no incident was recorded. See `outweir status`"),
        (false, None) => bail!(
            "nothing was refused or recorded. A rule may allow this program to reach any address, or the agent \
             may not see this session. See `outweir status`"
        ),
    }
    Ok(())
}
