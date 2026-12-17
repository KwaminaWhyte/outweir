//! Local control socket. Root only, checked by the kernel rather than by file mode alone.
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::fd::OwnedFd,
    os::linux::net::SocketAddrExt,
    os::unix::{
        ffi::OsStrExt,
        fs::PermissionsExt,
        net::{SocketAddr, UnixDatagram, UnixListener, UnixStream},
    },
    path::Path,
    sync::mpsc::{Sender, SyncSender, channel, sync_channel},
    time::Duration,
};

use anyhow::{Context, Result};
use rustix::event::{PollFd, PollFlags, poll};
use sluice_protocol::{MAX_REQUEST, Request, Response};

/// What wakes the main loop.
pub enum Call {
    Ask(Request, Sender<Response>),
    /// Kernel events are waiting. Dropping the guard asks for the next wake-up.
    Events(#[allow(dead_code)] SyncSender<()>),
}

/// Watches the urgent queues, so the main loop reacts in microseconds without spinning.
pub fn wake_on_events(fds: Vec<OwnedFd>, calls: Sender<Call>) {
    std::thread::spawn(move || {
        loop {
            let mut watched: Vec<PollFd> = fds.iter().map(|f| PollFd::new(f, PollFlags::IN)).collect();
            if poll(&mut watched, None).is_err() {
                continue;
            }
            let (done, wait) = sync_channel(0);
            if calls.send(Call::Events(done)).is_err() {
                return;
            }
            let _ = wait.recv();
        }
    });
}

/// Tells systemd that protection is on and the control socket answers. Does nothing elsewhere.
pub fn ready() {
    let Some(to) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let sent = UnixDatagram::unbound().and_then(|s| match to.as_bytes().strip_prefix(b"@") {
        Some(name) => s.send_to_addr(b"READY=1", &SocketAddr::from_abstract_name(name)?),
        None => s.send_to(b"READY=1", &to),
    });
    if let Err(e) = sent {
        eprintln!("cannot tell systemd that the agent is ready: {e}");
    }
}

pub fn start(path: &Path, calls: Sender<Call>) -> Result<()> {
    let dir = path.parent().context("socket folder")?;
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if let Err(e) = answer(stream, &calls) {
                eprintln!("control request failed: {e:#}");
            }
        }
    });
    Ok(())
}

fn answer(mut stream: UnixStream, calls: &Sender<Call>) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let uid = rustix::net::sockopt::socket_peercred(&stream)?.uid;
    let reply = if uid.is_root() {
        ask(&stream, calls)
    } else {
        Response::Error("only root can control Sluice".into())
    };
    let mut line = serde_json::to_vec(&reply)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    Ok(())
}

fn ask(stream: &UnixStream, calls: &Sender<Call>) -> Response {
    let mut line = String::new();
    let read = BufReader::new(stream.take(MAX_REQUEST)).read_line(&mut line);
    let request = match read.map_err(anyhow::Error::from).and_then(|_| Ok(serde_json::from_str(&line)?)) {
        Ok(r) => r,
        Err(e) => return Response::Error(format!("bad request: {e}")),
    };
    let (tx, rx) = channel();
    let sent = calls.send(Call::Ask(request, tx));
    match sent.ok().and_then(|()| rx.recv_timeout(Duration::from_secs(60)).ok()) {
        Some(r) => r,
        None => Response::Error("the agent did not answer".into()),
    }
}
