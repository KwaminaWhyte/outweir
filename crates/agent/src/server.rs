//! Local control socket. Root only, checked by the kernel rather than by file mode alone.
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::mpsc::{Sender, channel},
    time::Duration,
};

use anyhow::{Context, Result};
use sluice_protocol::{MAX_REQUEST, Request, Response};

pub type Call = (Request, Sender<Response>);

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
    serde_json::to_writer(&mut stream, &reply)?;
    stream.write_all(b"\n")?;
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
    let sent = calls.send((request, tx));
    match sent.ok().and_then(|()| rx.recv_timeout(Duration::from_secs(60)).ok()) {
        Some(r) => r,
        None => Response::Error("the agent did not answer".into()),
    }
}
