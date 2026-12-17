//! Talks to an agent on this machine, or on a server through the owner's own SSH access.
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use sluice_protocol::{Request, Response};

/// A hacked server must not be able to fill this machine's memory.
const MAX_REPLY: u64 = 16 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Local(PathBuf),
    /// A name from the SSH config, or `user@host`. Needs `sudo` without a password for `sluice rpc`.
    Ssh(String),
}

struct Tunnel {
    child: Child,
    to: ChildStdin,
    from: BufReader<ChildStdout>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct Client {
    target: Target,
    tunnel: Option<Tunnel>,
}

fn read_reply(from: &mut impl BufRead) -> Result<Response> {
    let mut line = String::new();
    from.take(MAX_REPLY).read_line(&mut line)?;
    ensure!(line.ends_with('\n'), "the agent closed the connection");
    serde_json::from_str(&line).context("the agent's answer wasn't understood; is it a different version?")
}

/// One request on one connection, as the agent expects.
pub fn call_local(socket: &std::path::Path, request: &Request) -> Result<Response> {
    let mut s = UnixStream::connect(socket).context("cannot reach sluiced. Is it running, and are you root?")?;
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    let mut line = serde_json::to_vec(request)?;
    line.push(b'\n');
    s.write_all(&line)?;
    read_reply(&mut BufReader::new(s))
}

fn open_tunnel(host: &str) -> Result<Tunnel> {
    ensure!(
        !host.is_empty() && !host.starts_with('-') && !host.contains(char::is_whitespace),
        "`{host}` isn't a host name"
    );
    let mut child = Command::new("ssh")
        // Never asks anything: a hidden password prompt would look like a hang.
        .args(["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8"])
        .args(["-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "--", host])
        .arg("sudo -n sluice rpc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot start ssh")?;
    let to = child.stdin.take().context("no pipe")?;
    let from = BufReader::new(child.stdout.take().context("no pipe")?);
    Ok(Tunnel { child, to, from })
}

impl Tunnel {
    fn call(&mut self, request: &Request) -> Result<Response> {
        let mut line = serde_json::to_vec(request)?;
        line.push(b'\n');
        let sent = self.to.write_all(&line).map_err(anyhow::Error::from);
        sent.and_then(|()| read_reply(&mut self.from))
            .map_err(|e| self.reason().unwrap_or(e))
    }

    /// What ssh or sudo said, which is more useful than "broken pipe".
    fn reason(&mut self) -> Option<anyhow::Error> {
        let _ = self.child.kill();
        let mut text = String::new();
        self.child.stderr.take()?.take(4096).read_to_string(&mut text).ok()?;
        let last = text.lines().rev().find(|l| !l.trim().is_empty())?;
        Some(anyhow::anyhow!(
            last.chars().filter(|c| !c.is_control()).take(200).collect::<String>()
        ))
    }
}

impl Client {
    pub fn new(target: Target) -> Self {
        Self { target, tunnel: None }
    }

    /// Blocks, so call it from a background thread.
    pub fn call(&mut self, request: &Request) -> Result<Response> {
        let host = match &self.target {
            Target::Local(socket) => return call_local(socket, request),
            Target::Ssh(host) => host,
        };
        let mut tunnel = match self.tunnel.take() {
            Some(t) => t,
            None => open_tunnel(host)?,
        };
        let reply = tunnel.call(request)?;
        self.tunnel = Some(tunnel);
        Ok(reply)
    }
}

/// The server's end of an SSH connection: passes each line on to the agent.
pub fn relay(socket: &std::path::Path, from: impl BufRead, mut to: impl Write) -> Result<()> {
    for line in from.lines() {
        let reply = match serde_json::from_str(&line?) {
            Ok(request) => call_local(socket, &request).unwrap_or_else(|e| Response::Error(format!("{e:#}"))),
            Err(e) => bail!("bad request: {e}"),
        };
        let mut line = serde_json::to_vec(&reply)?;
        line.push(b'\n');
        to.write_all(&line)?;
        to.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_names_cannot_become_options() {
        for bad in ["-oProxyCommand=id", "", "a b"] {
            assert!(open_tunnel(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn cut_off_replies_are_errors() {
        assert!(read_reply(&mut &b"{\"done\":\"x\"}"[..]).is_err());
        assert!(matches!(read_reply(&mut &b"{\"done\":\"x\"}\n"[..]), Ok(Response::Done(_))));
    }
}
