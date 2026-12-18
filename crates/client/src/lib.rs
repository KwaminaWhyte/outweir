//! Talks to an agent on this machine, or on a server through the owner's own SSH access.
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use outweir_protocol::{Request, Response};

/// A hacked server must not be able to fill this machine's memory.
const MAX_REPLY: u64 = 16 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Local(PathBuf),
    /// This machine's agent, after the system has asked for an administrator's password. Linux only.
    Admin,
    /// A name from the SSH config, or `user@host`. Needs `sudo` without a password for `outweir rpc`.
    Ssh(String),
}

struct Tunnel {
    child: Child,
    /// None once closed, which tells the other end to stop. A root process can't be killed from here.
    to: Option<ChildStdin>,
    from: BufReader<ChildStdout>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.to = None;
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
    let mut s = UnixStream::connect(socket).context("cannot reach outweird. Is it running, and are you root?")?;
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    let mut line = serde_json::to_vec(request)?;
    line.push(b'\n');
    s.write_all(&line)?;
    read_reply(&mut BufReader::new(s))
}

fn start(command: &mut Command) -> Result<Tunnel> {
    let piped = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = piped
        .spawn()
        .with_context(|| format!("cannot start {}", command.get_program().to_string_lossy()))?;
    let to = child.stdin.take();
    let from = BufReader::new(child.stdout.take().context("no pipe")?);
    Ok(Tunnel { child, to, from })
}

/// The system shows its own password window. `packaging/linux/com.addens.outweir.policy` has the text.
fn ask_for_admin() -> Result<Tunnel> {
    start(Command::new("/usr/bin/pkexec").args(["--disable-internal-agent", "/usr/bin/outweir", "rpc"]))
}

fn open_tunnel(host: &str) -> Result<Tunnel> {
    ensure!(
        !host.is_empty() && !host.starts_with('-') && !host.contains(char::is_whitespace),
        "`{host}` isn't a host name"
    );
    let mut ssh = Command::new("ssh");
    // Never asks anything: a hidden password prompt would look like a hang.
    ssh.args(["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8"])
        .args(["-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "--", host])
        .arg("sudo -n outweir rpc");
    start(&mut ssh)
}

impl Tunnel {
    fn call(&mut self, request: &Request) -> Result<Response> {
        let mut line = serde_json::to_vec(request)?;
        line.push(b'\n');
        let to = self.to.as_mut().context("the connection is closed")?;
        let sent = to.write_all(&line).map_err(anyhow::Error::from);
        sent.and_then(|()| read_reply(&mut self.from))
            .map_err(|e| self.reason().unwrap_or(e))
    }

    /// What ssh, sudo or pkexec said, which is more useful than "broken pipe".
    fn reason(&mut self) -> Option<anyhow::Error> {
        self.to = None;
        let _ = self.child.kill();
        let mut text = String::new();
        self.child.stderr.take()?.take(4096).read_to_string(&mut text).ok()?;
        if let Some(plain) = refusal(&text) {
            return Some(anyhow::anyhow!(plain));
        }
        let last = text.lines().rev().find(|l| !l.trim().is_empty())?;
        Some(anyhow::anyhow!(
            last.chars().filter(|c| !c.is_control()).take(200).collect::<String>()
        ))
    }
}

/// What pkexec means, in words that help. It never translates these.
fn refusal(text: &str) -> Option<&'static str> {
    let said = text.split("Error executing command as another user: ").nth(1)?;
    [
        ("Request dismissed", "The password window was closed."),
        ("Not authorized", "The password wasn't accepted."),
        (
            "No authentication agent found",
            "This desktop has no password window. Use `sudo outweir` in a terminal instead.",
        ),
    ]
    .into_iter()
    .find_map(|(start, plain)| said.starts_with(start).then_some(plain))
}

impl Client {
    pub fn new(target: Target) -> Self {
        Self { target, tunnel: None }
    }

    /// True when the next call will put a password window on the screen, so a person should ask for it.
    pub fn locked(&self) -> bool {
        self.target == Target::Admin && self.tunnel.is_none()
    }

    /// Blocks, so call it from a background thread.
    pub fn call(&mut self, request: &Request) -> Result<Response> {
        let mut tunnel = match (self.tunnel.take(), &self.target) {
            (_, Target::Local(socket)) => return call_local(socket, request),
            (Some(t), _) => t,
            (None, Target::Admin) => ask_for_admin()?,
            (None, Target::Ssh(host)) => open_tunnel(host)?,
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
    fn a_tunnel_that_cannot_be_killed_still_ends() {
        // The kill only reaches the outer shell. The inner one lives on until its input closes, as a root process does.
        let inner = "exec 3<&0; (echo up; cat <&3 >/dev/null; echo refused >&2) & wait";
        let mut t = start(Command::new("sh").args(["-c", inner])).unwrap();
        t.from.read_line(&mut String::new()).unwrap();
        assert_eq!(t.reason().unwrap().to_string(), "refused");
    }

    #[test]
    fn a_refused_password_is_explained() {
        let said = "Error executing command as another user: Not authorized\n\nThis incident has been reported.\n";
        assert_eq!(refusal(said), Some("The password wasn't accepted."));
        assert_eq!(refusal("ssh: connect to host example port 22: Connection refused"), None);
    }

    #[test]
    fn cut_off_replies_are_errors() {
        assert!(read_reply(&mut &b"{\"done\":\"x\"}"[..]).is_err());
        assert!(matches!(read_reply(&mut &b"{\"done\":\"x\"}\n"[..]), Ok(Response::Done(_))));
    }
}
