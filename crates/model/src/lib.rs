//! Shared types. No I/O.
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u32)]
pub enum Mode {
    /// Allow everything, record it, still report thefts.
    Learn = 0,
    /// Allow unknown destinations until a process reads a secret.
    Guard = 1,
    /// Deny every destination without a rule.
    Enforce = 2,
    /// Deny everything except rules and management ports, including open connections.
    Isolate = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileId {
    pub ino: u64,
    pub dev: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    SecretRead,
    CopyRead,
    Connect,
    Datagram,
    RawSocket,
    PacketSocket,
    Send,
    SendBlocked,
    /// Data hidden in name lookups. Found by the agent, not the kernel.
    DnsTunnel,
    /// Far more data than usual. Also found by the agent.
    Upload,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Dest {
    pub ip: IpAddr,
    pub port: u16,
    pub proto: u8,
}

impl std::fmt::Display for Dest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", std::net::SocketAddr::new(self.ip, self.port), self.protocol())
    }
}

impl Dest {
    pub fn protocol(&self) -> &'static str {
        match self.proto {
            6 => "tcp",
            17 => "udp",
            _ => "other",
        }
    }

    /// For people: the name if known, always with the address that was really used.
    pub fn describe(&self, name: Option<&str>) -> String {
        name.map_or_else(|| self.to_string(), |n| format!("{n}, {self}"))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub kind: Kind,
    /// Groups everything that followed from one secret read. Zero when unrelated.
    pub taint: u64,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    /// Program path, plus the script for interpreters. Never the full command line.
    pub program: String,
    pub dest: Option<Dest>,
    /// The name `dest` was looked up as, or the domain a tunnel used. A hint, not proof.
    pub domain: Option<String>,
    pub bytes: u64,
    pub file: u32,
    pub denied: bool,
    pub approved: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    ReadSendBlocked,
    Possible,
    Likely,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Warning,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SecretFile {
    pub path: String,
    pub size: u64,
    /// Names only. Values are never read into this type.
    pub keys: Vec<String>,
    pub decoy: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub started: u64,
    pub updated: u64,
    pub severity: Severity,
    pub title: String,
    pub programs: Vec<String>,
    pub files: Vec<SecretFile>,
    pub destinations: Vec<String>,
    pub bytes_sent: u64,
    pub blocked: u64,
    pub exposure: Option<Exposure>,
    pub advice: Vec<String>,
    /// True when events were lost while this incident was open.
    pub incomplete: bool,
}

/// Stands in for a destination when a program opens a socket that has none.
pub const RAW_SOCKET: &str = "a raw network socket";

const INTERPRETERS: [&str; 14] = [
    "python", "node", "bash", "sh", "dash", "zsh", "fish", "ruby", "perl", "php", "deno", "bun", "java", "lua",
];

/// True for programs that run other people's code, so a rule for them alone means little.
pub fn is_interpreter(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let name = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    INTERPRETERS.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versioned_interpreters_are_recognised() {
        for p in ["/usr/bin/python3.11", "/usr/bin/node", "/bin/sh", "php8.3"] {
            assert!(is_interpreter(p), "{p}");
        }
        assert!(!is_interpreter("/usr/bin/nginx"));
        assert!(!is_interpreter("/srv/node/api"));
    }
}
