//! Shared types. No I/O.
mod package;

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Allow everything, record it, still report thefts.
    Learn,
    /// Allow unknown destinations until a process reads a secret.
    Guard,
    /// Deny every destination without a rule, and ask about each.
    Ask,
    /// Deny every destination without a rule.
    Enforce,
    /// Deny everything except rules and management ports, including open connections.
    Isolate,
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
    /// The kernel's ID for the service or container it ran in. Zero when unknown.
    pub group: u64,
    /// The same as a name, such as `api.service` or `container shop-api-1`.
    pub place: Option<String>,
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
    /// Services and containers the programs ran in.
    #[serde(default)]
    pub places: Vec<String>,
    /// Someone marked it as dealt with. New activity clears this.
    #[serde(default)]
    pub resolved: bool,
    /// True when events were lost while this incident was open.
    pub incomplete: bool,
}

/// The newest critical incident that reached `dest`, so nobody is told to allow a thief.
pub fn suspect<'a>(incidents: &'a [Incident], dest: &str) -> Option<&'a Incident> {
    incidents.iter().find(|i| i.severity == Severity::Critical && i.reached(dest))
}

impl Incident {
    /// The careful, short version of what was lost.
    pub fn result(&self) -> &'static str {
        match self.exposure {
            Some(Exposure::Likely) => "Likely exposed",
            Some(Exposure::Possible) => "Possibly exposed",
            Some(Exposure::ReadSendBlocked) => "Read, send blocked",
            None => "No known secret",
        }
    }

    /// Whether data went, or tried to go, to `dest`, written as it is on the review list.
    /// Here an address can have its name in front: `api.example.com, 203.0.113.9:443 (tcp)`.
    pub fn reached(&self, dest: &str) -> bool {
        self.destinations.iter().any(|d| {
            let Some((name, address)) = d.split_once(", ") else {
                return d == dest;
            };
            let port = address.rfind(':').map_or("", |n| &address[n..]);
            address == dest || dest.strip_prefix(name) == Some(port)
        })
    }

    /// Installed packages whose files were run, in order. Judged by folder, so it is a lead, not proof.
    pub fn packages(&self) -> Vec<String> {
        let mut out: Vec<String> = vec![];
        for p in self.programs.iter().filter_map(|p| package::of_program(p)) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
        out
    }

    /// Everything known, as plain text to read, send or file. Holds key names, never values.
    pub fn report(&self) -> String {
        let level = if self.severity == Severity::Critical {
            "CRITICAL"
        } else {
            "warning"
        };
        let mut out = format!("{level}  {}\n{}\n\n", self.id, self.title);
        if self.resolved {
            out += "Marked as dealt with.\n\n";
        }
        if self.incomplete {
            out += "Some events are missing, so this may not be the full picture.\n\n";
        }
        out += &format!("Result    {}\n", self.result());
        out += &format!(
            "Sent      {}{} bytes{}, {} {} blocked\n",
            if self.bytes_sent > 0 { "at least " } else { "" },
            self.bytes_sent,
            if self.files.is_empty() { "" } else { " after the read" },
            self.blocked,
            if self.blocked == 1 { "attempt" } else { "attempts" }
        );
        out.extend(self.programs.iter().map(|p| format!("Program   {p}\n")));
        out.extend(self.packages().iter().map(|p| format!("Package   {p}\n")));
        out.extend(self.places.iter().map(|p| format!("Ran in    {p}\n")));
        out.extend(self.destinations.iter().map(|d| format!("To        {d}\n")));
        for f in &self.files {
            let keys = if f.keys.is_empty() {
                String::new()
            } else {
                format!(" ({})", f.keys.join(", "))
            };
            out += &format!("Read      {}{keys}{}\n", f.path, if f.decoy { " [decoy]" } else { "" });
        }
        if !self.advice.is_empty() {
            out += "\nWhat to do\n";
            out.extend(self.advice.iter().map(|a| format!("  {a}\n")));
        }
        out
    }
}

/// The made-up secret that `outweir try` reads. The agent keeps it in its own folder, which only root can open.
pub const TRY_SECRET: &str = "outweir-try-secret";

/// Starts the name of a place that is a container.
pub const CONTAINER: &str = "container ";

/// Starts the name of a place that is a Kubernetes pod, followed by `namespace/name`.
pub const POD: &str = "pod ";

/// Whether a pod, written `namespace/name`, fits a pattern such as `shop/api-*`. The namespace must be exact.
pub fn pod_matches(pattern: &str, pod: &str) -> bool {
    let (Some((space, name)), Some((in_space, called))) = (pattern.split_once('/'), pod.split_once('/')) else {
        return false;
    };
    space == in_space && name.strip_suffix('*').map_or(name == called, |start| called.starts_with(start))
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
