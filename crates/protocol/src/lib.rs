//! Messages between the agent and its clients: one JSON object per line.
use outweir_model::{Incident, Mode};
use serde::{Deserialize, Serialize};

pub const SOCKET: &str = "/run/outweir/outweir.sock";
pub const MAX_REQUEST: u64 = 1 << 20;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Status,
    Incidents,
    Learned,
    /// The config in use, as text.
    Config,
    /// Undone after `confirm_within` seconds unless confirmed. None means keep it.
    Apply {
        config: String,
        confirm_within: Option<u64>,
    },
    Mode {
        mode: Mode,
        confirm_within: Option<u64>,
    },
    Confirm,
    Undo,
    /// Every incident still kept, where `Incidents` gives the latest 100.
    Export,
    /// Marks an incident as dealt with, or opens it again.
    Resolve {
        id: String,
        resolved: bool,
    },
    /// Ask mode: allow adds a rule, no keeps it blocked without asking again.
    Answer {
        id: String,
        allow: bool,
    },
    /// For `outweir try`: watches a made-up secret for a minute, and answers with where it is.
    Try,
    /// Sent by the daily package check.
    MaliciousPackage(MaliciousPackage),
    /// Also from the daily check: every system package with a hole attackers are known to use, and an
    /// update that closes it. The list is complete, so packages no longer on it were updated.
    ExploitedPackages(Vec<ExploitedPackage>),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MaliciousPackage {
    /// For example `npm flatmap-stream 0.1.1`.
    pub package: String,
    /// The public report, such as `MAL-2025-20690`.
    pub report: String,
    pub files: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ExploitedPackage {
    pub name: String,
    pub version: String,
    /// The version that fixes it.
    pub fixed: String,
    /// The distro's notice, such as `USN-9828-1`.
    pub notice: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    Status(Status),
    Incidents(Vec<Incident>),
    Learned(Vec<Learned>),
    Config(String),
    Done(String),
    Error(String),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub mode: Mode,
    pub rules: usize,
    pub watched_files: usize,
    pub lost_events: u64,
    pub lost_urgent_events: u64,
    /// Skipped because one program produced more than 200 a second.
    pub limited_events: u64,
    pub unsent_alerts: u32,
    pub alert_error: Option<String>,
    pub confirm_seconds_left: Option<u64>,
    /// Anything that makes protection weaker than the config suggests.
    pub problems: Vec<String>,
    /// Ask mode: blocked until someone answers.
    #[serde(default)]
    pub questions: Vec<Question>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Question {
    pub id: String,
    pub program: String,
    pub place: String,
    pub dest: String,
    /// Attempts so far.
    pub count: u64,
    /// The latest one, in seconds since 1970.
    pub last: u64,
    /// Why it can't be allowed with one click.
    pub cannot: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Learned {
    pub program: String,
    /// `api.service`, `container shop-api-1`, or empty.
    #[serde(default)]
    pub place: String,
    pub dest: String,
    pub count: u64,
    /// A critical incident that reached the same place.
    #[serde(default)]
    pub incident: Option<String>,
    /// Someone answered no when asked about it.
    #[serde(default)]
    pub refused: bool,
}

impl Learned {
    /// The program, and where it ran if that is known.
    pub fn who(&self) -> String {
        if self.place.is_empty() {
            return self.program.clone();
        }
        format!("{} in {}", self.program, self.place)
    }
}
