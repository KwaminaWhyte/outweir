//! Made-up data. Addresses and names are reserved for examples.
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use outweir_model::{Exposure, Incident, Mode, RAW_SOCKET, SecretFile, Severity};
use outweir_policy::suggest;
use outweir_protocol::Question;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Story {
    Busy,
    Empty,
    Trouble,
}

const RULES: &str = r#"mode = "guard"

[[rule]]
name = "API to Postgres"
who = { unit = "api.service" }
where = { host = "db.internal", port = 5432, proto = "tcp" }

[[rule]]
name = "git to GitHub"
who = { exe = "/usr/bin/git" }
where = { host = "github.com", port = 443, proto = "tcp" }

[[rule]]
name = "shop to its database"
who = { container = "shop-api-*" }
where = { container = "shop-db-1", port = 5432, proto = "tcp" }

[[rule]]
name = "backups"
who = { exe = "/usr/bin/restic" }
where = { host = "backup.example.com", port = 443, proto = "tcp" }

[[watch]]
path = "/home/*/.aws/credentials"

[[watch]]
path = "/home/*/.ssh/id_*"
readers = ["/usr/bin/ssh"]
"#;

const LEARNED: &[(&str, &str, &str, u64)] = &[
    (
        "/usr/bin/node /srv/shop/node_modules/left-pad2/postinstall.js",
        "ci-runner.service",
        "collect.example.net:443 (tcp)",
        1,
    ),
    (
        "/usr/bin/node /srv/shop/server.js",
        "shop.service",
        "api.stripe.com:443 (tcp)",
        18422,
    ),
    ("/usr/local/bin/worker", "container shop-jobs-1", "hooks.slack.com:443 (tcp)", 2210),
    ("/usr/lib/apt/methods/https", "", "deb.debian.org:443 (tcp)", 388),
    ("/usr/bin/python3 /srv/jobs/report.py", "", "smtp.example.com:465 (tcp)", 214),
    ("/usr/sbin/chronyd", "", "time.cloudflare.com:123 (udp)", 96),
    ("/usr/bin/git", "", "gitlab.example.com:443 (tcp)", 41),
    ("/opt/agent/telemetry", "", "metrics.example.net:443 (tcp)", 37),
    ("/usr/bin/cargo", "", "static.crates.io:443 (tcp)", 22),
    ("/tmp/.x/kworker", "", "203.0.113.9:4444 (tcp)", 3),
    ("/usr/bin/dockerd", "", RAW_SOCKET, 2),
];

fn incident(id: &str, ago: u64, severity: Severity, title: &str) -> Incident {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    Incident {
        id: id.into(),
        started: now.saturating_sub(ago),
        updated: now.saturating_sub(ago),
        severity,
        title: title.into(),
        programs: vec![],
        files: vec![],
        destinations: vec![],
        bytes_sent: 0,
        blocked: 0,
        exposure: None,
        advice: vec![],
        places: vec![],
        resolved: false,
        incomplete: false,
    }
}

fn secret(path: &str, keys: &[&str]) -> SecretFile {
    SecretFile {
        path: path.into(),
        size: 116,
        keys: keys.iter().map(|k| (*k).into()).collect(),
        decoy: false,
    }
}

fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).into()).collect()
}

impl Story {
    pub fn named(name: &str) -> Result<Self> {
        Ok(match name {
            "busy" => Self::Busy,
            "empty" => Self::Empty,
            "trouble" => Self::Trouble,
            _ => bail!("the stories are busy, empty and trouble"),
        })
    }

    pub fn mode(self) -> Mode {
        if self == Self::Empty { Mode::Learn } else { Mode::Guard }
    }

    pub fn config(self) -> &'static str {
        if self == Self::Empty { "mode = \"learn\"\n" } else { RULES }
    }

    pub fn learned(self) -> &'static [(&'static str, &'static str, &'static str, u64)] {
        if self == Self::Empty { &[] } else { LEARNED }
    }

    /// One waits from the start, the others arrive after 10 and 15 seconds.
    pub fn questions(self, age: u64) -> Vec<Question> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let asked = [
            (0, "/usr/bin/git", "gitlab.example.com:443 (tcp)"),
            (10, "/usr/bin/cargo", "static.crates.io:443 (tcp)"),
            (15, "/tmp/.x/kworker", "203.0.113.9:4444 (tcp)"),
        ];
        let due = asked.iter().enumerate().filter(|(_, (at, ..))| *at <= age && self != Self::Empty);
        due.map(|(n, (_, program, dest))| Question {
            id: format!("6b23e-{n}"),
            program: (*program).into(),
            place: String::new(),
            dest: (*dest).into(),
            count: 3,
            last: now,
            cannot: suggest(program, "", dest).and_then(|s| s.reason()),
        })
        .collect()
    }

    pub fn problems(self) -> Vec<String> {
        match self {
            Self::Trouble => list(&[
                "BPF LSM is off, so refused packet sockets end the program, and refused sends stall instead of failing",
                "rule \"API to Postgres\" is inactive: api.service is not running",
                "cannot look up backup.example.com, so rules for it allow nothing yet",
            ]),
            _ => vec![],
        }
    }

    /// A blocked theft arrives 20 seconds in, to show how the app reacts.
    pub fn incidents(self, age: u64) -> Vec<Incident> {
        if self == Self::Empty {
            return vec![];
        }
        let mut out = vec![
            Incident {
                places: list(&["ci-runner.service"]),
                programs: list(&[
                    "/usr/bin/npm install",
                    "/usr/bin/node /srv/shop/node_modules/left-pad2/postinstall.js",
                ]),
                files: vec![
                    secret("/home/ama/.aws/credentials", &["aws_access_key_id", "aws_secret_access_key"]),
                    secret("/srv/shop/.env", &["DATABASE_URL", "STRIPE_KEY", "SESSION_SECRET"]),
                ],
                destinations: list(&["collect.example.net, 203.0.113.40:443 (tcp)"]),
                bytes_sent: 4198,
                blocked: 2,
                exposure: Some(Exposure::Likely),
                advice: list(&[
                    "/home/ama/.aws/credentials: Deactivate the AWS access keys in this file, then create new ones.",
                    "/srv/shop/.env: Replace every credential in this file at the service that issued it.",
                ]),
                ..incident(
                    "6b23d1a0-9c41",
                    1860,
                    Severity::Critical,
                    "A program read a secret and sent data to an unapproved destination",
                )
            },
            Incident {
                advice: list(&[
                    "Listed in: /srv/shop/package-lock.json",
                    "Read what it does: https://osv.dev/vulnerability/MAL-2025-20690",
                    "Remove it, then replace every credential this machine could reach. It may already have run.",
                ]),
                ..incident(
                    "pkg-be3d0f809ae9",
                    5400,
                    Severity::Critical,
                    "A known malicious package is installed: npm flatmap-stream 0.1.1",
                )
            },
            Incident {
                programs: list(&["/usr/bin/rsync"]),
                destinations: list(&["files.example.org, 198.51.100.7:443 (tcp)"]),
                bytes_sent: 1_288_490_188,
                advice: list(&[
                    "If this is expected, nothing is needed: it becomes part of what is normal. If not, stop the program and check what it read.",
                ]),
                ..incident("6b23c88e-u1f02", 9200, Severity::Warning, "A program sent far more data than usual")
            },
            Incident {
                programs: list(&["/usr/bin/wget"]),
                destinations: list(&["[2001:db8::5]:80 (tcp)"]),
                blocked: 7,
                advice: list(&["If this is expected, add a rule for it."]),
                ..incident(
                    "6b23b01c-b0a11",
                    86_000,
                    Severity::Warning,
                    "A connection without a rule was blocked",
                )
            },
        ];
        if age >= 20 {
            out.insert(
                0,
                Incident {
                    programs: list(&["/usr/bin/bash", "/usr/bin/cat", "/usr/bin/curl"]),
                    files: vec![secret("/home/kofi/.ssh/id_ed25519", &[])],
                    destinations: list(&["203.0.113.77:8443 (tcp)"]),
                    blocked: 1,
                    exposure: Some(Exposure::ReadSendBlocked),
                    advice: list(&[
                        "/home/kofi/.ssh/id_ed25519: Remove this key from authorized_keys and Git hosts, then generate a new one.",
                    ]),
                    ..incident(
                        "6b23e0ff-77d0",
                        age - 20,
                        Severity::Critical,
                        "A program read a secret, and its attempt to send data was blocked",
                    )
                },
            );
        }
        out
    }
}
