//! The configuration file: parsing and the checks that stop unsafe rules.
mod autorun;
mod covers;
mod suggest;

use std::{net::IpAddr, path::PathBuf};

use anyhow::{Context, Result, bail, ensure};
pub use autorun::{Autorun, Tail};
use outweir_model::{Mode, Severity, is_interpreter};
use serde::{Deserialize, Serialize};
pub use suggest::{Suggestion, suggest, watch_text};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub mode: Mode,
    /// Traffic to this machine itself.
    #[serde(default = "yes")]
    pub allow_loopback: bool,
    /// Name lookups through the servers in resolv.conf.
    #[serde(default = "yes")]
    pub allow_resolvers: bool,
    /// Domains whose lookups are never treated as hidden data, such as spam block lists.
    #[serde(default)]
    pub dns_ignore: Vec<String>,
    /// Inbound ports that stay reachable in Isolate mode.
    #[serde(default = "ssh")]
    pub manage_ports: Vec<u16>,
    /// Programs that may open raw or packet sockets in Enforce and Isolate mode.
    #[serde(default = "packet_programs")]
    pub packet_programs: Vec<PathBuf>,
    #[serde(default)]
    pub rule: Vec<Rule>,
    #[serde(default)]
    pub watch: Vec<Watch>,
    /// Files that run code later. A change by anything but their `writers` is reported.
    #[serde(default)]
    pub autorun: Vec<Autorun>,
    /// Secret environment-variable names. A process holding one is watched like a secret reader.
    #[serde(default)]
    pub env: Vec<Env>,
    /// Least sent to one place in an hour that can count as unusual, in MB. Zero turns this off.
    #[serde(default = "upload_alert_mb")]
    pub upload_alert_mb: u64,
    /// Folders searched for lockfiles once a day.
    #[serde(default = "package_paths")]
    pub package_paths: Vec<PathBuf>,
    #[serde(default)]
    pub alerts: Alerts,
    /// Off unless present.
    pub ai: Option<Ai>,
    /// Where `outweir update` looks. Nothing is fetched unless that command is run.
    pub update: Option<Update>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    /// The folder that holds `release.json` and the packages.
    pub url: String,
    /// Root keys to trust besides the ones built in, for people who publish their own builds.
    #[serde(default)]
    pub keys: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    pub who: Who,
    #[serde(rename = "where")]
    pub to: Where,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Who {
    pub exe: Option<PathBuf>,
    /// A systemd unit, such as `api.service`.
    pub unit: Option<String>,
    /// A container name, which may end in `*`. The rule covers everything in it.
    pub container: Option<String>,
    /// A Kubernetes pod as `namespace/name`. The name may end in `*`. The rule covers every container in it.
    pub pod: Option<String>,
    /// Must be set to true to write a rule for every program.
    #[serde(default)]
    pub any: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Where {
    pub host: Option<String>,
    pub net: Option<String>,
    /// The addresses of a container on this machine.
    pub container: Option<String>,
    pub port: Option<u16>,
    pub proto: Option<Proto>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp = 6,
    Udp = 17,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Watch {
    /// May contain `*`, for example `/home/*/.aws/credentials`.
    pub path: String,
    /// Programs expected to read this, which therefore aren't marked.
    #[serde(default)]
    pub readers: Vec<PathBuf>,
    /// A fake secret. Any read is an incident.
    #[serde(default)]
    pub decoy: bool,
    /// Only `readers` may open the file for reading. Everything else is refused, and reported.
    #[serde(default)]
    pub refuse: bool,
}

/// The longest environment-variable name the kernel matches.
pub const ENV_NAME_MAX: usize = 64;

/// Secret environment-variable names, never values. A process that holds one is watched like a
/// program that read a secret file, and reading another process's `/proc/<pid>/environ` to take
/// one is an incident.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Env {
    /// The variable names, such as `DB_PASSWORD`. Matched by name only.
    pub names: Vec<String>,
    /// Programs expected to hold these, which therefore aren't marked.
    #[serde(default)]
    pub holders: Vec<PathBuf>,
}

impl Env {
    fn check(&self) -> Result<()> {
        ensure!(!self.names.is_empty(), "`[[env]]` needs at least one name");
        for n in &self.names {
            ensure!(
                !n.is_empty() && n.len() <= ENV_NAME_MAX,
                "env name `{n}` must be 1 to {ENV_NAME_MAX} characters"
            );
            ensure!(
                n.bytes()
                    .enumerate()
                    .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit())),
                "env name `{n}` must look like a shell variable: letters, digits and underscore, not starting with a digit"
            );
        }
        for h in &self.holders {
            ensure!(h.is_absolute(), "holder `{}` must be an absolute path", h.display());
            ensure!(
                !is_interpreter(&h.to_string_lossy()),
                "`{}` runs other people's code, so it can't be a trusted holder",
                h.display()
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ai {
    pub provider: Provider,
    /// Needed for `openai-compatible`, for example `http://127.0.0.1:11434/v1` for Ollama.
    pub url: Option<String>,
    pub model: Option<String>,
    pub key_file: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Provider {
    Anthropic,
    OpenaiCompatible,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alerts {
    #[serde(default = "warning")]
    pub min_severity: Option<Severity>,
    pub webhook: Option<Webhook>,
    pub email: Option<Email>,
    pub sms: Option<Sms>,
    pub chat: Option<Chat>,
}

/// A message to Slack, Discord or an ntfy topic.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chat {
    pub kind: ChatKind,
    /// Holds the address to post to. Anyone who knows it can post there, so it is kept like a password.
    pub url_file: PathBuf,
    /// For an ntfy topic that needs a login.
    pub token_file: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChatKind {
    Slack,
    Discord,
    Ntfy,
}

/// Texts through the user's own Twilio account, or a service that copies Twilio's API.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sms {
    #[serde(default = "twilio")]
    pub url: String,
    /// Twilio calls it the Account SID. It isn't secret.
    pub account: String,
    /// Holds the auth token.
    pub token_file: PathBuf,
    /// A number, or a sender name where the country allows one.
    pub from: String,
    pub to: Vec<String>,
    #[serde(default = "critical")]
    pub min_severity: Severity,
    /// Texts cost money, and an attacker could cause many. Email and webhooks have no limit.
    #[serde(default = "texts_per_day")]
    pub max_per_day: usize,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Webhook {
    pub url: String,
    /// Holds the key used to sign each message.
    pub secret_file: PathBuf,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Email {
    pub host: String,
    pub port: u16,
    pub tls: Tls,
    pub from: String,
    pub to: Vec<String>,
    pub user: Option<String>,
    pub password_file: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tls {
    Tls,
    Starttls,
    /// Only for a mail server on this machine.
    None,
}

fn yes() -> bool {
    true
}
fn ssh() -> Vec<u16> {
    vec![22]
}
fn warning() -> Option<Severity> {
    Some(Severity::Warning)
}
fn critical() -> Severity {
    Severity::Critical
}
fn twilio() -> String {
    "https://api.twilio.com".into()
}
fn texts_per_day() -> usize {
    10
}
fn upload_alert_mb() -> u64 {
    100
}
fn package_paths() -> Vec<PathBuf> {
    ["/srv", "/opt", "/var/www", "/home", "/root"].map(PathBuf::from).to_vec()
}
fn packet_programs() -> Vec<PathBuf> {
    [
        "/usr/sbin/dhclient",
        "/usr/sbin/dhcpcd",
        "/usr/sbin/NetworkManager",
        "/usr/sbin/wpa_supplicant",
        "/usr/sbin/keepalived",
        "/usr/lib/systemd/systemd-networkd",
        // These announce a container's address when it starts.
        "/usr/bin/dockerd",
        "/usr/sbin/dockerd",
        "/usr/lib/podman/netavark",
        "/usr/libexec/podman/netavark",
    ]
    .map(PathBuf::from)
    .to_vec()
}

/// Parses `10.0.0.0/8`, `2001:db8::/32` or a single address.
pub fn parse_net(s: &str) -> Result<(IpAddr, u8)> {
    let (ip, prefix) = s.split_once('/').map_or((s, None), |(a, b)| (a, Some(b)));
    let ip: IpAddr = ip.parse().with_context(|| format!("`{s}` is not an address"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = prefix
        .map_or(Ok(max), str::parse)
        .with_context(|| format!("`{s}` has a bad prefix"))?;
    ensure!(prefix <= max, "`{s}` has a bad prefix");
    Ok((ip, prefix))
}

/// True if nobody on the network can read what is sent to this address.
/// Whether a rule's `host` covers this name. `*.example.com` covers every name under example.com, but not example.com.
pub fn host_covers(host: &str, name: &str) -> bool {
    let name = name.trim_end_matches('.');
    match host.strip_prefix('*') {
        Some(ending) => name.len() > ending.len() && name.to_ascii_lowercase().ends_with(&ending.to_ascii_lowercase()),
        None => host.eq_ignore_ascii_case(name),
    }
}

/// True for https, and for plain http to this machine.
pub fn private(url: &str) -> bool {
    let host = url.strip_prefix("http://").map(|r| r.split(['/', '?']).next().unwrap_or(""));
    let host = host.map(|h| h.rsplit_once(':').map_or(h, |(h, _)| h));
    url.starts_with("https://") || host.is_some_and(local)
}

/// An international number such as +15550100123.
fn phone(n: &str) -> bool {
    n.strip_prefix('+')
        .is_some_and(|d| (8..=15).contains(&d.len()) && !d.starts_with('0') && d.bytes().all(|b| b.is_ascii_digit()))
}

fn local(host: &str) -> bool {
    host == "localhost" || host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        let c: Self = toml::from_str(text)?;
        c.check()?;
        Ok(c)
    }

    fn check(&self) -> Result<()> {
        for r in &self.rule {
            r.check().with_context(|| format!("rule \"{}\"", r.name))?;
        }
        for w in &self.watch {
            glob::Pattern::new(&w.path).with_context(|| format!("watch `{}`", w.path))?;
            ensure!(w.path.starts_with('/'), "watch `{}` must be an absolute path", w.path);
            ensure!(
                !w.refuse || !w.readers.is_empty(),
                "watch `{}` has `refuse` but no `readers`, so nothing could read it",
                w.path
            );
            ensure!(!w.refuse || !w.decoy, "watch `{}` can't be both `decoy` and `refuse`", w.path);
            for reader in &w.readers {
                ensure!(reader.is_absolute(), "reader `{}` must be an absolute path", reader.display());
                ensure!(
                    !is_interpreter(&reader.to_string_lossy()),
                    "`{}` runs other people's code, so it can't be a trusted reader",
                    reader.display()
                );
            }
        }
        for a in &self.autorun {
            a.check()?;
        }
        for e in &self.env {
            e.check()?;
        }
        if let Some(w) = &self.alerts.webhook {
            ensure!(private(&w.url), "the webhook must use https");
        }
        if let Some(c) = &self.alerts.chat {
            ensure!(c.url_file.is_absolute(), "`alerts.chat.url_file` must be an absolute path");
            ensure!(
                c.token_file.is_none() || c.kind == ChatKind::Ntfy,
                "`alerts.chat.token_file` is only for ntfy"
            );
        }
        if let Some(ai) = &self.ai {
            ensure!(
                ai.url.as_deref().is_none_or(private),
                "`ai.url` must use https unless it is on this machine"
            );
            match ai.provider {
                Provider::Anthropic => ensure!(ai.key_file.is_some(), "`ai` needs `key_file`"),
                Provider::OpenaiCompatible => ensure!(ai.url.is_some() && ai.model.is_some(), "`ai` needs `url` and `model`"),
            }
        }
        if let Some(e) = &self.alerts.email {
            ensure!(
                e.tls != Tls::None || local(&e.host),
                "email without TLS is only allowed to this machine"
            );
            ensure!(
                e.user.is_some() == e.password_file.is_some(),
                "email needs both `user` and `password_file`, or neither"
            );
            ensure!(!e.to.is_empty(), "email needs at least one recipient");
        }
        if let Some(s) = &self.alerts.sms {
            ensure!(private(&s.url), "`alerts.sms.url` must use https");
            ensure!(
                !s.account.is_empty() && s.account.bytes().all(|b| b.is_ascii_alphanumeric()),
                "`alerts.sms.account` must be letters and digits only"
            );
            let name = (1..=11).contains(&s.from.len()) && s.from.bytes().all(|b| b.is_ascii_alphanumeric() || b == b' ');
            ensure!(
                phone(&s.from) || name,
                "`alerts.sms.from` must be a number like +15550100123, or a name of up to 11 letters"
            );
            ensure!(!s.to.is_empty(), "sms needs at least one recipient");
            for to in &s.to {
                ensure!(phone(to), "`{to}` must be a number like +15550100123");
            }
        }
        Ok(())
    }
}

impl Rule {
    fn check(&self) -> Result<()> {
        let named = self.who.exe.is_some() || self.who.unit.is_some() || self.who.container.is_some() || self.who.pod.is_some();
        ensure!(
            named != self.who.any,
            "`who` needs an exe, unit, container or pod, or `any = true` on its own"
        );
        if let Some(pod) = &self.who.pod {
            let plain = |s: &str| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
            };
            let (space, name) = pod.split_once('/').unwrap_or(("", pod));
            ensure!(
                plain(space) && plain(name.strip_suffix('*').unwrap_or(name)),
                "`pod` must be `namespace/name`, and the name may end in `*`"
            );
            ensure!(
                self.who.exe.is_none() && self.who.unit.is_none() && self.who.container.is_none(),
                "`pod` covers the whole pod, so it can't be combined with `exe`, `unit` or `container`"
            );
        }
        for c in [&self.who.container, &self.to.container].into_iter().flatten() {
            let name = c.strip_suffix('*').unwrap_or(c);
            let plain = name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
            ensure!(plain && !name.is_empty(), "`container` must be a name, and may end in `*`");
        }
        ensure!(
            self.who.container.is_none() || (self.who.exe.is_none() && self.who.unit.is_none()),
            "`container` covers the whole container, so it can't be combined with `exe` or `unit`"
        );
        if let Some(exe) = &self.who.exe {
            ensure!(exe.is_absolute(), "`exe` must be an absolute path");
            if is_interpreter(&exe.to_string_lossy()) && self.who.unit.is_none() {
                bail!(
                    "`{}` runs other people's code; add a `unit` so the rule covers one service",
                    exe.display()
                );
            }
        }
        if let Some(unit) = &self.who.unit {
            ensure!(!unit.contains('/') && unit.contains('.'), "`unit` should look like `api.service`");
        }
        match (&self.to.host, &self.to.net, &self.to.container) {
            (Some(h), None, None) => {
                // `*.example.com` is every name under example.com. Never a whole ending such as `*.com`.
                let name = h.strip_prefix("*.").unwrap_or(h);
                ensure!(
                    !name.is_empty() && !name.contains(['*', '/', ':']) && !name.starts_with('.') && !name.ends_with('.'),
                    "`host` must be one plain name, or `*.` and a name"
                );
                ensure!(
                    name.len() == h.len() || name.contains('.'),
                    "`host = \"{h}\"` would cover a whole top-level domain"
                );
            }
            (None, None, Some(_)) => {}
            (None, Some(n), None) => drop(parse_net(n)?),
            _ => bail!("`where` needs one of `host`, `net` or `container`"),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(who: &str, to: &str) -> Result<Config> {
        Config::parse(&format!("mode = \"enforce\"\n[[rule]]\nname = \"t\"\nwho = {who}\nwhere = {to}"))
    }

    #[test]
    fn the_example_configs_are_valid() {
        let agent = Config::parse(include_str!("../../../docs/examples/coding-agent.toml")).unwrap();
        assert!(agent.rule.len() >= 5 && agent.rule.iter().all(|r| r.who.container.is_some()));
        let packaged = Config::parse(include_str!("../../../packaging/outweir.toml")).unwrap();
        assert!(packaged.watch.len() >= 20 && packaged.autorun.len() >= 30 && packaged.update.is_none());
        assert!(packaged.env.iter().map(|e| e.names.len()).sum::<usize>() >= 20);
        let hooks = packaged
            .autorun
            .iter()
            .find(|a| a.covers("/home/ama/shop/.git/hooks/pre-commit"))
            .unwrap();
        assert!(!hooks.writers.is_empty());
    }

    #[test]
    fn a_host_may_be_every_name_under_a_domain() {
        let rule = |h: &str| {
            Config::parse(&format!(
                "mode = \"learn\"\n[[rule]]\nname = \"x\"\nwho = {{ any = true }}\nwhere = {{ host = \"{h}\", port = 443 }}"
            ))
        };
        assert!(rule("*.github.com").is_ok() && rule("api.github.com").is_ok());
        for bad in ["*.com", "*", "*.", "a.*.com", "*github.com", "*.github.com.", "*..com"] {
            assert!(rule(bad).is_err(), "{bad}");
        }
        assert!(host_covers("*.github.com", "api.github.com") && host_covers("*.github.com", "A.B.GitHub.com."));
        assert!(!host_covers("*.github.com", "github.com") && !host_covers("*.github.com", "evilgithub.com"));
        assert!(!host_covers("*.github.com", "github.com.evil.example") && !host_covers("api.github.com", "x.api.github.com"));
        assert!(host_covers("api.github.com", "API.github.com"));
    }

    #[test]
    fn env_secret_names_are_checked() {
        let env = |body: &str| Config::parse(&format!("mode = \"guard\"\n[[env]]\n{body}"));
        assert_eq!(
            env("names = [\"DB_PASSWORD\", \"AWS_SECRET_ACCESS_KEY\"]").unwrap().env[0]
                .names
                .len(),
            2
        );
        assert!(env("names = [\"DB_PASSWORD\"]\nholders = [\"/srv/api/bin/api\"]").is_ok());
        assert!(env("names = []").is_err(), "empty");
        for bad in ["BAD=VALUE", "1LEADS_WITH_DIGIT", "HAS SPACE", "has-dash", ""] {
            assert!(env(&format!("names = [\"{bad}\"]")).is_err(), "{bad}");
        }
        assert!(
            env("names = [\"DB_PASSWORD\"]\nholders = [\"relative/path\"]").is_err(),
            "holder not absolute"
        );
        assert!(
            env("names = [\"DB_PASSWORD\"]\nholders = [\"/usr/bin/python3\"]").is_err(),
            "interpreter holder"
        );
    }

    #[test]
    fn a_watch_can_refuse_everyone_but_its_readers() {
        let watch = |more: &str| Config::parse(&format!("mode = \"guard\"\n[[watch]]\npath = \"/a\"\nrefuse = true\n{more}"));
        assert!(watch("readers = [\"/usr/bin/gh\"]").unwrap().watch[0].refuse);
        assert!(watch("").is_err());
        assert!(watch("readers = [\"/usr/bin/gh\"]\ndecoy = true").is_err());
        assert!(!Config::parse("mode = \"guard\"\n[[watch]]\npath = \"/a\"").unwrap().watch[0].refuse);
    }

    #[test]
    fn chat_alerts_keep_their_address_in_a_file() {
        let chat = |body: &str| Config::parse(&format!("mode = \"learn\"\n[alerts.chat]\n{body}"));
        assert!(chat("kind = \"slack\"\nurl_file = \"/etc/outweir/chat.url\"").is_ok());
        assert!(chat("kind = \"ntfy\"\nurl_file = \"/a\"\ntoken_file = \"/b\"").is_ok());
        assert!(chat("kind = \"slack\"\nurl = \"https://hooks.slack.com/services/x\"").is_err());
        assert!(chat("kind = \"discord\"\nurl_file = \"/a\"\ntoken_file = \"/b\"").is_err());
        assert!(chat("kind = \"teams\"\nurl_file = \"/a\"").is_err());
    }

    #[test]
    fn damaged_configs_are_survived() {
        let good = include_str!("../../../packaging/outweir.toml");
        assert!(Config::parse(good).is_ok());
        for bad in outweir_testkit::damaged(good, 2000) {
            let _ = Config::parse(&bad);
        }
    }

    #[test]
    fn accepts_the_documented_rule() {
        rule(
            r#"{ unit = "api.service", exe = "/srv/api/bin/api" }"#,
            r#"{ host = "db.internal", port = 5432, proto = "tcp" }"#,
        )
        .unwrap();
        Config::parse(include_str!("../../../packaging/outweir.toml")).unwrap();
    }

    #[test]
    fn refuses_unsafe_or_mistyped_rules() {
        let to = r#"{ net = "10.0.0.0/8" }"#;
        assert!(rule(r#"{ exe = "/usr/bin/python3.12" }"#, to).is_err(), "bare interpreter");
        assert!(rule("{}", to).is_err(), "everyone by accident");
        assert!(rule(r#"{ any = true, exe = "/bin/x" }"#, to).is_err());
        assert!(rule("{ any = true }", "{ port = 443 }").is_err(), "everywhere by accident");
        assert!(rule("{ any = true }", r#"{ net = "10.0.0.0/64" }"#).is_err());
        assert!(rule(r#"{ container = "shop-api-*" }"#, r#"{ container = "shop-db-1", port = 5432 }"#).is_ok());
        assert!(rule(r#"{ container = "*" }"#, to).is_err());
        assert!(rule(r#"{ pod = "shop/api-*" }"#, to).is_ok() && rule(r#"{ pod = "shop/db-0" }"#, to).is_ok());
        assert!(rule(r#"{ pod = "api-*" }"#, to).is_err(), "no namespace");
        assert!(rule(r#"{ pod = "shop/*" }"#, to).is_err() && rule(r#"{ pod = "*/api" }"#, to).is_err());
        assert!(rule(r#"{ pod = "shop/api", exe = "/bin/x" }"#, to).is_err());
        assert!(
            rule(r#"{ container = "a", exe = "/bin/x" }"#, to).is_err(),
            "a path inside the container"
        );
        assert!(rule(r#"{ exe = "/bin/x", unti = "a.service" }"#, to).is_err(), "typo");
        assert!(Config::parse("mode = \"learn\"\n[[watch]]\npath = \"/a\"\nreaders = [\"/usr/bin/node\"]").is_err());
        let hook = |u: &str| Config::parse(&format!("mode = \"learn\"\n[alerts.webhook]\nurl = \"{u}\"\nsecret_file = \"/a\""));
        assert!(hook("http://example.com/x").is_err());
        assert!(hook("http://127.0.0.1.evil.com/x").is_err());
        assert!(hook("http://127.0.0.1:80/x").is_ok());
        let sms = |from: &str, to: &str| {
            let text = format!("[alerts.sms]\naccount = \"AC1\"\ntoken_file = \"/a\"\nfrom = \"{from}\"\nto = [\"{to}\"]");
            Config::parse(&format!("mode = \"learn\"\n{text}"))
        };
        assert!(sms("Outweir", "+15550100123").is_ok());
        assert!(sms("+15550100100", "0244000000").is_err(), "no country code");
        assert!(sms("A name that is too long", "+15550100123").is_err());
        let ai = |t: &str| Config::parse(&format!("mode = \"learn\"\n[ai]\n{t}"));
        assert!(ai("provider = \"openai-compatible\"\nurl = \"http://10.0.0.5/v1\"\nmodel = \"m\"").is_err());
        assert!(ai("provider = \"openai-compatible\"\nurl = \"http://localhost:11434/v1\"\nmodel = \"m\"").is_ok());
        assert!(ai("provider = \"anthropic\"").is_err(), "no key");
    }
}
