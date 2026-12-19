//! Sends alerts through the user's own webhook or mail server.
use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, prelude::BASE64_STANDARD};
use hmac::{Hmac, Mac};
use lettre::{
    Message, SmtpTransport, Transport,
    transport::smtp::{
        authentication::Credentials,
        client::{Tls as LettreTls, TlsParameters},
    },
};
use outweir_model::{Incident, Severity};
use outweir_policy::{Alerts, Chat, ChatKind, Email, Sms, Tls, Webhook, private};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// What leaves the machine: no file paths, key names or contents.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub incident: String,
    pub machine: String,
    pub severity: Severity,
    pub title: String,
    pub program: String,
    /// The service or container it ran in, if known.
    #[serde(default)]
    pub place: Option<String>,
    pub destination: Option<String>,
    pub time: u64,
    /// The day's limit for texts is reached, which the text should say.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub last_text: bool,
}

impl Alert {
    pub fn new(i: &Incident, machine: &str) -> Self {
        Self {
            incident: i.id.clone(),
            machine: machine.into(),
            severity: i.severity,
            title: i.title.clone(),
            program: i.programs.last().cloned().unwrap_or_default(),
            place: i.places.last().cloned(),
            destination: i.destinations.last().cloned(),
            time: i.updated,
            last_text: false,
        }
    }

    fn text(&self) -> String {
        let to = self.destination.as_deref().unwrap_or("none recorded");
        let place = self.place.as_ref().map(|p| format!(" in {p}")).unwrap_or_default();
        format!(
            "{}\n\nMachine: {}\nProgram: {}{place}\nDestination: {to}\n\nOn that machine, run: outweir show {}\n",
            self.title, self.machine, self.program, self.incident
        )
    }
}

pub const SMS: &str = "sms";

pub fn channels(a: &Alerts, severity: Severity) -> Vec<&'static str> {
    let usual = severity >= a.min_severity.unwrap_or(Severity::Warning);
    [
        ("webhook", usual && a.webhook.is_some()),
        ("email", usual && a.email.is_some()),
        ("chat", usual && a.chat.is_some()),
        (SMS, a.sms.as_ref().is_some_and(|s| severity >= s.min_severity)),
    ]
    .into_iter()
    .filter_map(|(name, on)| on.then_some(name))
    .collect()
}

pub fn send(config: &Alerts, channel: &str, alert: &Alert) -> Result<()> {
    match channel {
        "webhook" => webhook(config.webhook.as_ref().context("the webhook was removed from the config")?, alert),
        "email" => email(config.email.as_ref().context("email was removed from the config")?, alert),
        "chat" => chat(config.chat.as_ref().context("chat was removed from the config")?, alert),
        SMS => sms(config.sms.as_ref().context("sms was removed from the config")?, alert),
        other => bail!("unknown channel {other}"),
    }
}

fn secret(path: &Path) -> Result<String> {
    let mode = fs::metadata(path)
        .with_context(|| format!("cannot read {}", path.display()))?
        .permissions()
        .mode();
    ensure!(mode & 0o077 == 0, "{} must be readable by root only (chmod 600)", path.display());
    Ok(fs::read_to_string(path)?.trim().to_string())
}

pub fn sign(key: &str, time: u64, body: &str) -> Result<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes())?;
    mac.update(format!("{time}.{body}").as_bytes());
    Ok(mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect())
}

fn webhook(w: &Webhook, alert: &Alert) -> Result<()> {
    let key = secret(&w.secret_file)?;
    ensure!(key.len() >= 16, "the webhook key must be at least 16 characters");
    let body = serde_json::to_string(alert)?;
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .max_redirects(0)
        .build()
        .new_agent();
    let reply = agent
        .post(&w.url)
        .header("Content-Type", "application/json")
        .header("X-Outweir-Time", alert.time.to_string())
        .header("X-Outweir-Signature", sign(&key, alert.time, &body)?)
        .send(&body)?;
    ensure!(reply.status().is_success(), "the webhook answered {}", reply.status());
    Ok(())
}

fn email(e: &Email, alert: &Alert) -> Result<()> {
    let level = if alert.severity == Severity::Critical {
        "Critical"
    } else {
        "Warning"
    };
    let machine: String = alert.machine.chars().filter(|c| !c.is_control()).collect();
    let mut m = Message::builder()
        .from(e.from.parse()?)
        .subject(format!("[Outweir] {level} on {machine}"));
    for to in &e.to {
        m = m.to(to.parse()?);
    }
    let tls = match e.tls {
        Tls::Tls => LettreTls::Wrapper(TlsParameters::new(e.host.clone())?),
        Tls::Starttls => LettreTls::Required(TlsParameters::new(e.host.clone())?),
        Tls::None => LettreTls::None,
    };
    let mut t = SmtpTransport::builder_dangerous(&e.host)
        .port(e.port)
        .tls(tls)
        .timeout(Some(Duration::from_secs(15)));
    if let (Some(user), Some(file)) = (&e.user, &e.password_file) {
        t = t.credentials(Credentials::new(user.clone(), secret(file)?));
    }
    t.build().send(&m.body(alert.text())?)?;
    Ok(())
}

/// What each service expects. Names in an alert come from the attacker's program, so nothing in them may call
/// a whole channel or become a link.
fn chat_body(kind: ChatKind, alert: &Alert) -> String {
    let text = alert.text();
    match kind {
        ChatKind::Slack => {
            let safe = text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
            serde_json::json!({ "text": safe }).to_string()
        }
        ChatKind::Discord => {
            let short: String = text.chars().take(1900).collect();
            serde_json::json!({ "content": short, "allowed_mentions": { "parse": [] } }).to_string()
        }
        ChatKind::Ntfy => text,
    }
}

fn chat(c: &Chat, alert: &Alert) -> Result<()> {
    let url = secret(&c.url_file)?;
    ensure!(private(&url), "the address in {} must use https", c.url_file.display());
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .new_agent();
    let mut request = agent.post(&url);
    if c.kind == ChatKind::Ntfy {
        let machine: String = alert.machine.chars().filter(|c| c.is_ascii_graphic()).take(60).collect();
        let urgent = alert.severity == Severity::Critical;
        request = request
            .header("Title", format!("Outweir on {machine}"))
            .header("Priority", if urgent { "urgent" } else { "default" })
            .header("Tags", if urgent { "rotating_light" } else { "warning" });
        if let Some(file) = &c.token_file {
            request = request.header("Authorization", format!("Bearer {}", secret(file)?));
        }
    } else {
        request = request.header("Content-Type", "application/json");
    }
    // The address is a password, and an error may quote it.
    let reply = request
        .send(chat_body(c.kind, alert))
        .map_err(|e| anyhow::anyhow!("the chat service: {}", e.to_string().replace(&url, "its address")))?;
    ensure!(reply.status().is_success(), "the chat service answered {}", reply.status());
    Ok(())
}

/// Phones turn anything like an address into a link, and texts aren't encrypted. So this names no program, package
/// or destination, and only characters that keep it to one text.
fn short(alert: &Alert) -> String {
    let plain = |s: &str, max: usize| -> String {
        let keep = |c: &char| c.is_ascii_alphanumeric() || " -_,'".contains(*c);
        s.chars().filter(keep).take(max).collect()
    };
    let level = if alert.severity == Severity::Critical {
        "critical"
    } else {
        "warning"
    };
    let title = alert.title.split(':').next().unwrap_or_default();
    let end = if alert.last_text { " Last text for 24 hours." } else { "" };
    format!(
        "Outweir {level} on {}: {}.{end}",
        plain(alert.machine.split('.').next().unwrap_or_default(), 30),
        plain(title, 80)
    )
}

fn sms(s: &Sms, alert: &Alert) -> Result<()> {
    let key = secret(&s.token_file)?;
    let login = BASE64_STANDARD.encode(format!("{}:{key}", s.account));
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .max_redirects(0)
        .build()
        .new_agent();
    let url = format!("{}/2010-04-01/Accounts/{}/Messages.json", s.url.trim_end_matches('/'), s.account);
    let text = short(alert);
    let mut failed = None;
    let mut sent = 0;
    for to in &s.to {
        let reply = agent.post(&url).header("Authorization", format!("Basic {login}")).send_form([
            ("To", to.as_str()),
            ("From", s.from.as_str()),
            ("Body", text.as_str()),
        ]);
        match reply {
            Ok(r) if r.status().is_success() => sent += 1,
            Ok(r) => failed = Some(format!("the SMS service answered {}", r.status())),
            Err(e) => failed = Some(format!("the SMS service: {e}")),
        }
    }
    match failed {
        // Trying again would text the others twice.
        Some(why) if sent > 0 => eprintln!("a text reached {sent} of {} people: {why}", s.to.len()),
        Some(why) => bail!(why),
        None => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(title: &str) -> Alert {
        Alert {
            incident: "x".into(),
            machine: "web1.example.com".into(),
            severity: Severity::Critical,
            title: title.into(),
            program: "/tmp/evil".into(),
            place: None,
            destination: Some("evil.example:443 (tcp)".into()),
            time: 1,
            last_text: true,
        }
    }

    #[test]
    fn a_text_is_one_message_without_links_or_names() {
        let t = short(&alert("A known malicious package is installed: npm evil.example/x 1.0"));
        assert_eq!(
            t,
            "Outweir critical on web1: A known malicious package is installed. Last text for 24 hours."
        );
        assert!(short(&alert(&"é.long ".repeat(50))).len() <= 160);
    }

    #[test]
    fn a_chat_message_cannot_call_everyone_or_hide_a_link() {
        let mut a = alert("Read a secret");
        a.program = "/tmp/<!channel> @everyone <https://evil.example|click>".into();
        let slack: serde_json::Value = serde_json::from_str(&chat_body(ChatKind::Slack, &a)).unwrap();
        let text = slack["text"].as_str().unwrap();
        assert!(!text.contains('<') && text.contains("&lt;!channel&gt;"), "{text}");
        let discord: serde_json::Value = serde_json::from_str(&chat_body(ChatKind::Discord, &a)).unwrap();
        assert_eq!(discord["allowed_mentions"]["parse"].as_array().map(Vec::len), Some(0));
        a.program = "é".repeat(5000);
        let long: serde_json::Value = serde_json::from_str(&chat_body(ChatKind::Discord, &a)).unwrap();
        assert!(long["content"].as_str().unwrap().chars().count() <= 2000);
        assert!(chat_body(ChatKind::Ntfy, &alert("x")).contains("outweir show x"));
    }

    #[test]
    fn texts_are_only_for_critical_incidents_unless_asked() {
        let on = |extra: &str, level| {
            let sms = format!("account = \"AC1\"\ntoken_file = \"/a\"\nfrom = \"Outweir\"\nto = [\"+15550100123\"]\n{extra}");
            let c = outweir_policy::Config::parse(&format!("mode = \"learn\"\n[alerts.sms]\n{sms}")).unwrap();
            channels(&c.alerts, level) == [SMS]
        };
        assert!(on("", Severity::Critical));
        assert!(!on("", Severity::Warning));
        assert!(on("min_severity = \"warning\"", Severity::Warning));
    }

    #[test]
    fn signature_matches_a_known_value() {
        // printf '1.{}' | openssl dgst -sha256 -hmac key
        assert_eq!(sign("key", 1, "{}").unwrap(), include_str!("../testdata/signature.txt").trim());
    }
}
