//! Sends alerts through the user's own webhook or mail server.
use std::{fs, os::unix::fs::PermissionsExt, path::Path, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use hmac::{Hmac, Mac};
use lettre::{
    Message, SmtpTransport, Transport,
    transport::smtp::{
        authentication::Credentials,
        client::{Tls as LettreTls, TlsParameters},
    },
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sluice_model::{Incident, Severity};
use sluice_policy::{Alerts, Email, Tls, Webhook};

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
        }
    }

    fn text(&self) -> String {
        let to = self.destination.as_deref().unwrap_or("none recorded");
        let place = self.place.as_ref().map(|p| format!(" in {p}")).unwrap_or_default();
        format!(
            "{}\n\nMachine: {}\nProgram: {}{place}\nDestination: {to}\n\nOn that machine, run: sluice show {}\n",
            self.title, self.machine, self.program, self.incident
        )
    }
}

pub fn channels(a: &Alerts) -> Vec<&'static str> {
    a.webhook.iter().map(|_| "webhook").chain(a.email.iter().map(|_| "email")).collect()
}

pub fn send(config: &Alerts, channel: &str, alert: &Alert) -> Result<()> {
    match channel {
        "webhook" => webhook(config.webhook.as_ref().context("the webhook was removed from the config")?, alert),
        "email" => email(config.email.as_ref().context("email was removed from the config")?, alert),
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
        .header("X-Sluice-Time", alert.time.to_string())
        .header("X-Sluice-Signature", sign(&key, alert.time, &body)?)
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
        .subject(format!("[Sluice] {level} on {machine}"));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_matches_a_known_value() {
        // printf '1.{}' | openssl dgst -sha256 -hmac key
        assert_eq!(sign("key", 1, "{}").unwrap(), include_str!("../testdata/signature.txt").trim());
    }
}
