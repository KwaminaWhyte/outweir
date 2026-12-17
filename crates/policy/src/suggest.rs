//! Turns a destination that was seen without a rule into a rule to review. Nothing is applied.
use std::net::IpAddr;

use sluice_model::is_interpreter;

/// Folders only root can normally write to.
const SYSTEM: [&str; 8] = ["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/nix/store/"];

pub struct Suggestion {
    pub name: String,
    /// The rule as config text.
    rule: String,
    /// Why a person has to look at it first.
    pub off: Option<&'static str>,
}

impl Suggestion {
    pub fn text(&self) -> String {
        let Some(why) = self.off else { return self.rule.clone() };
        let lines: String = self.rule.lines().map(|l| format!("# {l}\n")).collect();
        format!("# {why}\n{lines}")
    }
}

fn quote(s: &str) -> String {
    toml::Value::String(s.into()).to_string()
}

/// Splits `api.example.com:443 (tcp)` or `[2001:db8::1]:443 (udp)`.
fn parts(dest: &str) -> Option<(&str, u16, &str)> {
    let (address, proto) = dest.strip_suffix(')')?.split_once(" (")?;
    let (host, port) = address.rsplit_once(':')?;
    Some((host.trim_matches(['[', ']']), port.parse().ok()?, proto))
}

/// None when no safe rule can be written for this pair.
pub fn suggest(program: &str, dest: &str) -> Option<Suggestion> {
    let (host, port, proto) = parts(dest).filter(|(_, _, p)| matches!(*p, "tcp" | "udp"))?;
    let exe = program.split(' ').next()?;
    if !exe.starts_with('/') || host.contains(['*', '/', '?']) {
        return None;
    }
    let target = if host.parse::<IpAddr>().is_ok() { "net" } else { "host" };
    let name = format!("{} to {host}", exe.rsplit('/').next()?);
    let (unit, off) = if exe.contains("/../") || !SYSTEM.iter().any(|d| exe.starts_with(d)) {
        let why = "Off because programs in this folder can often be replaced without root. Check it first.";
        ("", Some(why))
    } else if is_interpreter(exe) {
        let why = "This program runs other people's code, so the rule needs the service it belongs to.";
        (", unit = \"CHANGE-ME.service\"", Some(why))
    } else {
        ("", None)
    };
    let rule = format!(
        "[[rule]]\nname = {}\nwho = {{ exe = {}{unit} }}\nwhere = {{ {target} = {}, port = {port}, proto = \"{proto}\" }}\n",
        quote(&name),
        quote(exe),
        quote(host),
    );
    Some(Suggestion { name, rule, off })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    #[test]
    fn suggestions_are_valid_rules() {
        let mut text = "mode = \"enforce\"\n".to_string();
        for (p, d) in [
            ("/usr/bin/git", "github.com:443 (tcp)"),
            ("/usr/bin/curl", "203.0.113.4:443 (tcp)"),
            ("/usr/bin/curl", "[2001:db8::1]:443 (udp)"),
            ("/usr/bin/node app.js", "api.example.com:443 (tcp)"),
            ("/usr/bin/a\"}\n[alerts]#", "x.example:1 (tcp)"),
        ] {
            text += &suggest(p, d).unwrap().text();
        }
        let c = Config::parse(&text).unwrap();
        assert_eq!(c.rule.len(), 4, "the interpreter rule waits for a unit");
        assert!(c.alerts.webhook.is_none());
        let on = text
            .replace("# [[", "[[")
            .replace("# name", "name")
            .replace("# who", "who")
            .replace("# where", "where");
        assert_eq!(Config::parse(&on).unwrap().rule.len(), 5);
    }

    #[test]
    fn risky_suggestions_are_switched_off() {
        assert!(suggest("/usr/bin/curl", "203.0.113.4:443 (tcp)").unwrap().off.is_none());
        for p in ["/tmp/.x/kworker", "/dev/shm/a", "/home/ama/bin/tool", "/usr/../tmp/a"] {
            let s = suggest(p, "203.0.113.4:443 (tcp)").unwrap();
            assert!(
                Config::parse(&format!("mode = \"enforce\"\n{}", s.text())).unwrap().rule.is_empty(),
                "{p}"
            );
        }
    }

    #[test]
    fn odd_destinations_are_skipped() {
        for d in [sluice_model::RAW_SOCKET, "203.0.113.4:0 (other)", "a?b.example:1 (tcp)"] {
            assert!(suggest("/bin/x", d).is_none(), "{d}");
        }
    }
}
