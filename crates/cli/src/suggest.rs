//! Turns learned destinations into rules to review. Nothing is applied.
use std::net::IpAddr;

use anyhow::Result;
use sluice_ai::Verdict;
use sluice_model::is_interpreter;
use sluice_protocol::{Learned, RAW_SOCKET};

/// The AI gets no more than this at once, most used first.
const MOST: usize = 60;
/// Folders only root can normally write to.
const SYSTEM: [&str; 8] = ["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/nix/store/"];

fn quote(s: &str) -> String {
    toml::Value::String(s.into()).to_string()
}

/// Splits `api.example.com:443 (tcp)` or `[2001:db8::1]:443 (udp)`.
fn parts(dest: &str) -> Option<(&str, u16, &str)> {
    let (address, proto) = dest.strip_suffix(')')?.split_once(" (")?;
    let (host, port) = address.rsplit_once(':')?;
    Some((host.trim_matches(['[', ']']), port.parse().ok()?, proto))
}

fn rule(l: &Learned, suspicious: bool) -> Option<String> {
    let (host, port, proto) = parts(&l.dest).filter(|(_, _, p)| matches!(*p, "tcp" | "udp"))?;
    let exe = l.program.split(' ').next()?;
    let target = if host.parse::<IpAddr>().is_ok() { "net" } else { "host" };
    if !exe.starts_with('/') || host.contains(['*', '/', '?']) {
        return None;
    }
    let body = format!(
        "[[rule]]\nname = {}\nwho = {{ exe = {} }}\nwhere = {{ {target} = {}, port = {port}, proto = \"{proto}\" }}\n",
        quote(&format!("{} to {host}", exe.rsplit('/').next()?)),
        quote(exe),
        quote(host),
    );
    let off = |why: &str, body: &str| {
        let lines: String = body.lines().map(|l| format!("# {l}\n")).collect();
        Some(format!("# {why}\n{lines}"))
    };
    if exe.contains("/../") || !SYSTEM.iter().any(|d| exe.starts_with(d)) {
        return off(
            "Off because programs in this folder can often be replaced without root. Check it first.",
            &body,
        );
    }
    if is_interpreter(exe) {
        let body = body.replace(" }\nwhere", ", unit = \"CHANGE-ME.service\" }\nwhere");
        return off(
            "This program runs other people's code, so the rule needs the service it belongs to.",
            &body,
        );
    }
    if suspicious {
        return off("Off because the AI found it suspicious.", &body);
    }
    Some(body)
}

pub fn print(list: &[Learned], ai: bool, yes: bool) -> Result<()> {
    let notes = if ai {
        let rows: Vec<(String, String)> = list.iter().take(MOST).map(|l| (l.program.clone(), l.dest.clone())).collect();
        crate::ai::review(&rows, yes)?
    } else {
        vec![]
    };
    println!(
        "# Suggested by `sluice suggest` from what was seen. Delete anything you don't recognise,\n# add the rest to the config, then run `sluice apply FILE`.\n"
    );
    for (n, l) in list.iter().enumerate() {
        println!("# {}  ->  {}, seen {} times", l.program, l.dest, l.count);
        let note = notes.iter().find(|x| x.number == n);
        if let Some(note) = note {
            println!("# AI, may be wrong: {}. {}", crate::ai::word(note.verdict), note.reason);
        }
        if l.dest == RAW_SOCKET {
            println!("# Enforce mode refuses this. If you trust the program, add it to `packet_programs`.\n");
            continue;
        }
        // The AI can only switch a suggestion off, never on.
        let suspicious = note.is_some_and(|x| x.verdict == Verdict::Suspicious);
        println!(
            "{}",
            rule(l, suspicious).unwrap_or_else(|| "# No rule could be written for this one.\n".into())
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sluice_policy::Config;

    fn learned(program: &str, dest: &str) -> Learned {
        Learned {
            program: program.into(),
            dest: dest.into(),
            count: 1,
        }
    }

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
            text += &rule(&learned(p, d), false).unwrap();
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
        let on = |p: &str, suspicious| {
            let text = rule(&learned(p, "203.0.113.4:443 (tcp)"), suspicious).unwrap();
            !Config::parse(&format!("mode = \"enforce\"\n{text}")).unwrap().rule.is_empty()
        };
        assert!(on("/usr/bin/curl", false));
        assert!(!on("/usr/bin/curl", true));
        for p in ["/tmp/.x/kworker", "/dev/shm/a", "/home/ama/bin/tool", "/usr/../tmp/a"] {
            assert!(!on(p, false), "{p}");
        }
    }

    #[test]
    fn odd_destinations_are_skipped() {
        for d in ["a raw network socket", "203.0.113.4:0 (other)", "a?b.example:1 (tcp)"] {
            assert!(rule(&learned("/bin/x", d), false).is_none(), "{d}");
        }
    }
}
