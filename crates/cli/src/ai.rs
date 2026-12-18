//! Talks to the user's AI provider, after showing exactly what will be sent.
use std::{
    fs,
    io::{IsTerminal, Read, Write},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    process::{Command, Stdio},
};

use anyhow::{Context, Result, bail, ensure};
use outweir_ai::{Explanation, Note, Prompt, Redactor, Verdict};
use outweir_model::Incident;
use outweir_policy::{Ai, Config};
use serde::{Deserialize, Serialize};

const NOBODY: u32 = 65534;
const HOW: &str = "AI help is off. To use it, add an [ai] section to the config. See the sample in packaging/outweir.toml.";

/// Hidden command that runs `send` in a separate process without root.
pub const WORKER: &str = "ai-worker";

#[derive(Serialize, Deserialize)]
struct Job {
    ai: Ai,
    key: Option<String>,
    prompt: Prompt,
}

fn redactor() -> Redactor {
    let machine = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let mut users: Vec<String> = passwd
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let (name, id) = (f.next()?, f.nth(1)?.parse::<u32>().ok()?);
            (1000..NOBODY).contains(&id).then(|| name.to_string())
        })
        .collect();
    let homes = fs::read_dir("/home").into_iter().flatten().flatten();
    users.extend(homes.map(|h| h.file_name().to_string_lossy().into_owned()));
    Redactor::new(machine.trim(), &users)
}

fn key(ai: &Ai) -> Result<Option<String>> {
    let Some(path) = &ai.key_file else { return Ok(None) };
    let about = || format!("cannot read {}", path.display());
    let mode = fs::metadata(path).with_context(about)?.permissions().mode();
    ensure!(mode & 0o077 == 0, "{} must be readable by root only (chmod 600)", path.display());
    Ok(Some(fs::read_to_string(path).with_context(about)?.trim().to_string()))
}

fn ask(ai: Ai, prompt: Prompt, yes: bool) -> Result<String> {
    let to = ai.url.clone().unwrap_or_else(|| "https://api.anthropic.com".into());
    eprintln!(
        "This is everything that will be sent to {to}, plus fixed instructions:\n\n{}\n",
        prompt.data
    );
    if !yes {
        ensure!(std::io::stdin().is_terminal(), "add --yes to send this without being asked");
        eprint!("Send it? [y/N] ");
        let mut reply = String::new();
        std::io::stdin().read_line(&mut reply)?;
        if !matches!(reply.trim(), "y" | "Y" | "yes") {
            bail!("nothing was sent");
        }
    }
    let job = Job {
        key: key(&ai)?,
        ai,
        prompt,
    };
    let mut c = Command::new(std::env::current_exe()?);
    c.arg(WORKER)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    if rustix::process::geteuid().is_root() {
        c.uid(NOBODY).gid(NOBODY);
    }
    let mut child = c.spawn().context("cannot start the AI helper")?;
    serde_json::to_writer(child.stdin.take().context("no pipe")?, &job)?;
    let done = child.wait_with_output()?;
    ensure!(done.status.success(), "no answer from the AI");
    Ok(String::from_utf8(done.stdout)?)
}

pub fn worker() -> Result<()> {
    ensure!(!rustix::process::geteuid().is_root(), "the AI helper must not run as root");
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text)?;
    let job: Job = serde_json::from_str(&text)?;
    let answer = outweir_ai::send(&job.ai, job.key.as_deref(), &job.prompt)?;
    std::io::stdout().write_all(answer.as_bytes())?;
    Ok(())
}

pub fn config() -> Result<Ai> {
    let path = std::env::var("OUTWEIR_CONFIG").unwrap_or_else(|_| super::CONFIG.into());
    let text = fs::read_to_string(&path).with_context(|| format!("cannot read {path}"))?;
    Config::parse(&text)?.ai.context(HOW)
}

pub fn explain(i: &Incident, yes: bool) -> Result<()> {
    let ai = config()?;
    let Explanation {
        what_happened,
        harmless_reasons,
        worrying_signs,
        check_next,
    } = outweir_ai::read_explanation(&ask(ai, outweir_ai::explain(i, &redactor())?, yes)?)?;
    println!("Written by AI from the report above. It can be wrong, so check before acting.\n\n{what_happened}");
    for (title, list) in [
        ("It could be harmless if", harmless_reasons),
        ("Worrying signs", worrying_signs),
        ("Check next", check_next),
    ] {
        if !list.is_empty() {
            println!("\n{title}");
            list.iter().for_each(|l| println!("  - {l}"));
        }
    }
    Ok(())
}

pub fn review(seen: &[(String, String)], yes: bool) -> Result<Vec<Note>> {
    outweir_ai::read_review(&ask(config()?, outweir_ai::review(seen, &redactor())?, yes)?, seen.len())
}

pub fn word(v: Verdict) -> &'static str {
    match v {
        Verdict::Expected => "looks expected",
        Verdict::Unsure => "not sure",
        Verdict::Suspicious => "SUSPICIOUS",
    }
}
