//! `outweir packages`: runs as any user and works without the agent.
use std::path::{Path, PathBuf};

use crate::CONFIG;
use anyhow::{Context, Result, bail, ensure};
use outweir_packages::{Database, Ecosystem, Finding, Level, Outdated, System, check, find};
use outweir_policy::Config;
use outweir_protocol::{ExploitedPackage, MaliciousPackage, Request, Response};

/// One hostile lockfile could name every malicious package there is.
const MOST_REPORTS: usize = 20;

fn cache() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("OUTWEIR_CACHE") {
        return Ok(dir.into());
    }
    // Set by systemd for the daily check.
    if let Some(dir) = std::env::var_os("CACHE_DIRECTORY") {
        return Ok(dir.into());
    }
    let home = PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?);
    Ok(home
        .join(if cfg!(target_os = "macos") { "Library/Caches" } else { ".cache" })
        .join("outweir"))
}

fn level(l: Level) -> &'static str {
    match l {
        Level::Malicious => "MALICIOUS",
        Level::Exploited => "EXPLOITED",
        Level::Critical => "critical",
        Level::High => "high",
        Level::Unrated => "update",
        Level::Other => "minor",
    }
}

fn label(f: &Finding) -> String {
    let text = format!("{} {} {}", f.package.ecosystem.osv(), f.package.name, f.package.version);
    text.chars().filter(|c| !c.is_control()).take(200).collect()
}

fn plain(p: &Path) -> String {
    p.to_string_lossy().chars().filter(|c| !c.is_control()).collect()
}

fn tell(request: &Request) -> Result<()> {
    match crate::call(request)? {
        Response::Error(e) => bail!(e),
        _ => Ok(()),
    }
}

/// Prints every problem, and returns the ones the agent should hear about.
fn lockfiles(dirs: &[PathBuf], all: bool) -> Result<Vec<MaliciousPackage>> {
    let (mut locks, mut problems) = (vec![], vec![]);
    for d in dirs {
        ensure!(d.is_dir(), "{} is not a folder", d.display());
        let (found, bad) = find(d);
        locks.extend(found);
        problems.extend(bad);
    }
    let mut ecosystems: Vec<Ecosystem> = locks.iter().flat_map(|l| &l.packages).map(|p| p.ecosystem.clone()).collect();
    ecosystems.sort_unstable();
    ecosystems.dedup();
    let mut findings = vec![];
    if !ecosystems.is_empty() {
        let mut db = Database::open(&cache()?)?;
        problems.extend(db.update(&ecosystems, |s| eprintln!("{s}"))?);
        findings = check(&db, &locks)?;
    }
    for p in &problems {
        eprintln!("Skipped   {}", plain(Path::new(p)));
    }
    let shown = |f: &&Finding| all || f.level <= Level::High;
    for f in findings.iter().filter(shown) {
        println!("{:<9}  {}\n           {} ({})", level(f.level), label(f), f.summary, f.id);
        for file in f.files.iter().take(3) {
            println!("           in {}", plain(file));
        }
        if f.files.len() > 3 {
            println!("           and {} more files", f.files.len() - 3);
        }
    }
    let total: usize = locks.iter().map(|l| l.packages.len()).sum();
    println!("\nChecked {total} packages in {} lockfiles.", locks.len());
    hidden(findings.len() - findings.iter().filter(shown).count());
    let bad = findings.iter().filter(|f| f.level == Level::Malicious);
    Ok(bad
        .map(|f| MaliciousPackage {
            package: label(f),
            report: f.id.clone(),
            files: f.files.iter().map(|p| plain(p)).collect(),
        })
        .collect())
}

fn hidden(count: usize) {
    if count > 0 {
        println!("{count} minor problems not shown. Use --all to see them.");
    }
}

/// The same for what the operating system installed.
fn system(system: &System, all: bool) -> Result<Vec<ExploitedPackage>> {
    let mut db = Database::open(&cache()?)?;
    for p in db.update(&[system.ecosystem()], |s| eprintln!("{s}"))? {
        eprintln!("Skipped   {p}");
    }
    let found = system.check(&db)?;
    let shown = |o: &&Outdated| all || o.level <= Level::Unrated;
    for o in found.iter().filter(shown) {
        println!("{:<9}  {} {}, fixed in {}", level(o.level), o.name, o.version, o.fixed);
        let more = match o.notices.len() {
            0 | 1 => String::new(),
            n => format!(", and {} more", n - 1),
        };
        let first = o.notices.first().map_or("", String::as_str);
        println!("           {} ({first}{more})", o.summary);
    }
    println!(
        "\nChecked {} system packages. {} have a security update to install.",
        system.count(),
        found.len()
    );
    hidden(found.len() - found.iter().filter(shown).count());
    let bad = found.into_iter().filter(|o| o.level == Level::Exploited);
    Ok(bad
        .map(|o| ExploitedPackage {
            notice: o.notices.into_iter().next().unwrap_or_default(),
            name: o.name,
            version: o.version,
            fixed: o.fixed,
        })
        .collect())
}

/// Used by the timer: checks the folders in the config and the system, and tells the agent.
fn daily() -> Result<()> {
    let text = std::fs::read_to_string(CONFIG).with_context(|| format!("cannot read {CONFIG}"))?;
    let dirs: Vec<PathBuf> = Config::parse(&text)?.package_paths.into_iter().filter(|d| d.exists()).collect();
    // One failing must not stop the other.
    let files = lockfiles(&dirs, false).and_then(|bad| {
        if bad.len() > MOST_REPORTS {
            eprintln!("Only the first {MOST_REPORTS} of {} malicious packages are reported.", bad.len());
        }
        bad.into_iter()
            .take(MOST_REPORTS)
            .try_for_each(|p| tell(&Request::MaliciousPackage(p)))
    });
    match System::read() {
        Ok(s) => system(&s, false).and_then(|bad| tell(&Request::ExploitedPackages(bad)))?,
        Err(e) => eprintln!("Skipped   system packages: {e:#}"),
    }
    files
}

pub fn run(args: &[String]) -> Result<()> {
    let (mut all, mut whole_system, mut dirs) = (false, false, vec![]);
    for a in args {
        match a.as_str() {
            "--all" => all = true,
            "--system" => whole_system = true,
            "--daily" => return daily(),
            other if other.starts_with('-') => bail!("unknown option {other}"),
            dir => dirs.push(PathBuf::from(dir)),
        }
    }
    if whole_system {
        ensure!(dirs.is_empty(), "--system checks this machine, so it takes no folder");
        if !system(&System::read()?, all)?.is_empty() {
            println!("Install the updates marked EXPLOITED first. Attackers already use those holes.");
            std::process::exit(1);
        }
        return Ok(());
    }
    if dirs.is_empty() {
        dirs.push(".".into());
    }
    if !lockfiles(&dirs, all)?.is_empty() {
        println!("Malicious packages may already have run. Remove them, then replace every credential they could reach.");
        std::process::exit(1);
    }
    Ok(())
}
