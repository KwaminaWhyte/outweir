//! `sluice packages`: runs as any user and works without the agent.
use std::path::{Path, PathBuf};

use crate::CONFIG;
use anyhow::{Context, Result, bail};
use sluice_packages::{Database, Ecosystem, Finding, Level, check, find};
use sluice_policy::Config;
use sluice_protocol::{MaliciousPackage, Request, Response};

/// One hostile lockfile could name every malicious package there is.
const MOST_REPORTS: usize = 20;

fn cache() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("SLUICE_CACHE") {
        return Ok(dir.into());
    }
    // Set by systemd for the daily check.
    if let Some(dir) = std::env::var_os("CACHE_DIRECTORY") {
        return Ok(dir.into());
    }
    let home = PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?);
    Ok(home
        .join(if cfg!(target_os = "macos") { "Library/Caches" } else { ".cache" })
        .join("sluice"))
}

fn level(l: Level) -> &'static str {
    match l {
        Level::Malicious => "MALICIOUS",
        Level::Exploited => "EXPLOITED",
        Level::Critical => "critical",
        Level::High => "high",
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

fn report(f: &Finding) -> Result<()> {
    let request = Request::MaliciousPackage(MaliciousPackage {
        package: label(f),
        report: f.id.clone(),
        files: f.files.iter().map(|p| plain(p)).collect(),
    });
    match crate::call(&request)? {
        Response::Error(e) => bail!(e),
        _ => Ok(()),
    }
}

pub fn run(args: &[String]) -> Result<()> {
    let (mut all, mut daily, mut dirs) = (false, false, vec![]);
    for a in args {
        match a.as_str() {
            "--all" => all = true,
            // Used by the timer: searches the folders in the config and tells the agent.
            "--daily" => daily = true,
            other if other.starts_with('-') => bail!("unknown option {other}"),
            dir => dirs.push(PathBuf::from(dir)),
        }
    }
    if daily {
        let text = std::fs::read_to_string(CONFIG).with_context(|| format!("cannot read {CONFIG}"))?;
        dirs.extend(Config::parse(&text)?.package_paths.into_iter().filter(|d| d.exists()));
    } else if dirs.is_empty() {
        dirs.push(".".into());
    }
    let (mut locks, mut problems) = (vec![], vec![]);
    for d in &dirs {
        anyhow::ensure!(d.is_dir(), "{} is not a folder", d.display());
        let (found, bad) = find(d);
        locks.extend(found);
        problems.extend(bad);
    }
    let mut ecosystems: Vec<Ecosystem> = locks.iter().flat_map(|l| &l.packages).map(|p| p.ecosystem).collect();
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
    let hidden = findings.len() - findings.iter().filter(shown).count();
    let total: usize = locks.iter().map(|l| l.packages.len()).sum();
    println!("\nChecked {total} packages in {} lockfiles.", locks.len());
    if hidden > 0 {
        println!("{hidden} minor problems not shown. Use --all to see them.");
    }
    let bad: Vec<&Finding> = findings.iter().filter(|f| f.level == Level::Malicious).collect();
    if daily {
        if bad.len() > MOST_REPORTS {
            eprintln!("Only the first {MOST_REPORTS} of {} malicious packages are reported.", bad.len());
        }
        return bad.into_iter().take(MOST_REPORTS).try_for_each(report);
    }
    if !bad.is_empty() {
        println!("Malicious packages may already have run. Remove them, then replace every credential they could reach.");
        std::process::exit(1);
    }
    Ok(())
}
