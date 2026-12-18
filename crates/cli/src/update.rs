//! `outweir update` installs a newer Outweir after checking its signatures. `outweir release` is for whoever publishes one.
use std::{
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use outweir_policy::Config;
use outweir_update::{Keys, ROOT_KEYS, Release, Seen, describe, download, new_key, read, sign_keys, sign_release, verify};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const STATE: &str = "/var/lib/outweir";
const HELP: &str = "\
For whoever publishes Outweir. Updates are checked against two keys.

outweir release key FILE
    Makes a key, writes the private half to FILE and prints the public half.
    Make a root key and a release key. Keep the root key off any machine that is online.
outweir release keys ROOT_KEY DAYS PUBLIC_KEY... >keys.json
    Signs the list of release keys with the root key. Do this again before DAYS have passed,
    or at once when a release key is lost.
outweir release sign RELEASE_KEY keys.json VERSION SHARE DAYS PACKAGE... >release.json
    Signs a release. SHARE is how many machines in 100 are offered it; raise it in steps.
    Serve release.json beside the package files, and sign again before DAYS have passed.";

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn days(text: &str) -> Result<u64> {
    let days: u64 = text.parse().context("DAYS must be a number")?;
    ensure!(days <= 3650, "DAYS must be 3650 or less");
    Ok(now()? + days * 86400)
}

pub fn release(args: &[String]) -> Result<()> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words[..] {
        ["key", file] => {
            let (private, public) = new_key()?;
            let mut to = std::fs::File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(file)
                .with_context(|| format!("cannot make {file}"))?;
            std::io::Write::write_all(&mut to, private.as_bytes())?;
            println!("{public}");
        }
        ["keys", root, until, ref public @ ..] if !public.is_empty() => {
            let keys = Keys {
                sequence: now()?,
                expires: days(until)?,
                release_keys: public.iter().map(|k| k.to_string()).collect(),
            };
            let (keys, signature) = sign_keys(&std::fs::read_to_string(root)?, &keys)?;
            println!("{}", serde_json::to_string(&(keys, signature))?);
        }
        ["sign", key, keys, version, share, until, ref files @ ..] if !files.is_empty() => {
            let keys: (String, String) =
                serde_json::from_str(&std::fs::read_to_string(keys)?).context("that isn't a file made by `outweir release keys`")?;
            let release = Release {
                version: version.into(),
                sequence: now()?,
                expires: days(until)?,
                share: share
                    .parse()
                    .ok()
                    .filter(|s| *s <= 100)
                    .context("SHARE must be between 0 and 100")?,
                files: files.iter().map(|f| describe(Path::new(f))).collect::<Result<_>>()?,
            };
            println!("{}", sign_release(&std::fs::read_to_string(key)?, keys, &release)?);
        }
        _ => println!("{HELP}"),
    }
    Ok(())
}

/// Which package system installed this package here, if any did.
fn installed(package: &str) -> Option<&'static str> {
    let ran = |program: &str, args: &[&str]| Command::new(program).args(args).output().ok().filter(|o| o.status.success());
    if ran("dpkg-query", &["-W", "-f=${Status}", package]).is_some_and(|o| o.stdout.ends_with(b"ok installed")) {
        return Some("deb");
    }
    ran("rpm", &["-q", package]).map(|_| "rpm")
}

fn remember(seen: Seen) -> Result<()> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(STATE)?;
    let path = Path::new(STATE).join("update.json");
    let draft = path.with_extension("new");
    std::fs::write(&draft, serde_json::to_string(&seen)?)?;
    Ok(std::fs::rename(draft, path)?)
}

pub fn run(args: &[String]) -> Result<()> {
    let install = args.iter().any(|a| a == "--install");
    let anyway = args.iter().any(|a| a == "--now");
    let path = std::env::var("OUTWEIR_CONFIG").unwrap_or_else(|_| super::CONFIG.into());
    let text = std::fs::read_to_string(&path).with_context(|| format!("cannot read {path}. Updates need root"))?;
    let from = Config::parse(&text)?
        .update
        .context("no update address is set. Add an [update] section to the config")?;
    let roots: Vec<String> = ROOT_KEYS.iter().map(|k| k.to_string()).chain(from.keys).collect();
    let seen = std::fs::read_to_string(Path::new(STATE).join("update.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let (release, seen) = verify(&read(&from.url)?, &roots, seen, now()?)?;
    // Kept before anything else, so an older list is refused from now on.
    remember(seen)?;
    let new = &release.version;
    if !release.newer_than(VERSION)? {
        println!("Outweir {VERSION} is the newest.");
        return Ok(());
    }
    let machine = std::fs::read_to_string("/etc/machine-id").unwrap_or_default();
    if !anyway && !release.reached(machine.trim()) {
        println!("Outweir {new} is going out in stages and hasn't reached this machine. Add --now to skip the wait.");
        return Ok(());
    }
    if !install {
        println!("Outweir {new} is available. This is {VERSION}. Install it with `outweir update --install`.");
        return Ok(());
    }
    let packages: Vec<(&str, &str)> = ["outweir", "outweir-desktop"]
        .into_iter()
        .filter_map(|p| Some((p, installed(p)?)))
        .collect();
    let Some((_, kind)) = packages.first().copied() else {
        bail!("Outweir wasn't installed from a package here, so there is nothing to replace");
    };
    let dir = Path::new(STATE).join("update");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let files: Result<Vec<PathBuf>> = packages
        .iter()
        .map(|(package, kind)| download(&from.url, release.file(package, kind, std::env::consts::ARCH)?, &dir))
        .collect();
    let done = files.and_then(|files| {
        // The config on this machine is kept. Without a terminal, dpkg would otherwise stop to ask.
        let (program, flags) = if kind == "deb" {
            ("dpkg", &["--force-confold", "-i"][..])
        } else {
            ("rpm", &["-U"][..])
        };
        let status = Command::new(program)
            .args(flags)
            .args(&files)
            .status()
            .with_context(|| format!("cannot run {program}"))?;
        ensure!(status.success(), "{program} could not install Outweir {new}");
        Ok(())
    });
    let _ = std::fs::remove_dir_all(&dir);
    done?;
    println!("Outweir {new} is installed.");
    Ok(())
}
