//! The list of machines, saved between runs. Holds names only, never keys or passwords.
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use outweir_client::Target;

fn home() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    std::env::var_os("HOME").map(PathBuf::from)
}

fn file() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("OUTWEIR_APP_DIR") {
        return Some(PathBuf::from(dir).join("machines.json"));
    }
    let folder = if cfg!(target_os = "macos") {
        "Library/Application Support/Outweir"
    } else {
        ".config/outweir"
    };
    Some(home()?.join(folder).join("machines.json"))
}

/// The app had another name once. Its folder moves to the new name, once, and never over one that is there.
pub fn keep_old_folder() {
    if std::env::var_os("OUTWEIR_APP_DIR").is_some() {
        return;
    }
    let (old, new) = if cfg!(target_os = "macos") {
        ("Library/Application Support/Sluice", "Library/Application Support/Outweir")
    } else {
        (".config/sluice", ".config/outweir")
    };
    if let Some(home) = home() {
        adopt(&home.join(old), &home.join(new));
    }
}

fn adopt(old: &Path, new: &Path) {
    if old.is_dir() && new.symlink_metadata().is_err() {
        // Best effort: without it the app starts with nothing saved, as a new one would.
        let _ = fs::rename(old, new);
    }
}

/// The agent on this machine, if there is one. Only root may use its socket.
fn here() -> Option<Target> {
    if let Some(path) = std::env::var_os("OUTWEIR_SOCKET") {
        return Some(Target::Local(path.into()));
    }
    (cfg!(target_os = "linux") && Path::new("/usr/bin/outweird").exists()).then_some(Target::Admin)
}

/// This machine first, then the saved servers.
pub fn load() -> Vec<Target> {
    let saved = file()
        .and_then(|f| fs::read(f).ok())
        .and_then(|b| serde_json::from_slice::<Vec<String>>(&b).ok());
    here()
        .into_iter()
        .chain(saved.unwrap_or_default().into_iter().map(Target::Ssh))
        .collect()
}

pub fn save(targets: &[Target]) -> Result<()> {
    let hosts: Vec<&str> = targets
        .iter()
        .filter_map(|t| match t {
            Target::Ssh(host) => Some(host.as_str()),
            Target::Local(_) | Target::Admin => None,
        })
        .collect();
    let file = file().context("no home folder")?;
    let dir = file.parent().context("no folder")?;
    fs::create_dir_all(dir)?;
    let new = dir.join("machines.json.new");
    let mut f = fs::File::create(&new)?;
    f.write_all(&serde_json::to_vec_pretty(&hosts)?)?;
    f.sync_all()?;
    Ok(fs::rename(new, file)?)
}

pub fn name(target: &Target) -> String {
    match target {
        Target::Admin => "This machine".into(),
        Target::Local(_) => "Simulator".into(),
        Target::Ssh(host) => host.rsplit('@').next().unwrap_or(host).into(),
    }
}

pub fn check(host: &str, known: &[Target]) -> Result<String> {
    let host = host.trim();
    ensure!(!host.is_empty(), "Type a server name, for example ama@web-1.example.com.");
    ensure!(
        !host.starts_with('-') && !host.contains(|c: char| c.is_whitespace() || c.is_control()),
        "That isn't a server name."
    );
    ensure!(!known.contains(&Target::Ssh(host.into())), "That server is already in the list.");
    Ok(host.into())
}

/// Names from the SSH config, to save typing.
fn hosts(config: &str) -> Vec<String> {
    let words = config.lines().filter_map(|l| {
        let (key, rest) = l.trim().split_once([' ', '\t', '='])?;
        key.eq_ignore_ascii_case("host")
            .then(|| rest.split_whitespace().map(String::from).collect::<Vec<_>>())
    });
    let mut out: Vec<String> = words.flatten().filter(|h| !h.contains(['*', '?', '!', '"', '='])).collect();
    out.dedup();
    out
}

pub fn suggestions(known: &[Target]) -> Vec<String> {
    let text = home()
        .and_then(|h| fs::read_to_string(h.join(".ssh/config")).ok())
        .unwrap_or_default();
    hosts(&text)
        .into_iter()
        // Code hosts are in most SSH configs, and can't run an agent.
        .filter(|h| !["github.com", "gitlab.com", "bitbucket.org"].contains(&h.as_str()) && check(h, known).is_ok())
        .take(8)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_config_names_are_found() {
        let text = "Host web-1 web-2\n  HostName 203.0.113.4\nHost *\n  User ama\nhost=db\nMatch host x\n";
        assert_eq!(hosts(text), ["web-1", "web-2", "db"]);
    }

    #[test]
    fn bad_and_repeated_servers_are_refused() {
        let known = [Target::Ssh("web-1".into())];
        for bad in ["", "  ", "-oProxyCommand=id", "a b", "web-1", " web-1 "] {
            assert!(check(bad, &known).is_err(), "{bad}");
        }
        assert_eq!(check(" ama@web-2 ", &known).unwrap(), "ama@web-2");
    }

    #[test]
    fn the_old_folder_is_moved_once_and_never_over_a_new_one() {
        let dir = std::env::temp_dir().join(format!("outweir-adopt-{}", std::process::id()));
        let (old, new) = (dir.join("old"), dir.join("new"));
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("machines.json"), "[\"web-1\"]").unwrap();
        adopt(&old, &new);
        assert!(!old.exists());
        assert_eq!(fs::read_to_string(new.join("machines.json")).unwrap(), "[\"web-1\"]");

        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("machines.json"), "[]").unwrap();
        adopt(&old, &new);
        assert!(old.exists(), "a folder that is already there is left alone");
        assert_eq!(fs::read_to_string(new.join("machines.json")).unwrap(), "[\"web-1\"]");
        adopt(&dir.join("missing"), &dir.join("other"));
        assert!(!dir.join("other").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
