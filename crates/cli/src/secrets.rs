//! Finds files that usually hold secrets and that nothing watches yet. They are found by name and never opened.
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use outweir_packages::walk;
use outweir_policy::{Config, watch_text};
use outweir_protocol::{Request, Response};

const NAMES: [&str; 8] = [
    ".env",
    ".git-credentials",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "credentials.json",
    "master.key",
    "wp-config.php",
];
/// `.env.example` and the like are templates, kept in public repositories.
const TEMPLATES: [&str; 7] = ["example", "sample", "template", "dist", "test", "testing", "ci"];
const MOST: usize = 50;

fn holds_secrets(name: &str) -> bool {
    NAMES.contains(&name)
        || name
            .strip_prefix(".env.")
            .is_some_and(|rest| !rest.split('.').any(|part| TEMPLATES.contains(&part)))
}

fn unwatched(config: &Config, roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut found = vec![];
    for root in roots.iter().filter(|r| r.is_dir()) {
        // Folders that can't be read matter to the package check, which reports them.
        walk(root, &mut |path, name| {
            if holds_secrets(name) && !config.watches(&path) {
                found.push(path);
            }
        });
    }
    found.sort();
    found.dedup();
    found
}

pub fn print() -> Result<()> {
    let config = match crate::call(&Request::Config)? {
        Response::Config(text) => Config::parse(&text)?,
        Response::Error(e) => bail!(e),
        _ => bail!("unexpected answer"),
    };
    let found = unwatched(&config, &config.package_paths);
    if found.is_empty() {
        return Ok(());
    }
    println!("# These files usually hold secrets and nothing watches them. They are off because in Guard mode a");
    println!("# program that reads one can then only reach places that have a rule. Try them in Learn mode first.\n");
    let usable: Vec<String> = found.iter().filter_map(|p: &PathBuf| watch_text(Path::new(p))).collect();
    for text in usable.iter().take(MOST) {
        println!("{}", text.lines().map(|l| format!("# {l}\n")).collect::<String>());
    }
    if found.len() > usable.len().min(MOST) {
        println!("# and {} more", found.len() - usable.len().min(MOST));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_are_not_secrets() {
        for n in [".env", ".env.production", ".env.local", "wp-config.php"] {
            assert!(holds_secrets(n), "{n}");
        }
        for n in [
            ".env.example",
            ".env.production.example",
            ".env.testing",
            ".envrc.txt",
            "env",
            "wp-config-sample.php",
        ] {
            assert!(!holds_secrets(n), "{n}");
        }
    }

    #[test]
    fn finds_what_is_not_watched() {
        let dir = std::env::temp_dir().join(format!("outweir-secrets-{}", std::process::id()));
        for f in ["a/.env", "b/.env", "b/node_modules/x/.env", "b/.env.example"] {
            let p = dir.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "K=v").unwrap();
        }
        let roots = [dir.clone()];
        let none = Config::parse("mode = \"learn\"").unwrap();
        assert_eq!(unwatched(&none, &roots), [dir.join("a/.env"), dir.join("b/.env")]);
        let text = format!("mode = \"learn\"\n{}", watch_text(&dir.join("a/.env")).unwrap());
        assert_eq!(unwatched(&Config::parse(&text).unwrap(), &roots), [dir.join("b/.env")]);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
