//! Files that run code later: shell profiles, git hooks, the settings of editors and coding agents.
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use outweir_model::is_interpreter;
use serde::Deserialize;

/// The kernel compares names of at most this many bytes.
const NAME_MAX: usize = 30;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Autorun {
    /// May contain `*`, and `**` for any number of folders, as in `/home/*/**/.git/hooks/*`.
    /// The last part is a plain name, or `*` after a folder with a plain name.
    pub path: String,
    /// Programs expected to change it, whose changes aren't reported.
    #[serde(default)]
    pub writers: Vec<PathBuf>,
}

/// What the kernel looks for before it tells the agent about a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tail<'a> {
    /// A file with this name, in any folder.
    File(&'a str),
    /// Any file in a folder with this name.
    Folder(&'a str),
}

fn plain(part: &str) -> bool {
    !part.is_empty() && part.len() <= NAME_MAX && !part.contains(['*', '?', '[', ']'])
}

impl Autorun {
    pub fn tail(&self) -> Option<Tail<'_>> {
        let mut parts = self.path.rsplit('/');
        let (last, folder) = (parts.next()?, parts.next()?);
        match last {
            "*" if plain(folder) => Some(Tail::Folder(folder)),
            name if plain(name) => Some(Tail::File(name)),
            _ => None,
        }
    }

    /// `*` stays within one folder, so `/home/*/.bashrc` isn't every `.bashrc` under `/home`.
    pub fn covers(&self, path: &str) -> bool {
        let strict = glob::MatchOptions {
            case_sensitive: true,
            require_literal_separator: true,
            require_literal_leading_dot: false,
        };
        glob::Pattern::new(&self.path).is_ok_and(|p| p.matches_with(path, strict))
    }

    pub(crate) fn check(&self) -> Result<()> {
        glob::Pattern::new(&self.path).with_context(|| format!("autorun `{}`", self.path))?;
        ensure!(self.path.starts_with('/'), "autorun `{}` must be an absolute path", self.path);
        ensure!(
            self.tail().is_some(),
            "autorun `{}` must end in a plain name of at most {NAME_MAX} bytes, or in `/*` after one",
            self.path
        );
        for writer in &self.writers {
            ensure!(writer.is_absolute(), "writer `{}` must be an absolute path", writer.display());
            ensure!(
                !is_interpreter(&writer.to_string_lossy()),
                "`{}` runs other people's code, so it can't be a trusted writer",
                writer.display()
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str) -> Autorun {
        Autorun {
            path: path.into(),
            writers: vec![],
        }
    }

    #[test]
    fn the_kernel_is_given_a_name_to_look_for() {
        assert_eq!(entry("/home/*/.bashrc").tail(), Some(Tail::File(".bashrc")));
        assert_eq!(entry("/home/*/**/.git/hooks/*").tail(), Some(Tail::Folder("hooks")));
        for bad in ["/home/*/*.sh", "/home/*/*", "/home/**", "/*", &format!("/etc/{}", "x".repeat(31))] {
            assert!(entry(bad).check().is_err(), "{bad}");
        }
        assert!(entry("home/.bashrc").check().is_err());
        assert!(entry("/home/*/.bashrc").check().is_ok());
    }

    #[test]
    fn a_star_stays_in_its_folder_and_two_cross_them() {
        let profile = entry("/home/*/.bashrc");
        assert!(profile.covers("/home/ama/.bashrc"));
        assert!(!profile.covers("/home/ama/old/.bashrc"));
        let hooks = entry("/home/*/**/.git/hooks/*");
        assert!(hooks.covers("/home/ama/work/shop/.git/hooks/pre-commit"));
        assert!(hooks.covers("/home/ama/shop/.git/hooks/pre-commit"));
        assert!(!hooks.covers("/home/ama/shop/.git/hooks/deep/x"));
        assert!(!hooks.covers("/srv/shop/.git/hooks/pre-commit"));
        // Two stars also stand for no folder at all.
        let agent = entry("/home/*/**/.claude/settings.json");
        assert!(agent.covers("/home/ama/.claude/settings.json") && agent.covers("/home/ama/shop/.claude/settings.json"));
    }

    #[test]
    fn interpreters_cannot_be_writers() {
        let mut e = entry("/home/*/.bashrc");
        e.writers = vec!["/usr/bin/python3".into()];
        assert!(e.check().is_err());
        e.writers = vec!["/usr/bin/git".into()];
        assert!(e.check().is_ok());
    }
}
