//! Names the service or container a program ran in, so people can tell whose it was.
use std::{
    collections::HashMap,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use outweir_model::{CONTAINER, POD};

use crate::{
    containers::{self, Container},
    pods,
};

const MAX: usize = 4096;
/// Not possible in a real name, so no rule is written for one of these.
const UNNAMED: &str = " (name unknown)";
/// Someone starting programs in a loop must not keep the agent searching.
const PAUSE: Duration = Duration::from_secs(2);

#[derive(Default)]
pub struct Places {
    /// By the kernel's group ID, which is never used twice. None means it has no useful name.
    known: HashMap<u64, Option<String>>,
    /// Every group at the last search.
    paths: HashMap<u64, PathBuf>,
    next_search: Option<Instant>,
    containers: Vec<Container>,
    next_list: Option<Instant>,
}

#[derive(Debug, PartialEq, Eq)]
enum Found {
    Service(String),
    /// By its long ID.
    Container(String),
    /// By the ID the cluster gave it.
    Pod(String),
}

/// Believes only folders that root controls: a user can name their own groups anything.
fn read(path: &Path) -> Option<Found> {
    for part in path.iter().map(|p| p.to_string_lossy()) {
        // Before the container inside it: a rule for a pod covers all of its containers.
        if let Some(uid) = pods::uid_in(&part) {
            return Some(Found::Pod(uid));
        }
        if ["kubepods", "burstable", "besteffort"].contains(&&*part) {
            continue;
        }
        if part == "/" || part == "docker" || part == "libpod_parent" || (part.ends_with(".slice") && !part.starts_with("user")) {
            continue;
        }
        let id = part.strip_suffix(".scope").unwrap_or(&part);
        let id = id.strip_prefix("docker-").or(id.strip_prefix("libpod-")).unwrap_or(id);
        if id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(Found::Container(id.into()));
        }
        // systemd makes up `run-` names for one-off commands, so they mean nothing later.
        return (part.ends_with(".service") && !part.starts_with("run-")).then(|| Found::Service(part.into_owned()));
    }
    None
}

/// Where a running process is. The number must match, because process IDs are used again.
fn of_process(root: &Path, pid: u32, group: u64) -> Option<PathBuf> {
    let text = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let path = PathBuf::from(text.lines().find_map(|l| l.strip_prefix("0::"))?);
    let meta = fs::metadata(root.join(path.strip_prefix("/").ok()?)).ok()?;
    (meta.ino() == group).then_some(path)
}

/// For programs that are already gone.
fn search(root: &Path, dir: &Path, depth: u8, found: &mut impl FnMut(u64, &Path)) {
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = e.path();
        let Some(meta) = e.metadata().ok().filter(fs::Metadata::is_dir) else {
            continue;
        };
        found(meta.ino(), path.strip_prefix(root).unwrap_or(&path));
        if depth > 0 {
            search(root, &path, depth - 1, found);
        }
    }
}

impl Places {
    fn label(&mut self, path: &Path, engines: &[PathBuf], pod_logs: &Path) -> Option<String> {
        let id = match read(path)? {
            Found::Service(name) => return Some(name),
            Found::Container(id) => id,
            Found::Pod(uid) => {
                let name = pods::list(pod_logs).into_iter().find(|p| p.uid() == uid).map(|p| p.name);
                return Some(match name {
                    Some(name) => format!("{POD}{name}"),
                    None => format!("{POD}{}{UNNAMED}", &uid[..8]),
                });
            }
        };
        let now = Instant::now();
        if !self.containers.iter().any(|c| c.id() == id) && self.next_list.is_none_or(|t| t <= now) {
            self.next_list = Some(now + PAUSE);
            self.containers = containers::list(engines).unwrap_or_default();
        }
        let name = self.containers.iter().find(|c| c.id() == id).and_then(Container::name);
        Some(match name {
            Some(name) => format!("{CONTAINER}{name}"),
            None => format!("{CONTAINER}{}{UNNAMED}", &id[..12]),
        })
    }

    /// `api.service` or `container shop-api-1`. None for logins and anything unknown.
    pub fn name(&mut self, group: u64, pid: u32, root: &Path, engines: &[PathBuf], pod_logs: &Path) -> Option<String> {
        if group == 0 {
            return None;
        }
        if let Some(name) = self.known.get(&group) {
            return name.clone();
        }
        if self.known.len() >= MAX {
            self.known.clear();
        }
        if let Some(path) = of_process(root, pid, group).or_else(|| self.paths.get(&group).cloned()) {
            let name = self.label(&path, engines, pod_logs);
            return self.keep(group, name);
        }
        let now = Instant::now();
        if self.next_search.is_some_and(|t| t > now) {
            return None;
        }
        self.next_search = Some(now + PAUSE / 4);
        self.paths.clear();
        search(root, root, 6, &mut |id, p| {
            self.paths.insert(id, p.to_path_buf());
        });
        let name = self.paths.get(&group).cloned().and_then(|p| self.label(&p, engines, pod_logs));
        self.keep(group, name)
    }

    /// A container whose name wasn't found is asked about again next time.
    fn keep(&mut self, group: u64, name: Option<String>) -> Option<String> {
        if !name.as_deref().is_some_and(|n| n.ends_with(UNNAMED)) {
            self.known.insert(group, name.clone());
        }
        name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_groups_that_root_controls_are_named() {
        let id = "ab".repeat(32);
        let service = |p: &str| match read(Path::new(p)) {
            Some(Found::Service(s)) => s,
            other => format!("{other:?}"),
        };
        assert_eq!(service("/system.slice/api.service"), "api.service");
        assert_eq!(service("/system.slice/system-pg.slice/pg@1.service/worker"), "pg@1.service");
        for p in [
            format!("/system.slice/docker-{id}.scope"),
            format!("/docker/{id}/init"),
            format!("machine.slice/libpod-{id}.scope"),
        ] {
            assert_eq!(read(Path::new(&p)), Some(Found::Container(id.clone())), "{p}");
        }
        let uid = "0a1b2c3d-1111-2222-3333-444455556666";
        for p in [
            format!("/kubepods/burstable/pod{uid}/{id}"),
            format!(
                "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod{}.slice/cri-containerd-{id}.scope",
                uid.replace('-', "_")
            ),
        ] {
            assert_eq!(read(Path::new(&p)), Some(Found::Pod(uid.into())), "{p}");
        }
        for p in [
            "/",
            "/init.scope",
            "/user.slice/user-1000.slice/user@1000.service/app.slice/api.service",
            "/user.slice/user-1000.slice/session-3.scope",
            "/system.slice/run-r1f2.service",
            "/lxc.payload.x/system.slice/api.service",
        ] {
            assert_eq!(read(Path::new(p)), None, "{p}");
        }
    }
}
