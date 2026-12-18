//! Finds Kubernetes pods from the folders the kubelet keeps on its node, so no access to the cluster is needed.
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use crate::containers::find;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pod {
    uid: String,
    /// `namespace/name`, as rules write it.
    pub name: String,
}

/// 8-4-4-4-12 hex digits, as the cluster gives every pod.
fn is_uid(s: &str) -> bool {
    let sizes = [8, 4, 4, 4, 12];
    let mut parts = s.split('-');
    sizes.iter().all(|&n| {
        parts
            .next()
            .is_some_and(|p| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()))
    }) && parts.next().is_none()
}

/// The kubelet names each pod's log folder `namespace_name_uid`. Neither name may contain `_`.
fn read(folder: &str) -> Option<Pod> {
    let mut parts = folder.split('_');
    let (space, name, uid) = (parts.next()?, parts.next()?, parts.next()?);
    (parts.next().is_none() && !space.is_empty() && !name.is_empty() && is_uid(uid)).then(|| Pod {
        uid: uid.into(),
        name: format!("{space}/{name}"),
    })
}

/// The pod a kernel group belongs to, from one part of its path: `pod<uid>` or `kubepods-burstable-pod<uid>.slice`.
pub fn uid_in(part: &str) -> Option<String> {
    let part = part.strip_suffix(".slice").unwrap_or(part);
    let (before, uid) = part.rsplit_once("pod")?;
    let uid = uid.replace('_', "-");
    ((before.is_empty() || before.starts_with("kubepods")) && is_uid(&uid)).then_some(uid)
}

impl Pod {
    pub fn uid(&self) -> &str {
        &self.uid
    }

    /// The kernel's ID for everything running in this pod. None when it isn't running here.
    pub fn cgroup(&self, root: &Path) -> Option<u64> {
        let (plain, uid) = (&self.uid, self.uid.replace('-', "_"));
        let mut names = vec![format!("pod{plain}")];
        names.extend(["", "-burstable", "-besteffort"].map(|class| format!("kubepods{class}-pod{uid}.slice")));
        find(root, &names, 4)
    }
}

/// Every pod the kubelet has set up on this machine. Empty when this isn't a Kubernetes node.
pub fn list(logs: &Path) -> Vec<Pod> {
    // Only root may decide which names exist here: a rule gives a name the right to connect.
    let trusted = |m: &fs::Metadata| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0;
    if !fs::metadata(logs).is_ok_and(|m| trusted(&m)) {
        return vec![];
    }
    let folders = fs::read_dir(logs).into_iter().flatten().flatten();
    folders
        .filter(|e| e.metadata().is_ok_and(|m| trusted(&m)))
        .filter_map(|e| read(&e.file_name().to_string_lossy()))
        .collect()
}

pub fn default_logs() -> PathBuf {
    "/var/log/pods".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_kubelet_folder_names() {
        let uid = "0a1b2c3d-1111-2222-3333-444455556666";
        let pod = read(&format!("shop_api-7d9f8b6c5-x2k4q_{uid}")).expect("a pod");
        assert_eq!((pod.name.as_str(), pod.uid()), ("shop/api-7d9f8b6c5-x2k4q", uid));
        for odd in [
            "shop_api",
            "shop_api_nope",
            &format!("shop_api_{uid}_x"),
            &format!("_api_{uid}"),
            &format!("shop_api_../{uid}"),
        ] {
            assert_eq!(read(odd), None, "{odd}");
        }
    }

    #[test]
    fn finds_the_pod_in_a_group_path() {
        let uid = "0a1b2c3d-1111-2222-3333-444455556666";
        let under = uid.replace('-', "_");
        for part in [
            format!("pod{uid}"),
            format!("kubepods-burstable-pod{under}.slice"),
            format!("kubepods-pod{under}.slice"),
        ] {
            assert_eq!(uid_in(&part).as_deref(), Some(uid), "{part}");
        }
        for part in ["kubepods.slice", "podman.service", &format!("mypod{uid}"), &format!("pod{uid}x")] {
            assert_eq!(uid_in(part), None, "{part}");
        }
    }
}
