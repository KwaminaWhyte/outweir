//! Memory that processes already shared before the agent started. The kernel program only sees new mappings.
use std::fs;

use anyhow::{Context, Result};
use aya::{Ebpf, maps::HashMap};

use crate::raw::{RawFileId, RawShared};

const SLOTS: usize = 16;
const OVER: u32 = 3 << 16;
const BPF_NOEXIST: u64 = 1;

/// One line of `/proc/PID/maps`. Its device and inode are the kernel's own, unlike those from `stat`.
fn shared_file(line: &str) -> Option<(&str, RawFileId)> {
    let mut parts = line.split_ascii_whitespace();
    let (range, flags, _offset, dev, ino) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let (major, minor) = dev.split_once(':')?;
    let (major, minor) = (u64::from_str_radix(major, 16).ok()?, u64::from_str_radix(minor, 16).ok()?);
    let ino: u64 = ino.parse().ok()?;
    (flags.ends_with('s') && ino != 0).then_some((
        range,
        RawFileId {
            ino,
            dev: major << 20 | minor,
        },
    ))
}

/// What the kernel program would have recorded for these mappings. A mapping may be made writable later, so all count as writable.
fn record(files: impl Iterator<Item = RawFileId>) -> Option<RawShared> {
    let mut s = RawShared {
        seen: 0,
        used: 0,
        flags: 0,
        file: [RawFileId { ino: 0, dev: 0 }; SLOTS],
    };
    for id in files {
        let used = s.used as usize;
        if s.file[..used].contains(&id) {
            continue;
        }
        match s.file.get_mut(used) {
            Some(slot) => {
                *slot = id;
                s.flags |= 1 << used;
                s.used += 1;
            }
            None => s.flags |= OVER,
        }
    }
    (s.used > 0).then_some(s)
}

pub(crate) fn seed(bpf: &mut Ebpf) -> Result<()> {
    let mut map: HashMap<_, u32, RawShared> = HashMap::try_from(bpf.map_mut("SHARED").context("SHARED")?)?;
    let me = std::process::id();
    for entry in fs::read_dir("/proc")?.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        // A process can end at any moment, and kernel threads have no memory to list.
        let Ok(maps) = fs::read_to_string(entry.path().join("maps")) else {
            continue;
        };
        if pid == me {
            continue;
        }
        let files = maps.lines().filter_map(shared_file).filter_map(|(range, id)| {
            // Devices, such as a graphics card, are mapped this way too.
            let kind = fs::metadata(entry.path().join("map_files").join(range)).ok()?;
            kind.is_file().then_some(id)
        });
        if let Some(s) = record(files) {
            // An entry from before a restart knows more than this.
            let _ = map.insert(&pid, &s, BPF_NOEXIST);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_shared_mappings_only() {
        let shared = "7f00-7f10 rw-s 00000000 00:01 2054 /dev/zero (deleted)";
        assert!(shared_file(shared) == Some(("7f00-7f10", RawFileId { ino: 2054, dev: 1 })));
        assert_eq!(
            shared_file("7f00-7f10 r--s 00000000 fd:02 77 /srv/db").map(|f| f.1.dev),
            Some(0xfd << 20 | 2)
        );
        assert!(shared_file("7f00-7f10 r-xp 00000000 fd:02 77 /usr/lib/libc.so.6").is_none());
        assert!(shared_file("7f00-7f10 rw-s 00000000 00:00 0").is_none());
        assert!(shared_file("").is_none());
    }

    #[test]
    fn too_many_mappings_are_marked_as_such() {
        let id = |ino| RawFileId { ino, dev: 1 };
        let few = record([id(1), id(2), id(1)].into_iter()).expect("some");
        assert_eq!((few.used, few.flags), (2, 0b11));
        let many = record((1..=17).map(id)).expect("some");
        assert_eq!((many.used, many.flags), (16, 0xffff | OVER));
        assert!(record(std::iter::empty()).is_none());
    }
}
