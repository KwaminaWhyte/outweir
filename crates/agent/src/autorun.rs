//! Turns the kernel's "a file with this name may have changed" into a full path, to compare with the config.
use std::{
    fs,
    time::{Duration, Instant},
};

/// Mounts change rarely, but a repository on a disk plugged in a moment ago should still be found.
const FRESH: Duration = Duration::from_secs(5);

#[derive(Debug, PartialEq, Eq)]
struct Mount {
    /// As the kernel numbers a filesystem: major << 20 | minor.
    dev: u64,
    /// The folder of the filesystem that is mounted. `/` for all of it.
    root: String,
    point: String,
}

#[derive(Default)]
pub struct Mounts {
    list: Vec<Mount>,
    read: Option<Instant>,
}

/// mountinfo writes a space, tab, newline and backslash as `\040` and so on.
fn unescape(text: &str) -> String {
    let mut out = Vec::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let code = bytes.get(i + 1..i + 4).and_then(|d| std::str::from_utf8(d).ok());
        match code.filter(|_| bytes[i] == b'\\').and_then(|d| u8::from_str_radix(d, 8).ok()) {
            Some(byte) => {
                out.push(byte);
                i += 4;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse(text: &str) -> Vec<Mount> {
    let line = |l: &str| {
        let mut fields = l.split(' ').skip(2);
        let (major, minor) = fields.next()?.split_once(':')?;
        let dev = major.parse::<u64>().ok()? << 20 | minor.parse::<u64>().ok()?;
        Some(Mount {
            dev,
            root: unescape(fields.next()?),
            point: unescape(fields.next()?),
        })
    };
    text.lines().filter_map(line).collect()
}

fn under(mounts: &[Mount], dev: u64, inside: &str) -> Vec<String> {
    let mut out = vec![];
    for m in mounts.iter().filter(|m| m.dev == dev) {
        let rest = if m.root == "/" {
            inside
        } else {
            match inside.strip_prefix(m.root.as_str()) {
                Some(rest) if rest.starts_with('/') => rest,
                _ => continue,
            }
        };
        let path = format!("{}{rest}", m.point.trim_end_matches('/'));
        if !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

impl Mounts {
    /// Every path that leads to `inside`, a path within the filesystem `dev`. A filesystem can be mounted twice.
    pub fn paths(&mut self, dev: u64, inside: &str) -> Vec<String> {
        let found = under(&self.list, dev, inside);
        if !found.is_empty() || self.read.is_some_and(|t| t.elapsed() < FRESH) {
            return found;
        }
        self.read = Some(Instant::now());
        self.list = parse(&fs::read_to_string("/proc/self/mountinfo").unwrap_or_default());
        under(&self.list, dev, inside)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFO: &str = "\
25 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
31 25 0:27 /@home /home rw - btrfs /dev/sdb1 rw,subvol=/@home
40 25 0:27 /@home/ama/My\\040Disk /mnt/copy rw - btrfs /dev/sdb1 rw
41 25 0:44 / /run/user/1000 rw - tmpfs tmpfs rw
bad line
";

    #[test]
    fn a_path_inside_a_filesystem_becomes_the_paths_people_use() {
        let m = parse(INFO);
        assert_eq!(m.len(), 4);
        assert_eq!(under(&m, 8 << 20 | 2, "/etc/profile"), ["/etc/profile"]);
        assert_eq!(under(&m, 27, "/@home/ama/.bashrc"), ["/home/ama/.bashrc"]);
        // Mounted twice: both ways in are given.
        assert_eq!(
            under(&m, 27, "/@home/ama/My Disk/.git/hooks/x"),
            ["/home/ama/My Disk/.git/hooks/x", "/mnt/copy/.git/hooks/x"]
        );
        // Outside what is mounted, or a folder that only starts the same.
        assert!(under(&m, 27, "/@other/x").is_empty());
        assert!(under(&m, 27, "/@homework/x").is_empty());
        assert!(under(&m, 99, "/x").is_empty());
    }

    #[test]
    fn damaged_mount_lists_are_survived() {
        for text in outweir_testkit::damaged(INFO, 300) {
            for m in parse(&text) {
                under(std::slice::from_ref(&m), m.dev, "/@home/ama/.bashrc");
            }
            unescape(&text);
        }
    }
}
