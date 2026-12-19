//! Memory layouts shared with `bpf/defs.h`. Keep the two in step.
use std::path::Path;

use crate::{DnsPacket, Upload};
use anyhow::{Context, Result};
use aya::Pod;
use outweir_model::{Dest, Event, FileId, Kind, is_interpreter};

macro_rules! shared {
    ($(#[$m:meta])* struct $name:ident { $($f:ident: $t:ty),* $(,)? }) => {
        $(#[$m])*
        #[repr(C)]
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub(crate) struct $name { $(pub $f: $t),* }
        // SAFETY: repr(C) integers and byte arrays with no implicit padding.
        unsafe impl Pod for $name {}
    };
}

shared!(
    struct RawFileId {
        ino: u64,
        dev: u64,
    }
);
shared!(
    struct RawShared {
        seen: u64,
        used: u32,
        flags: u32,
        file: [RawFileId; 16],
    }
);
shared!(
    struct RawWatch {
        file: u32,
        group: u32,
        refuse: u32,
    }
);
shared!(
    struct RawReader {
        exe: RawFileId,
        group: u64,
    }
);
shared!(
    struct RawSettings {
        mode: u32,
        shapes: u32,
    }
);
shared!(
    struct RawDest {
        addr: [u8; 16],
        port: u16,
        proto: u8,
        pad: u8,
    }
);
shared!(
    struct RawEvent {
        ns: u64,
        taint: u64,
        bytes: u64,
        cgroup: u64,
        pid: u32,
        uid: u32,
        ppid: u32,
        file: u32,
        kind: u8,
        denied: u8,
        approved: u8,
        pad: u8,
        dest: RawDest,
        comm: [u8; 16],
        exe: [u8; 128],
        args: [u8; 128],
    }
);

shared!(
    struct RawDns {
        taint: u64,
        pid: u32,
        len: u32,
        query: u8,
        tcp: u8,
        pad: [u8; 2],
        server: [u8; 16],
        exe: [u8; 128],
        args: [u8; 128],
        data: [u8; 1024],
        tail: u32,
    }
);

shared!(
    struct RawFlow {
        exe: RawFileId,
        cgroup: u64,
        dest: RawDest,
        pad: u32,
    }
);
shared!(
    struct RawUpload {
        bytes: u64,
        pid: u32,
        approved: u32,
        dest: RawDest,
        pad: u32,
        exe: [u8; 128],
        args: [u8; 128],
    }
);

impl From<FileId> for RawFileId {
    fn from(f: FileId) -> Self {
        Self { ino: f.ino, dev: f.dev }
    }
}

pub(crate) fn fixed_path(path: &Path) -> Result<[u8; 256]> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let mut key = [0u8; 256];
    key.get_mut(..bytes.len())
        .filter(|_| bytes.len() < 256)
        .context("watched paths must be under 256 bytes")?
        .copy_from_slice(bytes);
    Ok(key)
}

fn text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).chars().filter(|c| !c.is_control()).collect()
}

/// Command lines can hold passwords, so only an interpreter's script path is kept.
fn program(exe: &str, args: &[u8]) -> String {
    let script = args
        .split(|b| *b == 0)
        .nth(1)
        .map(text)
        .filter(|a| !a.is_empty() && !a.starts_with('-') && !a.contains("://"));
    match script {
        Some(s) if is_interpreter(exe) => format!("{exe} {s}"),
        _ => exe.to_string(),
    }
}

/// Programs started before the agent, or by relative path, are looked up instead.
fn exe_path(exe: &[u8], pid: u32, other: &[u8]) -> String {
    let exe = text(exe);
    if exe.starts_with('/') {
        return exe;
    }
    std::fs::read_link(format!("/proc/{pid}/exe")).map_or_else(|_| text(other), |p| p.to_string_lossy().into_owned())
}

impl RawDns {
    pub(crate) fn read(bytes: &[u8]) -> Option<DnsPacket> {
        if bytes.len() < size_of::<Self>() {
            return None;
        }
        // SAFETY: length checked, and every bit pattern is a valid RawDns.
        let r = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<Self>()) };
        Some(DnsPacket {
            taint: r.taint,
            pid: r.pid,
            program: program(&exe_path(&r.exe, r.pid, b"unknown"), &r.args),
            query: r.query != 0,
            tcp: r.tcp != 0,
            server: crate::canonical(r.server),
            data: r.data.get(..r.len as usize)?.to_vec(),
        })
    }
}

impl From<RawDest> for Dest {
    fn from(d: RawDest) -> Self {
        Self {
            ip: crate::canonical(d.addr),
            port: d.port,
            proto: d.proto,
        }
    }
}

impl RawUpload {
    pub(crate) fn describe(&self, group: u64, bytes: u64) -> Upload {
        Upload {
            group,
            pid: self.pid,
            program: program(&exe_path(&self.exe, self.pid, b"unknown"), &self.args),
            dest: self.dest.into(),
            approved: self.approved != 0,
            bytes,
        }
    }
}

impl RawEvent {
    pub(crate) fn read(bytes: &[u8]) -> Option<Event> {
        if bytes.len() < size_of::<Self>() {
            return None;
        }
        // SAFETY: length checked, and every bit pattern is a valid RawEvent.
        let r = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<Self>()) };
        let kind = match r.kind {
            1 => Kind::SecretRead,
            2 => Kind::CopyRead,
            3 => Kind::Connect,
            4 => Kind::Datagram,
            5 => Kind::RawSocket,
            6 => Kind::PacketSocket,
            7 => Kind::Send,
            8 => Kind::SendBlocked,
            _ => return None,
        };
        let exe = exe_path(&r.exe, r.pid, &r.comm);
        let mut program = program(&exe, &r.args);
        // Package scripts are started by a relative name, and the folder tells which package it was.
        if let Some((_, script)) = program.split_once(' ').filter(|(_, s)| r.taint != 0 && !s.starts_with('/'))
            && let Ok(folder) = std::fs::read_link(format!("/proc/{}/cwd", r.pid))
        {
            program = format!("{exe} {}", text(folder.join(script).as_os_str().as_encoded_bytes()));
        }
        let dest = (r.dest.port != 0 || r.dest.addr != [0; 16]).then(|| r.dest.into());
        Some(Event {
            kind,
            taint: r.taint,
            pid: r.pid,
            ppid: r.ppid,
            uid: r.uid,
            program,
            dest,
            domain: None,
            group: r.cgroup,
            place: None,
            bytes: r.bytes,
            file: r.file,
            denied: r.denied != 0,
            approved: r.approved != 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines_never_leak_into_events() {
        assert_eq!(program("/usr/bin/curl", b"curl\0-u\0me:hunter2\0"), "/usr/bin/curl");
        assert_eq!(program("/usr/bin/mysql", b"mysql\0hunter2\0"), "/usr/bin/mysql");
        assert_eq!(
            program("/usr/bin/node", b"node\0postinstall.js\0--token=x\0"),
            "/usr/bin/node postinstall.js"
        );
        assert_eq!(program("/usr/bin/python3", b"python3\0-c\0print(1)\0"), "/usr/bin/python3");
    }

    #[test]
    fn noise_from_the_kernel_side_is_survived() {
        let mut seed = 7;
        for _ in 0..5000 {
            let mut bytes = vec![0u8; size_of::<RawEvent>()];
            bytes.iter_mut().for_each(|b| *b = outweir_testkit::noise(&mut seed) as u8);
            // SAFETY: the buffer has the size of a RawEvent, and every bit pattern is a valid one.
            let mut r = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<RawEvent>()) };
            // A kind that exists, so the rest is read too. Unmarked, so no other program's folder is looked up.
            r.kind = 1 + r.kind % 8;
            r.taint = 0;
            // SAFETY: as above.
            unsafe { std::ptr::write_unaligned(bytes.as_mut_ptr().cast::<RawEvent>(), r) };
            let e = RawEvent::read(&bytes).expect("a known kind");
            assert!(!e.program.contains('\0'), "{:?}", e.program);
        }
    }

    #[test]
    fn short_or_unknown_events_are_ignored() {
        assert!(RawEvent::read(&[0; 10]).is_none());
        assert!(RawEvent::read(&[0xff; size_of::<RawEvent>()]).is_none());
    }
}
