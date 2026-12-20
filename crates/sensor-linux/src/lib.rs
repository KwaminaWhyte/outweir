//! Loads the kernel program, pushes rules into it and decodes its events.
#![cfg(target_os = "linux")]
mod memory;
mod raw;

use std::{
    collections::HashMap as StdMap,
    fs::{self, File},
    hash::Hash,
    net::{IpAddr, Ipv6Addr},
    os::fd::{AsFd, OwnedFd},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use aya::{
    Btf, Ebpf, EbpfLoader, Pod,
    maps::{
        Array, HashMap, MapData, RingBuf,
        lpm_trie::{Key, LpmTrie},
    },
    programs::{
        BtfTracePoint, CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, CgroupSock, CgroupSockAddr, FEntry, FExit, Lsm, links::FdLink,
    },
};
use aya_obj::btf::BtfKind;
use outweir_model::{Dest, Event, FileId, Mode};
use raw::{RawChange, RawDns, RawEvent, RawFileId, RawFlow, RawHeld, RawReader, RawSettings, RawTaint, RawUpload, RawWatch, fixed_path};

/// One allow rule after names have been turned into kernel identities.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KernelRule {
    pub exe: Option<FileId>,
    pub unit: Option<u64>,
    pub port: Option<u16>,
    pub proto: Option<u8>,
    pub net: IpAddr,
    pub prefix: u8,
}

impl KernelRule {
    fn shape(&self) -> u32 {
        1 << (u32::from(self.exe.is_some())
            | u32::from(self.unit.is_some()) << 1
            | u32::from(self.port.is_some()) << 2
            | u32::from(self.proto.is_some()) << 3)
    }

    fn key(&self) -> Key<[u8; 44]> {
        let (addr, prefix) = match self.net {
            IpAddr::V4(v) => (v.to_ipv6_mapped(), 96 + u32::from(self.prefix)),
            IpAddr::V6(v) => (v, u32::from(self.prefix)),
        };
        let exe = self.exe.unwrap_or(FileId { ino: 0, dev: 0 });
        let mut b = [0u8; 44];
        b[0..4].copy_from_slice(&(exe.dev as u32).to_ne_bytes());
        b[4..12].copy_from_slice(&exe.ino.to_ne_bytes());
        b[12..20].copy_from_slice(&self.unit.unwrap_or(0).to_ne_bytes());
        b[20..22].copy_from_slice(&self.port.unwrap_or(0).to_ne_bytes());
        b[22] = self.proto.unwrap_or(0);
        b[24..40].copy_from_slice(&addr.octets());
        Key::new(24 * 8 + prefix, b)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchedFile {
    pub path: PathBuf,
    pub id: Option<FileId>,
    pub file: u32,
    pub group: u32,
    /// Only the watch's readers may open it for reading.
    pub refuse: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KernelConfig {
    pub rules: Vec<KernelRule>,
    pub watched: Vec<WatchedFile>,
    pub readers: Vec<(FileId, u32)>,
    pub packet_ok: Vec<FileId>,
    pub manage_ports: Vec<u16>,
    /// Names of files that run code later, wherever they are.
    pub autorun_names: Vec<String>,
    /// Names of folders in which every file does.
    pub autorun_dirs: Vec<String>,
    /// Those that exist, so a write through another name for the same file is seen too.
    pub autorun_files: Vec<FileId>,
    /// True when at least one secret environment-variable name is watched, so exec ships the environment.
    pub watch_env: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// Opened for writing. Whether anything was written isn't known.
    Opened,
    /// Another file was moved to this name.
    Moved,
    /// Made as a link to another file.
    Linked,
}

/// A file that may run code later was opened for writing, or put in place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileChange {
    pub pid: u32,
    /// The kernel's ID for the service or container the program ran in.
    pub group: u64,
    pub program: String,
    pub exe: FileId,
    /// For `How::Opened`, the file. Otherwise the file that was moved or linked, with the device of where it went.
    pub file: FileId,
    pub how: How,
    /// The path inside its filesystem, from the top folder down.
    pub names: Vec<String>,
    /// False when the path was too deep to follow to the top.
    pub whole: bool,
}

/// One name lookup or answer, as it appeared on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsPacket {
    pub taint: u64,
    pub pid: u32,
    pub program: String,
    pub query: bool,
    pub tcp: bool,
    pub server: IpAddr,
    pub data: Vec<u8>,
}

/// A process's environment as it was at exec, for the agent to match the watched secret names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldEnv {
    pub pid: u32,
    pub program: String,
    /// The raw `KEY=VALUE\0` block, capped by the kernel. Never logged.
    pub env: Vec<u8>,
}

/// Bytes one program sent to one address and port since the last look. Loopback isn't counted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upload {
    /// The kernel's ID for the service or container it ran in.
    pub group: u64,
    pub pid: u32,
    pub program: String,
    pub dest: Dest,
    pub approved: bool,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lost {
    pub routine: u64,
    pub urgent: u64,
    /// Skipped because one process produced too many.
    pub limited: u64,
}

pub struct Sensor {
    bpf: Ebpf,
    urgent: RingBuf<MapData>,
    routine: RingBuf<MapData>,
    dns: RingBuf<MapData>,
    started: RingBuf<MapData>,
    changed: RingBuf<MapData>,
    held: RingBuf<MapData>,
    /// Totals at the last look. None until the first one.
    uploads: Option<StdMap<RawFlow, u64>>,
    settings: RawSettings,
    links: PathBuf,
    /// False when packet sockets and refused reads can only be stopped by ending the process.
    pub lsm: bool,
    /// False when this kernel has no hook for `splice`, which can then carry secrets between programs unseen.
    pub splice: bool,
    /// False on kernels before 5.17, where a connection made the instant a name is answered can't wait for the agent.
    pub waits: bool,
}

fn sync<K: Pod + Eq + Hash, V: Pod>(bpf: &mut Ebpf, name: &str, want: &StdMap<K, V>) -> Result<()> {
    let mut map: HashMap<_, K, V> = HashMap::try_from(bpf.map_mut(name).context("missing map")?)?;
    for (k, v) in want {
        map.insert(k, v, 0).with_context(|| format!("{name} is full"))?;
    }
    let stale: Vec<K> = map.keys().filter_map(Result::ok).filter(|k| !want.contains_key(k)).collect();
    for k in stale {
        map.remove(&k)?;
    }
    Ok(())
}

fn pin(link: FdLink, dir: &Path, name: &str) -> Result<()> {
    link.pin(dir.join(name)).with_context(|| format!("could not pin {name}"))?;
    Ok(())
}

/// `enum mode` in the kernel program. Asking happens after the refusal, so the kernel needn't know.
fn level(mode: Mode) -> u32 {
    match mode {
        Mode::Learn => 0,
        Mode::Guard => 1,
        Mode::Ask | Mode::Enforce => 2,
        Mode::Isolate => 3,
    }
}

/// Arm kernels can't attach these hooks before about 6.4, and the kernel only says "error 524" (ENOTSUPP).
fn explain(e: anyhow::Error) -> anyhow::Error {
    let missing = |c: &(dyn std::error::Error + 'static)| c.downcast_ref::<std::io::Error>().and_then(|e| e.raw_os_error()) == Some(524);
    if e.chain().any(missing) {
        return e.context("this kernel can't run Outweir: on Arm it needs Linux 6.4 or newer, or RHEL 9's kernel");
    }
    e
}

impl Sensor {
    /// `pins` must be on a BPF filesystem. Anything pinned there keeps working if the agent dies.
    pub fn load(pins: &Path, mode: Mode, use_lsm: bool) -> Result<Self> {
        let maps = pins.join("maps");
        let links = pins.join(format!("links-{}", std::process::id()));
        fs::create_dir_all(&maps).context("is the BPF filesystem mounted at /sys/fs/bpf?")?;
        fs::create_dir_all(&links)?;
        // `bpf_loop` came with 5.17. Without it a refused connection can't wait for the agent to hear a name's answer.
        let can_wait = u32::from(aya::util::KernelVersion::current().is_ok_and(|v| v >= aya::util::KernelVersion::new(5, 17, 0)));
        let lsm = use_lsm && fs::read_to_string("/sys/kernel/security/lsm").is_ok_and(|l| l.trim().split(',').any(|m| m == "bpf"));
        let has_lsm = u32::from(lsm);
        let mut bpf = EbpfLoader::new()
            .override_global("can_wait", &can_wait, true)
            .override_global("has_lsm", &has_lsm, true)
            .default_map_pin_directory(&maps)
            .load(aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/outweir.bpf.o")))
            .context("this kernel refused the Outweir program")?;
        let urgent = RingBuf::try_from(bpf.take_map("URGENT").context("URGENT")?)?;
        let routine = RingBuf::try_from(bpf.take_map("ROUTINE").context("ROUTINE")?)?;
        let dns = RingBuf::try_from(bpf.take_map("DNS").context("DNS")?)?;
        let started = RingBuf::try_from(bpf.take_map("STARTED").context("STARTED")?)?;
        let changed = RingBuf::try_from(bpf.take_map("CHANGED").context("CHANGED")?)?;
        let held = RingBuf::try_from(bpf.take_map("HELD").context("HELD")?)?;
        let settings = RawSettings {
            mode: level(mode),
            shapes: 0,
            watch_env: 0,
        };
        let mut s = Self {
            bpf,
            urgent,
            routine,
            dns,
            started,
            changed,
            held,
            uploads: None,
            settings,
            links,
            lsm,
            splice: true,
            waits: can_wait == 1,
        };
        s.save_settings()?;
        let mut agents: HashMap<_, u32, u8> = HashMap::try_from(s.bpf.map_mut("AGENTS").context("AGENTS")?)?;
        agents.insert(&std::process::id(), &1, 0)?;
        s.attach_files()?;
        memory::seed(&mut s.bpf)?;
        s.identify(Path::new("/proc/self/exe"))
            .context("the kernel sees a different process ID; in a container, use the host's PID namespace")?;
        // Network hooks wait for `go_live`, so rules are in place before anything is blocked.
        s.load_network()?;
        Ok(s)
    }

    fn save_settings(&mut self) -> Result<()> {
        let mut map: Array<_, RawSettings> = Array::try_from(self.bpf.map_mut("SETTINGS").context("SETTINGS")?)?;
        map.set(0, &self.settings, 0)?;
        Ok(())
    }

    fn attach_files(&mut self) -> Result<()> {
        let btf = Btf::from_sys_fs().context("this kernel has no BTF type information")?;
        for (name, hook) in [
            ("on_file_open", "security_file_open"),
            ("on_file_use", "security_file_permission"),
            ("on_socket_read", "security_socket_recvmsg"),
            ("on_socket_free", "security_sk_free"),
            ("on_map", "security_mmap_file"),
            ("on_rename", "security_inode_rename"),
            ("on_link", "security_inode_link"),
            ("on_symlink", "security_inode_symlink"),
        ] {
            self.fentry(name, hook, &btf).map_err(explain)?;
        }
        if let Err(e) = self.fexit("on_map_anonymous", "shmem_zero_setup", &btf) {
            eprintln!("memory shared between a parent and its children is not followed on this kernel: {e:#}");
        }
        for (name, hook) in [
            ("on_attach", "security_ptrace_access_check"),
            ("on_traceme", "security_ptrace_traceme"),
        ] {
            self.fexit(name, hook, &btf).map_err(explain)?;
        }
        // Gone since Linux 6.5, where the usual hook sees these sends.
        for (name, hook) in [("on_pages", "inet_sendpage"), ("on_local_pages", "unix_stream_sendpage")] {
            if btf.id_by_type_name_kind(hook, BtfKind::Func).is_ok() {
                self.fentry(name, hook, &btf)?;
            }
        }
        for (name, hook) in [
            ("on_fork", "sched_process_fork"),
            ("on_exec", "sched_process_exec"),
            ("on_exit", "sched_process_exit"),
            ("on_group_start", "cgroup_mkdir"),
        ] {
            let p: &mut BtfTracePoint = self.bpf.program_mut(name).context(name)?.try_into()?;
            p.load(hook, &btf).with_context(|| format!("loading {name}"))?;
            let id = p.attach()?;
            pin(p.take_link(id)?.into(), &self.links, name)?;
        }
        if let Err(e) = self.fentry("on_splice", "get_pipe_info", &btf) {
            eprintln!("{e:#}");
            self.splice = false;
        }
        if !self.lsm {
            self.fentry("on_send_drop", "security_socket_sendmsg", &btf)?;
            return self.fentry("on_packet_kill", "security_socket_create", &btf);
        }
        for (name, hook) in [
            ("on_send_lsm", "socket_sendmsg"),
            ("on_packet_lsm", "socket_create"),
            ("on_open_lsm", "file_open"),
        ] {
            let p: &mut Lsm = self.bpf.program_mut(name).context(name)?.try_into()?;
            p.load(hook, &btf).with_context(|| format!("loading {name}"))?;
            let id = p.attach()?;
            pin(p.take_link(id)?.into(), &self.links, name)?;
        }
        Ok(())
    }

    fn fentry(&mut self, name: &'static str, hook: &str, btf: &Btf) -> Result<()> {
        let p: &mut FEntry = self.bpf.program_mut(name).context(name)?.try_into()?;
        p.load(hook, btf).with_context(|| format!("loading {name}"))?;
        let id = p.attach().with_context(|| format!("attaching {name}"))?;
        pin(p.take_link(id)?.into(), &self.links, name)
    }

    fn fexit(&mut self, name: &'static str, hook: &str, btf: &Btf) -> Result<()> {
        let p: &mut FExit = self.bpf.program_mut(name).context(name)?.try_into()?;
        p.load(hook, btf).with_context(|| format!("loading {name}"))?;
        let id = p.attach().with_context(|| format!("attaching {name}"))?;
        pin(p.take_link(id)?.into(), &self.links, name)
    }

    fn load_network(&mut self) -> Result<()> {
        for name in ["on_connect4", "on_connect6", "on_sendmsg4", "on_sendmsg6"] {
            let p: &mut CgroupSockAddr = self.bpf.program_mut(name).context(name)?.try_into()?;
            p.load().with_context(|| format!("loading {name}"))?;
        }
        let p: &mut CgroupSock = self.bpf.program_mut("on_sock_create").context("on_sock_create")?.try_into()?;
        p.load().context("loading on_sock_create")?;
        for name in ["on_egress", "on_ingress"] {
            let p: &mut CgroupSkb = self.bpf.program_mut(name).context(name)?.try_into()?;
            p.load().with_context(|| format!("loading {name}"))?;
        }
        Ok(())
    }

    /// Attaches the network hooks, then retires hooks left by an earlier agent.
    pub fn go_live(&mut self, cgroup: &Path) -> Result<()> {
        let root = File::open(cgroup)?;
        // Kernel links always coexist with other programs; asking for that explicitly is an error.
        let shared = CgroupAttachMode::Single;
        for name in ["on_connect4", "on_connect6", "on_sendmsg4", "on_sendmsg6"] {
            let p: &mut CgroupSockAddr = self.bpf.program_mut(name).context(name)?.try_into()?;
            let id = p.attach(&root, shared)?;
            pin(p.take_link(id)?.try_into()?, &self.links, name)?;
        }
        let p: &mut CgroupSock = self.bpf.program_mut("on_sock_create").context("on_sock_create")?.try_into()?;
        let id = p.attach(&root, shared)?;
        pin(p.take_link(id)?.try_into()?, &self.links, "on_sock_create")?;
        for (name, way) in [
            ("on_egress", CgroupSkbAttachType::Egress),
            ("on_ingress", CgroupSkbAttachType::Ingress),
        ] {
            let p: &mut CgroupSkb = self.bpf.program_mut(name).context(name)?.try_into()?;
            let id = p.attach(&root, way, shared)?;
            pin(p.take_link(id)?.try_into()?, &self.links, name)?;
        }
        let pins = self.links.parent().context("pin folder")?.to_path_buf();
        remove_links(&pins, Some(&self.links))
    }

    /// Asks the kernel how it identifies a file. `stat` disagrees on btrfs and overlayfs.
    pub fn identify(&mut self, path: &Path) -> Result<FileId> {
        let tid = thread_id();
        let mut map: HashMap<_, u32, RawFileId> = HashMap::try_from(self.bpf.map_mut("PROBE").context("PROBE")?)?;
        let _ = map.remove(&tid);
        let _open = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let id = map.get(&tid, 0).context("the file sensor is not responding")?;
        map.remove(&tid)?;
        Ok(FileId { ino: id.ino, dev: id.dev })
    }

    pub fn set_mode(&mut self, mode: Mode) -> Result<()> {
        self.settings.mode = level(mode);
        self.save_settings()
    }

    pub fn configure(&mut self, c: &KernelConfig) -> Result<()> {
        let mut by_path = StdMap::new();
        let mut by_file = StdMap::new();
        for w in &c.watched {
            let value = RawWatch {
                file: w.file,
                group: w.group,
                refuse: u32::from(w.refuse),
            };
            by_path.insert(fixed_path(&w.path)?, value);
            if let Some(id) = w.id {
                by_file.insert(RawFileId::from(id), value);
            }
        }
        sync(&mut self.bpf, "WATCH_PATH", &by_path)?;
        sync(&mut self.bpf, "WATCH_FILE", &by_file)?;
        let readers = c
            .readers
            .iter()
            .map(|(id, g)| {
                (
                    RawReader {
                        exe: (*id).into(),
                        group: u64::from(*g),
                    },
                    1u8,
                )
            })
            .collect();
        sync(&mut self.bpf, "READERS", &readers)?;
        let packet = c.packet_ok.iter().map(|id| (RawFileId::from(*id), 1u8)).collect();
        sync(&mut self.bpf, "PACKET_OK", &packet)?;
        let names =
            |list: &[String]| -> StdMap<[u8; 32], u8> { list.iter().filter_map(|n| raw::fixed_name(n)).map(|k| (k, 1u8)).collect() };
        sync(&mut self.bpf, "AUTORUN_NAME", &names(&c.autorun_names))?;
        sync(&mut self.bpf, "AUTORUN_DIR", &names(&c.autorun_dirs))?;
        let files = c.autorun_files.iter().map(|id| (RawFileId::from(*id), 1u8)).collect();
        sync(&mut self.bpf, "AUTORUN_FILE", &files)?;
        sync(&mut self.bpf, "MANAGE", &c.manage_ports.iter().map(|p| (*p, 1u8)).collect())?;
        sync(
            &mut self.bpf,
            "UNITS",
            &c.rules.iter().filter_map(|r| r.unit).map(|u| (u, 1u8)).collect(),
        )?;

        let want: StdMap<(u32, [u8; 44]), Key<[u8; 44]>> = c
            .rules
            .iter()
            .map(|r| {
                let k = r.key();
                ((k.prefix_len(), k.data()), k)
            })
            .collect();
        let mut trie: LpmTrie<_, [u8; 44], u8> = LpmTrie::try_from(self.bpf.map_mut("RULES").context("RULES")?)?;
        for k in want.values() {
            trie.insert(k, &1, 0).context("too many rules")?;
        }
        // New shapes go live before old rules leave, so approved traffic never sees a gap.
        self.settings.shapes = c.rules.iter().fold(0, |s, r| s | r.shape());
        self.settings.watch_env = u32::from(c.watch_env);
        let stale: Vec<_> = trie
            .keys()
            .filter_map(Result::ok)
            .filter(|k| !want.contains_key(&(k.prefix_len(), k.data())))
            .collect();
        for k in stale {
            trie.remove(&k)?;
        }
        self.save_settings()
    }

    /// Become readable when something needs attention at once.
    /// Adds rules without the rest of a `configure`, for an address that a program is about to connect to.
    pub fn allow(&mut self, rules: &[KernelRule]) -> Result<()> {
        let mut trie: LpmTrie<_, [u8; 44], u8> = LpmTrie::try_from(self.bpf.map_mut("RULES").context("RULES")?)?;
        for r in rules {
            trie.insert(&r.key(), &1, 0).context("too many rules")?;
        }
        let shapes = rules.iter().fold(self.settings.shapes, |s, r| s | r.shape());
        if shapes != self.settings.shapes {
            self.settings.shapes = shapes;
            self.save_settings()?;
        }
        Ok(())
    }

    pub fn wakers(&self) -> Result<Vec<OwnedFd>> {
        let queues = [&self.dns, &self.urgent, &self.started, &self.held];
        Ok(queues.iter().map(|q| q.as_fd().try_clone_to_owned()).collect::<Result<_, _>>()?)
    }

    /// True if a service or container started since the last call.
    pub fn started(&mut self) -> bool {
        let mut any = false;
        while self.started.next().is_some() {
            any = true;
        }
        any
    }

    pub fn drain_dns(&mut self, mut each: impl FnMut(DnsPacket)) {
        for _ in 0..4096 {
            let Some(item) = self.dns.next() else { break };
            RawDns::read(&item).map(&mut each);
        }
    }

    /// Environments copied at exec, for the agent to match the watched secret names.
    pub fn drain_env(&mut self, mut each: impl FnMut(HeldEnv)) {
        for _ in 0..4096 {
            let Some(item) = self.held.next() else { break };
            RawHeld::read(&item).map(&mut each);
        }
    }

    /// Marks a process as holding a secret, so its outbound traffic is controlled like a secret reader's.
    pub fn mark(&mut self, pid: u32, taint: u64) -> Result<()> {
        let mut map: HashMap<_, u32, RawTaint> = HashMap::try_from(self.bpf.map_mut("TAINTED").context("TAINTED")?)?;
        Ok(map.insert(&pid, &RawTaint { id: taint }, 0)?)
    }

    /// Refuses further lookups from every process carrying this mark, except in Learn mode.
    pub fn stop_dns(&mut self, taint: u64) -> Result<()> {
        let mut map: HashMap<_, u64, u8> = HashMap::try_from(self.bpf.map_mut("DNS_STOP").context("DNS_STOP")?)?;
        Ok(map.insert(&taint, &1, 0)?)
    }

    /// Urgent events first, then a bounded number of routine ones.
    pub fn drain(&mut self, mut each: impl FnMut(Event)) {
        while let Some(item) = self.urgent.next() {
            RawEvent::read(&item).map(&mut each);
        }
        for _ in 0..4096 {
            let Some(item) = self.routine.next() else { break };
            RawEvent::read(&item).map(&mut each);
        }
    }

    /// Files that may run code later and were opened for writing or put in place since the last call.
    pub fn changes(&mut self) -> Vec<FileChange> {
        let mut out = vec![];
        for _ in 0..1024 {
            let Some(item) = self.changed.next() else { break };
            out.extend(RawChange::read(&item));
        }
        out
    }

    /// Totals are kept across restarts, so the first look only notes where they stand.
    pub fn uploads(&mut self) -> Result<Vec<Upload>> {
        let map: HashMap<_, RawFlow, RawUpload> = HashMap::try_from(self.bpf.map("UPLOADS").context("UPLOADS")?)?;
        let rows: Vec<(RawFlow, RawUpload)> = map.iter().filter_map(Result::ok).collect();
        let totals = rows.iter().map(|(k, u)| (*k, u.bytes)).collect();
        let Some(before) = self.uploads.replace(totals) else {
            return Ok(vec![]);
        };
        let new = |(k, u): &(RawFlow, RawUpload)| {
            // A smaller total means the kernel dropped the old entry and started again.
            let old = before.get(k).copied().filter(|b| *b <= u.bytes).unwrap_or(0);
            (u.bytes > old).then(|| u.describe(k.cgroup, u.bytes - old))
        };
        Ok(rows.iter().filter_map(new).collect())
    }

    pub fn lost(&self) -> Result<Lost> {
        let map: Array<_, u64> = Array::try_from(self.bpf.map("LOST").context("LOST")?)?;
        Ok(Lost {
            routine: map.get(&0, 0)?,
            urgent: map.get(&1, 0)?,
            limited: map.get(&2, 0)?,
        })
    }
}

fn thread_id() -> u32 {
    // /proc/thread-self is a link to "<pid>/task/<tid>".
    fs::read_link("/proc/thread-self")
        .ok()
        .and_then(|p| p.file_name()?.to_str()?.parse().ok())
        .unwrap_or(std::process::id())
}

fn remove_links(pins: &Path, keep: Option<&Path>) -> Result<()> {
    for entry in fs::read_dir(pins)?.flatten() {
        let path = entry.path();
        let ours = entry.file_name().to_string_lossy().starts_with("links-");
        if ours && keep != Some(path.as_path()) {
            for link in fs::read_dir(&path)?.flatten() {
                fs::remove_file(link.path())?;
            }
            fs::remove_dir(&path)?;
        }
    }
    Ok(())
}

/// Removes every hook and saved mark. Traffic is unrestricted afterwards.
pub fn unload(pins: &Path) -> Result<()> {
    if !pins.exists() {
        bail!("nothing is loaded");
    }
    remove_links(pins, None)?;
    for map in fs::read_dir(pins.join("maps"))?.flatten() {
        fs::remove_file(map.path())?;
    }
    fs::remove_dir(pins.join("maps"))?;
    fs::remove_dir(pins)?;
    Ok(())
}

pub(crate) fn canonical(addr: [u8; 16]) -> IpAddr {
    Ipv6Addr::from(addr).to_canonical()
}
