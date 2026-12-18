//! M0 spike: loads the kernel program, applies rules and prints events as JSON lines.
use std::{
    fs::{self, File},
    net::{IpAddr, SocketAddr, UdpSocket},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use aya::{
    Btf, Ebpf, Pod,
    maps::{Array, HashMap, RingBuf},
    programs::{BtfTracePoint, CgroupAttachMode, CgroupSock, CgroupSockAddr, FEntry, links::FdLink},
};

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Dest {
    addr: [u8; 16],
    port: u16,
    pad: u16,
}
// SAFETY: plain integers, repr(C), no implicit padding.
unsafe impl Pod for Dest {}

#[repr(C)]
#[derive(Clone, Copy)]
struct InodeKey {
    ino: u64,
    dev: u64,
}
// SAFETY: plain integers, repr(C), no implicit padding.
unsafe impl Pod for InodeKey {}

#[repr(C)]
#[derive(Clone, Copy)]
struct Event {
    ns: u64,
    pid: u32,
    uid: u32,
    kind: u8,
    denied: u8,
    tainted: u8,
    pad: u8,
    dest: Dest,
    comm: [u8; 16],
}

fn dest(a: SocketAddr) -> Dest {
    let addr = match a.ip() {
        IpAddr::V4(v) => v.to_ipv6_mapped().octets(),
        IpAddr::V6(v) => v.octets(),
    };
    Dest {
        addr,
        port: a.port(),
        pad: 0,
    }
}

struct Opts {
    cgroup: PathBuf,
    mode: u32,
    watch: Vec<PathBuf>,
    allow: Vec<SocketAddr>,
    pin: Option<PathBuf>,
}

fn parse(args: &[String]) -> Result<Opts> {
    let mut o = Opts {
        cgroup: "/sys/fs/cgroup".into(),
        mode: 0,
        watch: vec![],
        allow: vec![],
        pin: None,
    };
    for pair in args.chunks(2) {
        let [key, value] = pair else { bail!("{} needs a value", pair[0]) };
        match key.as_str() {
            "--cgroup" => o.cgroup = value.into(),
            "--mode" => {
                o.mode = match value.as_str() {
                    "learn" => 0,
                    "taint" => 1,
                    "enforce" => 2,
                    _ => bail!("unknown mode {value}"),
                }
            }
            "--watch" => o.watch.push(value.into()),
            "--allow" => o.allow.push(value.parse()?),
            "--pin" => o.pin = Some(value.into()),
            _ => bail!("unknown option {key}"),
        }
    }
    Ok(o)
}

fn configure(bpf: &mut Ebpf, o: &Opts) -> Result<()> {
    let mut mode: Array<_, u32> = Array::try_from(bpf.map_mut("MODE").context("MODE")?)?;
    mode.set(0, &o.mode, 0)?;
    let mut allow: HashMap<_, Dest, u8> = HashMap::try_from(bpf.map_mut("ALLOW").context("ALLOW")?)?;
    for a in &o.allow {
        allow.insert(&dest(*a), &1, 0)?;
    }
    for p in &o.watch {
        let full = fs::canonicalize(p)?;
        let bytes = full.as_os_str().as_encoded_bytes();
        let mut key = [0u8; 256];
        key.get_mut(..bytes.len()).context("path too long")?.copy_from_slice(bytes);
        let mut paths: HashMap<_, [u8; 256], u8> = HashMap::try_from(bpf.map_mut("WATCH_PATH").context("WATCH_PATH")?)?;
        paths.insert(&key, &1, 0)?;
        let m = fs::metadata(&full)?;
        // stat and the kernel pack major/minor differently.
        let (major, minor) = ((m.dev() >> 8) & 0xfff, (m.dev() & 0xff) | ((m.dev() >> 12) & 0xfff00));
        let mut inodes: HashMap<_, InodeKey, u8> = HashMap::try_from(bpf.map_mut("WATCH_INODE").context("WATCH_INODE")?)?;
        inodes.insert(
            &InodeKey {
                ino: m.ino(),
                dev: (major << 20) | minor,
            },
            &1,
            0,
        )?;
    }
    Ok(())
}

fn keep(link: FdLink, pin: Option<&Path>, name: &str, held: &mut Vec<FdLink>) -> Result<()> {
    match pin {
        Some(dir) => {
            link.pin(dir.join(name))?;
        }
        None => held.push(link),
    }
    Ok(())
}

fn attach(bpf: &mut Ebpf, o: &Opts) -> Result<Vec<FdLink>> {
    let cgroup = File::open(&o.cgroup)?;
    let btf = Btf::from_sys_fs()?;
    let pin = o.pin.as_deref();
    let mut held = vec![];
    if let Some(dir) = pin {
        fs::create_dir_all(dir)?;
    }
    for name in ["on_connect4", "on_connect6", "on_sendmsg4", "on_sendmsg6"] {
        let p: &mut CgroupSockAddr = bpf.program_mut(name).context(name)?.try_into()?;
        p.load()?;
        let id = p.attach(&cgroup, CgroupAttachMode::Single)?;
        keep(p.take_link(id)?.try_into()?, pin, name, &mut held)?;
    }
    let p: &mut CgroupSock = bpf.program_mut("on_sock_create").context("sock_create")?.try_into()?;
    p.load()?;
    let id = p.attach(&cgroup, CgroupAttachMode::Single)?;
    keep(p.take_link(id)?.try_into()?, pin, "on_sock_create", &mut held)?;

    let p: &mut FEntry = bpf.program_mut("on_file_open").context("file_open")?.try_into()?;
    p.load("security_file_open", &btf)?;
    let id = p.attach()?;
    keep(p.take_link(id)?.into(), pin, "on_file_open", &mut held)?;
    for (name, tp) in [("on_fork", "sched_process_fork"), ("on_exit", "sched_process_exit")] {
        let p: &mut BtfTracePoint = bpf.program_mut(name).context(name)?.try_into()?;
        p.load(tp, &btf)?;
        let id = p.attach()?;
        keep(p.take_link(id)?.into(), pin, name, &mut held)?;
    }
    Ok(held)
}

fn print(e: &Event) {
    let kind = match e.kind {
        1 => "secret_read",
        2 => "connect",
        3 => "datagram",
        4 => "raw_socket",
        _ => "unknown",
    };
    let ip = std::net::Ipv6Addr::from(e.dest.addr).to_canonical();
    let comm = String::from_utf8_lossy(&e.comm);
    println!(
        "{{\"kind\":\"{kind}\",\"pid\":{},\"uid\":{},\"comm\":{:?},\"dest\":\"{}\",\"denied\":{},\"tainted\":{}}}",
        e.pid,
        e.uid,
        comm.trim_end_matches('\0'),
        SocketAddr::new(ip, e.dest.port),
        e.denied == 1,
        e.tainted == 1
    );
}

fn run(args: &[String]) -> Result<()> {
    let o = parse(args)?;
    let mut bpf = Ebpf::load(aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/outweir.bpf.o")))?;
    configure(&mut bpf, &o)?;
    let _links = attach(&mut bpf, &o)?;
    let mut ring = RingBuf::try_from(bpf.take_map("EVENTS").context("EVENTS")?)?;
    println!("{{\"kind\":\"ready\"}}");
    loop {
        while let Some(item) = ring.next() {
            if item.len() >= size_of::<Event>() {
                // SAFETY: length checked; Event is plain integers and valid for any bytes.
                print(&unsafe { std::ptr::read_unaligned(item.as_ptr().cast::<Event>()) });
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// UDP connect does no network round trip, so it isolates the hook's cost.
/// Batches of 100 avoid the clock's own resolution hiding small differences.
fn bench(target: &str) -> Result<()> {
    let target: SocketAddr = target.parse()?;
    let s = UdpSocket::bind("127.0.0.1:0")?;
    let mut ns = Vec::with_capacity(10_000);
    for _ in 0..10_000 {
        let t = Instant::now();
        for _ in 0..100 {
            s.connect(target)?;
        }
        ns.push(t.elapsed().as_nanos() as u64 / 100);
    }
    ns.sort_unstable();
    println!("{} {}", ns[ns.len() / 2], ns[ns.len() * 99 / 100]);
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.split_first() {
        Some((c, rest)) if c == "run" => run(rest),
        Some((c, rest)) if c == "bench" => bench(rest.first().context("bench needs IP:PORT")?),
        _ => bail!("usage: outweir-linux-spike run [options] | bench IP:PORT"),
    }
}
