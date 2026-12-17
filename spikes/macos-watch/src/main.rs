//! Spike: what can be seen on macOS without Apple's permission, root or any prompt?
//! Polls every process's sockets through libproc and prints each new remote address with its program.
//! Usage: macos-watch [milliseconds between looks] [seconds to run]
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use anyhow::Result;
use libproc::{
    bsd_info::BSDInfo,
    file_info::{ListFDs, ProcFDType, pidfdinfo},
    net_info::{SocketFDInfo, SocketInfoKind},
    proc_pid::{listpidinfo, pidinfo, pidpath},
    processes::{ProcFilter, pids_by_type},
};

/// Local port and remote address of one process's connected sockets. None when the system won't say.
/// The kernel's own socket number is no good for telling them apart: it is reused at once.
fn remotes(pid: i32) -> Option<Vec<(u16, SocketAddr)>> {
    let info = pidinfo::<BSDInfo>(pid, 0).ok()?;
    let fds = listpidinfo::<ListFDs>(pid, info.pbi_nfiles as usize).ok()?;
    let sockets = fds.iter().filter(|f| matches!(f.proc_fdtype.into(), ProcFDType::Socket));
    let found = sockets.filter_map(|f| {
        let s = pidfdinfo::<SocketFDInfo>(pid, f.proc_fd).ok()?.psi;
        // The union is filled in according to `soi_kind`.
        let ends = match s.soi_kind.into() {
            SocketInfoKind::Tcp => unsafe { s.soi_proto.pri_tcp.tcpsi_ini },
            SocketInfoKind::In => unsafe { s.soi_proto.pri_in },
            _ => return None,
        };
        let port = u16::from_be(ends.insi_fport as u16);
        let ip = if ends.insi_vflag & 1 != 0 {
            IpAddr::V4(Ipv4Addr::from(u32::from_be(unsafe { ends.insi_faddr.ina_46.i46a_addr4.s_addr })))
        } else {
            IpAddr::V6(Ipv6Addr::from(unsafe { ends.insi_faddr.ina_6.s6_addr }))
        };
        (port != 0 && !ip.is_unspecified()).then_some((u16::from_be(ends.insi_lport as u16), SocketAddr::new(ip, port)))
    });
    Some(found.collect())
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1).map(|a| a.parse::<u64>());
    let pause = Duration::from_millis(args.next().transpose()?.unwrap_or(100));
    let end = Instant::now() + Duration::from_secs(args.next().transpose()?.unwrap_or(10));
    let mut seen = HashSet::new();
    let (mut looks, mut slowest, mut hidden, mut all) = (0u32, Duration::ZERO, 0, 0);
    while Instant::now() < end {
        let start = Instant::now();
        (hidden, all) = (0, 0);
        for pid in pids_by_type(ProcFilter::All)? {
            all += 1;
            let Some(found) = remotes(pid as i32) else {
                hidden += 1;
                continue;
            };
            for (from, to) in found {
                if seen.insert((pid, from, to)) {
                    println!("{to}\t{pid}\t{}", pidpath(pid as i32).unwrap_or_default());
                }
            }
        }
        looks += 1;
        slowest = slowest.max(start.elapsed());
        std::thread::sleep(pause);
    }
    eprintln!("{looks} looks, slowest {slowest:?}; {hidden} of {all} processes can't be read");
    Ok(())
}
