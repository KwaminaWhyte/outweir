//! `outweird`: the privileged agent. Without it, the last rules stay active in the kernel.
#![cfg(target_os = "linux")]
mod agent;
mod autorun;
mod containers;
mod places;
mod pods;
mod questions;
mod resolve;
mod server;

use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};

pub struct Paths {
    pub config: PathBuf,
    pub state: PathBuf,
    pub socket: PathBuf,
    pub cgroup: PathBuf,
    pub pins: PathBuf,
    /// Container engines to ask for names and addresses.
    pub engines: Vec<PathBuf>,
    /// Where the kubelet keeps a folder for each pod on this node.
    pub pods: PathBuf,
    /// Set with `--lsm off`, to test the fallback used on kernels without BPF LSM.
    pub lsm: bool,
}

fn paths(args: &[String]) -> Result<Paths> {
    let mut p = Paths {
        config: "/etc/outweir/outweir.toml".into(),
        state: "/var/lib/outweir".into(),
        socket: outweir_protocol::SOCKET.into(),
        cgroup: "/sys/fs/cgroup".into(),
        pins: "/sys/fs/bpf/outweir".into(),
        engines: vec!["/run/docker.sock".into(), "/run/podman/podman.sock".into()],
        pods: pods::default_logs(),
        lsm: true,
    };
    for pair in args.chunks(2) {
        let value = pair.get(1).with_context(|| format!("{} needs a value", pair[0]))?;
        let slot = match pair[0].as_str() {
            "--config" => &mut p.config,
            "--state" => &mut p.state,
            "--socket" => &mut p.socket,
            "--cgroup" => &mut p.cgroup,
            "--pins" => &mut p.pins,
            "--pods" => &mut p.pods,
            "--engine" => {
                p.engines = vec![value.into()];
                continue;
            }
            "--lsm" => {
                p.lsm = value != "off";
                continue;
            }
            other => bail!("unknown option {other}"),
        };
        *slot = value.into();
    }
    Ok(p)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (command, rest) = args.split_first().map_or(("", &[][..]), |(c, r)| (c.as_str(), r));
    let p = paths(rest)?;
    match command {
        "check" => {
            let c = outweir_policy::Config::parse(&std::fs::read_to_string(&p.config)?)?;
            println!("{} is valid: {} rules, {} watches", p.config.display(), c.rule.len(), c.watch.len());
            Ok(())
        }
        "run" | "unload" => {
            ensure!(rustix::process::geteuid().is_root(), "outweird must run as root");
            if command == "run" {
                agent::run(p)
            } else {
                outweir_sensor_linux::unload(&p.pins)
            }
        }
        _ => bail!(
            "usage: outweird run|check|unload [--config FILE] [--state DIR] [--socket PATH] [--cgroup DIR] [--pins DIR] [--engine SOCKET] [--pods DIR]"
        ),
    }
}
