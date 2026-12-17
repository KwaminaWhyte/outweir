#![allow(clippy::expect_used)]
use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=bpf/sluice.bpf.c");
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("sluice.bpf.o");
    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("arch");
    let define = if arch == "aarch64" {
        "-D__TARGET_ARCH_arm64"
    } else {
        "-D__TARGET_ARCH_x86"
    };
    let status = Command::new("clang")
        .args(["-O2", "-g", "-Wall", "-Wno-missing-declarations", "-target", "bpf", define])
        .arg(format!("-I/usr/include/{arch}-linux-gnu"))
        .args(["-c", "bpf/sluice.bpf.c", "-o"])
        .arg(&out)
        .status()
        .expect("clang is required to build the kernel program");
    assert!(status.success(), "clang failed");
}
