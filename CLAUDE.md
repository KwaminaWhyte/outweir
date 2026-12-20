# Outweir

Read `docs/spec-v1.html` and `docs/threat-model.html` before changing scope, sensors, privileges or UI stack.

## Conventions
- Rust, except the eBPF kernel program (C, for CO-RE) and a thin Swift shell for the macOS extension. UI is GPUI + gpui-component, exact versions pinned. No webview, no Tauri, no toolkit switch without the owner's approval.
- No policy or detection logic in UI crates.
- No source file over 1000 lines; split by domain.
- `unsafe` only in sensor crates. No `unwrap`, `expect` or `panic!` outside tests.
- Never log or store secret values. Never claim data loss is "confirmed" without evidence.
- UI: tokens only, all states designed, render a screenshot and look at it before calling it done.
- UI should feel like macOS itself: neutral greys, colour only for meaning, hairlines, few boxes. All movement comes from `app/src/motion.rs`, stays under 300 ms, shows what changed, and stops when the system asks for reduced motion.

## Verify
- `./dev.sh sh tests/run.sh`: format, lint, unit tests, `cargo deny check`, then the attack tests with and without BPF LSM. Docker must be running.
- `tests/distros.sh`: the same attack tests on real Ubuntu, Fedora and Debian kernels. Run after changing `crates/sensor-linux` or `packaging`. Also installs the real packages (`tests/service.sh`) tests with real Docker (`tests/containers.sh`), runs the coding-agent example against real Docker (`tests/agent.sh`), tests a real kubelet (`tests/kubernetes.sh`, Ubuntu only) and uses the real desktop app (`tests/desktop.sh`).
- `tests/repo.sh`: run after changing `packaging/linux/repo.sh`. Needs packages in `dist/`.
- `tests/reproducible.sh`: run after changing `packaging/linux`, `Dockerfile.dev` or a build script. Builds the packages twice from scratch and compares them.
- `tests/update.sh`: run after changing `crates/update` or `outweir update`. Needs packages in `dist/`, built after the change.
- App, after changing `app/` or a shared crate: `cd app && cargo fmt --check && cargo clippy --all-targets -- -D warnings && OUTWEIR_SHOTS=/some/folder cargo test`. The tests draw every page offscreen; look at the pictures. `app/` is its own workspace. For Linux, run the same through `APP=1 ./dev.sh`.

## Gotchas
- GPUI 0.3 needs Rust 1.100+; `rust-toolchain.toml` pins it. Build with `runtime_shaders` so Xcode's Metal Toolchain isn't needed.
- `bpf_d_path` leaves junk after the string terminator. Copy into a zeroed buffer before using it as a map key.
- Icons beyond the toolkit's defaults must be listed in `app/src/assets.rs`, or they draw as nothing.
- App tests must not read the real home folder: `machines.rs` returns none under `cfg!(test)`.
- Never take full-screen captures to check the app: they show whatever the owner has open. Use the offscreen pictures, and ask before opening the app on their screen.
- To see a popup, capture only the notification window. Its owner is named in the Mac's language: "Notification Centre" in UK English.
- On Linux, GPUI shows no window and reports no error unless its `wayland` and `x11` features are on. The offscreen tests pass either way, so `tests/desktop.sh` runs the real app.
- Every `Job` sent to `link.rs` needs a `News::Did` back, or the app's buttons stay off.
- A GPUI app owns a hidden helper window. Pick the window by size when taking screenshots.
- Never use `stat` for a file's kernel identity; it differs on btrfs and overlayfs. Use `Sensor::identify`.
- Data can move without `read` and `write`: `splice` skips the LSM hooks for pipes and sockets, and Ubuntu 26.04's `cat` uses it. Test every way to move data, not only the usual one.
- Old kernels take other paths. Before 6.5, `sendfile` and `splice` skip the send hook, and verifiers on 5.15 and 6.1 refuse code that newer ones accept. After changing the kernel program, also test 5.15 or 6.1 on x86: build with `PLATFORM=linux/amd64 ./dev.sh`, and run `tests/attack.py` in a VM from `limactl start --arch x86_64 --vm-type qemu template:ubuntu-22.04`.
- A UDP `connect` sends nothing; C libraries use it to choose addresses. Never refuse it, judge the send.
- The agent needs the host's PID namespace. In containers, pass `--pid=host`.
- `raw.rs` and `bpf/defs.h` share struct layouts. Change both together. The kernel program is split into headers under `bpf/`; `outweir.bpf.c` includes them in order.
- Kernels before 6.2 refuse a loop unless the compiler happens to end it in a jump back. Unroll loops in the kernel program (`UNROLLED` in `bpf/memory.h`) and put them in functions that aren't `static` and return a number, so the verifier checks each once. As `static` ones, the agent took three times as long to start on 5.15.
- OSV's per-release files (`Debian:13/all.zip`, `Ubuntu:24.04:LTS/all.zip`) look right but stopped updating in October 2024. Use the whole-distro ones.
- Old hooks stay attached while a new agent starts, so state both must agree on belongs in a pinned (`KEPT`) map.
- During that restart overlap the old and new agent can hold different modes, and strictest wins: relaxing (e.g. guard to learn) still refuses/kills until the old hooks drain. Tests that assert a looser mode took effect must poll (`until`), never open once right after `start`. On emulated old kernels the drain takes seconds, so even an allowed send flakes; `connects()` in `attack_more.py` re-runs it until it lands.
- `./dev.sh` rebuilds the image every run. If the `cargo-deny` layer cache is evicted, BuildKit re-downloads it and can fail with `curl` exit 28 while the host reaches GitHub fine. Prime the cache once with `docker build --network=host -t outweir-dev -f Dockerfile.dev .`, then `./dev.sh` hits cache.
- `tests/run.sh` builds amd64 only inside the container; it never copies binaries to `target-linux` (only `packaging/linux/build.sh` does). For the old-kernel x86 VMs build them out with `PLATFORM=linux/amd64 ./dev.sh sh -c 'cargo build --release --workspace && cp /target/release/outweir{,d} /src/target-linux/...'`.
