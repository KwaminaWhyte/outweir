# Sluice (working name)

Open source native app and agent that control outbound traffic per program, alert on suspected data theft, and report what was probably exposed. Planned for macOS, Windows and Linux.

Status: the Linux agent and the desktop app work in tests but are early. Don't rely on it yet, and don't install it on a production server.

- [v1 specification](docs/spec-v1.html)
- [Threat model](docs/threat-model.html), including known gaps
- [Roadmap](ROADMAP.md)
- [Contributing](CONTRIBUTING.md) and [reporting a vulnerability](SECURITY.md)

## Linux agent

Needs root, cgroup v2, a kernel with BTF, and glibc 2.36 or newer (Debian 12, Ubuntu 24.04, Fedora 37 or later). Only tested on arm64 so far.

```sh
packaging/linux/build.sh                          # makes dist/*.deb and dist/*.rpm; needs Docker
sudo apt install ./dist/*.deb                     # or: sudo dnf install ./dist/*.rpm
sudo systemctl enable --now sluiced sluice-packages.timer
```

It starts in Learn mode, which blocks nothing. The config is `/etc/sluice/sluice.toml`.

```sh
sluice status
sluice learned         # destinations without a rule
sluice mode guard      # undoes itself in 5 minutes unless you run: sluice confirm
sluice mode ask        # or: block every new destination until you allow it, in the app or with `sluice allow`
sluice incidents
sluice resolve ID      # marks it as dealt with; new activity opens it again
sluice export          # every incident as JSON; names files and keys, never their values
sluice explain ID      # optional AI help from your own provider; shows what is sent first
sluice suggest         # turns learned destinations into rules to review
sluice packages DIR    # known malicious or vulnerable packages in lockfiles; works without the agent
sluice packages --system  # security updates this machine is missing, the ones attackers already use first
sluiced unload         # removes every hook
```

Stopping the agent doesn't stop protection: the last rules stay active in the kernel until `sluiced unload` or a reboot. Removing the package unloads them.

`sluice-packages.timer` checks lockfiles and system packages once a day. System packages are checked on Debian, Ubuntu, RHEL, AlmaLinux and Rocky Linux. Fedora isn't in the public lists. The lists are downloaded and matched on the machine, so package names aren't sent anywhere.

## Desktop app

Manages servers that run the agent, through your own SSH access. macOS only so far, and not signed for other Macs yet.

```sh
packaging/macos/bundle.sh && open dist/Sluice.app
```

Closing the window hides it, and Sluice stays in the menu bar so alerts keep arriving. Quit from that icon.

The Machines page shows how to let an account on the server use Sluice without giving it root.

To try it without a server:

```sh
cargo run -p sluice-sim -- /tmp/sluice.sock          # busy, empty or trouble
cd app && SLUICE_SOCKET=/tmp/sluice.sock cargo run
```

## Development

`./dev.sh sh tests/run.sh` runs everything in Docker. `tests/distros.sh` repeats the attack tests on real distro kernels and runs the installed services.

## Licence

Apache-2.0 ([LICENSE](LICENSE)), except the Linux kernel programs (`bpf/` folders), which are GPL-2.0 ([licence](crates/sensor-linux/bpf/LICENSE)) because the kernel requires a GPL-compatible licence for the features they use.
