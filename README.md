# Sluice (working name)

Open source native app and agent that control outbound traffic per program, alert on suspected data theft, and report what was probably exposed. Planned for macOS, Windows and Linux.

Status: the Linux agent works in tests but is early. Don't rely on it yet, and don't install it on a production server.

- [v1 specification](docs/spec-v1.html)
- [Threat model](docs/threat-model.html), including known gaps
- [Roadmap](ROADMAP.md)
- [Contributing](CONTRIBUTING.md) and [reporting a vulnerability](SECURITY.md)

## Linux agent

Needs root, cgroup v2 and a kernel with BTF.

```sh
sluiced check --config packaging/sluice.toml
sluiced run            # normally started by packaging/sluiced.service
sluice status
sluice learned         # destinations without a rule
sluice mode guard      # undoes itself in 5 minutes unless you run: sluice confirm
sluice incidents
sluice explain ID      # optional AI help from your own provider; shows what is sent first
sluice suggest         # turns learned destinations into rules to review
sluice packages DIR    # known malicious or vulnerable packages; works without the agent
sluiced unload         # removes every hook
```

Stopping the agent doesn't stop protection: the last rules stay active in the kernel until `sluiced unload` or a reboot.

`packaging/sluice-packages.timer` checks packages once a day. The lists are downloaded and matched on the machine, so package names aren't sent anywhere.

## Development

`./dev.sh sh tests/run.sh` runs everything in Docker. `tests/distros.sh` repeats the attack tests on real distro kernels and runs the installed services.

## Licence

Apache-2.0 ([LICENSE](LICENSE)), except the Linux kernel programs (`bpf/` folders), which are GPL-2.0 ([licence](crates/sensor-linux/bpf/LICENSE)) because the kernel requires a GPL-compatible licence for the features they use.
