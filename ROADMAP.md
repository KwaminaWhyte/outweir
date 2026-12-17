# Roadmap

**About 49% of v1 is done.** The Linux agent alone is about 70% done. These are estimates of effort, not measurements. Last updated 17 December 2026.

| Milestone | Share of v1 | Done |
|---|---|---|
| M0 Prove the risky parts | 10% | 50% |
| M1 Linux agent | 25% | 88% |
| M2 Desktop app | 20% | 80% |
| M3 macOS protection | 15% | 0% |
| M4 Windows protection | 15% | 0% |
| M5 AI help, package checks and release | 15% | 40% |

A milestone is done when its evidence exists, not on a date. Details are in the [specification](docs/spec-v1.html).

## M0 Prove the risky parts
- [x] Linux: block the first send after a secret is read
- [x] GPUI: smooth with 10,000 live rows
- [x] GPUI: memory under the 150 MB target (the real app uses 56 MB)
- [ ] macOS: network filter prototype
- [ ] macOS: Developer ID certificate and Endpoint Security entitlement from Apple
- [ ] Windows: WFP blocking prototype (needs a Windows 11 machine)

## M1 Linux agent
- [x] Learn, Guard, Enforce and Isolate modes
- [x] Follow a secret through child processes and copied files
- [x] Incident reports with the secrets to replace
- [x] Email and signed webhook alerts
- [x] Command line tool; rule changes undo themselves unless confirmed
- [x] Attack tests pass on Ubuntu 24.04, Debian 13 and Fedora 45 (arm64)
- [x] Show destination names, and keep rules by name up to date from real lookups
- [x] Detect DNS tunnelling, and cut it off for programs that read a secret
- [x] Warn when a program sends far more than usual
- [x] Follow secrets through pipes and local sockets within one session or service, including `splice`, `tee` and `vmsplice`
- [ ] Follow secrets through shared memory, and through loopback connections
- [x] Rules for Docker and Podman containers, by name
- [x] Show which service or container a program ran in, and suggest rules for it
- [x] List secret files that nothing watches, and never suggest allowing a place data was stolen to
- [ ] Rules for Kubernetes pods
- [x] Attack tests pass on x86 (Ubuntu 26.04, kernel 7.0), with and without BPF LSM
- [ ] Attack tests pass on older kernels
- [x] Simulator, for building the app without a Linux machine
- [x] deb and rpm packages
- [ ] Signed package repositories

## M2 Desktop app
- [x] GPUI app on macOS: overview, incidents, review, rules, machines
- [x] Manage Linux servers over SSH, with an account that can only run `sluice rpc`
- [x] Review learned destinations and turn them into rules
- [x] Mark an incident as dealt with; new activity opens it again
- [x] Menu bar icon (macOS only)
- [x] Popup notifications, with buttons
- [x] "Ask" mode: a new destination is blocked, and you allow it or keep it blocked from the popup or the app
- [ ] Linux build of the app

## M3 macOS protection
- [ ] Network and file sensors
- [ ] Signing and notarization

## M4 Windows protection
- [ ] Network and file sensors, installer
- [ ] Linux desktop packages

## M5 AI help, package checks and release
- [x] Package checks: warn about known malicious or vulnerable packages, using [OSV](https://osv.dev)
- [x] AI help: explain incidents and comment on suggested rules, using the user's own provider or a local model
- [x] Say which package an incident probably came from (npm, Python, Ruby, Rust)
- [x] Check installed system packages on Debian, Ubuntu, RHEL, AlmaLinux and Rocky Linux
- [ ] Check installed system packages on Fedora, which the public lists leave out
- [ ] SMS through the user's own provider
- [x] Incident export
- [ ] Signed updates
- [ ] Outside security review

Package checks and AI help came early because they don't depend on M2 to M4.

## Before the first public release
- [ ] Final name and trademark check (the `sluice` crate name is taken)
