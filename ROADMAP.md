# Roadmap

**About 52% of v1 is done.** The Linux agent alone is about 73% done. These are estimates of effort, not measurements. Last updated 19 December 2026.

| Milestone | Share of v1 | Done |
|---|---|---|
| M0 Prove the risky parts | 10% | 50% |
| M1 Linux agent | 25% | 91% |
| M2 Desktop app | 20% | 85% |
| M3 macOS protection | 15% | 0% |
| M4 Windows protection | 15% | 5% |
| M5 AI help, package checks and release | 15% | 43% |

A milestone is done when its evidence exists, not on a date. Details are in the [specification](docs/spec-v1.html).

## M0 Prove the risky parts
- [x] Linux: block the first send after a secret is read
- [x] GPUI: smooth with 10,000 live rows
- [x] GPUI: memory under the 150 MB target (the real app uses 56 MB)
- [x] macOS: measure what can be seen without Apple's permission (`spikes/macos-watch`): programs and addresses, but no blocking, and short connections are missed
- [ ] macOS: network filter prototype (needs the certificate below to load)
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
- [x] Follow secrets through local network connections: loopback and the machine's own addresses, TCP and UDP
- [x] Follow secrets through shared memory: mapped files, POSIX and System V shared memory, `memfd_create`, and memory shared with children
- [x] Follow secrets written straight into another program's memory: debuggers (`ptrace`), `process_vm_writev` and `/proc/PID/mem`
- [x] Watch secrets kept in environment variables, not files (named, for containers and CI); catch theft through another process's `/proc/PID/environ`
- [x] Rules for Docker and Podman containers, by name
- [x] Show which service or container a program ran in, and suggest rules for it
- [x] List secret files that nothing watches, and never suggest allowing a place data was stolen to
- [x] Rules for Kubernetes pods, by namespace and name, on the node they run on
- [x] Attack tests pass on x86 (Ubuntu 26.04, kernel 7.0), with and without BPF LSM
- [x] Attack tests pass on RHEL 9's kernel on x86 (AlmaLinux 9, emulated; not yet on RHEL itself or real hardware)
- [ ] Attack tests pass on Arm kernels older than 6.4, which can't attach these hooks
- [x] Attack tests pass on older kernels: 5.15 and 6.1 on x86, and RHEL 9's 5.14 on Arm
- [x] Simulator, for building the app without a Linux machine
- [x] `outweir try`: shows a block happening, with a made-up secret and an address that nothing answers
- [x] deb and rpm packages
- [x] Make signed apt and dnf repositories (`packaging/linux/repo.sh`); altered, expired and wrongly signed ones are refused
- [ ] Publish them (needs a release key and a web address)

## M2 Desktop app
- [x] GPUI app on macOS: overview, incidents, review, rules, machines
- [x] Manage Linux servers over SSH, with an account that can only run `outweir rpc`
- [x] Review learned destinations and turn them into rules
- [x] Mark an incident as dealt with; new activity opens it again
- [x] Menu bar icon (macOS only)
- [x] Popup notifications, with buttons
- [x] "Ask" mode: a new destination is blocked, and you allow it or keep it blocked from the popup or the app
- [x] Linux build of the app, which unlocks this computer's agent with an administrator's password
- [x] Tray icon on Linux, so popups keep arriving after the window is closed (on desktops that have a tray)

## M3 macOS protection
- [ ] Network and file sensors
- [ ] Signing and notarization

## M4 Windows protection
- [ ] Network and file sensors, installer
- [x] Linux desktop packages (deb, rpm and Arch)

## M5 AI help, package checks and release
- [x] Package checks: warn about known malicious or vulnerable packages, using [OSV](https://osv.dev)
- [x] AI help: explain incidents and comment on suggested rules, using the user's own provider or a local model
- [x] Say which package an incident probably came from (npm, Python, Ruby, Rust)
- [x] Check installed system packages on Debian, Ubuntu, RHEL, AlmaLinux and Rocky Linux
- [x] Check installed system packages on Fedora, from its own list of updates
- [x] SMS through the user's own Twilio account, with a daily limit
- [x] The packaged config also watches the logins of GitHub CLI, git, Docker, PyPI, Cargo, gcloud and `.netrc`
- [x] Alerts to Slack, Discord or an ntfy topic, with the address kept in a root-only file
- [x] Incident export
- [x] Signed updates: `outweir update` checks a release against an offline root key and refuses altered, expired, replayed and older ones (`tests/update.sh`, with throwaway keys)
- [x] Publish releases: packages for Arm and x86 on GitHub, with a signed list
- [x] The agent's packages build again to the same bytes (`tests/reproducible.sh`), and `cargo deny` checks its dependencies in every test run
- [x] Every parser of outside input is fed damaged copies of valid input in the unit tests: name lookups, lockfiles, Fedora's list, versions, the config, signed update lists and kernel events
- [ ] Make the root key on a machine that was never online (the first one was made on a development machine)
- [ ] Outside security review

Package checks and AI help came early because they don't depend on M2 to M4.

## Next, from what people ask for

Picked from what users of other outbound firewalls and CI egress tools ask for, where it fits what Outweir already does. None of these change the v1 milestones above.

- [x] Rules for a whole domain, such as `host = "*.github.com"`, kept up to date from the name lookups the agent sees
- [x] A program that connects the instant a name is answered is no longer refused under a rule by name: the kernel holds the refusal for up to 20 ms while the agent adds the address (kernels from 5.17; older ones say so in `outweir status`)
- [x] An example config for a coding agent in a container: its model provider and package registries, and nothing else (`docs/examples/coding-agent.toml`), run against real Docker in `tests/agent.sh`: a container named like the agent reaches the real hosts the example allows and nothing else, and a container that isn't the agent can't use its rules
- [x] A watch can refuse the read itself: with `refuse = true`, only its `readers` can open the file, and anything else is refused and reported (asked for on Reddit; off unless set)
- [ ] A GitHub Action that runs Outweir on a CI runner in audit or block mode and prints what the job reached (closes T9 for runners you control; needs working Actions minutes to test)
- [x] Report changes to files that run code later: shell profiles, git hooks, `authorized_keys`, autostart entries, and the settings of editors and coding agents, which this year's npm worms used to stay (`[[autorun]]`; reported, not blocked)
- [x] Arch Linux and openSUSE packages for the agent and the desktop app. The desktop app's install is checked on openSUSE Leap (full GUI test) and Arch (`pacman -U`); the rpm depends on sonames so it installs on both Fedora and openSUSE
- [ ] Check installed system packages on openSUSE (its public list covers Leap only in part, so not yet)

Looked at and left out: rules by country, and port-scan detection. Neither is about data leaving.

## Before the first public release
- [x] Renamed from Sluice to Outweir on 18 December 2026: `sluice` was taken on crates.io, npm, PyPI and Debian
- [x] `outweir` was free on crates.io, npm, PyPI, RubyGems, Homebrew, Snap, GitHub, GitLab, Codeberg and Docker Hub, and the .com, .dev, .io, .sh and .app domains had no registration
- [x] The GitHub repository is renamed to `outweir`
- [ ] Search the trademark registers and reserve the names (crate, GitHub organisation, domain, X handle)
