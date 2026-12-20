# Outweir

**Stops programs on your Linux machine from sending your secrets out, and tells you which keys to replace when one tries.**

You run `npm install`, `pip install`, or a coding agent. One dependency, five levels deep, reads `~/.aws/credentials` and POSTs it to an address you have never heard of. That is not hypothetical: in 2026 alone, self-spreading worms in the npm and PyPI registries did exactly this to hundreds of packages, and several slipped past provenance checks and scanners because no one had reported them yet.

Nothing on a normal machine stops that moment:

- A **firewall** allows it. Your machine is allowed to talk to the internet, and the thief is just more outbound traffic.
- A **scanner** misses it. It only knows the packages someone has already caught; the one stealing from you today is not on the list.
- **Secrets in a vault or env var** do not help once the process that is allowed to read them is the one being exploited.

Outweir sits at the one chokepoint that matters: it watches which programs read your secret files, and the instant one of them tries to send to a destination you have not approved, it blocks the send and tells you exactly which keys to rotate.

![A blocked theft and its report in the terminal](docs/images/blocked.png)

Open source, written in Rust, with eBPF hooks in the kernel. No account, no cloud service, no telemetry: the agent sends nothing anywhere unless you set up alerts.

## What it does

- **Blocks the send, not only the install.** A program that read a secret can't send to a destination without a rule, even if the package passed every scan.
- **Follows the secret everywhere it is handed off.** Theft rarely happens in the process that did the read. Outweir tracks the mark through child processes, pipes, copied files, local sockets, shared memory, and even a debugger writing into another process. Read in one program, sent from another: still caught.
- **Says what to do next.** Each incident names the program, the package it came from (npm, Python, Ruby, Rust), where it tried to send, and which keys to replace. Never the values.
- **Watches the files thieves look for, from the first start:** SSH keys, AWS, kube and gcloud credentials, and the logins of npm, GitHub CLI, git, Docker, PyPI and Cargo. Add your own, or plant decoys.
- **Reports code planted to run later.** A write to a shell profile, a git hook, `authorized_keys`, or the settings of an editor or coding agent raises a warning that names the program. This is how this year's npm worms stayed on machines after the package was removed.
- **Watches secrets in environment variables, not only files.** The usual case in containers and CI, where there is no `.env` to watch. Name the variables (`DB_PASSWORD`, `AWS_SECRET_ACCESS_KEY`); a program holding one is controlled like a secret reader, and stealing one from another process through `/proc/<pid>/environ` is caught. Names only, never values.
- **Can refuse the read itself.** Where one known tool owns a secret, add `refuse = true` to its watch: only the listed readers can open the file, and anything else is refused and reported.
- **Outbound rules per program, service, container or pod.** By address, by name or for a whole domain (`*.example.com`), for Docker, Podman and Kubernetes. There is an [example for a coding agent in a container](docs/examples/coding-agent.toml): its model provider and the package registries, and nothing else.
- **Safe to try.** It starts in Learn mode, which blocks nothing, and suggests rules from what it saw. Every change undoes itself after 5 minutes unless you confirm it.
- **Alerts where you already look:** Slack, Discord, ntfy, email, a signed webhook or SMS.
- **Checks what is installed.** Lockfiles and system packages against the public lists of malicious and vulnerable packages, matched on your machine.
- **Catches the quiet ways out too:** DNS tunnelling, and programs that suddenly send far more than usual.
- **A native desktop app** for your servers, over your own SSH access. No web dashboard to expose.
- **Built to be trusted with root.** Updates are signed against a root key kept offline, the agent's packages rebuild to the same bytes so you can check them, and dependencies are audited on every test run. It is open source precisely because you should not take a root daemon on faith.

![The desktop app's overview of one server](docs/images/app.png)

## See it block something in a minute

```sh
sudo apt install ./outweir_*.deb        # or: sudo dnf install ./outweir-*.rpm, from the releases page
sudo systemctl enable --now outweird
sudo outweir mode guard --now
sudo outweir try                        # reads a made-up secret, then tries to send: refused, with a report
```

`outweir try` touches none of your real secrets and connects to an address that nothing answers.

## Is it ready?

It is an early alpha. The Linux agent and the desktop app pass their tests, which run real theft attempts against real kernels, but there has been no outside security review. It runs as root with kernel hooks, so be sceptical: don't put it on a production server yet. macOS and Windows protection are planned, not built.

What it can't do is written down too: the [threat model](docs/threat-model.html) lists the known gaps. Two to know first: a program you allow to reach GitHub or S3 can still upload there, and a secret typed into a terminal is seen only if it is then written to a watched file.

If you get a secret past it, that is the most useful thing you can tell us. [SECURITY.md](SECURITY.md) says how to report it privately.

- [v1 specification](docs/spec-v1.html)
- [Threat model](docs/threat-model.html)
- [Roadmap](ROADMAP.md), including what is coming next
- [Contributing](CONTRIBUTING.md)

Outweir was called Sluice until December 2026.

## Linux agent

Needs root, cgroup v2, a kernel with BTF, and glibc 2.34 or newer.

- **x86:** Linux 5.15 or newer. The attack tests pass on Ubuntu 22.04 and 26.04, Debian 12 and Arch Linux.
- **Arm:** Linux 6.4 or newer, or RHEL 9 and its rebuilds. Ubuntu 22.04 needs its 6.8 kernel (`linux-image-generic-hwe-22.04`), and Debian 12's own kernel is too old. The attack tests pass on Ubuntu 22.04 and 24.04, Debian 13, Fedora 45, AlmaLinux 9 and openSUSE Leap 16.1.

Packages for Arm and x86 are on the [releases page](https://github.com/KwaminaWhyte/outweir/releases/latest), with a signed list of their checksums. Or build them:

```sh
packaging/linux/build.sh                          # makes dist/*.deb, *.rpm and *.pkg.tar.zst; needs Docker
sudo apt install ./dist/*.deb                     # or: dnf install ./dist/*.rpm, zypper install ./dist/*.rpm, pacman -U ./dist/*.pkg.tar.zst
sudo systemctl enable --now outweird outweir-packages.timer
```

It starts in Learn mode, which blocks nothing. The config is `/etc/outweir/outweir.toml`.

```sh
outweir status
outweir try             # see a block happen: a made-up secret, and an address that nothing answers
outweir learned         # destinations without a rule
outweir mode guard      # undoes itself in 5 minutes unless you run: outweir confirm
outweir mode ask        # or: block every new destination until you allow it, in the app or with `outweir allow`
outweir incidents
outweir resolve ID      # marks it as dealt with; new activity opens it again
outweir export          # every incident as JSON; names files and keys, never their values
outweir explain ID      # optional AI help from your own provider; shows what is sent first
outweir suggest         # turns learned destinations into rules to review
outweir packages DIR    # known malicious or vulnerable packages in lockfiles; works without the agent
outweir packages --system  # security updates this machine is missing, the ones attackers already use first
outweird unload         # removes every hook
```

Stopping the agent doesn't stop protection: the last rules stay active in the kernel until `outweird unload` or a reboot. Removing the package unloads them.

### Alerts

Incidents can go to email, a signed webhook, SMS through your own Twilio account, or a chat: Slack, Discord or an ntfy topic. The config file has an example of each. For a chat, the webhook or topic address goes in a file only root can read, because anyone who has it can post there:

```toml
[alerts.chat]
kind = "ntfy"                         # or "slack", "discord"
url_file = "/etc/outweir/chat.url"    # holds for example https://ntfy.sh/a-long-random-topic
```

An alert names the machine, the program and the destination. It never names the file or its keys. Run `outweir try` to see one arrive.

### Updates

If Outweir came from a signed apt or dnf repository, the system's own updates cover it. Otherwise `outweir update` looks for a newer release at the address in the config and `outweir update --install` installs it. Nothing is fetched unless you run the command. To use this project's releases, add this to the config:

```toml
[update]
url = "https://github.com/KwaminaWhyte/outweir/releases/latest/download"
# keys = ["another publisher's root key"]
```

From the release after 0.1.0, the agent's packages can be built again to the same bytes: check out the release's tag, run `packaging/linux/build.sh`, and compare `dist/` with the release's `SHA256SUMS`. The build container is pinned for this, but its Debian packages are not, so an old release may stop matching after Debian updates its compiler. The desktop app's packages aren't checked this way yet.

A release is a signed list of package files with their checksums. A release key signs the list, and a root key that is kept offline signs the list of release keys, so a stolen release key can be replaced. `outweir update` refuses a list or package that was altered, a list that has expired, one older than a list this machine has already seen, and any version that isn't newer than the one installed. A release can go out in stages, to a share of machines first; `--now` skips that wait. The root key of official releases is built in, and `keys` names others to trust, for people who publish their own builds. `outweir release` makes keys and signs releases. There is no apt or dnf repository yet.

`outweir-packages.timer` checks lockfiles and system packages once a day. System packages are checked on Debian, Ubuntu, Fedora, RHEL, AlmaLinux and Rocky Linux; not yet on openSUSE or Arch, where the daily check covers lockfiles only. Fedora isn't in the public lists, so its own list of updates is used. The lists are downloaded and matched on the machine, so package names aren't sent anywhere.

## Desktop app

Manages servers that run the agent, through your own SSH access. On Linux it also manages the agent on the same computer. Not signed for other Macs yet.

```sh
packaging/macos/bundle.sh && open dist/Outweir.app    # macOS
packaging/linux/build.sh desktop                      # Linux: dist/desktop/*.deb and *.rpm, built in Docker
```

On macOS, closing the window hides it, and Outweir stays in the menu bar so alerts keep arriving. Quit from that icon. On Linux desktops with a tray (KDE, Xfce, Cinnamon, or GNOME with the AppIndicator extension) Outweir puts an icon there, and closing the window sends it to the taskbar; click the icon to bring it back, or quit from its menu. On a desktop without a tray, closing the window quits the app and its popups stop. Either way the agent keeps protecting the computer, and email and webhook alerts still arrive.

The Linux app needs glibc 2.35 or newer (Ubuntu 22.04, Debian 12, Fedora 36 or later), on Wayland or X11. The local agent stays locked until you enter an administrator's password, each time the app starts.

Home brings your machines and optional AI chat together. Home, Machines, and Settings have no main sidebar; the sidebar appears inside a machine workspace and contains only its tools. Open machines from Machines to keep them in independent tabs; closing a tab keeps monitoring active. Ctrl+Tab cycles tabs, and Cmd+W (Ctrl+W on Linux) closes the current tab. Unapplied rule drafts stay with their tab.

Settings lets you customize light and dark palettes, section fonts and sizes, spacing, sidebar width, corner radius, and motion. Preferences are saved on this computer, with a reset for appearance.

AI chat uses your provider or a discovered local model (Ollama, LM Studio, or llama.cpp). Configure OpenAI, Anthropic, Google, DeepSeek, Kimi, or a compatible endpoint under Settings → AI assistant. Load available models into the searchable dropdown rather than typing their names. Each provider keeps its own endpoint, model, and private API-key-file path; key values and chat history are not saved in preferences. You review the redacted request before sending, and the assistant cannot change protection. Local models are preferred when found unless you have chosen a provider.

The Machines page shows how to let an account on the server use Outweir without giving it root.

To try it without a server:

```sh
cargo run -p outweir-sim -- /tmp/outweir.sock          # busy, empty or trouble
cd app && OUTWEIR_SOCKET=/tmp/outweir.sock cargo run
```

## Development

`./dev.sh sh tests/run.sh` runs everything in Docker, including `cargo deny check` on the agent's dependencies. `tests/reproducible.sh` builds the packages twice and compares them. `tests/repo.sh` checks signed package repositories with a throwaway key, and `tests/update.sh` does the same for `outweir update`. `tests/distros.sh` repeats the attack tests on real distro kernels and runs the installed services and the desktop app.

## Licence

Apache-2.0 ([LICENSE](LICENSE)), except the Linux kernel programs (`bpf/` folders), which are GPL-2.0 ([licence](crates/sensor-linux/bpf/LICENSE)) because the kernel requires a GPL-compatible licence for the features they use.
