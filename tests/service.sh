#!/bin/sh
# Installs the real package in a throwaway VM, runs the daily package check once, then removes it all.
# Usage, as root: tests/service.sh. It changes the system, so never run it on a machine you use.
set -eu
export DEBIAN_FRONTEND=noninteractive
cd "$(dirname "$0")/.."
if command -v apt-get >/dev/null; then
  apt-get install -y -qq ./dist/*.deb 2>&1 | tail -4
else
  dnf install -y --nogpgcheck ./dist/*.rpm
fi
[ "$(stat -c %a /etc/sluice/sluice.toml)" = 600 ]
mkdir -p /srv/shop /home/ama
# Sluice's own download rules are switched on and everything else is refused, as in a strict setup.
sed -E -e 's/^mode = .*/mode = "enforce"/' -e '/daily package check/,/^$/s/^# (\[\[rule|name|who|where)/\1/' \
  packaging/sluice.toml >/etc/sluice/sluice.toml
grep -q '^who   = { exe = "/usr/bin/sluice" }' /etc/sluice/sluice.toml
echo '{"lockfileVersion":3,"packages":{"node_modules/flatmap-stream":{"version":"0.1.1"}}}' >/srv/shop/package-lock.json
cp /srv/shop/package-lock.json /home/ama/
systemd-analyze verify /usr/lib/systemd/system/sluice*
systemctl enable --now sluiced.service
# systemd waits until the agent is ready, so this needs no pause.
sluice status
systemctl enable --now sluice-packages.timer
systemctl start sluice-packages.service || { journalctl -u sluice-packages -u sluiced --no-pager | tail -40; exit 1; }
sluice incidents
id=$(sluice incidents | grep -o 'pkg-[0-9a-f]*' | head -1)
sluice show "$id" | tee /tmp/incident
grep -q 'flatmap-stream 0.1.1' /tmp/incident
grep -q /home/ama/package-lock.json /tmp/incident
# The system's own packages are checked too, except on Fedora, which has no public list.
journalctl -u sluice-packages --no-pager | grep -E 'Checked [0-9]+ system packages|Skipped +system packages: Fedora'
systemctl is-active sluice-packages.timer
# Upgrading keeps the config and leaves the agent running.
if command -v apt-get >/dev/null; then
  apt-get install -y -qq --reinstall ./dist/*.deb 2>&1 | tail -4
else
  dnf reinstall -y --nogpgcheck ./dist/*.rpm
fi
systemctl is-active sluiced
grep -q '^mode = "enforce"' /etc/sluice/sluice.toml
[ -d /sys/fs/bpf/sluice ]
if command -v apt-get >/dev/null; then
  apt-get purge -y -qq sluice 2>&1 | tail -4
  [ ! -e /etc/sluice ]
else
  dnf remove -y sluice
fi
# Nothing may stay behind in the kernel, or this machine would be stuck in enforce mode.
[ ! -e /sys/fs/bpf/sluice ]
[ ! -e /usr/bin/sluiced ]
echo "service test passed"
