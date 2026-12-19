#!/bin/sh
# Installs the real package in a throwaway VM, runs the daily package check once, then removes it all.
# Usage, as root: tests/service.sh. It changes the system, so never run it on a machine you use.
set -eu
export DEBIAN_FRONTEND=noninteractive
cd "$(dirname "$0")/.."
if command -v apt-get >/dev/null; then
  apt-get install -y -qq ./dist/*.deb 2>&1 | tail -4
elif command -v pacman >/dev/null; then
  pacman -U --noconfirm ./dist/*.pkg.tar.zst
elif command -v zypper >/dev/null; then
  zypper --non-interactive --no-gpg-checks install ./dist/*.rpm
else
  dnf install -y --nogpgcheck ./dist/*.rpm
fi
[ "$(stat -c %a /etc/outweir/outweir.toml)" = 600 ]
mkdir -p /srv/shop /home/ama
# Outweir's own download rules are switched on and everything else is refused, as in a strict setup.
sed -E -e 's/^mode = .*/mode = "enforce"/' -e '/daily package check/,/^$/s/^# (\[\[rule|name|who|where)/\1/' \
  packaging/outweir.toml >/etc/outweir/outweir.toml
grep -q '^who   = { exe = "/usr/bin/outweir" }' /etc/outweir/outweir.toml
echo '{"lockfileVersion":3,"packages":{"node_modules/flatmap-stream":{"version":"0.1.1"}}}' >/srv/shop/package-lock.json
cp /srv/shop/package-lock.json /home/ama/
systemd-analyze verify /usr/lib/systemd/system/outweir*
systemctl enable --now outweird.service
# systemd waits until the agent is ready, so this needs no pause.
outweir status
systemctl enable --now outweir-packages.timer
systemctl start outweir-packages.service || { journalctl -u outweir-packages -u outweird --no-pager | tail -40; exit 1; }
outweir incidents
id=$(outweir incidents | grep -o 'pkg-[0-9a-f]*' | head -1)
outweir show "$id" | tee /tmp/incident
grep -q 'flatmap-stream 0.1.1' /tmp/incident
grep -q /home/ama/package-lock.json /tmp/incident
# The system's own packages are checked too.
# openSUSE and Arch have no public list that covers a whole release, so there the check says so and goes on.
if command -v zypper >/dev/null || command -v pacman >/dev/null; then
  journalctl -u outweir-packages --no-pager | grep -F 'system packages can be checked on'
else
  journalctl -u outweir-packages --no-pager | grep -E 'Checked [0-9]+ system packages'
fi
systemctl is-active outweir-packages.timer
# Upgrading keeps the config and leaves the agent running.
if command -v apt-get >/dev/null; then
  apt-get install -y -qq --reinstall ./dist/*.deb 2>&1 | tail -4
elif command -v pacman >/dev/null; then
  pacman -U --noconfirm ./dist/*.pkg.tar.zst
elif command -v zypper >/dev/null; then
  zypper --non-interactive --no-gpg-checks install --force ./dist/*.rpm
else
  dnf reinstall -y --nogpgcheck ./dist/*.rpm
fi
systemctl is-active outweird
grep -q '^mode = "enforce"' /etc/outweir/outweir.toml
[ -d /sys/fs/bpf/outweir ]
if command -v apt-get >/dev/null; then
  apt-get purge -y -qq outweir 2>&1 | tail -4
  [ ! -e /etc/outweir ]
elif command -v pacman >/dev/null; then
  pacman -R --noconfirm outweir
elif command -v zypper >/dev/null; then
  zypper --non-interactive remove outweir
else
  dnf remove -y outweir
fi
# Nothing may stay behind in the kernel, or this machine would be stuck in enforce mode.
[ ! -e /sys/fs/bpf/outweir ]
[ ! -e /usr/bin/outweird ]
echo "service test passed"
