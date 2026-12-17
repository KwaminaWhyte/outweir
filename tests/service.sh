#!/bin/sh
# Installs the real systemd units in a throwaway VM and runs the daily package check once.
# Usage, as root: tests/service.sh. It changes the system, so never run it on a machine you use.
set -eu
cd "$(dirname "$0")/.."
install -m 755 sluiced /usr/local/sbin/sluiced
install -m 755 sluice /usr/local/bin/sluice
install -m 644 packaging/*.service packaging/*.timer /etc/systemd/system/
mkdir -p /etc/sluice /srv/shop /home/ama
# Sluice's own download rules are switched on and everything else is refused, as in a strict setup.
sed -E -e 's/^mode = .*/mode = "enforce"/' -e '/daily package check/,/^$/s/^# (\[\[rule|name|who|where)/\1/' \
  packaging/sluice.toml >/etc/sluice/sluice.toml
grep -q '^who   = { exe = "/usr/local/bin/sluice" }' /etc/sluice/sluice.toml
echo '{"lockfileVersion":3,"packages":{"node_modules/flatmap-stream":{"version":"0.1.1"}}}' >/srv/shop/package-lock.json
cp /srv/shop/package-lock.json /home/ama/
command -v restorecon >/dev/null && restorecon -R /usr/local/bin /usr/local/sbin /etc/systemd/system /etc/sluice
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/sluice*
systemctl start sluiced.service
sleep 2
systemctl enable --now sluice-packages.timer
systemctl start sluice-packages.service || { journalctl -u sluice-packages -u sluiced --no-pager | tail -40; exit 1; }
sluice incidents
id=$(sluice incidents | grep -o 'pkg-[0-9a-f]*' | head -1)
sluice show "$id" | tee /tmp/incident
grep -q 'flatmap-stream 0.1.1' /tmp/incident
grep -q /home/ama/package-lock.json /tmp/incident
systemctl is-active sluice-packages.timer
systemctl stop sluice-packages.timer sluiced
sluiced unload
echo "service test passed"
