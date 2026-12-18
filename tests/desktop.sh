#!/bin/sh
# Installs the real desktop package in a throwaway VM and uses the app on a virtual screen.
# Usage, as root: tests/desktop.sh. It changes the system, so never run it on a machine you use.
set -eu
export DEBIAN_FRONTEND=noninteractive
cd "$(dirname "$0")/.."
if command -v apt-get >/dev/null; then
  apt-get update -qq
  apt-get install -y -qq ./dist/*.deb ./dist/desktop/*.deb xvfb openbox xdotool imagemagick dbus desktop-file-utils mesa-vulkan-drivers >/dev/null 2>&1
else
  dnf install -y -q --nogpgcheck ./dist/*.rpm ./dist/desktop/*.rpm xorg-x11-server-Xvfb openbox xdotool ImageMagick dbus-daemon \
    desktop-file-utils mesa-vulkan-drivers >/dev/null 2>&1
fi
desktop-file-validate /usr/share/applications/com.addens.sluice.desktop
pkaction --action-id com.addens.sluice.manage --verbose | grep 'implicit active: *auth_admin$'
systemctl enable --now sluiced.service
for _ in $(seq 20); do sluice status >/dev/null 2>&1 && break; sleep 1; done
# The tests before this one leave it in another mode.
sluice mode learn --now
# Without spare IDs for containers, which Fedora can't give out when the first user's number is high.
id ama >/dev/null 2>&1 || useradd -m -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 ama
chown -R ama /home/ama
# Anything left running would keep the caller's shell open.
finish() {
  code=$?
  rm -f /etc/polkit-1/rules.d/10-sluice-test.rules
  pkill -u ama -x sluice-app || true
  pkill -x openbox || true
  pkill -x Xvfb || true
  exit $code
}
trap finish EXIT
as_ama() { runuser -u ama -- env HOME=/home/ama DISPLAY=:7 XDG_RUNTIME_DIR=/tmp/ama "$@"; }
mkdir -p /tmp/ama && chown ama /tmp/ama && chmod 700 /tmp/ama

# Being logged in isn't enough to reach the agent.
if as_ama sluice status 2>/tmp/no; then echo "an ordinary user reached the agent"; exit 1; fi
if echo '"status"' | as_ama pkexec --disable-internal-agent /usr/bin/sluice rpc 2>/tmp/no; then echo "no password was asked for"; exit 1; fi
tail -1 /tmp/no

Xvfb :7 -screen 0 1300x860x24 >/dev/null 2>&1 &
sleep 2
# openbox loses any window that opens while it is still starting, so wait until it says it is ready.
rm -f /tmp/ready
DISPLAY=:7 openbox --startup "touch /tmp/ready" >/dev/null 2>&1 &
for _ in $(seq 60); do [ -e /tmp/ready ] && break; sleep 1; done
[ -e /tmp/ready ]
as_ama dbus-run-session sluice-app >/tmp/app.log 2>&1 &
window() { DISPLAY=:7 xdotool search --name '^Sluice$' | tail -1; }
for _ in $(seq 30); do [ -n "$(window)" ] && break; sleep 1; done
[ -n "$(window)" ] || { echo "the app showed no window"; cat /tmp/app.log; exit 1; }
sleep 4
# Open Machines from Home, then enter this computer's workspace.
DISPLAY=:7 xdotool key --window "$(window)" ctrl+2
sleep 1
DISPLAY=:7 xdotool mousemove --window "$(window)" 360 190 click 1
sleep 2
unlock() { DISPLAY=:7 xdotool mousemove --window "$(window)" 648 "$1" click 1; sleep 4; }
shot() { DISPLAY=:7 import -window "$(window)" "/tmp/$1.png"; echo "$1: $(identify -format %k "/tmp/$1.png") colours"; }
opened() { pgrep -u root -f '^/usr/bin/sluice rpc$' >/dev/null; }
shot locked
[ "$(identify -format %k /tmp/locked.png)" -gt 300 ]
unlock 425
shot refused
if opened; then echo "the app got in without a password"; exit 1; fi

# Stands in for typing the password, which needs a real login screen.
cat >/etc/polkit-1/rules.d/10-sluice-test.rules <<'RULE'
polkit.addRule(function(action, subject) {
  if (action.id == "com.addens.sluice.manage" && subject.user == "ama") return polkit.Result.YES;
});
RULE
sleep 2
# The button is lower now, because the reason is shown above it.
unlock 440
shot unlocked
opened
# Expand the protection choices, then choose Guard.
sluice status | grep -i '^mode.*learn'
DISPLAY=:7 xdotool mousemove --window "$(window)" 880 189 click 1
sleep 1
DISPLAY=:7 xdotool mousemove --window "$(window)" 980 334 click 1
sleep 4
shot guard
sluice status | grep -i '^mode.*guard'
# That permission covers one command, nothing else.
if as_ama pkexec --disable-internal-agent /usr/bin/sluice mode isolate 2>/dev/null; then echo "the permission is too wide"; exit 1; fi
DISPLAY=:7 xdotool windowclose "$(window)" || true
pkill -u ama -x sluice-app || true
sleep 2
if opened; then echo "the root helper outlived the app"; exit 1; fi
echo "desktop test passed"
