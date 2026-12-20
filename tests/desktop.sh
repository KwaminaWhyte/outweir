#!/bin/sh
# Installs the real desktop package in a throwaway VM and uses the app on a virtual screen.
# Usage, as root: tests/desktop.sh. It changes the system, so never run it on a machine you use.
set -eu
export DEBIAN_FRONTEND=noninteractive
cd "$(dirname "$0")/.."
if command -v apt-get >/dev/null; then
  apt-get update -qq
  apt-get install -y -qq ./dist/*.deb ./dist/desktop/*.deb xvfb openbox xdotool imagemagick dbus desktop-file-utils mesa-vulkan-drivers python3-dbus python3-gi >/dev/null 2>&1
elif command -v zypper >/dev/null; then
  # openSUSE names the EGL, Vulkan and Python packages differently, and ships Python bindings against the
  # exact interpreter version, so ask for them by the version in use.
  py=python$(python3 -c 'import sys;print(f"{sys.version_info.major}{sys.version_info.minor}")')
  zypper -n --no-gpg-checks install -y ./dist/*.rpm ./dist/desktop/*.rpm xorg-x11-server-Xvfb openbox xdotool ImageMagick \
    dbus-1-daemon desktop-file-utils polkit pkexec openssh-clients libglvnd libvulkan1 libvulkan_lvp dejavu-fonts \
    "$py-dbus-python" "$py-gobject" >/dev/null 2>&1
elif command -v pacman >/dev/null; then
  pacman -Sy --noconfirm --needed xorg-server-xvfb openbox xdotool imagemagick dbus desktop-file-utils polkit \
    libglvnd vulkan-swrast ttf-dejavu openssh python-dbus python-gobject >/dev/null 2>&1
  pacman -U --noconfirm ./dist/*.pkg.tar.zst ./dist/desktop/*.pkg.tar.zst >/dev/null 2>&1
else
  dnf install -y -q --nogpgcheck ./dist/*.rpm ./dist/desktop/*.rpm xorg-x11-server-Xvfb openbox xdotool ImageMagick dbus-daemon \
    desktop-file-utils mesa-vulkan-drivers python3-dbus python3-gobject >/dev/null 2>&1
fi
desktop-file-validate /usr/share/applications/com.addens.outweir.desktop
pkaction --action-id com.addens.outweir.manage --verbose | grep 'implicit active: *auth_admin$'
systemctl enable --now outweird.service
for _ in $(seq 20); do outweir status >/dev/null 2>&1 && break; sleep 1; done
# The tests before this one leave it in another mode.
outweir mode learn --now
# Without spare IDs for containers, which Fedora can't give out when the first user's number is high.
id ama >/dev/null 2>&1 || useradd -m -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 ama
chown -R ama /home/ama
# Anything left running would keep the caller's shell open.
finish() {
  code=$?
  rm -f /etc/polkit-1/rules.d/10-outweir-test.rules
  pkill -u ama -x outweir-app || true
  pkill -u ama -f tray_host.py || true
  pkill -u ama -x dbus-daemon || true
  pkill -x openbox || true
  pkill -x Xvfb || true
  exit $code
}
trap finish EXIT
as_ama() { runuser -u ama -- env HOME=/home/ama DISPLAY=:7 XDG_RUNTIME_DIR=/tmp/ama "$@"; }
mkdir -p /tmp/ama && chown ama /tmp/ama && chmod 700 /tmp/ama

# Being logged in isn't enough to reach the agent.
if as_ama outweir status 2>/tmp/no; then echo "an ordinary user reached the agent"; exit 1; fi
if echo '"status"' | as_ama pkexec --disable-internal-agent /usr/bin/outweir rpc 2>/tmp/no; then echo "no password was asked for"; exit 1; fi
tail -1 /tmp/no

Xvfb :7 -screen 0 1300x860x24 >/dev/null 2>&1 &
sleep 2
# openbox loses any window that opens while it is still starting, so wait until it says it is ready.
rm -f /tmp/ready
DISPLAY=:7 openbox --startup "touch /tmp/ready" >/dev/null 2>&1 &
for _ in $(seq 60); do [ -e /tmp/ready ] && break; sleep 1; done
[ -e /tmp/ready ]
as_ama dbus-run-session outweir-app >/tmp/app.log 2>&1 &
window() { DISPLAY=:7 xdotool search --name '^Outweir$' | tail -1; }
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
opened() { pgrep -u root -f '^/usr/bin/outweir rpc$' >/dev/null; }
shot locked
[ "$(identify -format %k /tmp/locked.png)" -gt 300 ]
unlock 425
shot refused
if opened; then echo "the app got in without a password"; exit 1; fi

# Stands in for typing the password, which needs a real login screen.
cat >/etc/polkit-1/rules.d/10-outweir-test.rules <<'RULE'
polkit.addRule(function(action, subject) {
  if (action.id == "com.addens.outweir.manage" && subject.user == "ama") return polkit.Result.YES;
});
RULE
sleep 2
# The button is lower now, because the reason is shown above it.
unlock 440
shot unlocked
opened
# Expand the protection choices, then choose Guard.
outweir status | grep -i '^mode.*learn'
DISPLAY=:7 xdotool mousemove --window "$(window)" 880 189 click 1
sleep 1
DISPLAY=:7 xdotool mousemove --window "$(window)" 980 334 click 1
sleep 4
shot guard
outweir status | grep -i '^mode.*guard'
# That permission covers one command, nothing else.
if as_ama pkexec --disable-internal-agent /usr/bin/outweir mode isolate 2>/dev/null; then echo "the permission is too wide"; exit 1; fi
# This desktop has no tray, so the close button ends the app.
DISPLAY=:7 xdotool windowactivate "$(window)"
sleep 1
DISPLAY=:7 xdotool key alt+F4
sleep 3
if pgrep -u ama -x outweir-app >/dev/null; then echo "without a tray, closing the window left the app running unseen"; exit 1; fi
if opened; then echo "the root helper outlived the app"; exit 1; fi

# On a desktop with a tray, closing the window leaves the app running, and the tray icon brings the window back.
bus=$(as_ama dbus-daemon --session --fork --print-address)
on_bus() { as_ama env DBUS_SESSION_BUS_ADDRESS="$bus" "$@"; }
rm -f /tmp/ama/item /tmp/tray.log
on_bus python3 tests/tray_host.py /tmp/ama/item >/tmp/tray.log 2>&1 &
for _ in $(seq 20); do grep -q ready /tmp/tray.log && break; sleep 1; done
on_bus outweir-app >/tmp/app.log 2>&1 &
for _ in $(seq 30); do [ -n "$(window)" ] && break; sleep 1; done
sleep 4
[ -s /tmp/ama/item ] || { echo "the app put no icon in the tray"; cat /tmp/app.log /tmp/tray.log; exit 1; }
seen() { DISPLAY=:7 xdotool search --onlyvisible --name '^Outweir$' | tail -1; }
[ -n "$(seen)" ] || { echo "the window isn't shown"; exit 1; }
# The close button asks. `xdotool windowclose` would destroy the window without asking.
DISPLAY=:7 xdotool windowactivate "$(window)"
sleep 1
DISPLAY=:7 xdotool key alt+F4
sleep 2
pgrep -u ama -x outweir-app >/dev/null || { echo "closing the window ended the app, though there is a tray"; cat /tmp/app.log; exit 1; }
if [ -n "$(seen)" ]; then echo "the closed window is still shown"; exit 1; fi
on_bus dbus-send --session --dest="$(cat /tmp/ama/item)" --type=method_call /StatusNotifierItem org.kde.StatusNotifierItem.Activate int32:0 int32:0
sleep 2
[ -n "$(seen)" ] || { echo "the tray icon didn't bring the window back"; cat /tmp/app.log; exit 1; }
echo "tray: closing keeps the app, and the icon reopens it"
pkill -u ama -x outweir-app || true
echo "desktop test passed"
