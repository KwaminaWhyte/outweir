#!/bin/sh
# deb passes "upgrade" and rpm passes 1 when a new version is replacing this one.
case "$1" in upgrade | 1) exit 0 ;; esac
[ -d /run/systemd/system ] && systemctl disable --now sluice-packages.timer sluiced.service 2>/dev/null
# Stopping the agent leaves its rules in the kernel, so they have to be removed as well.
[ -d /sys/fs/bpf/sluice ] && /usr/bin/sluiced unload
exit 0
