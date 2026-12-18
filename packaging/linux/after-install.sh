#!/bin/sh
set -e
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload
# An upgrade: the old rules stay active in the kernel until the new agent has taken over.
systemctl try-restart outweird.service
if ! systemctl is-active --quiet outweird.service; then
  echo "Outweir is installed but not running. It starts in learn mode, which blocks nothing:"
  echo "  systemctl enable --now outweird outweir-packages.timer"
fi
