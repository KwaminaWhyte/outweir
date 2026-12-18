#!/bin/sh
[ -d /run/systemd/system ] && systemctl daemon-reload
# "apt purge" also deletes what was recorded.
[ "$1" = purge ] && rm -rf /var/lib/outweir /var/cache/outweir /etc/outweir
exit 0
