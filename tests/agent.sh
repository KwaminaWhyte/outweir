#!/bin/sh
# Runs the shipped coding-agent example (docs/examples/coding-agent.toml) against real Docker in a throwaway
# Ubuntu or Debian VM: a container named like a coding agent reaches the real hosts the example allows (its
# model provider and the package registries), is blocked from a host no rule allows, and a container that
# isn't the agent can't use the agent's rules. Like tests/containers.sh, this reaches real public hosts over
# HTTPS; it sends no secret, only a bare request. Usage, as root: tests/agent.sh. It changes the system, so
# never run it on a machine you use.
set -eu
cd "$(dirname "$0")/.."
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io >/dev/null 2>&1
docker pull -q nginx:alpine
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ./dist/*.deb >/dev/null 2>&1

fails=0
finish() {
  code=$?
  systemctl stop outweird 2>/dev/null || true
  outweird unload 2>/dev/null || true
  exit $code
}
trap finish EXIT

# The real example, unchanged.
install -D -m 0600 docs/examples/coding-agent.toml /etc/outweir/outweir.toml
systemctl restart outweird
sleep 2

# busybox wget does the request so Outweir judges a real send. An allowed host answers fast (even a TLS or
# HTTP error still means the connection got through); a blocked one stalls with no BPF LSM, or is refused with
# it, so the outer timeout or a "not permitted" error marks it blocked. Each container connects as soon as it
# starts, so this also checks the rules reach a brand-new container in time.
reach() { # name, expected (yes/no), container, url
  err=$(timeout 15 docker run --rm --name "$3" nginx:alpine wget -T 8 -q -O /dev/null "$4" 2>&1 1>/dev/null) && rc=0 || rc=$?
  if [ "$rc" = 124 ] || echo "$err" | grep -qiE "not permitted|operation not permitted"; then got=no; else got=yes; fi
  if [ "$got" = "$2" ]; then echo "PASS  agent: $1"; else echo "FAIL  agent: $1 (got $got, wanted $2, rc=$rc) $err"; fails=$((fails + 1)); fi
}
reach "the agent reaches its model provider" yes agent-myproject https://api.anthropic.com/
reach "the agent reaches a package registry" yes agent-myproject https://registry.npmjs.org/
reach "a name under an allowed domain works from its first lookup" yes agent-build https://raw.githubusercontent.com/
reach "the agent can't reach a host no rule allows" no agent-myproject https://example.com/
reach "a container that isn't the agent can't use the agent's rules" no other-service https://api.anthropic.com/

outweir status || true
[ "$fails" = 0 ] && echo "agent example test passed"
