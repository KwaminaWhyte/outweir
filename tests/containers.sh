#!/bin/sh
# Checks container rules against real Docker in a throwaway Debian or Ubuntu VM.
# Usage, as root: tests/containers.sh. It changes the system, so never run it on a machine you use.
set -eu
cd "$(dirname "$0")/.."
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io >/dev/null 2>&1
docker pull -q nginx:alpine
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ./dist/*.deb >/dev/null 2>&1
cat >/etc/outweir/outweir.toml <<'RULES'
mode = "enforce"
[[rule]]
name = "api to database"
who = { container = "shop-api-*" }
where = { container = "shop-db-1", port = 80, proto = "tcp" }
[[rule]]
name = "api to the internet"
who = { container = "shop-api-*" }
where = { host = "example.com", port = 443, proto = "tcp" }
RULES
systemctl restart outweird
sleep 2
docker run -d --name shop-db-1 nginx:alpine >/dev/null
db=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' shop-db-1)
sleep 2
fails=0
try() { # name, expected result, container, URL
  if docker run --rm --name "$3" nginx:alpine wget -T 4 -O /dev/null "$4" 2>/tmp/wget; then got=yes; else got=no; fi
  if [ "$got" = "$2" ]; then echo "PASS  $1"; else echo "FAIL  $1"; cat /tmp/wget; fails=$((fails + 1)); fi
}
# Each one connects as soon as it starts, so this also checks that rules arrive in time.
try "docker: a new container reaches its database at once" yes shop-api-1 "http://$db/"
try "docker: and again after being recreated" yes shop-api-1 "http://$db/"
try "docker: a name in a rule works inside a container" yes shop-api-2 https://example.com/
try "docker: another container can't reach the database" no shop-cron-1 "http://$db/"
try "docker: an allowed container can't go elsewhere" no shop-api-1 https://www.iana.org/
outweir status
docker rm -f shop-db-1 >/dev/null
systemctl stop outweird
outweird unload
[ "$fails" = 0 ] && echo "container test passed"
