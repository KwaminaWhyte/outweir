#!/bin/sh
# Serves signed repositories made with a throwaway key, then installs from them in containers.
# Also checks that altered, expired and wrongly signed ones are refused. Needs Docker, gpg and packages in dist/.
set -eu
cd "$(dirname "$0")/.."
work="$(mktemp -d /tmp/outweir-repo.XXXXXX)"
export GNUPGHOME="$work/gpg"
mkdir -m 700 "$GNUPGHOME"
net="outweir-repo-$$"
finish() {
  code=$?
  docker rm -f "$net" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  gpgconf --kill all 2>/dev/null || true
  rm -rf "$work"
  exit $code
}
trap finish EXIT
for who in good other; do gpg --batch --quiet --passphrase '' --quick-gen-key "$who@example.com" ed25519 sign never 2>/dev/null; done
make() { packaging/linux/repo.sh "$work/www/$1" http://repo.test "$2" >/dev/null; }
make good good@example.com
DAYS=-1 make expired good@example.com
make forged other@example.com
cp "$work/www/good/outweir.asc" "$work/www/forged/outweir.asc"
for kind in package index; do cp -R "$work/www/good" "$work/www/bad-$kind"; done
for f in "$work"/www/bad-package/deb/pool/* "$work"/www/bad-package/rpm/packages/*; do printf x | dd of="$f" bs=1 seek=5000 conv=notrunc 2>/dev/null; done
for f in "$work"/www/bad-index/deb/dists/stable/InRelease "$work"/www/bad-index/rpm/repodata/repomd.xml; do sed -i.old 's/[0-9a-f]\{64\}/0000000000000000000000000000000000000000000000000000000000000000/' "$f"; done
docker network create "$net" >/dev/null
docker run -d --name "$net" --network "$net" --network-alias repo.test -v "$work/www":/www:ro python:3-alpine python3 -m http.server 80 -d /www >/dev/null
for _ in $(seq 30); do docker exec "$net" wget -qO /dev/null http://localhost/good/outweir.asc 2>/dev/null && break; sleep 1; done

# Prints "accepted" or "refused". The folder is put into the address, so one server plays them all.
# apt only downloads, from this repository alone; tests/service.sh installs the same package for real.
try() {
  docker run --rm --network "$net" -v "$work/www/$2":/repo:ro "$1" sh -c '
    if command -v apt-get >/dev/null; then
      rm -rf /etc/apt/sources.list /etc/apt/sources.list.d/*; mkdir -p /etc/apt/keyrings
      cp /repo/outweir.asc /etc/apt/keyrings/; chmod a+r /etc/apt/keyrings/outweir.asc
      sed "s|repo.test|repo.test/'"$2"'|" /repo/outweir.sources >/etc/apt/sources.list.d/outweir.sources
      cd /tmp; { apt-get update && apt-get download outweir; } >/tmp/log 2>&1; set -- /tmp/outweir_*.deb
    else
      sed "s|repo.test|repo.test/'"$2"'|" /repo/outweir.repo >/etc/yum.repos.d/outweir.repo
      dnf install -y --setopt=install_weak_deps=0 outweir >/tmp/log 2>&1; set -- /usr/bin/outweird
    fi
    if [ -e "$1" ]; then echo accepted; else echo refused; grep -E "^(E|W|Error)|checksum" /tmp/log | head -3 >&2; fi'
}
failed=0
check() {
  got="$(try "$1" "$2" 2>"$work/why")"
  if [ "$got" = "$3" ]; then echo "PASS  $1, $2: $got"; else echo "FAIL  $1, $2: $got"; failed=1; fi
  cut -c1-220 "$work/why" | sed 's/^/        /'
}
for system in debian:13 ubuntu:22.04 almalinux:9; do
  docker image inspect "$system" >/dev/null 2>&1 || docker pull -q "$system" >/dev/null
  check "$system" good accepted
  for bad in forged bad-index bad-package; do check "$system" "$bad" refused; done
done
# dnf has nothing like an expiry date.
for system in debian:13 ubuntu:22.04; do check "$system" expired refused; done
[ $failed = 0 ] && echo "repository test passed"
