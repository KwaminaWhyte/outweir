#!/bin/sh
# Publishes a release signed with throwaway keys, then updates from it in containers.
# Also checks that altered, forged, expired, replayed and older releases are refused, and that a staged one waits.
# Needs Docker and packages in dist/ (packaging/linux/build.sh).
set -eu
cd "$(dirname "$0")/.."
work="$(mktemp -d /tmp/outweir-update.XXXXXX)"
net="outweir-update-$$"
finish() {
  code=$?
  docker rm -f "$net" >/dev/null 2>&1 || true
  docker rmi -f "$net-deb" "$net-rpm" >/dev/null 2>&1 || true
  rm -rf "$work"
  exit $code
}
trap finish EXIT
old="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
mkdir -p "$work/old" "$work/new" "$work/keys" "$work/www"
cp dist/*.deb dist/*.rpm "$work/old/"
# The same programs, packaged again as a later version.
for kind in deb rpm; do
  docker run --rm -v "$PWD":/src -v "$work/new":/out -w /src -e ARCH="$(cat target-linux/arch)" -e VERSION=9.9.9 \
    goreleaser/nfpm@sha256:e99e1949b642d2062086ad5d26e83259ff063ee5e05d7dfec2d031af6d3e9c61 \
    package -f packaging/linux/nfpm.yaml -p "$kind" -t /out/ >/dev/null
done
printf 'FROM debian:13\nCOPY old /old\nRUN apt-get update -qq && apt-get install -y -qq /old/*.deb >/dev/null\n' >"$work/deb"
printf 'FROM almalinux:9\nCOPY old /old\nRUN dnf install -y -q /old/*.rpm >/dev/null\n' >"$work/rpm"
for kind in deb rpm; do docker build -q -t "$net-$kind" -f "$work/$kind" "$work" >/dev/null; done

# The publisher's side. Lists are numbered by the second, so the pauses put them in order.
docker run --rm -v "$work":/w -w /w "$net-deb" sh -eu -c '
  for k in root release other-root other; do outweir release key keys/$k.key >keys/$k.pub; done
  outweir release keys keys/root.key 30 $(cat keys/release.pub) >keys/keys.json
  outweir release keys keys/other-root.key 30 $(cat keys/release.pub) >keys/other-keys.json
  sign() { mkdir -p www/$1; cp new/* www/$1/; outweir release sign keys/$2.key keys/$3.json $4 $5 $6 new/* >www/$1/release.json; }
  sign earlier release keys 9.9.8 100 30; sleep 1.1
  sign good release keys 9.9.9 100 30
  sign staged release keys 9.9.9 0 30
  sign expired release keys 9.9.9 100 0
  sign forged other keys 9.9.9 100 30
  sign other-root release other-keys 9.9.9 100 30
  sign older-version release keys 0.0.1 100 30
  cp -R www/good www/bad-list; sed -i "s/9\.9\.9/9.9.7/" www/bad-list/release.json
  cp -R www/good www/bad-package
  for f in www/bad-package/*.deb www/bad-package/*.rpm; do printf x | dd of=$f bs=1 seek=5000 conv=notrunc 2>/dev/null; done
  chmod -R a+rX www'
root="$(cat "$work/keys/root.pub")"
docker image inspect python:3-alpine >/dev/null 2>&1 || docker pull -q python:3-alpine >/dev/null
docker run -d --name "$net" -v "$work/www":/www:ro python:3-alpine python3 -m http.server 80 -d /www >/dev/null
for _ in $(seq 30); do docker exec "$net" wget -qO /dev/null http://localhost/good/release.json 2>/dev/null && break; sleep 1; done

# Runs the commands in a fresh machine that has the old package, then prints the version it ends with.
try() {
  kind="$1"; shift
  docker run --rm --network "container:$net" -e ROOT="$root" "$net-$kind" sh -c '
    from() { sed -i "/^\[update\]/,\$d" /etc/outweir/outweir.toml; printf "[update]\nurl = \"http://localhost/%s\"\nkeys = [\"$ROOT\"]\n" "$1" >>/etc/outweir/outweir.toml; }
    '"$*"'
    echo "has $(if command -v dpkg-query >/dev/null; then dpkg-query -W -f "\${Version}" outweir; else rpm -q --qf "%{VERSION}" outweir; fi)"' 2>&1
}
failed=0
# check NAME VERSION-AFTER TEXT COMMANDS
check() {
  name="$1" version="$2" text="$3"; shift 3
  for kind in deb rpm; do
    got="$(try "$kind" "$*")"
    if echo "$got" | grep -q "^has $version" && echo "$got" | grep -q "$text"; then echo "PASS  $kind: $name"; else
      echo "FAIL  $kind: $name"; echo "$got" | cut -c1-220 | sed 's/^/        /'; failed=1
    fi
  done
}
check "a signed release is found, then installed" 9.9.9 "Outweir 9.9.9 is available" "from good; outweir update && outweir update --install"
check "an altered package is refused" "$old" "doesn't match its signed checksum" "from bad-package; outweir update --install"
check "an altered list is refused" "$old" "isn't signed by a current release key" "from bad-list; outweir update --install"
check "a release signed with an unknown key is refused" "$old" "isn't signed by a current release key" "from forged; outweir update --install"
check "release keys signed by another root are refused" "$old" "isn't signed by a root key" "from other-root; outweir update --install"
check "an expired list is refused" "$old" "has expired" "from expired; outweir update --install"
check "an earlier list is refused once a later one was seen" "$old" "older than one this machine has seen" "from good; outweir update >/dev/null; from earlier; outweir update --install"
check "an older version is never installed" "$old" "is the newest" "from older-version; outweir update --install"
check "a staged release waits" "$old" "hasn't reached this machine" "from staged; outweir update --install"
check "and can be installed at once" 9.9.9 "Outweir 9.9.9 is installed" "from staged; outweir update --install --now"
check "without an address nothing is fetched" "$old" "no update address is set" "outweir update --install"
[ $failed = 0 ] && echo "update test passed"
