#!/bin/sh
# Builds packages for this machine's processor type. Docker must be running.
#   packaging/linux/build.sh            the agent, as dist/*.deb, dist/*.rpm and dist/*.pkg.tar.zst (Arch)
#   packaging/linux/build.sh desktop    the desktop app, in dist/desktop/
set -eu
cd "$(dirname "$0")/../.."
case "${1:-agent}" in
agent) config=nfpm.yaml out=dist ;;
desktop) config=desktop.yaml out=dist/desktop ;;
*) sed -n 2,4p "$0"; exit 1 ;;
esac
mkdir -p target-linux "$out"
if [ "$config" = nfpm.yaml ]; then
  ./dev.sh sh -c 'cargo build --release --workspace --quiet && cp /target/release/outweird /target/release/outweir /src/target-linux/ && dpkg --print-architecture >/src/target-linux/arch
    # RHEL 9 has glibc 2.34, the oldest that nfpm.yaml allows.
    newest=$(objdump -T /target/release/outweird /target/release/outweir | grep -oE "GLIBC_[0-9.]+" | cut -d_ -f2 | sort -V | tail -1)
    [ "$(printf "%s\n2.34\n" "$newest" | sort -V | tail -1)" = 2.34 ] || { echo "the programs need glibc $newest"; exit 1; }'
else
  APP=1 ./dev.sh sh -c 'cargo build --release --locked --quiet && cp /target/release/outweir-app /src/target-linux/ && dpkg --print-architecture >/src/target-linux/arch
    for s in 128 256 512; do convert /src/packaging/macos/icon.png -resize ${s}x$s /src/target-linux/icon-$s.png; done'
fi
# The time of the last commit and a fixed machine name go into the packages, so building again gives the same files.
stamp="$(git log -1 --format=%ct 2>/dev/null || echo 0)"
# Arch gets the agent only: the desktop app needs libraries under other names there.
[ "$config" = nfpm.yaml ] && kinds="deb rpm archlinux" || kinds="deb rpm"
for kind in $kinds; do
  docker run --rm --hostname outweir-build -v "$PWD":/src -w /src -e SOURCE_DATE_EPOCH="$stamp" \
    -e ARCH="$(cat target-linux/arch)" -e VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)" \
    goreleaser/nfpm@sha256:e99e1949b642d2062086ad5d26e83259ff063ee5e05d7dfec2d031af6d3e9c61 \
    package -f "packaging/linux/$config" -p "$kind" -t "$out/"
done
