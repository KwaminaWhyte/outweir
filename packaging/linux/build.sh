#!/bin/sh
# Builds dist/*.deb and dist/*.rpm for this machine's processor type. Docker must be running.
set -eu
cd "$(dirname "$0")/../.."
mkdir -p target-linux dist
./dev.sh sh -c 'cargo build --release --workspace --quiet && cp /target/release/sluiced /target/release/sluice /src/target-linux/ && dpkg --print-architecture >/src/target-linux/arch'
for kind in deb rpm; do
  docker run --rm -v "$PWD":/src -w /src \
    -e ARCH="$(cat target-linux/arch)" -e VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)" \
    goreleaser/nfpm@sha256:e99e1949b642d2062086ad5d26e83259ff063ee5e05d7dfec2d031af6d3e9c61 \
    package -f packaging/linux/nfpm.yaml -p "$kind" -t dist/
done
