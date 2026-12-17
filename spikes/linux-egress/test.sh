#!/bin/sh
# Builds and runs the attack tests in a disposable privileged container.
set -e
cd "$(dirname "$0")"
docker build -q -t sluice-linux-spike . >/dev/null
docker run --rm --privileged -v "$PWD":/src -v sluice-cargo:/usr/local/cargo/registry \
  -v sluice-target:/target -e CARGO_TARGET_DIR=/target sluice-linux-spike \
  sh -c 'cargo clippy --release --quiet -- -D warnings && cargo build --release --quiet && python3 tests/attack.py'
