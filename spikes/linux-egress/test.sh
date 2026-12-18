#!/bin/sh
# Builds and runs the attack tests in a disposable privileged container.
set -e
cd "$(dirname "$0")"
docker build -q -t outweir-linux-spike . >/dev/null
docker run --rm --privileged -v "$PWD":/src -v outweir-cargo:/usr/local/cargo/registry \
  -v outweir-target:/target -e CARGO_TARGET_DIR=/target outweir-linux-spike \
  sh -c 'cargo clippy --release --quiet -- -D warnings && cargo build --release --quiet && python3 tests/attack.py'
