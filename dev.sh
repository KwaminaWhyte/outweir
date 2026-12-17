#!/bin/sh
# Runs a command in the Linux build container, for example: ./dev.sh cargo test
cd "$(dirname "$0")" && docker build -q -t sluice-dev -f Dockerfile.dev . >/dev/null
exec docker run --rm --privileged --pid=host -v "$PWD":/src -v sluice-cargo:/usr/local/cargo/registry -v sluice-target:/target -e CARGO_TARGET_DIR=/target sluice-dev "$@"
