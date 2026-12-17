#!/bin/sh
# Runs a command in the Linux build container, for example: ./dev.sh cargo test
# PLATFORM=linux/amd64 builds for x86. It is emulated on an Arm Mac, so it is slow and can't load kernel programs.
cd "$(dirname "$0")" || exit 1
tag="${PLATFORM:+-$(echo "$PLATFORM" | tr / -)}"
docker build -q ${PLATFORM:+--platform "$PLATFORM"} -t "sluice-dev$tag" -f Dockerfile.dev . >/dev/null
exec docker run --rm --privileged --pid=host ${PLATFORM:+--platform "$PLATFORM"} -v "$PWD":/src \
  -v sluice-cargo:/usr/local/cargo/registry -v "sluice-target$tag":/target -e CARGO_TARGET_DIR=/target "sluice-dev$tag" "$@"
