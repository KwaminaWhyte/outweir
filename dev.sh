#!/bin/sh
# Runs a command in the Linux build container, for example: ./dev.sh cargo test
# APP=1 uses the container for the desktop app: APP=1 ./dev.sh cargo test
# PLATFORM=linux/amd64 builds for x86. It is emulated on an Arm Mac, so it is slow and can't load kernel programs.
cd "$(dirname "$0")" || exit 1
[ -z "${APP:-}" ] && file=dev || file=app
tag="${APP:+-app}${PLATFORM:+-$(echo "$PLATFORM" | tr / -)}"
docker build -q ${PLATFORM:+--platform "$PLATFORM"} -t "outweir-dev$tag" -f "Dockerfile.$file" . >/dev/null || exit 1
exec docker run --rm --privileged --pid=host ${PLATFORM:+--platform "$PLATFORM"} -v "$PWD":/src \
  -v outweir-cargo:/usr/local/cargo/registry -v "outweir-target$tag":/target -e CARGO_TARGET_DIR=/target "outweir-dev$tag" "$@"
