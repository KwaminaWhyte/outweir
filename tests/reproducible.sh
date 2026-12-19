#!/bin/sh
# Builds the agent's packages, throws the build away, builds them again and compares.
# Run after changing packaging/linux, Dockerfile.dev or a build script. Docker must be running.
set -eu
cd "$(dirname "$0")/.."
# Packages left by an earlier build for another processor would compare equal without being built.
rm -f dist/*.deb dist/*.rpm dist/*.pkg.tar.zst
sums() { (cd dist && sha256sum *.deb *.rpm *.pkg.tar.zst 2>/dev/null || shasum -a 256 *.deb *.rpm *.pkg.tar.zst); }
packaging/linux/build.sh >/dev/null
first="$(sums)"
./dev.sh cargo clean --release --quiet
packaging/linux/build.sh >/dev/null
second="$(sums)"
echo "$second"
if [ "$first" = "$second" ]; then
  echo "reproducible test passed"
else
  echo "FAIL  the second build differs from the first:"
  echo "$first"
  exit 1
fi
