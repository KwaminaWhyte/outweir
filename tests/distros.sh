#!/bin/sh
# Runs the attack tests on real distro kernels in throwaway VMs. Needs: brew install lima
# Usage: tests/distros.sh [ubuntu-24.04 fedora debian-13 almalinux-9 opensuse-leap ...]
# A slow mirror can be replaced: FEDORA_MIRROR=https://dl.fedoraproject.org/pub/fedora/linux
cd "$(dirname "$0")/.." || exit 1
rm -f dist/*.deb dist/*.rpm dist/desktop/*
packaging/linux/build.sh && packaging/linux/build.sh desktop || exit 1
failed=""
for distro in ${*:-ubuntu-24.04 fedora debian-13 almalinux-9 opensuse-leap}; do
  vm="outweir-$(echo "$distro" | tr . -)"
  log="target-linux/$vm.log"
  echo "=== $distro"
  rm -f "$log" "$log.results"
  limactl delete -f "$vm" >/dev/null 2>&1
  mirror="${FEDORA_MIRROR:-https://download.fedoraproject.org/pub/fedora/linux}"
  if limactl start --tty=false --name "$vm" --cpus 2 --memory 3 --disk 16 --mount-none \
    --set ".images[].location |= sub(\"https://download.fedoraproject.org/pub/fedora/linux\", \"$mirror\")" \
    "template:$distro" >"$log" 2>&1; then
    limactl copy -r tests packaging docs dist target-linux/outweird target-linux/outweir "$vm:/tmp/" >>"$log" 2>&1
    limactl shell --workdir / "$vm" sudo sh -c '
      . /etc/os-release; echo "$PRETTY_NAME, disk $(stat -f -c %T /var/tmp)"
      mkdir -p /opt/outweir && cp -r /tmp/outweir /tmp/outweird /tmp/tests /tmp/packaging /tmp/docs /tmp/dist /opt/outweir/
      command -v getenforce >/dev/null && echo "SELinux $(getenforce)"
      OUTWEIR_DIR=/var/tmp/outweir-test OUTWEIR_BIN=/opt/outweir python3 /opt/outweir/tests/attack.py && sh /opt/outweir/tests/service.sh &&
      { ! command -v apt-get >/dev/null || sh /opt/outweir/tests/containers.sh; } &&
      { ! command -v apt-get >/dev/null || sh /opt/outweir/tests/agent.sh; } &&
      { [ "$ID" != ubuntu ] || sh /opt/outweir/tests/kubernetes.sh; } &&
      # The app needs glibc 2.35, which RHEL 9 and its rebuilds lack.
      # Nor is it packaged for openSUSE or Arch yet.
      if command -v zypper >/dev/null || command -v pacman >/dev/null; then echo "desktop test skipped"
      elif [ "$(getconf GNU_LIBC_VERSION | tr -dc 0-9)" -ge 235 ]; then sh /opt/outweir/tests/desktop.sh; else echo "desktop test skipped"; fi' >"$log.results" 2>&1 || failed="$failed $distro"
    grep -v "^PASS" "$log.results"
  else
    echo "the VM did not start, see $log"
    failed="$failed $distro"
  fi
  limactl delete -f "$vm" >/dev/null 2>&1
done
[ -z "$failed" ] || { echo "failed:$failed"; exit 1; }
