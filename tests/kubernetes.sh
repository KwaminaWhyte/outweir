#!/bin/sh
# Checks pod rules against a real kubelet (k3s) in a throwaway Ubuntu or Debian VM.
# Usage, as root: tests/kubernetes.sh. It changes the system, so never run it on a machine you use.
set -eu
cd "$(dirname "$0")/.."
command -v k3s >/dev/null || curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="--disable traefik --disable metrics-server" sh - >/dev/null 2>&1
systemctl start k3s
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ./dist/*.deb >/dev/null 2>&1
# Rules from an earlier run would stop the image from arriving, and they outlive the agent.
systemctl stop outweird
outweird unload 2>/dev/null || true
for _ in $(seq 60); do k3s kubectl get node 2>/dev/null | grep -q " Ready" && break; sleep 2; done
for _ in $(seq 60); do k3s kubectl get deployment coredns -n kube-system >/dev/null 2>&1 && break; sleep 2; done
k3s kubectl rollout status deployment/coredns -n kube-system --timeout=180s >/dev/null
k3s crictl pull docker.io/library/nginx:alpine >/dev/null
k3s kubectl delete namespace shop other >/dev/null 2>&1 || true
k3s kubectl create namespace shop >/dev/null
k3s kubectl create namespace other >/dev/null
node=$(k3s kubectl get node -o jsonpath='{.items[0].status.addresses[0].address}')
# The cluster's own traffic is allowed, so that only the pods under test are judged.
cat >/etc/outweir/outweir.toml <<RULES
mode = "enforce"
[[rule]]
name = "inside the cluster"
who = { any = true }
where = { net = "10.42.0.0/15" }
[[rule]]
name = "this node"
who = { any = true }
where = { net = "$node/32" }
[[rule]]
name = "api pods to the internet"
who = { pod = "shop/api-*" }
where = { host = "example.com", port = 443, proto = "tcp" }
RULES
systemctl restart outweird
sleep 2
fails=0
# The pod stays for two seconds: the agent names the place of a program just after the event, while it still runs.
try() { # name, expected result, namespace, pod, URL
  k3s kubectl run "$4" -n "$3" --image=nginx:alpine --restart=Never --command -- sh -c "wget -T 4 -O /dev/null $5; rc=\$?; sleep 2; exit \$rc" >/dev/null
  got=no
  for _ in $(seq 40); do
    phase=$(k3s kubectl get pod "$4" -n "$3" -o jsonpath='{.status.phase}' 2>/dev/null || true)
    [ "$phase" = Succeeded ] && got=yes
    [ "$phase" = Succeeded ] || [ "$phase" = Failed ] && break
    sleep 1
  done
  if [ "$got" = "$2" ]; then echo "PASS  $1"; else echo "FAIL  $1 ($phase)"; k3s kubectl logs "$4" -n "$3" 2>&1 | tail -3; fails=$((fails + 1)); fi
  k3s kubectl delete pod "$4" -n "$3" --wait=true >/dev/null 2>&1
}
# Each one connects as soon as it starts, so this also checks that rules arrive in time.
try "kubernetes: a new pod reaches what its rule allows at once" yes shop api-1 https://example.com/
try "kubernetes: and again after being recreated" yes shop api-1 https://example.com/
try "kubernetes: an allowed pod can't go elsewhere" no shop api-2 https://www.iana.org/
try "kubernetes: another pod in the namespace has no rule" no shop cron-1 https://example.com/
try "kubernetes: the same name in another namespace has no rule" no other api-1 https://example.com/
outweir status
outweir export | grep -q "pod shop/cron-1" && echo "PASS  kubernetes: an incident names the pod" || { echo "FAIL  kubernetes: an incident names the pod"; fails=$((fails + 1)); }
systemctl stop outweird
outweird unload
/usr/local/bin/k3s-killall.sh >/dev/null 2>&1 || true
[ "$fails" = 0 ] && echo "kubernetes test passed"
