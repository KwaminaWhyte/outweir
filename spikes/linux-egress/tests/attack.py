"""M0 attack tests. Uses fake secrets and local receivers only. Run with ./test.sh."""
import json, os, shutil, socket, subprocess, sys, threading, time

BIN = "/target/release/outweir-linux-spike"
CG = "/sys/fs/cgroup/outweir-test"
PIN = "/sys/fs/bpf/outweir"
BAD, GOOD = 9001, 9002
got = {}
results = []


def listen(family, host, port, udp=False):
    s = socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((host, port))
    key = (family == socket.AF_INET6, port, udp)
    got[key] = 0

    def tcp():
        s.listen()
        while True:
            c, _ = s.accept()
            c.settimeout(1)
            try:
                got[key] += len(c.recv(4096))
            except OSError:
                pass
            c.close()

    def dgram():
        while True:
            got[key] += len(s.recv(4096))

    threading.Thread(target=dgram if udp else tcp, daemon=True).start()


def attack(code):
    """Run Python code as a fresh process inside the guarded cgroup."""
    pre = f"import os,socket,subprocess,sys\nopen('{CG}/cgroup.procs','w').write(str(os.getpid()))\n"
    r = subprocess.run([sys.executable, "-c", pre + code], capture_output=True, text=True, timeout=20)
    time.sleep(0.15)
    return r.returncode, r.stderr.strip().splitlines()[-1:] or [""]


def total():
    return sum(v for k, v in got.items() if k[1] == BAD)


class Agent:
    def __init__(self, mode, pin=False):
        cmd = [BIN, "run", "--cgroup", CG, "--mode", mode, "--watch", "/tmp/s/credentials", "--allow", f"127.0.0.1:{GOOD}"]
        self.p = subprocess.Popen(cmd + (["--pin", PIN] if pin else []), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.events = []
        first = self.p.stdout.readline()
        if "ready" not in first:
            sys.exit("agent failed: " + self.p.stderr.read())
        threading.Thread(target=lambda: [self.events.append(json.loads(l)) for l in self.p.stdout], daemon=True).start()

    def stop(self):
        self.p.kill()
        self.p.wait()


def check(name, ok, detail=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))


READ = "open('/tmp/s/credentials').read()\n"
SEND = "s=socket.create_connection(('127.0.0.1',%d),2); s.sendall(b'x'*100); s.close()\n"
CHILD = "subprocess.run([sys.executable,'-c',%r],check=True)\n"

os.makedirs("/tmp/s", exist_ok=True)
subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/tmp/s"], check=True)
open("/tmp/s/credentials", "w").write("fake-secret")
os.link("/tmp/s/credentials", "/tmp/s/hardlink")
os.makedirs(CG, exist_ok=True)
subprocess.run(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"], check=False)
for p in (BAD, GOOD):
    listen(socket.AF_INET, "127.0.0.1", p)
    listen(socket.AF_INET6, "::1", p)
    listen(socket.AF_INET, "127.0.0.1", p, udp=True)
subprocess.run(["mount", "-t", "securityfs", "none", "/sys/kernel/security"], check=False, stderr=subprocess.DEVNULL)
print("kernel", os.uname().release, "| lsm", open("/sys/kernel/security/lsm").read().strip() if os.path.exists("/sys/kernel/security/lsm") else "not visible")

rc, _ = attack(SEND % BAD)
check("control: with no agent the data arrives", rc == 0 and total() == 100)


def blocked(name, code):
    before = total()
    rc, err = attack(code)
    check(name, rc != 0 and total() == before, f"leaked {total() - before} bytes; {err[0][:60]}")


a = Agent("taint")
before = total()
rc, _ = attack(SEND % BAD)
check("taint: clean process may connect anywhere", rc == 0 and total() == before + 100)
blocked("taint: read secret, then first TCP send", READ + SEND % BAD)
blocked("taint: parent reads, child sends", READ + CHILD % ("import socket\n" + SEND % BAD))
blocked("taint: secret read through a hard link", "open('/tmp/s/hardlink').read()\n" + SEND % BAD)
blocked("taint: IPv6", READ + f"s=socket.create_connection(('::1',{BAD}),2); s.sendall(b'x')")
blocked("taint: UDP without connect", READ + f"socket.socket(2,2).sendto(b'x',('127.0.0.1',{BAD}))")
blocked("taint: TCP Fast Open", READ + f"socket.socket().sendto(b'x',0x20000000,('127.0.0.1',{BAD}))")
blocked("taint: raw IP socket", READ + "socket.socket(2,3,17)")
before = got[(False, GOOD, False)]
rc, _ = attack(READ + SEND % GOOD)
check("taint: approved destination still works", rc == 0 and got[(False, GOOD, False)] == before + 100)
open("/tmp/s/new", "w").write("rotated")
os.replace("/tmp/s/new", "/tmp/s/credentials")
blocked("taint: secret file replaced by an editor", READ + SEND % BAD)
kinds = {(e["kind"], e.get("denied")) for e in a.events}
check("events: read and block both reported", ("secret_read", False) in kinds and ("connect", True) in kinds, f"{len(a.events)} events")
before = total()
attack(READ + f"open('/tmp/s/drop','w').write('copy')\n")
rc, _ = attack("open('/tmp/s/drop').read()\n" + SEND % BAD)
print(f"GAP   copy to a file, unrelated process sends it: leaked {total() - before} bytes")
rc, _ = attack(READ + "socket.socket(17,3,0)")
print(f"GAP   packet socket (needs root) after secret read: {'created' if rc == 0 else 'blocked'}")
a.stop()

a = Agent("enforce")
blocked("enforce: clean process to unknown destination", SEND % BAD)
a.stop()
a = Agent("learn")
before = total()
attack(READ + SEND % BAD)
check("learn: allowed but recorded with the secret read", total() == before + 100 and any(e["kind"] == "connect" and e["tainted"] and not e["denied"] for e in a.events))
a.stop()

a = Agent("enforce", pin=True)
a.stop()
blocked("agent killed: pinned rules still block", SEND % BAD)
shutil.rmtree(PIN, ignore_errors=True) if not os.path.ismount(PIN) else None
time.sleep(0.3)
rc, _ = attack(SEND % BAD)
check("cleanup: removing the pins removes the rules", rc == 0)


def bench(port):
    r = subprocess.run(["sh", "-c", f"echo $$ > {CG}/cgroup.procs; exec {BIN} bench 127.0.0.1:{port}"], capture_output=True, text=True, check=True)
    return tuple(map(int, r.stdout.split()))


def best(rows):
    return f"p50 {min(r[0] for r in rows)}ns, p99 {min(r[1] for r in rows)}ns"


# Alternate the cases so machine noise hits all of them equally.
off, allowed, recorded = [], [], []
for _ in range(5):
    off.append(bench(GOOD))
    a = Agent("learn")
    allowed.append(bench(GOOD))
    recorded.append(bench(BAD))
    rss = [l.split()[1] for l in open(f"/proc/{a.p.pid}/status") if l.startswith("VmRSS")][0]
    seen = sum(e["kind"] == "connect" for e in a.events)
    a.stop()
print(f"BENCH no hook: {best(off)} | approved: {best(allowed)} | unknown, recorded: {best(recorded)}")
print(f"BENCH agent RSS {int(rss) / 1024:.1f} MB; events delivered in last round: {seen} of 1000000 under flood")
print(f"{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
