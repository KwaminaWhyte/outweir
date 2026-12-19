"""Plays the outside world. Prints one JSON line per read: [port, kind, bytes]."""
import json, socket, sys, threading

out = threading.Lock()


def say(*row):
    with out:
        print(json.dumps(row), flush=True)


def tcp(s, port, kind):
    while True:
        c, _ = s.accept()

        def serve(c=c):
            while True:
                try:
                    b = c.recv(65536)
                except OSError:
                    return
                if not b:
                    return
                say(port, kind, len(b))

        threading.Thread(target=serve, daemon=True).start()


def udp(s, port):
    while True:
        say(port, "udp", len(s.recv(65536)))


def names(s):
    """Answers every question with this machine's own address, like a resolver would."""
    while True:
        q, who = s.recvfrom(4096)
        end = q.index(b"\0", 12) + 5
        name = q[12:end - 5].lower()
        say(53, "dns", int(b"evil" in name))
        # "late" names only exist for the test program, never for the agent's own lookups.
        if b"late" in name and q[:2] != b"\0\7" or q[end - 4:end - 2] != b"\0\1":
            s.sendto(q[:2] + b"\x81\x83\0\x01\0\0\0\0\0\0" + q[12:end], who)
            continue
        # A name that starts with a number gets an address of its own, where nothing listens.
        first = q[13:13 + q[12]]
        ip = f"10.77.9.{int(first)}" if first.isdigit() else "10.77.0.2"
        rr = b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04" + socket.inet_aton(ip)
        s.sendto(q[:2] + b"\x81\x80\0\x01\0\x01\0\0\0\0" + q[12:end] + rr, who)


for fam, host in ((2, "10.77.0.2"), (10, "fd77::2")):
    d = socket.socket(fam, 2)
    d.bind((host, 53))
    threading.Thread(target=names, args=(d,), daemon=True).start()
for port in map(int, sys.argv[1:]):
    for fam, host, kind, proto in ((2, "10.77.0.2", "tcp", 0), (10, "fd77::2", "tcp6", 0), (2, "10.77.0.2", "mptcp", 262)):
        try:
            s = socket.socket(fam, 1, proto)
        except OSError:
            continue
        s.setsockopt(1, 2, 1)
        s.bind((host, port + (1000 if proto else 0)))
        s.listen(64)
        threading.Thread(target=tcp, args=(s, port, kind), daemon=True).start()
    u = socket.socket(2, 2)
    u.bind(("10.77.0.2", port))
    threading.Thread(target=udp, args=(u, port), daemon=True).start()
say(0, "ready", 0)
threading.Event().wait()
