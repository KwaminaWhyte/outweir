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
