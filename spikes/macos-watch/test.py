#!/usr/bin/env python3
"""Measures how many connections the spike notices, by how long they stay open. Uses only this machine's loopback."""
import os, resource, socket, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
EACH = 40
srv = socket.create_server(("127.0.0.1", 0), backlog=500)
port = srv.getsockname()[1]


def serve():
    while True:
        c, _ = srv.accept()
        threading.Thread(target=lambda c=c: (c.recv(100), c.close()), daemon=True).start()


threading.Thread(target=serve, daemon=True).start()
for pause in (100, 10):
    for hold in (0, 5, 20, 100, 300):
        secs = int(EACH * (hold + 30) / 1000) + 2
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        p = subprocess.Popen([f"{HERE}/target/release/macos-watch", str(pause), str(secs)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        time.sleep(0.5)
        mine = set()
        for _ in range(EACH):
            # A new local port each time, so every connection is a separate socket.
            s = socket.create_connection(("127.0.0.1", port))
            s.send(b"x")
            time.sleep(hold / 1000)
            s.close()
            time.sleep(0.03)
        out, err = p.communicate()
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        cpu = (after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime) / secs * 100
        rows = [r.split("\t") for r in out.splitlines()]
        hits = [r for r in rows if r[0] == f"127.0.0.1:{port}" and int(r[1]) == os.getpid()]
        named = bool(hits) and "ython" in hits[0][2]
        print(f"look every {pause:3} ms, open {hold:3} ms: noticed {len(hits):2} of {EACH}, program named: {named}, {cpu:.1f}% of a core; {err.strip()}")
