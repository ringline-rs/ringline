#!/usr/bin/env python3
"""Server-side control for the segcache EC2 runs (segcache-ec2-pilot.toml).

Listens on a TCP port for one-line commands from the client job, so the client
can restart `bench-server` with each cell's worker count and value size and
read the server process's CPU time around its measurement window. One command
per connection; the reply is one line.

  start <workers> <msg_size> [extra bench-server args...]
      Stop the running server (SIGINT, then SIGKILL after 15 s), start a new
      one, and reply `ok <pid> <stopped_pid> <misses> <send_failed>` once it
      prints its ready line and accepts a connection. The counts are the
      stopped server's shutdown summary. The stopped pid is -1 when no server
      was running; the counts are -1 when no server was running or its log
      has no summary line.
  cpu
      Reply `<utime+stime seconds> <monotonic seconds>` for the running server.
  stop
      Stop the running server; reply `ok <stopped_pid> <misses> <send_failed>`.
  addr
      Reply the instance's VPC private IPv4 address from EC2 instance metadata.
      The address SystemsLab gives the client job can be the tailnet one, and
      benchmark traffic must not cross the tailnet.

Usage: control.py <control_port> <bench_port> <bench_server_path> <log_dir>
"""

import os
import re
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.request

CONTROL_PORT, BENCH_PORT = int(sys.argv[1]), int(sys.argv[2])
BENCH_SERVER, LOG_DIR = sys.argv[3], sys.argv[4]
CLK_TCK = os.sysconf("SC_CLK_TCK")
LOCK = threading.Lock()
STATE = {"proc": None, "log": None, "n": 0}


def proc_cpu_seconds(pid):
    with open(f"/proc/{pid}/stat") as f:
        # Fields after the parenthesised comm; utime and stime are fields 14
        # and 15 of the whole line, so 12 and 13 after the split point.
        rest = f.read().rsplit(")", 1)[1].split()
    return (int(rest[11]) + int(rest[12])) / CLK_TCK


def private_ipv4():
    imds = "http://169.254.169.254/latest"
    token = urllib.request.urlopen(urllib.request.Request(
        f"{imds}/api/token", method="PUT",
        headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"}), timeout=5).read().decode()
    return urllib.request.urlopen(urllib.request.Request(
        f"{imds}/meta-data/local-ipv4",
        headers={"X-aws-ec2-metadata-token": token}), timeout=5).read().decode().strip()


def summary(log):
    if log is None:
        return -1, -1
    with open(log) as f:
        m = re.search(r"segcache_misses=(\d+) segcache_send_failed=(\d+)", f.read())
    return (int(m.group(1)), int(m.group(2))) if m else (-1, -1)


def stop_server():
    proc, log = STATE["proc"], STATE["log"]
    pid = proc.pid if proc is not None else -1
    if proc is not None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    STATE["proc"], STATE["log"] = None, None
    return (pid, *summary(log))


def start_server(args):
    stopped, misses, failed = stop_server()
    STATE["n"] += 1
    log = os.path.join(LOG_DIR, f"server-{STATE['n']:03d}.log")
    workers, msg_size, extra = args[0], args[1], args[2:]
    cmd = [
        BENCH_SERVER, "--runtime", "ringline", "--protocol", "segcache",
        "--cache-keys", "16384", "--addr", f"0.0.0.0:{BENCH_PORT}",
        "--workers", workers, "--msg-size", msg_size, *extra,
    ]
    out = open(log, "w")
    out.write(" ".join(cmd) + "\n")
    out.flush()
    proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT)
    STATE["proc"], STATE["log"] = proc, log
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return f"err server exited {proc.returncode}, see {log}"
        with open(log) as f:
            ready = "bench-server: ready" in f.read()
        if ready:
            try:
                socket.create_connection(("127.0.0.1", BENCH_PORT), timeout=1).close()
                return f"ok {proc.pid} {stopped} {misses} {failed}"
            except OSError:
                pass
        time.sleep(0.2)
    return f"err server not ready after 60 s, see {log}"


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        words = self.rfile.readline().decode().split()
        with LOCK:
            try:
                if words[:1] == ["start"] and len(words) >= 3:
                    reply = start_server(words[1:])
                elif words == ["cpu"] and STATE["proc"] is not None:
                    reply = f"{proc_cpu_seconds(STATE['proc'].pid):.4f} {time.monotonic():.4f}"
                elif words == ["addr"]:
                    reply = private_ipv4()
                elif words == ["stop"]:
                    reply = "ok %d %d %d" % stop_server()
                else:
                    reply = f"err bad command {words!r}"
            except Exception as e:  # reply with the error rather than drop it
                reply = f"err {type(e).__name__}: {e}"
        self.wfile.write((reply + "\n").encode())


socketserver.ThreadingTCPServer.allow_reuse_address = True
with socketserver.ThreadingTCPServer(("0.0.0.0", CONTROL_PORT), Handler) as srv:
    print(f"control: listening on {CONTROL_PORT}", flush=True)
    srv.serve_forever()
