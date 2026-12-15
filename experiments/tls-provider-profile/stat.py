#!/usr/bin/env python3
"""Per-request counts from rack-rl75 profile=stat arms: perf-stat.txt (10 s, -C
worker CPUs) and bpf.txt (10 s, server pid). stat.py rps:dir [...]
io_uring opcodes are named from include/uapi/linux/io_uring.h's enum."""
import re, sys
OPS = {6: "POLL_ADD", 9: "SENDMSG", 26: "SEND", 27: "RECV", 47: "SEND_ZC", 48: "SENDMSG_ZC", 14: "ASYNC_CANCEL", 19: "CLOSE"}
SYS = {426: "io_uring_enter", 1: "write", 230: "clock_nanosleep", 318: "getrandom"}
def one(rps, d):
    r = {}
    for line in open(f"{d}/perf-stat.txt"):
        f = line.strip().split(",")
        if len(f) > 3 and f[0].replace(".", "").isdigit():
            r[f"perf:{f[2]}"] = float(f[0]) / (rps * 10)
    secs = 10.0
    txt = open(f"{d}/bpf.txt").read()
    m = re.search(r"elapsed_ns (\d+)", txt)
    if m: secs = int(m.group(1)) / 1e9
    for k, v in re.findall(r"^@(\w+(?:\[\d+\])?): (\d+)$", txt, re.M):
        mm = re.match(r"(\w+)\[(\d+)\]", k)
        if mm:
            n = int(mm.group(2))
            k = f"{mm.group(1)}:{(OPS if mm.group(1) == 'uring_op' else SYS).get(n, n)}"
        r[f"bpf:{k}"] = int(v) / (rps * secs)
    return r
rows = [one(float(a.split(":", 1)[0]), a.split(":", 1)[1]) for a in sys.argv[1:]]
keys = sorted({k for r in rows for k in r})
for k in keys:
    print(f"{k:45s} " + " ".join(f"{r.get(k, 0):10.4g}" for r in rows))
