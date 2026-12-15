#!/usr/bin/env python3
"""Per-request deltas from rack-rl75 counters.txt (two snapshots 10 s apart).
counters(path, rps) -> dict: per worker-thread sum of utime/stime (µs/req),
minor/major faults, voluntary/involuntary context switches per request;
/proc/stat user/system/softirq for given CPUs; vmstat deltas per request."""
import re

def parse(path):
    snaps = []
    cur = None; sect = None
    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        if line.startswith("== snap "):
            cur = {"ms": int(line.split()[2]), "task": {}, "cpu": {}, "vm": {}}
            snaps.append(cur); sect = "task"; continue
        if cur is None: continue
        if line.startswith("-- "):
            sect = line[3:]; continue
        if sect == "task" and line.startswith("task "):
            f = line.split()
            tid = f[1]
            t = cur["task"].setdefault(tid, {})
            if " stat " in line:
                comm = line.split(" stat ")[0].split(" ", 2)[2]
                rest = line.split(" stat ", 1)[1].split()
                t.update(comm=comm, minflt=int(rest[7]), majflt=int(rest[9]),
                         utime=int(rest[11]), stime=int(rest[12]))
            elif " status " in line:
                for kv in re.findall(r"(\w+):=(\d+)", line):
                    t[kv[0]] = int(kv[1])
        elif sect == "proc_stat":
            f = line.split()
            if f and f[0].startswith("cpu") and f[0] != "cpu":
                cur["cpu"][int(f[0][3:])] = [int(x) for x in f[1:]]
        elif sect == "vmstat":
            f = line.split()
            if len(f) == 2: cur["vm"][f[0]] = int(f[1])
    return snaps

def counters(path, rps, cpus, clk_tck=100):
    s = parse(path)
    if len(s) < 2: return {}
    a, b = s[0], s[-1]
    secs = (b["ms"] - a["ms"]) / 1000
    n = rps * secs
    r = {"snap_secs": secs}
    tick_us = 1e6 / clk_tck
    for k in ("utime", "stime", "minflt", "majflt", "voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"):
        tot = 0
        for tid, tb in b["task"].items():
            if not tb.get("comm", "").startswith("rl-work"): continue
            ta = a["task"].get(tid, {})
            tot += tb.get(k, 0) - ta.get(k, 0)
        r[f"thr_{k}"] = tot * (tick_us if k in ("utime", "stime") else 1) / n
    names = ["user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"]
    for i, nm in enumerate(names):
        tot = sum(b["cpu"][c][i] - a["cpu"][c][i] for c in cpus if c in b["cpu"])
        r[f"cpu_{nm}_us"] = tot * tick_us / n
    for k in b["vm"]:
        if k in a["vm"]:
            r[f"vm_{k}"] = (b["vm"][k] - a["vm"][k]) / n
    return r
