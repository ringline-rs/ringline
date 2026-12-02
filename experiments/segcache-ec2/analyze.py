#!/usr/bin/env python3
"""Validity gates and pilot spread for segcache-ec2-pilot.toml results.

Usage: analyze.py results.jsonl [--conns 128] [--procs 8]

Per run: throughput is the sum of the client processes' ops/s; p50, p99 and
the mean latency are the ops-weighted means of the processes' values (each
process reports its own percentiles, so this is not the percentile of the
merged samples); CPU per op is the bench-server process's utime+stime over the
measurement window divided by the operations completed in it (no idle
subtraction; the idle CPU is reported separately).

A run is valid when every client process exited 0, there is one report per
client process (--procs, default 8, when the line has no "procs" field), no
client had connect failures, the server's shutdown summary shows no misses or failed
sends, and Little's law holds within 15% (connections = throughput x mean
latency).

Pilot spread, per cell and metric, over the valid runs in run order: split
them into two halves, and h = |median(first) - median(second)| / 2 / median(all).
The script exits 0 only when every cell has at least two valid runs and every
h is under 2.5%.
"""

import json
import statistics
import sys

def opt(name, default):
    return int(sys.argv[sys.argv.index(name) + 1]) if name in sys.argv else default


conns = opt("--conns", 128)
lines = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
runs = [l for l in lines if "run" in l]
final = [l["final_stop"] for l in lines if "final_stop" in l]

# A server's shutdown summary arrives in the reply that stopped it: the next
# run's start (`ok <pid> <stopped_pid> <misses> <send_failed>`) or the final
# stop (`ok <stopped_pid> <misses> <send_failed>`), and is matched to the run
# whose start reply gave that pid. Files written before the stopped pid was
# added (start `ok <pid> <misses> <send_failed>`, stop `ok <misses>
# <send_failed>`) are paired by position. A run with no summary is invalid.
for r in runs:
    r["misses"], r["send_failed"] = -1, -1
starts = [r["start_reply"].split() for r in runs]
stops = [f.split() for f in final]
if all(len(w) == 5 for w in starts) and all(len(w) == 4 for w in stops):
    by_pid = {w[2]: (int(w[3]), int(w[4])) for w in starts}
    by_pid.update({w[1]: (int(w[2]), int(w[3])) for w in stops})
    for r, w in zip(runs, starts):
        r["misses"], r["send_failed"] = by_pid.get(w[1], (-1, -1))
else:
    replies = [r["start_reply"] for r in runs[1:]] + final
    for r, reply in zip(runs, replies):
        words = reply.split()
        if words[:1] == ["ok"] and len(words) >= 3:
            r["misses"], r["send_failed"] = int(words[-2]), int(words[-1])

cells = {}
for r in runs:
    cs = r["clients"]
    ops = sum(c["ops_per_sec"] for c in cs)
    total = sum(c["total_ops"] for c in cs) or 1
    wavg = lambda k: sum(c[k] * c["total_ops"] for c in cs) / total
    reasons = []
    if r["client_rc"] != 0:
        reasons.append(f"client rc {r['client_rc']}")
    if len(cs) != r.get("procs", opt("--procs", 8)):
        reasons.append(f"{len(cs)} client reports")
    if any(c["connect_failures"] for c in cs):
        reasons.append("connect failures")
    if r["misses"] != 0 or r["send_failed"] != 0:
        reasons.append(f"misses {r['misses']} send_failed {r['send_failed']}")
    little = ops * wavg("mean_ns") / 1e9 / conns if cs else 0
    if abs(little - 1) > 0.15:
        reasons.append(f"little {little:.3f}")
    m = {
        "throughput": ops,
        "cpu_us_per_op": r["cpu_s"] / (ops * r["wall_s"]) * 1e6 if ops else 0,
        "p50_us": wavg("p50_ns") / 1e3 if cs else 0,
        "p99_us": wavg("p99_ns") / 1e3 if cs else 0,
    }
    idle_cores = r["idle_cpu_s"] / r["idle_wall_s"]
    print(f"run={r['run']} w={r['workers']:>2} size={r['size']:>4} "
          f"ops={m['throughput']:>10.0f} cpu/op={m['cpu_us_per_op']:.3f}us "
          f"p50={m['p50_us']:.1f} p99={m['p99_us']:.1f} little={little:.3f} "
          f"idle_cores={idle_cores:.3f} {'INVALID ' + '; '.join(reasons) if reasons else 'valid'}")
    if not reasons:
        cells.setdefault((r["workers"], r["size"]), []).append((r["run"], m))

print()
# A cell with fewer than two valid runs has no spread estimate and fails.
for key in {(r["workers"], r["size"]) for r in runs}:
    cells.setdefault(key, [])
print("| workers | value | valid runs | metric | median | h |")
print("| ---: | ---: | ---: | :--- | ---: | ---: |")
worst = 0.0
for (w, s), rs in sorted(cells.items()):
    rs.sort(key=lambda x: x[0])
    half = len(rs) // 2
    if half == 0:
        worst = float("inf")
        print(f"| {w} | {s} | {len(rs)} | all | - | - |")
        continue
    for k in ("throughput", "cpu_us_per_op", "p50_us", "p99_us"):
        vals = [m[k] for _, m in rs]
        med = statistics.median(vals)
        h = abs(statistics.median(vals[:half]) - statistics.median(vals[half:])) / 2 / med
        worst = max(worst, h)
        print(f"| {w} | {s} | {len(rs)} | {k} | {med:.3f} | {h * 100:.2f}% |")
print()
if not cells:
    print("no valid runs")
    sys.exit(1)
print(f"largest h: {worst * 100:.2f}% ({'under' if worst < 0.025 else 'NOT under'} 2.5%)")
sys.exit(0 if worst < 0.025 else 1)
