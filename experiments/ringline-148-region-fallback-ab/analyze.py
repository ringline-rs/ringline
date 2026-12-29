#!/usr/bin/env python3
"""Summarise the RUN lines of experiments/ringline-148-region-fallback-ab.toml.

Usage: python3 -I analyze.py bench.log

Per size and arm: run count, median and mean client ops/s and server CPU ns
per reply. Per round: (on - off) / off from the mean of each arm's two runs,
and the A-vs-A |on_a - on_b| / mean(on_a, on_b). The floor is the largest
A-vs-A value over the rounds; the effect is the median per-round on-vs-off.
Also prints the arm-check counters per run.
"""
import re
import statistics as st
import sys
from collections import defaultdict

runs = []
for line in open(sys.argv[1]):
    if not line.startswith("RUN "):
        continue
    f = dict(kv.split("=", 1) for kv in line.split()[2:] if "=" in kv)
    tag = line.split()[1]
    m = re.match(r"r(\d+)-s(\d+)-p(\d+)-(\w+)", tag)
    f["round"], f["pos"], f["lbl"] = int(m.group(1)), int(m.group(3)), m.group(4)
    runs.append(f)

def num(x):
    try:
        return float(x)
    except ValueError:
        return None

for size in sorted({r["size"] for r in runs}, key=int):
    rs = [r for r in runs if r["size"] == size]
    print(f"== size {size}")
    for arm in ("on", "off"):
        a = [r for r in rs if r["arm"] == arm]
        for metric in ("ops_per_sec", "cpu_ns_per_reply"):
            v = [num(r[metric]) for r in a if num(r[metric]) is not None]
            if v:
                print(f"  {arm:3} {metric:16} n={len(v):2} median={st.median(v):12.1f} "
                      f"mean={st.mean(v):12.1f} min={min(v):12.1f} max={max(v):12.1f}")
    for metric in ("ops_per_sec", "cpu_ns_per_reply"):
        eff, floor = [], []
        for rnd in sorted({r["round"] for r in rs}):
            rr = {r["lbl"]: num(r[metric]) for r in rs if r["round"] == rnd}
            offs = [num(r[metric]) for r in rs if r["round"] == rnd and r["arm"] == "off"]
            if None in rr.values() or len(offs) != 2 or "on_a" not in rr or "on_b" not in rr:
                continue
            on = (rr["on_a"] + rr["on_b"]) / 2
            off = st.mean(offs)
            eff.append((on - off) / off * 100)
            floor.append(abs(rr["on_a"] - rr["on_b"]) / on * 100)
        if eff:
            print(f"  {metric}: on vs off per round % = {[round(e, 2) for e in eff]} "
                  f"median={st.median(eff):.2f}%")
            print(f"  {metric}: A-vs-A |on_a-on_b| per round % = {[round(x, 2) for x in floor]} "
                  f"max={max(floor):.2f}% median={st.median(floor):.2f}%")
    print("  arm check (tag fixed_buffer cqe_send cqe_send_msg_zc replies zc_copied):")
    for r in sorted(rs, key=lambda r: (r["round"], r["pos"])):
        print(f"    r{r['round']} p{r['pos']} {r['lbl']:4} fb={r['send_fixed_buffer']} "
              f"send={r['cqe_send']} zc={r['cqe_send_msg_zc']} replies={r['region_replies']} "
              f"zc_copied={r['send_zc_copied']} rc={r['client_rc']}/{r['server_rc']}")
