#!/usr/bin/env python3
"""RINGLINE-163: report for a zc-nic-fallback-ab.toml run.

Reads the sender's run.log and prints, per phase (control, nic) and size:
per-run metrics over the measured window, per-round paired differences
(mean of the round's two `on` runs minus mean of its two `off` runs), their
median and range, and the noise floor (the largest per-round |on_a - on_b|).

Metrics per run, from its RUNSUM line (the WINDOW fields are the probe's
snapshots at t=warmup and t=secs; `wbytes` is the WINDOW's bytes delta):
  thr_gbps        wbytes / span  (GB/s, decimal)
  proc_ns_per_gb  proc_cpu_ns / (wbytes / 1e9)
  guest_ns_per_gb (user+nice+system+irq+softirq) * (1e9 / clk_tck)
                  / (wbytes / 1e9)   -- whole-guest busy CPU

Usage: zc-nic-fallback-report.py run.log
"""

import sys
from collections import defaultdict
from statistics import median


def parse(path):
    runs = []
    for line in open(path):
        if not line.startswith("RUNSUM "):
            continue
        v = {}
        for field in line.split()[1:]:
            if "=" in field:
                k, _, val = field.partition("=")
                v[k] = val
        runs.append(v)
    return runs


def metrics(v):
    span_s = int(v["span_ms"]) / 1000.0
    gb = int(v["wbytes"]) / 1e9
    busy = sum(
        int(v["stat_" + f]) for f in ("user", "nice", "system", "irq", "softirq")
    )
    return {
        "thr_gbps": gb / span_s,
        "proc_ns_per_gb": int(v["proc_cpu_ns"]) / gb,
        "guest_ns_per_gb": busy * (1e9 / int(v["clk_tck"])) / gb,
    }


METRICS = ("thr_gbps", "proc_ns_per_gb", "guest_ns_per_gb")


def main():
    runs = parse(sys.argv[1])
    if not runs:
        sys.exit("no RUNSUM lines found")

    groups = defaultdict(lambda: defaultdict(dict))  # (phase, size) -> round -> label
    for v in runs:
        key = (v["phase"], int(v["size"]))
        rnd = int(v["round"])
        label = v["label"]
        m = metrics(v)
        if label == "off":
            groups[key][rnd].setdefault("off", []).append(m)
        else:
            groups[key][rnd][label] = m

    for key in sorted(groups):
        phase, size = key
        rounds = groups[key]
        print(f"\n== {phase} size={size} ({len(rounds)} rounds)")
        print(
            f"{'round':>5} {'metric':>15} {'on_a':>12} {'on_b':>12} "
            f"{'off1':>12} {'off2':>12} {'on-off':>12} {'|a-b|':>12}"
        )
        diffs = defaultdict(list)
        floors = defaultdict(list)
        for rnd in sorted(rounds):
            r = rounds[rnd]
            if "on_a" not in r or "on_b" not in r or len(r.get("off", [])) != 2:
                print(f"{rnd:>5} INCOMPLETE ROUND, skipped: {sorted(r)}")
                continue
            for met in METRICS:
                a, b = r["on_a"][met], r["on_b"][met]
                o1, o2 = r["off"][0][met], r["off"][1][met]
                d = (a + b) / 2 - (o1 + o2) / 2
                diffs[met].append(d)
                floors[met].append(abs(a - b))
                print(
                    f"{rnd:>5} {met:>15} {a:>12.4g} {b:>12.4g} "
                    f"{o1:>12.4g} {o2:>12.4g} {d:>+12.4g} {abs(a - b):>12.4g}"
                )
        print(f"-- {phase} size={size}: per-round diff (on - off), median and range; floor = max |on_a - on_b|")
        for met in METRICS:
            if not diffs[met]:
                continue
            d = diffs[met]
            floor = max(floors[met])
            med = median(d)
            verdict = "WITHIN FLOOR" if abs(med) <= floor else (
                "on better" if (med > 0) == (met == "thr_gbps") else "off better"
            )
            print(
                f"   {met}: median {med:+.4g}, range [{min(d):+.4g}, {max(d):+.4g}], "
                f"floor {floor:.4g} -> {verdict}"
            )


if __name__ == "__main__":
    main()
