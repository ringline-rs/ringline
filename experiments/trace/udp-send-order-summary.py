#!/usr/bin/env python3
"""Summarise udp-send-order lines (RINGLINE-48) per case and variant.

Reads lines as written by experiments/trace/udp-send-order-ab.sh
("<case> run=<i> variant=<v> ... udp-send-order: k=v ...") from the files
given or stdin. A line without "run=<i>" (a traced run) is skipped.
Prints, per case and variant: runs, datagrams received,
inversions and their share of received, the largest displacement, the mean
and range of the sender's time (send_ms) and of the receive rate
(received datagrams per second of the receiver's span)."""
import re
import sys
from collections import defaultdict

rows = defaultdict(list)
for line in (open(f) for f in sys.argv[1:]) if sys.argv[1:] else [sys.stdin]:
    for l in line:
        m = re.match(r"(\S+) run=\d+ variant=(\S+) .*udp-send-order: (.*)", l)
        if not m:
            continue
        kv = dict(p.split("=", 1) for p in m.group(3).split() if "=" in p)
        rows[(m.group(1), m.group(2))].append(kv)

order = ["noq", "pin-noq", "tbf", "pin"]
variants = ["asis", "asis2", "ordered", "linked", "adaptive", "slots1", "std"]
print(f"{'case':8} {'variant':8} {'runs':>4} {'received':>9} {'inversions':>10} {'share':>7} "
      f"{'max_disp':>8} {'send_ms mean [min-max]':>24} {'krate/s mean [min-max]':>24}")
for c in order:
    for v in variants:
        rs = rows.get((c, v))
        if not rs:
            continue
        rec = sum(int(r["received"]) for r in rs)
        inv = sum(int(r["inversions"]) for r in rs)
        md = max(int(r["max_displacement"]) for r in rs)
        snd = [int(r["send_us"]) / 1000 for r in rs]
        rate = [int(r["received"]) / (int(r["last_arrival_us"]) / 1e6) / 1000 for r in rs]
        print(f"{c:8} {v:8} {len(rs):4} {rec:9} {inv:10} {inv / rec:7.2%} {md:8} "
              f"{sum(snd) / len(snd):8.1f} [{min(snd):6.1f}-{max(snd):6.1f}] "
              f"{sum(rate) / len(rate):8.1f} [{min(rate):6.1f}-{max(rate):6.1f}]")
