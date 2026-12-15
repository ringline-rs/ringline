#!/usr/bin/env python3
"""Inclusive µs/req of each function under an anchor function's frames.
subtree.py ANCHOR rps:script.gz[,...]"""
import collections, sys
sys.path.insert(0, sys.path[0])
from prof import load
anchor = sys.argv[1]
tot = collections.Counter(); n = 0
for item in sys.argv[2].split(","):
    rps, path = item.split(":", 1); rps = float(rps); n += 1
    s, _ = load(path)
    for comm, per, frames in s:
        syms = [f[0] for f in frames if f[1].startswith("[kernel")]
        if anchor not in syms: continue
        i = syms.index(anchor)
        us = per / (rps * 10) / 1e3
        for sym in set(syms[:i + 1]):
            tot[sym] += us
for k, v in tot.most_common(30):
    print(f"{v / n:8.2f}  {k}")
