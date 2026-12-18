#!/usr/bin/env python3
"""Summarise disk-stall-dose.sh's run.log, one row per cell.

Usage: disk-stall-cells.py <run.log>

The SAMPLE lines between a cell's DOSE line and its CELL line belong to that
cell. /sys/block/vda/stat fields (17): reads, read merges, read sectors, read
ms, writes, write merges, write sectors, write ms, in flight, io ms, queue ms,
discards, discard merges, discard sectors, discard ms, flushes, flush ms.

Columns: round, dose, driver; Dirty and Writeback (MiB) in the first sample;
the largest Dirty in the cell; MiB written to vda, flushes completed, flush ms
accumulated, the largest flush ms added between two samples that completed
exactly one flush (an estimate of that one flush's duration), and discard
sectors over the cell; then each process's seconds:rc and the slowest control.
"""
import re
import sys

STAT = ["rio", "rmerge", "rsect", "rms", "wio", "wmerge", "wsect", "wms",
        "inflight", "ioms", "qms", "dio", "dmerge", "dsect", "dms", "fio", "fms"]


def parse_sample(line):
    kv = dict(re.findall(r"(\w+)=(\S+)", line))
    st = [int(x) for x in kv["stat"].strip(",").split(",")]
    s = dict(zip(STAT, st))
    s["t"] = float(kv["t"])
    s["dirty"] = int(kv["dirtyKB"]) / 1024
    s["wb"] = int(kv["writebackKB"]) / 1024
    return s


def main():
    samples = []
    print("round dose driver dirty0MiB wb0MiB maxDirtyMiB writeMiB flushes flushMs "
          "maxOneFlushMs discardSect | processes | slowestCtl")
    for line in open(sys.argv[1], errors="replace"):
        line = line.rstrip("\n")
        i = line.find("DOSE round=")
        if i >= 0:
            samples = []
            continue
        if "SAMPLE t=" in line:
            samples.append(parse_sample(line[line.find("SAMPLE"):]))
            continue
        i = line.find("CELL round=")
        if i < 0 or not samples:
            continue
        cell = line[i:]
        kv = dict(re.findall(r"(\w+)=(\S+)", cell))
        a, b = samples[0], samples[-1]
        one = 0
        for p, q in zip(samples, samples[1:]):
            if q["fio"] - p["fio"] == 1:
                one = max(one, q["fms"] - p["fms"])
        ctl = max(float(v.split(":")[0]) for k, v in kv.items() if k.startswith("ctl_"))
        procs = " ".join(f"{k}={v}" for k, v in kv.items()
                         if k not in ("round", "dose", "driver"))
        print(f"{kv['round']} {kv['dose']} {kv['driver']} {a['dirty']:.0f} {a['wb']:.0f} "
              f"{max(s['dirty'] for s in samples):.0f} "
              f"{(b['wsect'] - a['wsect']) * 512 / 2**20:.0f} {b['fio'] - a['fio']} "
              f"{b['fms'] - a['fms']} {one} {b['dsect'] - a['dsect']} | {procs} | {ctl:.2f}")


if __name__ == "__main__":
    main()
