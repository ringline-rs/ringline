#!/usr/bin/env python3
"""RINGLINE-163: report for a zc-nic-fallback-ab.toml run.

Reads the sender's run.log and prints, per phase (control, nic) and size:
per-run metrics over the measured window, per-round paired differences
(mean of the round's two `on` runs minus mean of its two `off` runs), their
median and range, and the noise floor (the largest per-round |on_a - on_b|).
It also prints |off1 - off2| per round and flags a round where it exceeds
the floor.

Metrics per run, over the WINDOW (the probe's snapshots at t=warmup and
t=secs):
  thr_gb_per_s    window bytes / span  (GB/s, decimal)
  proc_ns_per_gb  CLOCK_PROCESS_CPUTIME_ID delta / (window bytes / 1e9)
  guest_ns_per_gb (user+nice+system+irq+softirq) * (1e9 / clk_tck)
                  / (window bytes / 1e9)   -- whole-guest busy CPU
Also per run: proc_cores (process CPU / span: how near a full core the
worker ran) and refused (sum of the CONN lines' refused counts: sends
refused at ringline's zero_copy_hold_cap and retried by the probe).

A run is rejected, and the script exits non-zero after printing, when:
  rc != 0; no WINDOW line, or its span or bytes are zero, or the span is
  more than 500 ms off secs - warmup; send_zc_enomem != 0; fewer than 8
  CONN lines; arm check failed:
    on:  send_zc_copied = 8, gathered_sends > 0, zc_sends equal at t=5 and
         at the end, and every connection's last_zc_ms < warmup * 1000
         (below the window's start, warmup seconds);
    off: gathered_sends = 0 and zc_sends > 0.
A round with a rejected or missing run is not used; the number of rounds
used is printed.

The log must also be complete: the control phase at 16384 B with
`control_rounds` rounds and the NIC phase at 16384 and 65536 B with `rounds`
rounds each, every round holding its four runs (on_a, on_b and two off).
The round counts are read from the spec's [params] (default: the
zc-nic-fallback-ab.toml beside this script; --spec PATH to name another);
the sizes are the ones the spec's script loops over. A missing phase, size,
round or run is reported and the script exits 1.

Control verdict: the loopback control passes only if the median paired
throughput difference (on - off) is positive and larger than the control's
floor. When it fails, the NIC result is printed but marked NOT
INTERPRETABLE, and the script exits 2.

Post-hoc option --max-thr GB_PER_S: leave out of the NIC phase any run
whose window rate is above it, so that only rounds whose four runs were all
held at the link's ceiling are compared (a round with an excluded run is not
used). Not part of the pre-stated analysis; use it only as a labelled
secondary reading.

Usage: zc-nic-fallback-report.py [--spec PATH] [--max-thr GB_PER_S] run.log
Exit: 0 ok; 1 a run was rejected, the log is incomplete or has no runs;
2 control failed.
"""

import os
import re
import sys
import tomllib
from collections import defaultdict
from statistics import median

METRICS = ("thr_gb_per_s", "proc_ns_per_gb", "guest_ns_per_gb")
HIGHER_IS_BETTER = {"thr_gb_per_s"}
LABELS = ("on_a", "on_b", "off", "off")
DEFAULT_SPEC = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "zc-nic-fallback-ab.toml")


def expected_rounds(spec_path):
    """(phase, size) -> number of rounds the spec runs."""
    with open(spec_path, "rb") as f:
        params = tomllib.load(f)["params"]
    rounds, control = int(params["rounds"]), int(params["control_rounds"])
    return {("control", 16384): control, ("nic", 16384): rounds, ("nic", 65536): rounds}


def completeness(runs, expect):
    """Return a list of what is missing from the log, or unexpected in it."""
    seen = defaultdict(lambda: defaultdict(list))
    for run in runs:
        h = run["hdr"]
        seen[(h["phase"], int(h["size"]))][int(h["round"])].append(h["label"])
    bad = []
    for key, n in sorted(expect.items()):
        phase, size = key
        if key not in seen:
            bad.append(f"{phase} size={size}: no runs (expected {n} rounds)")
            continue
        for rnd in range(1, n + 1):
            labels = sorted(seen[key].get(rnd, []))
            if labels != sorted(LABELS):
                bad.append(f"{phase} size={size} round {rnd}: runs {labels}, expected {sorted(LABELS)}")
        extra = sorted(r for r in seen[key] if not 1 <= r <= n)
        if extra:
            bad.append(f"{phase} size={size}: unexpected rounds {extra}")
    for key in sorted(set(seen) - set(expect)):
        bad.append(f"{key[0]} size={key[1]}: not in the spec")
    return bad


def kv(line):
    v = {}
    for field in line.split():
        if "=" in field:
            k, _, val = field.partition("=")
            v[k] = val
    return v


def parse(path):
    """Split the log into runs, one per `== RUN` header."""
    runs = []
    cur = None
    for line in open(path):
        line = line.rstrip("\n")
        if line.startswith("== RUN "):
            cur = {"hdr": kv(line), "conns": [], "ticks": {}, "lines": 0}
            runs.append(cur)
            continue
        if cur is None:
            continue
        cur["lines"] += 1
        if line.startswith("WINDOW "):
            cur["window"] = kv(line)
        elif line.startswith("SUMMARY "):
            cur["summary"] = kv(line)
        elif line.startswith("CONN "):
            cur["conns"].append(kv(line))
        elif line.startswith("TICK "):
            t = kv(line)
            cur["ticks"][int(t["t"])] = t
        elif line.startswith("RC "):
            cur["rc"] = int(kv(line)["rc"])
        elif line.startswith("START "):
            cur["start"] = kv(line)
    return runs


def check(run):
    """Return a list of reasons the run is rejected (empty if it is good)."""
    h = run["hdr"]
    bad = []
    if run.get("rc") is None:
        bad.append("no RC line")
    elif run["rc"] != 0:
        bad.append(f"rc={run['rc']}")
    w = run.get("window")
    if w is None:
        bad.append("no WINDOW line")
    else:
        span = int(w.get("span_ms", 0))
        wbytes = int(w.get("bytes", 0))
        nominal = (int(w["secs"]) - int(w["warmup"])) * 1000
        if span == 0 or wbytes == 0:
            bad.append(f"zero window (span_ms={span} bytes={wbytes})")
        elif abs(span - nominal) > 500:
            bad.append(f"window span {span} ms, nominal {nominal}")
    s = run.get("summary")
    if s is None:
        bad.append("no SUMMARY line")
        return bad
    if int(s["send_zc_enomem"]) != 0:
        bad.append(f"send_zc_enomem={s['send_zc_enomem']}")
    if len(run["conns"]) != 8:
        bad.append(f"{len(run['conns'])} CONN lines")
    fb = h["fb"]
    if fb == "on":
        if int(s["send_zc_copied"]) != 8:
            bad.append(f"on: send_zc_copied={s['send_zc_copied']}")
        if int(s["gathered_sends"]) == 0:
            bad.append("on: no gathered sends")
        t5 = run["ticks"].get(5)
        if t5 is None or t5["zc_sends"] != s["zc_sends"]:
            bad.append("on: zero-copy sends after t=5")
        warm_ms = int(w["warmup"]) * 1000 if w else 2000
        for c in run["conns"]:
            lz = c.get("last_zc_ms", "none")
            if lz == "none" or int(lz) >= warm_ms:
                bad.append(f"on: conn {c['idx']} last_zc_ms={lz} >= {warm_ms}")
    elif fb == "off":
        if int(s["gathered_sends"]) != 0:
            bad.append(f"off: gathered_sends={s['gathered_sends']}")
        if int(s["zc_sends"]) == 0:
            bad.append("off: no zero-copy sends")
    else:
        bad.append(f"unknown fb={fb}")
    return bad


def metrics(run):
    w = run["window"]
    span_s = int(w["span_ms"]) / 1000.0
    gb = int(w["bytes"]) / 1e9
    busy = sum(
        int(w["stat_" + f]) for f in ("user", "nice", "system", "irq", "softirq")
    )
    return {
        "thr_gb_per_s": gb / span_s,
        "proc_ns_per_gb": int(w["proc_cpu_ns"]) / gb,
        "guest_ns_per_gb": busy * (1e9 / int(w["clk_tck"])) / gb,
        "proc_cores": int(w["proc_cpu_ns"]) / 1e9 / span_s,
        "refused": sum(int(c.get("refused", 0)) for c in run["conns"]),
    }


def verdict(met, med, floor):
    if abs(med) <= floor:
        return "WITHIN FLOOR (Indeterminate)"
    on_better = (med > 0) == (met in HIGHER_IS_BETTER)
    return "on better (Significant)" if on_better else "off better (Significant)"


def main():
    args = sys.argv[1:]
    max_thr = None
    spec = DEFAULT_SPEC
    while len(args) > 1 and args[0] in ("--max-thr", "--spec"):
        if args[0] == "--max-thr":
            max_thr = float(args[1])
        else:
            spec = args[1]
        args = args[2:]
    if len(args) != 1:
        sys.exit(__doc__)
    runs = parse(args[0])
    if not runs:
        print("no runs found", file=sys.stderr)
        sys.exit(1)
    missing = completeness(runs, expected_rounds(spec))
    for m in missing:
        print(f"INCOMPLETE: {m}")

    rejected = 0
    groups = defaultdict(lambda: defaultdict(dict))  # (phase, size) -> round -> label
    print(f"{'n':>3} {'phase':>7} {'size':>6} {'rnd':>3} {'label':>5} "
          f"{'GB/s':>7} {'proc ns/GB':>11} {'guest ns/GB':>11} {'cores':>5} {'refused':>9}")
    for run in runs:
        h = run["hdr"]
        bad = check(run)
        key = (h["phase"], int(h["size"]))
        rnd = int(h["round"])
        if bad:
            rejected += 1
            print(f"{h['n']:>3} {h['phase']:>7} {h['size']:>6} {rnd:>3} {h['label']:>5} "
                  f"REJECTED: {'; '.join(bad)}")
            groups[key][rnd]["bad"] = True
            continue
        m = metrics(run)
        print(f"{h['n']:>3} {h['phase']:>7} {h['size']:>6} {rnd:>3} {h['label']:>5} "
              f"{m['thr_gb_per_s']:>7.3f} {m['proc_ns_per_gb']:>11.4g} "
              f"{m['guest_ns_per_gb']:>11.4g} {m['proc_cores']:>5.2f} {m['refused']:>9}")
        if max_thr is not None and h["phase"] == "nic" and m["thr_gb_per_s"] > max_thr:
            print(f"    (excluded by --max-thr {max_thr})")
            groups[key][rnd]["excluded"] = True
            continue
        if h["label"] == "off":
            groups[key][rnd].setdefault("off", []).append(m)
        else:
            groups[key][rnd][h["label"]] = m

    control_ok = None
    for key in sorted(groups):
        phase, size = key
        rounds = groups[key]
        used = []
        for rnd in sorted(rounds):
            r = rounds[rnd]
            if r.get("bad") or r.get("excluded") or "on_a" not in r or "on_b" not in r or len(r.get("off", [])) != 2:
                print(f"   {phase} size={size} round {rnd}: not used (rejected, excluded or incomplete run)")
                continue
            used.append(rnd)
        print(f"\n== {phase} size={size}: {len(used)} of {len(rounds)} rounds used")
        print(f"{'round':>5} {'metric':>15} {'on_a':>10} {'on_b':>10} {'off1':>10} "
              f"{'off2':>10} {'on-off':>11} {'|a-b|':>10} {'|o1-o2|':>10}")
        diffs, floors, offspr = defaultdict(list), defaultdict(list), defaultdict(list)
        for rnd in used:
            r = rounds[rnd]
            for met in METRICS:
                a, b = r["on_a"][met], r["on_b"][met]
                o1, o2 = r["off"][0][met], r["off"][1][met]
                d = (a + b) / 2 - (o1 + o2) / 2
                diffs[met].append(d)
                floors[met].append(abs(a - b))
                offspr[met].append(abs(o1 - o2))
                print(f"{rnd:>5} {met:>15} {a:>10.4g} {b:>10.4g} {o1:>10.4g} {o2:>10.4g} "
                      f"{d:>+11.4g} {abs(a - b):>10.4g} {abs(o1 - o2):>10.4g}")
        if not used:
            if phase == "control":
                control_ok = False
            continue
        print(f"-- {phase} size={size}: per-round diff (on - off); floor = max |on_a - on_b|")
        for met in METRICS:
            d = diffs[met]
            floor = max(floors[met])
            med = median(d)
            on_mean = median([(rounds[x]["on_a"][met] + rounds[x]["on_b"][met]) / 2 for x in used])
            note = ""
            over = [x for x, s in zip(used, offspr[met]) if s > floor]
            if over:
                note = f"; |off1-off2| > floor in rounds {over} (max {max(offspr[met]):.4g})"
            print(f"   {met}: median {med:+.4g} ({100 * med / on_mean:+.1f}% of on), "
                  f"range [{min(d):+.4g}, {max(d):+.4g}], floor {floor:.4g} "
                  f"-> {verdict(met, med, floor)}{note}")
        if phase == "control":
            med = median(diffs["thr_gb_per_s"])
            control_ok = med > 0 and med > max(floors["thr_gb_per_s"])

    print()
    if control_ok is None:
        print("CONTROL: no control phase in log -> NIC result NOT INTERPRETABLE")
        control_ok = False
    elif control_ok:
        print("CONTROL: PASS (on faster than off over loopback by more than the floor)")
    else:
        print("CONTROL: FAIL -> NIC result NOT INTERPRETABLE")
    if missing:
        print(f"log INCOMPLETE: {len(missing)} problem(s), listed at the top", file=sys.stderr)
    if rejected:
        print(f"{rejected} run(s) REJECTED", file=sys.stderr)
    if missing or rejected:
        sys.exit(1)
    if not control_ok:
        sys.exit(2)


if __name__ == "__main__":
    main()
