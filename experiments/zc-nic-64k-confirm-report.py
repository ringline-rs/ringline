#!/usr/bin/env python3
"""RINGLINE-169: report for a zc-nic-64k-confirm.toml run.

Reads the sender's run.log and prints, per phase and size: per-run metrics
over the measured window, per-round paired differences (mean of the round's
two `on` runs minus mean of its two `off` runs), their median and range, the
noise floor (the largest per-round |on_a - on_b|) and one claim per metric.
It also prints |off1 - off2| per round and flags a round where it exceeds
the floor.

Phases (from the spec): preflight (one run per arm at 65536 and 32768 B,
paced; checked and printed, not compared), control (loopback, 16384 B,
unpaced, default slab) and nic (65536 and 32768 B, paced, `send_slab_slots`
from the spec).

Metrics per run, over the WINDOW (the probe's snapshots at t=warmup and
t=secs):
  thr_gb_per_s     window bytes / span  (GB/s, decimal; a check here)
  proc_ns_per_gb   CLOCK_PROCESS_CPUTIME_ID delta / (window bytes / 1e9)
  guest_ns_per_gb  sending guest (user+nice+system+irq+softirq)
                   * (1e9 / clk_tck) / (window bytes / 1e9)
  rguest_ns_per_gb the same for the receiving guest (the sink's STATADDR),
                   when the WINDOW line has rstat=ok; a round whose runs do
                   not all have it is left out of this metric only
Also per run: rate (window rate / the spec's rate), proc_cores, refused
(sum of the CONN lines' refused counts), peak_held_guards and
wpace_lost_ms (pacing time lost in the window).

A run is rejected, and the script exits 1 after printing, when:
  rc != 0; no WINDOW line, or its span or bytes are zero, or the span is
  more than 500 ms off secs - warmup; send_zc_enomem != 0; fewer than 8
  CONN lines; arm check failed:
    on:  send_zc_copied = 8, gathered_sends > 0, zc_sends equal at t=5 and
         at the end, and every connection's last_zc_ms < warmup * 1000;
    off: gathered_sends = 0 and zc_sends > 0; on the NIC and in the
         preflight also refused = 0;
  off rate (nic and preflight): window rate outside [rate_lo, rate_hi] x
  rate from the spec's [params].
These are the rules stated in the context description before the run. A
round with a rejected or missing run is not used for any metric; the
number of rounds used is printed. A NIC size with fewer than MIN_ROUNDS (6)
usable rounds gets Indeterminate claims only, and the 64 KiB prediction is
printed NOT DECIDED.

A NIC or preflight run whose WINDOW line lacks rstat=ok (the receiving
guest's /proc/stat was not read) is not rejected: its round still counts
for every other metric and is left out of rguest_ns_per_gb only. The run
is listed as NO RSTAT and the script exits 1.

The log must also be complete: 4 preflight runs, the control with
`control_rounds` rounds and the NIC phase at 65536 and 32768 B with
`rounds` rounds each, every round holding its four runs. A missing phase,
size, round or run is reported and the script exits 1.

Control verdict: the loopback control passes only if the median paired
throughput difference (on - off) is positive and larger than the control's
floor. When it fails, the NIC result is printed but marked NOT
INTERPRETABLE, and the script exits 2 (unless a run was rejected: 1).

Usage: zc-nic-64k-confirm-report.py [--spec PATH] run.log
Exit: 0 ok; 1 a run was rejected or off rate, a NIC or preflight run has
no rstat=ok, the log is incomplete or has no runs; 2 control failed.
"""

import os
import sys
import tomllib
from collections import defaultdict
from statistics import median

METRICS = ("thr_gb_per_s", "proc_ns_per_gb", "guest_ns_per_gb", "rguest_ns_per_gb")
HIGHER_IS_BETTER = {"thr_gb_per_s"}
LABELS = ("on_a", "on_b", "off", "off")
NIC_SIZES = (65536, 32768)
MIN_ROUNDS = 6
DEFAULT_SPEC = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "zc-nic-64k-confirm.toml")


def load_params(spec_path):
    with open(spec_path, "rb") as f:
        return tomllib.load(f)["params"]


def expected_rounds(params):
    """(phase, size) -> number of rounds the spec runs."""
    rounds, control = int(params["rounds"]), int(params["control_rounds"])
    exp = {("control", 16384): control}
    for size in NIC_SIZES:
        exp[("nic", size)] = rounds
    return exp


def completeness(runs, expect):
    """Return a list of what is missing from the log, or unexpected in it."""
    seen = defaultdict(lambda: defaultdict(list))
    pre = defaultdict(list)
    for run in runs:
        h = run["hdr"]
        if h["phase"] == "preflight":
            pre[int(h["size"])].append(h["label"])
            continue
        seen[(h["phase"], int(h["size"]))][int(h["round"])].append(h["label"])
    bad = []
    for size in NIC_SIZES:
        if sorted(pre.get(size, [])) != ["off", "on"]:
            bad.append(f"preflight size={size}: runs {sorted(pre.get(size, []))}, expected ['off', 'on']")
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
            cur = {"hdr": kv(line), "conns": [], "ticks": {}}
            runs.append(cur)
            continue
        if cur is None:
            continue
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
    return runs


def rate_ratio(run, params):
    w = run["window"]
    return int(w["bytes"]) / (int(w["span_ms"]) / 1000.0) / float(params["rate"])


def check(run, params):
    """Return a list of reasons the run is rejected (empty if it is good)."""
    h = run["hdr"]
    bad = []
    if run.get("rc") is None:
        bad.append("no RC line")
    elif run["rc"] != 0:
        bad.append(f"rc={run['rc']}")
    w = run.get("window")
    window_ok = False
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
        else:
            window_ok = True
    paced = h["phase"] in ("nic", "preflight")
    if paced and window_ok:
        r = rate_ratio(run, params)
        if not float(params["rate_lo"]) <= r <= float(params["rate_hi"]):
            bad.append(f"OFF RATE: {r:.5f} x target, band "
                       f"[{params['rate_lo']}, {params['rate_hi']}]")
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
        refused = sum(int(c.get("refused", 0)) for c in run["conns"])
        if paced and refused != 0:
            bad.append(f"off: refused={refused}")
    else:
        bad.append(f"unknown fb={fb}")
    return bad


BUSY = ("user", "nice", "system", "irq", "softirq")


def metrics(run, params):
    w = run["window"]
    s = run["summary"]
    span_s = int(w["span_ms"]) / 1000.0
    gb = int(w["bytes"]) / 1e9
    jiffy_ns = 1e9 / int(w["clk_tck"])
    busy = sum(int(w["stat_" + f]) for f in BUSY)
    m = {
        "thr_gb_per_s": gb / span_s,
        "proc_ns_per_gb": int(w["proc_cpu_ns"]) / gb,
        "guest_ns_per_gb": busy * jiffy_ns / gb,
        "proc_cores": int(w["proc_cpu_ns"]) / 1e9 / span_s,
        "refused": sum(int(c.get("refused", 0)) for c in run["conns"]),
        "peak_held": s.get("peak_held_guards", "?"),
        "lost_ms": w.get("pace_lost_ms", "?"),
        "rate": rate_ratio(run, params) if run["hdr"]["phase"] != "control" else None,
    }
    if w.get("rstat") == "ok":
        # Same clk_tck assumed on both guests (same image).
        m["rguest_ns_per_gb"] = sum(int(w["rstat_" + f]) for f in BUSY) * jiffy_ns / gb
    return m


def claim(met, med, floor, n_used, min_rounds):
    if n_used < min_rounds:
        return f"Indeterminate ({n_used} rounds, fewer than {MIN_ROUNDS})"
    if abs(med) <= floor:
        return "Indeterminate (within floor)"
    on_better = (med > 0) == (met in HIGHER_IS_BETTER)
    return "Significant, on better" if on_better else "Significant, off better"


def fmt(v, spec):
    return format(v, spec) if isinstance(v, float) else str(v)


def main():
    args = sys.argv[1:]
    spec = DEFAULT_SPEC
    if len(args) == 3 and args[0] == "--spec":
        spec, args = args[1], args[2:]
    if len(args) != 1:
        sys.exit(__doc__)
    params = load_params(spec)
    runs = parse(args[0])
    if not runs:
        print("no runs found", file=sys.stderr)
        sys.exit(1)
    missing = completeness(runs, expected_rounds(params))
    for m in missing:
        print(f"INCOMPLETE: {m}")

    rejected = 0
    off_rate = 0
    no_rstat = []
    groups = defaultdict(lambda: defaultdict(dict))  # (phase, size) -> round -> label
    print(f"target rate {float(params['rate']) / 1e9:.3f} GB/s, band "
          f"[{params['rate_lo']}, {params['rate_hi']}]; slab {params['slab']} (nic, preflight); "
          f"slot {params['slot']} B")
    print(f"{'n':>3} {'phase':>9} {'size':>6} {'rnd':>3} {'label':>5} {'GB/s':>7} {'rate':>7} "
          f"{'proc ns/GB':>11} {'guest ns/GB':>11} {'rguest':>11} {'cores':>5} "
          f"{'refused':>8} {'peak':>5} {'lost':>5}")
    for run in runs:
        h = run["hdr"]
        bad = check(run, params)
        key = (h["phase"], int(h["size"]))
        rnd = int(h["round"])
        if bad:
            rejected += 1
            off_rate += any(b.startswith("OFF RATE") for b in bad)
            print(f"{h['n']:>3} {h['phase']:>9} {h['size']:>6} {rnd:>3} {h['label']:>5} "
                  f"REJECTED: {'; '.join(bad)}")
            if h["phase"] != "preflight":
                groups[key][rnd]["bad"] = True
            continue
        m = metrics(run, params)
        if h["phase"] in ("nic", "preflight") and "rguest_ns_per_gb" not in m:
            no_rstat.append(f"{h['n']} {h['phase']} size={h['size']} round {rnd} {h['label']}")
        rate = f"{m['rate']:.4f}" if m["rate"] is not None else "-"
        print(f"{h['n']:>3} {h['phase']:>9} {h['size']:>6} {rnd:>3} {h['label']:>5} "
              f"{m['thr_gb_per_s']:>7.4f} {rate:>7} {m['proc_ns_per_gb']:>11.4g} "
              f"{m['guest_ns_per_gb']:>11.4g} {fmt(m.get('rguest_ns_per_gb', '-'), '.4g'):>11} "
              f"{m['proc_cores']:>5.2f} {m['refused']:>8} {m['peak_held']:>5} {m['lost_ms']:>5}")
        if h["phase"] == "preflight":
            continue
        if h["label"] == "off":
            groups[key][rnd].setdefault("off", []).append(m)
        else:
            groups[key][rnd][h["label"]] = m

    control_ok = None
    claims = []
    for key in sorted(groups, key=lambda k: (k[0] != "control", -k[1])):
        phase, size = key
        rounds = groups[key]
        used = []
        for rnd in sorted(rounds):
            r = rounds[rnd]
            if r.get("bad") or "on_a" not in r or "on_b" not in r or len(r.get("off", [])) != 2:
                print(f"   {phase} size={size} round {rnd}: not used (rejected or incomplete run)")
                continue
            used.append(rnd)
        print(f"\n== {phase} size={size}: {len(used)} of {len(rounds)} rounds used")
        print(f"{'round':>5} {'metric':>16} {'on_a':>10} {'on_b':>10} {'off1':>10} "
              f"{'off2':>10} {'on-off':>11} {'|a-b|':>10} {'|o1-o2|':>10}")
        diffs, floors, offspr, mused = (defaultdict(list) for _ in range(4))
        for rnd in used:
            r = rounds[rnd]
            for met in METRICS:
                four = [r["on_a"], r["on_b"], r["off"][0], r["off"][1]]
                if any(met not in x for x in four):
                    continue
                a, b, o1, o2 = (x[met] for x in four)
                d = (a + b) / 2 - (o1 + o2) / 2
                diffs[met].append(d)
                floors[met].append(abs(a - b))
                offspr[met].append(abs(o1 - o2))
                mused[met].append(rnd)
                print(f"{rnd:>5} {met:>16} {a:>10.4g} {b:>10.4g} {o1:>10.4g} {o2:>10.4g} "
                      f"{d:>+11.4g} {abs(a - b):>10.4g} {abs(o1 - o2):>10.4g}")
        if not used:
            if phase == "control":
                control_ok = False
            continue
        print(f"-- {phase} size={size}: per-round diff (on - off); floor = max |on_a - on_b|")
        for met in METRICS:
            d = diffs[met]
            if not d:
                print(f"   {met}: no rounds with this metric")
                if phase == "nic":
                    claims.append((size, met, None, None, None, 0, "Indeterminate (not measured)"))
                continue
            rr = mused[met]
            floor = max(floors[met])
            med = median(d)
            on_med = median([(rounds[x]["on_a"][met] + rounds[x]["on_b"][met]) / 2 for x in rr])
            pct = 100 * med / on_med
            note = ""
            over = [x for x, s in zip(rr, offspr[met]) if s > floor]
            if over:
                note = f"; |off1-off2| > floor in rounds {over} (max {max(offspr[met]):.4g})"
            c = claim(met, med, floor, len(rr), MIN_ROUNDS if phase == "nic" else 1)
            print(f"   {met}: median {med:+.4g} ({pct:+.1f}% of on), "
                  f"range [{min(d):+.4g}, {max(d):+.4g}], floor {floor:.4g}, "
                  f"{len(rr)} rounds -> {c}{note}")
            if phase == "nic":
                claims.append((size, met, med, pct, floor, len(rr), c))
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

    print(f"\nClaims (nic, slot {params['slot']} B; positive = on costs more):")
    for size, met, med, pct, floor, n, c in claims:
        if med is None:
            print(f"   {size:>6} {met}: {c}")
        else:
            print(f"   {size:>6} {met}: median on-off {med:+.4g} ({pct:+.1f}% of on), "
                  f"floor {floor:.4g}, {n} rounds x 4 runs: {c}")
    for size, met, med, pct, floor, n, c in claims:
        if size == 65536 and met == "proc_ns_per_gb" and med is not None:
            held = c.startswith("Significant, off better") and pct >= 10.0
            if n < MIN_ROUNDS:
                verdict = "NOT DECIDED"
            else:
                verdict = "HELD" if held else "NOT HELD"
            print(f"\nPrediction at 64 KiB (off >= 10% less process CPU/GB, beyond the floor): "
                  f"{verdict} ({pct:+.1f}%, {c})")

    if missing:
        print(f"log INCOMPLETE: {len(missing)} problem(s), listed at the top", file=sys.stderr)
    if rejected:
        print(f"{rejected} run(s) REJECTED ({off_rate} off rate)", file=sys.stderr)
    for r in no_rstat:
        print(f"NO RSTAT: run {r} (left out of rguest_ns_per_gb only)")
    if no_rstat:
        print(f"{len(no_rstat)} NIC or preflight run(s) without rstat=ok", file=sys.stderr)
    if missing or rejected or no_rstat:
        sys.exit(1)
    if not control_ok:
        sys.exit(2)


if __name__ == "__main__":
    main()
