#!/usr/bin/env python3
"""RINGLINE-169 and RINGLINE-192: report for a zc-nic-64k-confirm.toml or a
zc-nic-size-sweep.toml run.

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

Sweep mode (RINGLINE-192): a spec whose [params] has `sizes` and `rates`
(zc-nic-size-sweep.toml). Then:
  - the NIC sizes are the spec's `sizes`, and each paced run's target rate
    is the `rate=` of its `== RUN` header (the rate the ladder chose);
  - preflight runs are not rejected: they are judged by the spec's gate,
    which this script applies again (rc 0, send_zc_enomem 0, window rate
    within the band of the rung's rate, refused_win 0, peak_held_win * 2 <=
    `refuse_at`; `on` send_zc_copied 8 and gathered > 0; `off` gathered 0)
    to derive the rate and sizes the ladder rule gives: the first rung,
    highest rate first, at which every size passes; if none (every rung
    run), the sizes of `drop_order` are dropped one at a time, in order,
    and after each drop the highest rate at which every remaining size
    passed is used, if any. Held guards and refusals are counted from
    t=warmup on (the probe's WINDOW `peak_held_win` and `refused_win`), so
    the unpaced start of a run does not count; the whole-run values are
    printed as information. The result must match the log's `RATE CHOSEN`
    line, and the rungs run must be the ones the rule needed; otherwise the
    script exits 1;
  - a size dropped by that rule is reported Indeterminate (not measured:
    dropped by the ladder rule) for every metric, and the script exits 3
    when nothing else is wrong;
  - an `off` NIC run is rejected when refused_win != 0 (refusals in the
    window); a NIC run whose peak_held_win exceeds refuse_at / 2 is kept
    and listed as MARGIN LOST;
  - per run, `held_first` and `held_last`: the most guards TICK lines show
    held in the first and in the second half of the window, so a level that
    still rises at the end of `off` runs shows;
  - two more metrics, reported with the same statistic: pace_wakes_per_gb
    (the probe's pacing sleeps over the window, per GB) and vcsw_per_gb (the
    process's voluntary context switches over the window, per GB);
  - per size and arm: the range of rate, refusals, peak held guards,
    pacer wake-ups, pace_lost_ms and process cores over every run;
  - the prediction of RINGLINE-192 is evaluated (see `sweep_prediction`).

Usage: zc-nic-64k-confirm-report.py [--spec PATH] run.log
Exit: 0 ok; 1 a run was rejected or off rate, a NIC or preflight run has
no rstat=ok, the log is incomplete or has no runs, (sweep mode) the
ladder's choice does not match the rule, or PREFLIGHT FAILED; 2 control
failed; 3 (sweep mode) a size was dropped by the ladder rule, or has fewer
than MIN_ROUNDS usable rounds, and nothing else is wrong. In sweep mode
`PREDICTION: HELD` is printed only with every size measured with at least
MIN_ROUNDS rounds, the control passed and P1 to P5 all met.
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


def sweep_mode(params):
    return "sizes" in params and "rates" in params


def nic_sizes(params):
    if sweep_mode(params):
        return tuple(int(x) for x in params["sizes"].split())
    return NIC_SIZES


def expected_rounds(params, sizes):
    """(phase, size) -> number of rounds the spec runs."""
    rounds, control = int(params["rounds"]), int(params["control_rounds"])
    exp = {("control", 16384): control}
    for size in sizes:
        exp[("nic", size)] = rounds
    return exp


def gate_reasons(run, params):
    """Why a sweep-mode preflight run fails the spec's gate (empty: passes)."""
    bad = []
    if run.get("rc") != 0:
        bad.append(f"rc={run.get('rc')}")
    w, s = run.get("window"), run.get("summary")
    if w is None or s is None:
        return bad + ["no WINDOW or SUMMARY"]
    if int(w.get("span_ms", 0)) == 0:
        return bad + ["zero window"]
    if int(s["send_zc_enomem"]) != 0:
        bad.append(f"send_zc_enomem={s['send_zc_enomem']}")
    r = rate_ratio(run, params)
    if not float(params["rate_lo"]) <= r <= float(params["rate_hi"]):
        bad.append(f"rate {r:.5f}")
    if "refused_win" not in w or "peak_held_win" not in w:
        return bad + ["WINDOW has no refused_win or peak_held_win"]
    if int(w["refused_win"]):
        bad.append(f"refused_win={w['refused_win']}")
    peak = int(w["peak_held_win"])
    if peak * 2 > int(params["refuse_at"]):
        bad.append(f"peak_held_win={peak} > {params['refuse_at']}/2")
    if run["hdr"]["fb"] == "on":
        if int(s["send_zc_copied"]) != 8 or int(s["gathered_sends"]) == 0:
            bad.append(f"on: send_zc_copied={s['send_zc_copied']} gathered={s['gathered_sends']}")
    elif int(s["gathered_sends"]) != 0:
        bad.append(f"off: gathered={s['gathered_sends']}")
    return bad


def ladder(runs, params):
    """Apply the ladder rule to the preflight runs.

    Returns (choice, problems, table): choice is (rate, sizes, dropped) or
    None, with dropped a tuple of the sizes dropped (empty if none);
    problems lists rungs that are incomplete or were run when the rule did
    not need them; table maps (rate, size) to pass/fail."""
    rates = [int(x) for x in params["rates"].split()]
    sizes = nic_sizes(params)
    by = defaultdict(list)
    for run in runs:
        h = run["hdr"]
        if h["phase"] == "preflight":
            by[(int(h["rate"]), int(h["size"]))].append(run)
    table, problems, tried = {}, [], []
    choice = None
    for rate in rates:
        if not any((rate, sz) in by for sz in sizes):
            break
        tried.append(rate)
        for sz in sizes:
            rr = by.get((rate, sz), [])
            if sorted(r["hdr"]["label"] for r in rr) != ["off", "on"]:
                problems.append(f"preflight rate={rate} size={sz}: runs "
                                f"{sorted(r['hdr']['label'] for r in rr)}, expected ['off', 'on']")
                table[(rate, sz)] = False
                continue
            table[(rate, sz)] = not any(gate_reasons(r, params) for r in rr)
        if all(table[(rate, sz)] for sz in sizes):
            choice = (rate, sizes, ())
            break
    if choice is None:
        if tried != rates:
            problems.append(f"preflight: rungs {tried} run, but no rung passed every size "
                            f"and the ladder is {rates}")
        keep, dropped = list(sizes), []
        for drop in (int(x) for x in params["drop_order"].split()):
            keep = [sz for sz in keep if sz != drop]
            dropped.append(drop)
            for rate in tried:
                if all(table.get((rate, sz)) for sz in keep):
                    choice = (rate, tuple(keep), tuple(dropped))
                    break
            if choice is not None:
                break
    extra = sorted(set(r for r, _ in by) - set(tried))
    if extra:
        problems.append(f"preflight: rungs {extra} run after the ladder should have stopped")
    return choice, problems, table


def completeness(runs, expect, params):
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
    for size in () if sweep_mode(params) else NIC_SIZES:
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
    """Split the log into runs, one per `== RUN` header, and return them
    with the log's `RATE CHOSEN` line's fields (empty if it has none)."""
    runs = []
    chosen = {}
    cur = None
    for line in open(path):
        line = line.rstrip("\n")
        if line.startswith("RATE CHOSEN "):
            chosen = kv(line)
            continue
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
    return runs, chosen


def rate_ratio(run, params):
    w = run["window"]
    rate = float(run["hdr"]["rate"] if "rate" in run["hdr"] else params["rate"])
    return int(w["bytes"]) / (int(w["span_ms"]) / 1000.0) / rate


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
        if "refused_win" in (w or {}):
            refused, what = int(w["refused_win"]), "refused_win"
        else:  # RINGLINE-169 logs: the whole run
            refused, what = sum(int(c.get("refused", 0)) for c in run["conns"]), "refused"
        if paced and refused != 0:
            bad.append(f"off: {what}={refused}")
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
        "wakes": w.get("pace_wakes", "?"),
        "peak_win": w.get("peak_held_win", "?"),
        "refused_win": w.get("refused_win", "?"),
    }
    first, last = held_halves(run)
    m["held_first"], m["held_last"] = first, last
    if "pace_wakes" in w:
        m["pace_wakes_per_gb"] = int(w["pace_wakes"]) / gb
        m["vcsw_per_gb"] = int(w["nvcsw"]) / gb
    if w.get("rstat") == "ok":
        # Same clk_tck assumed on both guests (same image).
        m["rguest_ns_per_gb"] = sum(int(w["rstat_" + f]) for f in BUSY) * jiffy_ns / gb
    return m


def held_halves(run):
    """The most guards TICK lines show held in the first and the second
    half of the window (t=warmup+1 .. secs), or "?" without them."""
    w = run.get("window") or {}
    if "warmup" not in w:
        return "?", "?"
    lo, hi = int(w["warmup"]) + 1, int(w["secs"])
    mid = (lo + hi) // 2
    def mx(a, b):
        vals = [int(run["ticks"][t]["held"]) for t in range(a, b + 1)
                if t in run["ticks"] and "held" in run["ticks"][t]]
        return max(vals) if vals else "?"
    return mx(lo, mid), mx(mid + 1, hi)


def claim(met, med, floor, n_used, min_rounds):
    if n_used < min_rounds:
        return f"Indeterminate ({n_used} rounds, fewer than {MIN_ROUNDS})"
    if abs(med) <= floor:
        return "Indeterminate (within floor)"
    on_better = (med > 0) == (met in HIGHER_IS_BETTER)
    return "Significant, on better" if on_better else "Significant, off better"


def run_fields(run, params):
    """Rate, refusals, peak held guards and pacer wake-ups of a run, for a
    REJECTED line (whatever of them the log has)."""
    w, s = run.get("window"), run.get("summary") or {}
    out = []
    if w and int(w.get("span_ms", 0)) > 0 and run["hdr"]["phase"] != "control":
        out.append(f"rate={rate_ratio(run, params):.5f}")
    if w:
        out.append(f"refused_win={w.get('refused_win', '?')}")
        out.append(f"peak_held_win={w.get('peak_held_win', '?')}")
    out.append(f"refused={sum(int(c.get('refused', 0)) for c in run['conns'])}")
    out.append(f"peak_held_guards={s.get('peak_held_guards', '?')}")
    if w:
        out.append(f"pace_wakes={w.get('pace_wakes', '?')}")
    return " ".join(out)


def sweep_prediction(proc, sizes, control_ok):
    """RINGLINE-192's prediction, from the process-CPU claims per size.

    proc: size -> (med, pct, floor, n, claim, floor_pct) for a measured
    size. pct is the median per-round difference (on - off) as a percent of
    the median per-round mean of the two `on` runs (positive: off uses
    less); floor_pct is the floor as a percent of the same median.
    Parts: P1 64 KiB Significant, off better; P2 48 KiB the same; P3 the
    saving in percent falls with size: pct lower at each smaller measured
    size with at least MIN_ROUNDS rounds than at the next larger one; P4
    16 KiB Indeterminate, or Significant with on better; P5 (low
    confidence) 32 KiB saving below 48 KiB's. Each step of P3 is also
    printed against the sum of the two sizes' floors in percent: a step
    no larger than that sum is within noise, whichever way it goes.
    Verdict: NOT INTERPRETABLE if the control failed or did not run;
    otherwise REFUTED if P1 is NOT MET or P3 is NOT MET; otherwise NOT
    REFUTED, NOT FULLY
    DECIDED if a size is not measured with MIN_ROUNDS rounds; otherwise
    HELD only if P1 to P5 are all met, else NOT REFUTED, NOT FULLY MET."""
    def ok(size):
        v = proc.get(size)
        return v is not None and v[3] >= MIN_ROUNDS

    lines, refuted, unmet = [], False, False

    def part(name, size, want):
        nonlocal unmet
        if not ok(size):
            lines.append(f"   {name} ({size} B): NOT DECIDED (not measured or fewer than "
                         f"{MIN_ROUNDS} rounds)")
            unmet = True
            return None
        c = proc[size][4]
        good = want(c)
        lines.append(f"   {name} ({size} B): {'met' if good else 'NOT MET'} "
                     f"({proc[size][1]:+.1f}% of on, floor {proc[size][5]:.1f}%, {c})")
        unmet |= not good
        return good

    p1 = part("P1 off saves at 64 KiB beyond the floor", 65536,
              lambda c: c.startswith("Significant, off better"))
    refuted |= p1 is False
    part("P2 off saves at 48 KiB beyond the floor", 49152,
         lambda c: c.startswith("Significant, off better"))
    meas = [sz for sz in sorted(sizes, reverse=True) if ok(sz)]
    if len(meas) < 2:
        lines.append("   P3 saving falls with size: NOT DECIDED (fewer than 2 sizes measured)")
        unmet = True
    else:
        pcts = [proc[sz][1] for sz in meas]
        falls = all(a > b for a, b in zip(pcts, pcts[1:]))
        seq = ", ".join(f"{sz}: {p:+.1f}%" for sz, p in zip(meas, pcts))
        lines.append(f"   P3 saving falls with size: {'met' if falls else 'NOT MET -> refutes'} ({seq})")
        for big, small in zip(meas, meas[1:]):
            step = proc[big][1] - proc[small][1]
            fsum = proc[big][5] + proc[small][5]
            lines.append(f"      step {big} -> {small}: {step:+.1f} points "
                         f"({'falls' if step > 0 else 'REVERSED'}), floors {proc[big][5]:.1f}% + "
                         f"{proc[small][5]:.1f}% = {fsum:.1f}%: "
                         f"{'exceeds the floors' if abs(step) > fsum else 'within the floors (noise)'}")
        refuted |= not falls
        unmet |= not falls
    part("P4 no saving beyond the floor at 16 KiB, or on uses less", 16384,
         lambda c: c.startswith("Indeterminate") or c.startswith("Significant, on better"))
    if ok(32768) and ok(49152):
        lo = proc[32768][1] < proc[49152][1]
        lines.append(f"   P5 (low confidence) 32 KiB saving below 48 KiB's: {'met' if lo else 'NOT MET'}")
        unmet |= not lo
    else:
        lines.append("   P5 (low confidence) 32 KiB saving below 48 KiB's: NOT DECIDED")
        unmet = True
    missing = [sz for sz in sizes if not ok(sz)]
    if missing:
        lines.append(f"   not measured with {MIN_ROUNDS} rounds: {missing}")
    if not control_ok:
        lines.append("   control failed or did not run: the NIC result is not interpretable")
    if not control_ok:
        verdict = "NOT INTERPRETABLE (control failed)"
    elif refuted:
        verdict = "REFUTED"
    elif missing:
        verdict = "NOT REFUTED, NOT FULLY DECIDED"
    elif unmet:
        verdict = "NOT REFUTED, NOT FULLY MET"
    else:
        verdict = "HELD"
    return verdict, lines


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
    sweep = sweep_mode(params)
    runs, chosen = parse(args[0])
    if not runs:
        print("no runs found", file=sys.stderr)
        sys.exit(1)
    sizes = nic_sizes(params)
    dropped = ()
    missing = []
    preflight_failed = False
    if sweep:
        choice, lproblems, table = ladder(runs, params)
        rates = [int(x) for x in params["rates"].split()]
        print(f"ladder {[r / 1e9 for r in rates]} GB/s, gate: refused_win 0, peak_held_win * 2 <= "
              f"{params['refuse_at']}, holdcap {params['holdcap']}")
        for rate in rates:
            row = [f"{sz}={'pass' if table[(rate, sz)] else 'FAIL'}"
                   for sz in sizes if (rate, sz) in table]
            if row:
                print(f"   rung {rate / 1e9:.3f} GB/s: {' '.join(row)}")
        missing += lproblems
        log_choice = None
        if chosen:
            log_choice = (int(chosen["rate"]),
                          tuple(int(x) for x in chosen["sizes"].split(",") if x))
        if choice is None:
            print("LADDER: no rate passes (rule gives no choice): PREFLIGHT FAILED")
            preflight_failed = True
            if log_choice is not None:
                missing.append(f"log chose {log_choice}, the rule gives none")
            sizes = ()
        else:
            rate, csizes, dropped = choice
            print(f"LADDER: rule gives rate {rate / 1e9:.3f} GB/s, sizes {list(csizes)}"
                  + (f", {list(dropped)} dropped" if dropped else ""))
            if log_choice != (rate, csizes):
                missing.append(f"log RATE CHOSEN {log_choice}, the rule gives {(rate, csizes)}")
            sizes = csizes
    missing += completeness(runs, expected_rounds(params, sizes), params)
    for m in missing:
        print(f"INCOMPLETE: {m}")

    rejected = 0
    off_rate = 0
    no_rstat = []
    margin_lost = []
    groups = defaultdict(lambda: defaultdict(dict))  # (phase, size) -> round -> label
    perarm = defaultdict(list)  # (size, on|off) -> [metrics] (nic runs)
    target = (f"{float(params['rate']) / 1e9:.3f} GB/s" if not sweep
              else "each run's own rate (header)")
    print(f"target rate {target}, band "
          f"[{params['rate_lo']}, {params['rate_hi']}]; slab {params['slab']} (nic, preflight); "
          f"slot {params['slot']} B")
    print(f"{'n':>3} {'phase':>9} {'size':>6} {'rnd':>3} {'label':>5} {'GB/s':>7} {'rate':>7} "
          f"{'proc ns/GB':>11} {'guest ns/GB':>11} {'rguest':>11} {'cores':>5} "
          f"{'refused':>8} {'peak':>5} {'lost':>5}"
          + (f" {'wakes':>7} {'pk_win':>6} {'rf_win':>6} {'held1':>6} {'held2':>6}" if sweep else ""))
    for run in runs:
        h = run["hdr"]
        if sweep and h["phase"] == "preflight":
            g = gate_reasons(run, params)
            print(f"{h['n']:>3} {h['phase']:>9} {h['size']:>6} {int(h['round']):>3} {h['label']:>5} "
                  f"rate={int(h['rate']) / 1e9:.3f} GB/s {run_fields(run, params)} gate "
                  + ("pass" if not g else "FAIL: " + "; ".join(g)))
            continue
        bad = check(run, params)
        key = (h["phase"], int(h["size"]))
        rnd = int(h["round"])
        if bad:
            rejected += 1
            off_rate += any(b.startswith("OFF RATE") for b in bad)
            print(f"{h['n']:>3} {h['phase']:>9} {h['size']:>6} {rnd:>3} {h['label']:>5} "
                  f"REJECTED: {'; '.join(bad)} [{run_fields(run, params)}]")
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
              f"{m['proc_cores']:>5.2f} {m['refused']:>8} {m['peak_held']:>5} {m['lost_ms']:>5}"
              + (f" {m['wakes']:>7} {m['peak_win']:>6} {m['refused_win']:>6} "
                 f"{m['held_first']:>6} {m['held_last']:>6}" if sweep else ""))
        if (sweep and h["phase"] == "nic" and m["peak_win"] != "?"
                and int(m["peak_win"]) * 2 > int(params["refuse_at"])):
            margin_lost.append(f"{h['n']} size={h['size']} round {rnd} {h['label']} "
                               f"peak_held_win={m['peak_win']}")
        if h["phase"] == "preflight":
            continue
        if h["phase"] == "nic":
            perarm[(int(h["size"]), "on" if h["fb"] == "on" else "off")].append(m)
        if h["label"] == "off":
            groups[key][rnd].setdefault("off", []).append(m)
        else:
            groups[key][rnd][h["label"]] = m

    control_ok = None
    claims = []
    metrics_list = METRICS + (("pace_wakes_per_gb", "vcsw_per_gb") if sweep else ())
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
            for met in metrics_list:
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
        for met in metrics_list:
            d = diffs[met]
            if not d:
                print(f"   {met}: no rounds with this metric")
                if phase == "nic":
                    claims.append((size, met, None, None, None, 0,
                                   "Indeterminate (not measured)", None))
                continue
            rr = mused[met]
            floor = max(floors[met])
            med = median(d)
            on_med = median([(rounds[x]["on_a"][met] + rounds[x]["on_b"][met]) / 2 for x in rr])
            # nan when the median of `on` is 0 (pace wake-ups, unpaced).
            pct = 100 * med / on_med if on_med else float("nan")
            note = ""
            over = [x for x, s in zip(rr, offspr[met]) if s > floor]
            if over:
                note = f"; |off1-off2| > floor in rounds {over} (max {max(offspr[met]):.4g})"
            c = claim(met, med, floor, len(rr), MIN_ROUNDS if phase == "nic" else 1)
            print(f"   {met}: median {med:+.4g} ({pct:+.1f}% of on), "
                  f"range [{min(d):+.4g}, {max(d):+.4g}], floor {floor:.4g}, "
                  f"{len(rr)} rounds -> {c}{note}")
            if phase == "nic":
                claims.append((size, met, med, pct, floor, len(rr), c,
                               100 * floor / on_med if on_med else float("nan")))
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

    if sweep:
        print("\nPer size and arm, every accepted NIC run (rejected runs are listed above):")
        for (size, arm), ms in sorted(perarm.items(), key=lambda k: (-k[0][0], k[0][1])):
            def rng(key, f="{:.0f}"):
                vals = [float(m[key]) for m in ms if m.get(key) not in (None, "?")]
                return f"{f.format(min(vals))}-{f.format(max(vals))}" if vals else "?"
            print(f"   {size:>6} {arm:>3}: {len(ms)} runs, rate {rng('rate', '{:.5f}')}, "
                  f"refused_win {rng('refused_win')}, refused (whole run) {rng('refused')}, "
                  f"peak_held_win {rng('peak_win')}, peak_held (whole run) {rng('peak_held')}, "
                  f"held first/second half of window {rng('held_first')} / {rng('held_last')}, "
                  f"pace_wakes {rng('wakes')}, pace_lost_ms {rng('lost_ms')}, "
                  f"cores {rng('proc_cores', '{:.2f}')}")
        for d in dropped:
            for met in metrics_list:
                claims.append((d, met, None, None, None, 0,
                               "Indeterminate (not measured: dropped by the ladder rule)", None))
        for sz in nic_sizes(params):
            if sz not in sizes and sz not in dropped:
                for met in metrics_list:
                    claims.append((sz, met, None, None, None, 0,
                                   "Indeterminate (not measured: no ladder rate passed)", None))
        for ml in margin_lost:
            print(f"MARGIN LOST: run {ml} > {params['refuse_at']}/2 without a refusal "
                  f"(kept; the factor-of-two margin was lost)")

    print(f"\nClaims (nic, slot {params['slot']} B; positive = on costs more):")
    for size, met, med, pct, floor, n, c, _ in claims:
        if med is None:
            print(f"   {size:>6} {met}: {c}")
        else:
            print(f"   {size:>6} {met}: median on-off {med:+.4g} ({pct:+.1f}% of on), "
                  f"floor {floor:.4g}, {n} rounds x 4 runs: {c}")
    if sweep:
        proc = {sz: (med, pct, floor, n, c, fp) for sz, met, med, pct, floor, n, c, fp in claims
                if met == "proc_ns_per_gb" and med is not None}
        verdict, plines = sweep_prediction(proc, nic_sizes(params), control_ok)
        if preflight_failed:
            verdict = "NOT DECIDED (PREFLIGHT FAILED: no size measured)"
        elif missing:
            verdict = "NOT DECIDED (the log is incomplete or the ladder's choice does not match)"
        print("\nPrediction (RINGLINE-192; refuted by P1 or P3):")
        for line in plines:
            print(line)
        note = ""
        if rejected or missing or no_rstat:
            note = (f" ({rejected} run(s) rejected, {len(missing)} log problem(s), "
                    f"{len(no_rstat)} without rstat; rounds with a rejected run not used; "
                    f"see the exit code)")
        print(f"PREDICTION: {verdict}{note}")
    for size, met, med, pct, floor, n, c, _ in claims:
        if sweep:
            break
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
    if missing or rejected or no_rstat or preflight_failed:
        sys.exit(1)
    if not control_ok:
        sys.exit(2)
    if dropped:
        print(f"size(s) {list(dropped)} dropped by the ladder rule", file=sys.stderr)
        sys.exit(3)
    few = sorted({size for size, met, med, pct, floor, n, c, _ in claims
                  if met == "proc_ns_per_gb" and med is not None and n < MIN_ROUNDS})
    if sweep and few:
        print(f"size(s) {few} have fewer than {MIN_ROUNDS} usable rounds", file=sys.stderr)
        sys.exit(3)


if __name__ == "__main__":
    main()
