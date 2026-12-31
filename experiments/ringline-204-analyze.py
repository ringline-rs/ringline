"""Analysis of ringline-204-ipc.toml runs (RINGLINE-204).

    python3 -I ringline-204-analyze.py RUNS_JSONL SERVER_LOGS_DIR [--top N] [--cell CELL] [--json OUT]

RUNS_JSONL is the client's runs.jsonl; SERVER_LOGS_DIR is server-logs.tgz
extracted. Runs with `error` or `rig_invalid`, a client, server or perf exit
status other than 0, or a perf stat counter that ran less than 100% of its
enabled time (multiplexed) are dropped and listed.

Sections, per cell:

1. Counters. Every mode except none has a perf stat -a -A csv. Per run and
   event: the count per op summed over all vCPUs (all:<event>) and over the
   vCPUs that ran a busy worker (act:<event>; busy as in
   portable-cpu-split-analyze.py: run time between the snapshots at least 5%
   of the busiest worker's), ops = ops/s x perf's enabled window. From those:
   user IPC (act and all), per mode, and each miss event per op and per 1000
   user instructions (pki) on the busy workers' vCPUs. Per metric: the arms'
   median [min, max] (n), portable - uring and uring2 - uring paired by round
   (the mode's slot, which every arm runs), median [min, max], and whether the
   median portable - uring lies outside the floor's [min, max].

2. Sampling against counting. For each record run (rs, r1, rc), the sampled
   count per op of each event (perf report's event count x the share of the
   printed rows in user [.] or kernel [k] mode, / (ops/s x the sample
   duration)) beside the same run's perf stat count per op over all vCPUs.
   For separate events (cycles:u, cycles:k) the ratio is the event's [.] (or
   [k]) rows against its counter: samples whose IP is in the other mode are
   listed as `other-mode %`. For the combined events of rc (cycles,
   instructions) the [.] rows are compared to cycles:u and the [k] rows to
   cycles:k, as RINGLINE-168 did. A setup passes when every run's user and
   kernel ratio is within 10% of 1.

3. Attribution of user cycles per op (rs runs; r1 runs too, separately),
   unscaled: per (thread class, dso, symbol), the sampled cycles:u per op in
   user mode. Rounds are the rs runs in order, paired by slot. A row's
   portable - uring is claimed when it has the same sign in every round and
   its median exceeds max |uring2 - uring| of the row over the rounds. The
   gap is each round's perf stat cycles:u (all vCPUs) portable - uring in the
   same runs; the remainder per round is gap - claimed sum. Rows are rolled up
   by group: payload (cipher, copy, rustls/ringline_tls record code),
   driver roles (send, completion, loop, clock, from
   portable-cpu-split-profile.py's DRIVER_ROLES), and other.
"""

import importlib.util
import json
import os
import re
import statistics as st
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name, fn):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, fn))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pcsa = _load("pcsa", "portable-cpu-split-analyze.py")
pcsp = _load("pcsp", "portable-cpu-split-profile.py")

ARMS = ("uring", "uring2", "portable")
STAT_MODES = ("hwc", "miss1", "miss2", "rs", "r1", "rc", "rm1", "rm2")
REC_MODES = ("rs", "r1", "rc", "rm1", "rm2")
MISS = ("l1d_miss", "l2d_miss", "dram_refill", "dtlb_l1_miss", "dtlb_l2_miss", "ic_l2_req",
        "itlb_l1_miss", "br_misp")


def evname(ev):
    """cpu/.../ events print as their name, possibly with a :u suffix."""
    for m in MISS:
        if ev.startswith(m):
            return m
    return ev


def act_cpus(logs, n):
    sn = pcsa.snaps(logs, n)
    if not sn:
        return set()
    a, b = sn
    ta = {t["tid"]: t for t in a["threads"]}
    wk = {}
    for t in b["threads"]:
        x = ta.get(t["tid"])
        if x and t["comm"].startswith("rl-work-"):
            wk[t["tid"]] = (t["run_ns"] - x["run_ns"], t["cpu"])
    if not wk:
        return set()
    top = max(v[0] for v in wk.values())
    return {"CPU%d" % v[1] for v in wk.values() if v[0] >= 0.05 * top}


def stat_rows(logs, r):
    return pcsa.perf_csv(os.path.join(logs, "perf", "%d-%s.csv" % (r["n"], r["mode"])))


def counters(r, logs):
    """{'all:<ev>': per op, 'act:<ev>': per op, ...} from the run's stat csv."""
    rows = stat_rows(logs, r)
    secs = pcsa.counted_window(rows, pcsa.ncpus(logs, r["n"])) if rows else None
    if not secs:
        return None
    ops = r["ops_per_sec"] * secs
    act = act_cpus(logs, r["n"])
    m = {"window_s": secs}
    for cpu, ev, v, _, _ in rows:
        if v is None:
            continue
        e = evname(ev)
        m["all:" + e] = m.get("all:" + e, 0.0) + v / ops
        if cpu in act:
            m["act:" + e] = m.get("act:" + e, 0.0) + v / ops
    for sc in ("all", "act"):
        u_ins, u_cyc = m.get(sc + ":instructions:u"), m.get(sc + ":cycles:u")
        if u_ins and u_cyc:
            m[sc + ":u_ipc"] = u_ins / u_cyc
        k_ins, k_cyc = m.get(sc + ":instructions:k"), m.get(sc + ":cycles:k")
        if k_ins and k_cyc:
            m[sc + ":k_ipc"] = k_ins / k_cyc
    ins = m.get("act:instructions:u")
    for e in MISS:
        if "act:" + e in m and ins:
            m["act:%s_pki" % e] = 1000.0 * m["act:" + e] / ins
    return m


def why_drop(r, logs):
    if r.get("error") or r.get("rig_invalid"):
        return r.get("error") or r.get("rig_invalid")
    if r.get("client_rc") != 0:
        return "client_rc %s" % r.get("client_rc")
    if r.get("server_stop") != "ok~0":
        return "server_stop %s" % r.get("server_stop")
    if r["mode"] != "none":
        rc = pcsa.perf_rc(logs, r["n"], r["mode"])
        if rc != 0:
            return "perf exit %s" % rc
    if r["mode"] in STAT_MODES:
        rows = stat_rows(logs, r)
        if not rows or pcsa.counted_window(rows, pcsa.ncpus(logs, r["n"])) is None:
            return "perf stat counters multiplexed, missing or without a window"
    return None


ROW = pcsp.ROW


def parse_sym(path):
    """{event (full name): {'count': n, 'rows': [(pct, class, mode, dso, sym)], 'lost': n}}"""
    out = {}
    ev = None
    lost = None
    try:
        lines = open(path, errors="replace").read().splitlines()
    except OSError:
        return out
    for line in lines:
        m = re.match(r"^# Total Lost Samples: (\d+)", line)
        if m:
            lost = int(m.group(1))
        m = re.match(r"^# Samples: (\S+) of event '([^']+)'", line)
        if m:
            ev = m.group(2)
            out[ev] = {"count": None, "rows": [], "lost": lost, "samples": m.group(1)}
            continue
        if ev is None:
            continue
        m = re.match(r"^# Event count \(approx\.\): (\d+)", line)
        if m:
            out[ev]["count"] = int(m.group(1))
            continue
        m = ROW.match(line)
        if m:
            out[ev]["rows"].append((float(m.group(1)), pcsp.thread_class(m.group(2).strip()), "u" if m.group(4) == "." else "k",
                                    m.group(3).strip(), m.group(5)))
    dm = pcsp.demangle([x[4] for e in out.values() for x in e["rows"]])
    for e in out.values():
        e["rows"] = [(p, c, md, d, dm.get(s, s)) for p, c, md, d, s in e["rows"]]
    return out


REREPORT = None


def sampled(r, logs):
    """(prof, secs): prof as parse_sym plus per-op values per row ('per_op').
    With --rereport DIR, the rows come from DIR/<n>-<mode>.sym.txt
    (ringline-204-rereport.py: no percent limit, libc symbolized)."""
    b = os.path.join(logs, "perf", "%d-%s" % (r["n"], r["mode"]))
    prof = parse_sym(os.path.join(REREPORT, "%d-%s.sym.txt" % (r["n"], r["mode"])) if REREPORT else b + ".sym.txt")
    secs = pcsp.sample_secs(b + ".header.txt")
    if not secs:
        return prof, None
    ops = r["ops_per_sec"] * secs
    for e in prof.values():
        e["per_op"] = [(p / 100.0 * e["count"] / ops if e["count"] else 0.0, c, md, d, s)
                       for p, c, md, d, s in e["rows"]]
    return prof, secs


def group(sym, dso, mode):
    if mode == "k":
        return "kernel"
    s = sym.lower()
    if re.search(r"aes|ghash|gcm|gfmul|chacha|poly1305", s):
        return "payload: cipher"
    if re.search(r"memcpy|memmove|memset|rep_movs", s):
        return "payload: copy"
    if re.search(r"rustls|ringline_tls|ciphertext|tls::|plaintext|deframer|record_layer|aws_lc|aws-lc|evp_", s):
        return "payload: tls record"
    if dso not in ("bench-server",) and not dso.startswith("libc"):
        return "other dso: " + dso
    for name, pat in pcsp.DRIVER_ROLES:
        if re.search(pat, sym):
            return "driver: " + name
    if re.search(r"malloc|free|alloc|realloc|__rust_", s):
        return "allocator"
    # ringline functions outside the role patterns (ArrivalLog, the
    # accumulator's bookkeeping, connection-table lookups and so on): the
    # driver's, by crate.
    if sym.startswith("ringline::") or sym.startswith("<ringline::"):
        return "driver: other ringline"
    if "bench_server" in sym:
        return "app: bench-server"
    return "other"


def summ(v):
    v = sorted(v)
    return st.median(v), v[0], v[-1], len(v)


def f4(x):
    return "%.4g [%.4g, %.4g] (%d)" % x


def main(argv):
    runs_path, logs = argv[1], argv[2]
    top = int(argv[argv.index("--top") + 1]) if "--top" in argv else 40
    only = argv[argv.index("--cell") + 1] if "--cell" in argv else None
    jout = argv[argv.index("--json") + 1] if "--json" in argv else None
    global REREPORT
    REREPORT = argv[argv.index("--rereport") + 1] if "--rereport" in argv else None
    runs = [json.loads(l) for l in open(runs_path) if l.strip()]
    out = sys.stdout.write
    out("# RINGLINE-204 analysis\n\nCommand: %s\n\n" % " ".join(["ringline-204-analyze.py"] + argv[1:]))
    for r in runs:
        r["_drop"] = why_drop(r, logs)
    dropped = [r for r in runs if r["_drop"]]
    good = [r for r in runs if not r["_drop"]]
    out("Runs: %d, dropped %d.\n\n" % (len(runs), len(dropped)))
    for r in dropped:
        out("- dropped n=%d %s %s %s slot %d: %s\n" % (r["n"], r["cell"], r["arm"], r["mode"], r["idx"], r["_drop"]))
    cells = []
    for r in good:
        if r["cell"] not in cells and (only is None or r["cell"] == only):
            cells.append(r["cell"])
    js = {}
    for cell in cells:
        jc = js.setdefault(cell, {})
        out("\n# %s\n" % cell)
        cr = [r for r in good if r["cell"] == cell]
        per = {}
        for r in cr:
            if r["mode"] in STAT_MODES:
                m = counters(r, logs)
                if m:
                    per[(r["mode"], r["arm"], r["idx"])] = m

        # 0. Rounds polluted by user work off the busy vCPUs (method review
        # rule 1): a round (mode, slot) is dropped, all three arms, when any
        # arm has more than 1% of the guest's user instructions outside the
        # busy workers' vCPUs. Modes without instructions:u (rs, r1, rc) use
        # cycles:u instead, and say so.
        out("\n## Off-busy-vCPU user share per round (rule: drop the round if any arm > 1%)\n\n")
        out("| mode | slot | event | uring % | uring2 % | portable % | dropped |\n|---|---|---|---|---|---|---|\n")
        dropped_rounds = set()
        for (mode, idx) in sorted({(md, i) for (md, a, i) in per}):
            ev = "instructions:u"
            if not all("all:" + ev in per.get((mode, a, idx), {}) for a in ARMS):
                ev = "cycles:u"
            sh = {}
            for a in ARMS:
                m = per.get((mode, a, idx))
                if m and m.get("all:" + ev):
                    sh[a] = 100.0 * (m["all:" + ev] - m.get("act:" + ev, 0.0)) / m["all:" + ev]
            drop = any(v > 1.0 for v in sh.values())
            if drop:
                dropped_rounds.add((mode, idx))
            out("| %s | %d | %s | %s | %s | %s | %s |\n" % (mode, idx, ev, *("%.2f" % sh[a] if a in sh else "" for a in ARMS),
                                                         "yes" if drop else ""))
        jc["dropped_rounds"] = sorted(dropped_rounds)
        per_all = per
        for variant in ("all rounds", "rounds kept"):
          per = per_all if variant == "all rounds" else {k: v for k, v in per_all.items() if (k[0], k[2]) not in dropped_rounds}
          # 1. Counters.
          out("\n## Counters (perf stat), per op unless named, %s\n\n" % variant)
          out("| mode | metric | uring | uring2 | portable | portable - uring | uring2 - uring (floor) | outside floor | dom portable % | dom uring2 % |\n")
          out("|---|---|---|---|---|---|---|---|---|---|\n")
          for mode in STAT_MODES:
              keys = set()
              for (md, a, i), m in per.items():
                  if md == mode:
                      keys |= set(m)
              for k in sorted(keys):
                  if k == "window_s":
                      continue
                  if mode in ("rs", "r1", "rc") and not k.startswith("all:cycles") and k not in ("all:u_ipc",):
                      continue
                  av = {a: [m[k] for (md, aa, i), m in per.items() if md == mode and aa == a and k in m] for a in ARMS}
                  if not all(av.values()):
                      continue
                  d = {}
                  for o in ("portable", "uring2"):
                      x = [per[(mode, o, i)][k] - m[k] for (md, aa, i), m in per.items()
                           if md == mode and aa == "uring" and k in m and (mode, o, i) in per and k in per[(mode, o, i)]]
                      d[o] = summ(x) if x else None
                  s = {a: summ(v) for a, v in av.items()}
                  p, fl = d["portable"], d["uring2"]
                  outside = ("yes" if (p[0] > fl[2] or p[0] < fl[1]) else "no") if p and fl else ""
                  dom = {o: 100.0 * (s[o][0] / s["uring"][0] - 1) if s["uring"][0] else None for o in ("portable", "uring2")}
                  out("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n" % (
                      mode, k, f4(s["uring"]), f4(s["uring2"]), f4(s["portable"]), f4(p) if p else "",
                      f4(fl) if fl else "", outside,
                      *("%+.2f" % dom[o] if dom[o] is not None else "" for o in ("portable", "uring2"))))
                  jc.setdefault("counters " + variant, {}).setdefault(mode, {})[k] = {"arms": s, "p_minus_u": p, "floor": fl, "dom": dom}
        per = per_all

        # 2. Sampling against counting.
        out("\n## Sampled against counted, per run (all vCPUs, per op)\n\n")
        out("| run | arm | mode | slot | event | lost | user sampled | user counted | user ratio | kernel sampled | kernel counted | kernel ratio | other-mode % |\n")
        out("|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
        profs = {}
        setup_ok = {}
        for r in sorted((r for r in cr if r["mode"] in REC_MODES), key=lambda r: r["n"]):
            prof, secs = sampled(r, logs)
            m = per.get((r["mode"], r["arm"], r["idx"]))
            if not secs or not m:
                out("| %d | %s | %s | %d | (no profile or counters) |||||||||\n" % (r["n"], r["arm"], r["mode"], r["idx"]))
                continue
            profs[(r["mode"], r["arm"], r["idx"])] = prof
            for ev, e in prof.items():
                if "per_op" not in e:
                    continue
                u = sum(x[0] for x in e["per_op"] if x[2] == "u")
                k = sum(x[0] for x in e["per_op"] if x[2] == "k")
                tot = u + k
                base = ev.split(":")[0]
                mod = ev.split(":")[1] if ":" in ev else ""
                cu, ck = m.get("all:%s:u" % base), m.get("all:%s:k" % base)
                if evname(ev) in MISS:
                    # rm1/rm2 miss events, recorded and counted user-only.
                    base, mod = evname(ev), "u"
                    cu, ck = m.get("all:" + base), None
                if mod == "u":
                    row = (u, cu, None, None, 100.0 * k / tot if tot else 0)
                elif mod == "k":
                    row = (None, None, k, ck, 100.0 * u / tot if tot else 0)
                else:
                    row = (u, cu, k, ck, None)
                ru = row[0] / row[1] if row[0] is not None and row[1] else None
                rk = row[2] / row[3] if row[2] is not None and row[3] else None
                for x in (ru, rk):
                    if x is not None:
                        ok = abs(x - 1) <= 0.10
                        setup_ok.setdefault(r["mode"], []).append(ok)
                g = lambda x: "%.0f" % x if x is not None else ""
                out("| %d | %s | %s | %d | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n" % (
                    r["n"], r["arm"], r["mode"], r["idx"], ev, e.get("lost"), g(row[0]), g(row[1]),
                    "%.3f" % ru if ru is not None else "", g(row[2]), g(row[3]),
                    "%.3f" % rk if rk is not None else "", "%.2f" % row[4] if row[4] is not None else ""))
                jc.setdefault("sampling", []).append(dict(n=r["n"], arm=r["arm"], mode=r["mode"], ev=ev, user=row[0],
                                                          user_counted=row[1], kernel=row[2], kernel_counted=row[3],
                                                          ratio_u=ru, ratio_k=rk, other_mode_pct=row[4]))
        out("\n")
        for mode, oks in setup_ok.items():
            out("- %s: %d of %d ratios within 10%% of 1 -> %s\n" % (mode, sum(oks), len(oks),
                                                                   "passes" if all(oks) else "FAILS"))

        # 2b. Rule 8 (RINGLINE-204 method review): class each rm1/rm2 round by
        # D's (uring arm's) sampled `_aesni_ctr32_ghash_6x` cycles:u row,
        # [.] mode, unscaled: at or above LATE_CUT cycles per op is "late
        # delivery", below it "normal". The cut-off was fixed before any of
        # experiment 2's miss attribution was read, but it was derived from
        # experiment 1's whole cipher group. On this row experiment 1's late
        # rounds read 40,345 to 41,860, so the class cannot flag a late round:
        # compare the levels instead (journal entry, "Late sample delivery").
        # Cells without the row (fwd) are not classed.
        LATE_CUT = 42000.0
        late = {}
        for (md, a, i), pr in profs.items():
            if a != "uring" or md not in ("rm1", "rm2"):
                continue
            e = pr.get("cycles:u") or next((v for kk, v in pr.items() if kk.startswith("cycles")), {})
            c = sum(v for v, cl, mm, dso, sym in e.get("per_op", []) if mm == "u" and sym == "_aesni_ctr32_ghash_6x")
            if c:
                late[(md, i)] = c
        if late:
            out("\n## Rule 8: round class by D's `_aesni_ctr32_ghash_6x` cycles:u row (late at >= %.0f per op)\n\nThe cut-off was derived from the cipher group, not this row, so the class cannot flag a late round; see the journal entry.\n\n" % LATE_CUT)
            out("| mode | slot | D cipher cycles:u per op | class |\n|---|---|---|---|\n")
            for (md, i), c in sorted(late.items()):
                out("| %s | %d | %.0f | %s |\n" % (md, i, c, "late" if c >= LATE_CUT else "normal"))
            jc["round_class"] = {"%s:%d" % k: v for k, v in late.items()}

        # 3. Attribution of user cycles.
        early = [int(x) for x in os.environ.get("R204_EARLY_SLOTS", "").split(",") if x]
        for mode, ev, which in (("rs", "cycles:u", "kept"), ("rs", "instructions:u", "kept"), ("rs", "cycles:u", "all"),
                                ("rs", "cycles:u", "early"), ("rs", "cycles:u", "late"), ("r1", "cycles:u", "all"),
                                ("rm1", "cycles:u", "kept"), ("rm1", "l2d_miss", "kept"), ("rm1", "dram_refill", "kept"),
                                ("rm2", "cycles:u", "kept"), ("rm2", "l1d_miss", "kept"),
                                ("rm1", "cycles:u", "normal"), ("rm1", "l2d_miss", "normal"), ("rm1", "dram_refill", "normal"),
                                ("rm2", "cycles:u", "normal"), ("rm2", "l1d_miss", "normal")):
            rounds = {a: sorted(i for (md, aa, i) in profs if md == mode and aa == a) for a in ARMS}
            n = min(len(v) for v in rounds.values())
            if not n:
                continue
            slots = [i for i in rounds["uring"] if all(i in rounds[a] for a in ARMS)]
            if which != "all":
                slots = [i for i in slots if (mode, i) not in dropped_rounds]
            if which == "normal":
                if not late:
                    continue
                slots = [i for i in slots if late.get((mode, i), 0.0) < LATE_CUT]
            if which == "early":
                slots = [i for i in slots if i in early]
            elif which == "late":
                slots = [i for i in slots if i not in early]
            n = len(slots)
            if n < 2 or (which in ("early", "late") and not early):
                continue
            out("\n## User %s per op by function, %s runs ([.] rows, unscaled), rounds %s: %d (slots %s)\n\n"
                % (ev, mode, which, n, ",".join(map(str, slots))))
            vals = {a: [] for a in ARMS}
            for a in ARMS:
                for i in slots:
                    pr = profs[(mode, a, i)]
                    e = pr.get(ev) or next((v for kk, v in pr.items() if evname(kk) == ev), {})
                    d = {}
                    for v, c, md, dso, sym in e.get("per_op", []):
                        if md == "u":
                            d[(c, dso, sym)] = d.get((c, dso, sym), 0.0) + v
                    vals[a].append(d)
            samp_gap = [sum(vals["portable"][j].values()) - sum(vals["uring"][j].values()) for j in range(n)]
            ck_ = "all:" + ev
            if all(ck_ in per[(mode, a, i)] for a in ARMS for i in slots):
                gap = [per[(mode, "portable", i)][ck_] - per[(mode, "uring", i)][ck_] for i in slots]
                gfl = [per[(mode, "uring2", i)][ck_] - per[(mode, "uring", i)][ck_] for i in slots]
            else:
                out("(%s is not counted in %s runs: the gap below is the sampled one)\n\n" % (ev, mode))
                gap = samp_gap
                gfl = [sum(vals["uring2"][j].values()) - sum(vals["uring"][j].values()) for j in range(n)]
            out("counted %s per op (perf stat, same runs, all vCPUs): portable - uring per round %s (median %.0f); "
                "uring2 - uring %s\n\nsampled [.] portable - uring per round: %s\n\n"
                % (ev, ", ".join("%.0f" % x for x in gap), st.median(gap), ", ".join("%.0f" % x for x in gfl),
                   ", ".join("%.0f" % x for x in samp_gap)))
            keys = set()
            for a in ARMS:
                for d in vals[a]:
                    keys |= set(d)
            rows = []
            for k in keys:
                dp = [vals["portable"][j].get(k, 0.0) - vals["uring"][j].get(k, 0.0) for j in range(n)]
                df = [vals["uring2"][j].get(k, 0.0) - vals["uring"][j].get(k, 0.0) for j in range(n)]
                mp = st.median(dp)
                fl = max(abs(x) for x in df)
                claim = (all(x > 0 for x in dp) or all(x < 0 for x in dp)) and abs(mp) > fl
                med = [st.median([d.get(k, 0.0) for d in vals[a]]) for a in ARMS]
                rows.append((k, med, mp, fl, claim, dp))
            ck = [r[0] for r in rows if r[4]]
            csum = [sum(vals["portable"][j].get(k, 0.0) - vals["uring"][j].get(k, 0.0) for k in ck) for j in range(n)]
            rem = [g - c for g, c in zip(gap, csum)]
            out("claimed rows: %d; claimed sum per round %s (median %.0f); remainder (counted gap - claimed) per round %s (median %.0f)\n\n"
                % (len(ck), ", ".join("%.0f" % x for x in csum), st.median(csum), ", ".join("%.0f" % x for x in rem),
                   st.median(rem)))
            # Groups.
            grp = {}
            for k, med, mp, fl, claim, dp in rows:
                grp.setdefault(group(k[2], k[1], "u"), []).append(k)
            out("| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |\n|---|---|---|---|---|---|---|\n")
            gres = []
            for gname, ks in grp.items():
                s = {a: [sum(d.get(k, 0.0) for k in ks) for d in vals[a]] for a in ARMS}
                dp = [s["portable"][j] - s["uring"][j] for j in range(n)]
                df = [s["uring2"][j] - s["uring"][j] for j in range(n)]
                cks = [k for k in ks if k in ck]
                cs = st.median([sum(vals["portable"][j].get(k, 0.0) - vals["uring"][j].get(k, 0.0) for k in cks) for j in range(n)])
                gres.append((gname, st.median(s["uring"]), st.median(s["portable"]), dp, st.median(dp), max(abs(x) for x in df), cs))
            for gname, u, p, dp, mp, fl, cs in sorted(gres, key=lambda x: -abs(x[4])):
                out("| %s | %.0f | %.0f | %s | %.0f | %.0f | %.0f |\n" % (gname, u, p, ", ".join("%.0f" % x for x in dp), mp, fl, cs))
                jc.setdefault("groups_%s_%s_%s" % (mode, ev, which), {})[gname] = dict(uring=u, portable=p, per_round=dp, median=mp, floor=fl, claimed=cs)
            # Rule 9: the driver's and the payload's share of each round's
            # counted gap (driver = every "driver: ..." group, payload =
            # every "payload: ..." group). A group with more than half is
            # the round's majority ("both" when each has more than half);
            # otherwise the round is Indeterminate.
            gd = {g[0]: g[3] for g in gres}
            drv = [sum(v[j] for k, v in gd.items() if k.startswith("driver:")) for j in range(n)]
            pay = [sum(v[j] for k, v in gd.items() if k.startswith("payload:")) for j in range(n)]
            out("\nper round (slot: counted gap; driver share; payload share; majority): %s\n" % "; ".join(
                "%d: %.0f; %s; %s; %s" % (slots[j], gap[j],
                                          "%.0f%%" % (100 * drv[j] / gap[j]) if gap[j] else "",
                                          "%.0f%%" % (100 * pay[j] / gap[j]) if gap[j] else "",
                                          ("both" if gap[j] and min(drv[j], pay[j]) > gap[j] / 2 else
                                           "driver" if gap[j] and drv[j] > gap[j] / 2 else
                                           "payload" if gap[j] and pay[j] > gap[j] / 2 else "Indeterminate"))
                for j in range(n)))
            out("\n| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |\n"
                "|---|---|---|---|---|---|---|---|---|---|\n")
            for k, med, mp, fl, claim, dp in sorted(rows, key=lambda r: -abs(r[2]))[:top]:
                out("| %s | %s | `%s` | %s | %.0f | %.0f | %.0f | %.0f (%s) | %.0f | %s |\n" % (
                    k[0], k[1], k[2][:100], group(k[2], k[1], "u"), med[0], med[1], med[2], mp,
                    ", ".join("%.0f" % x for x in dp), fl, "yes" if claim else ""))
            jc.setdefault("attribution_%s_%s_%s" % (mode, ev, which), dict(gap=gap, floor=gfl, claimed=csum, remainder=rem,
                                                      claimed_rows=[list(k) for k in ck]))
    if jout:
        json.dump(js, open(jout, "w"), indent=1, default=str)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
