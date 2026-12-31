"""Counter totals per op for portable-cpu-split.toml runs.

    python3 -I portable-cpu-split-analyze.py RUNS_JSONL SERVER_LOGS_DIR [--json OUT]

RUNS_JSONL is the client's runs.jsonl; SERVER_LOGS_DIR is server-logs.tgz
extracted (perf/<n>-{hwc,tp}.csv, perf/<n>-<mode>.times, snap/<n>-a.json,
snap/<n>-b.json, metrics/<n>.json). Runs with `error` or `rig_invalid`, a
client, server or perf exit status other than 0, or a multiplexed counter are
dropped and listed.

Per run (ops = ops_per_sec x the window in question):
  cpu        server threads' schedstat CPU over the rig's window / ops
             (runs.jsonl cpu_ns_per_op), quoted from `none` runs only
  utime, stime, wk_run  server threads' user and system CPU (clock ticks)
             and the worker threads' schedstat run time, per op, between the
             two snapshots; ksoft: every ksoftirqd thread's schedstat run
             time per op, and cpu_ksoft = cpu + ksoft (none runs)
  hwc        guest-wide user and kernel instructions and cycles per op
             (u_ins, k_ins, u_cyc, k_cyc) and IPC, summed over vCPUs; the
             same on the vCPUs that ran a busy worker (act_*): a worker is
             busy when its run time between the snapshots is at least 5% of
             the busiest worker's. The window is perf's own enabled time
             (median over vCPUs); a run with a counter that ran less than
             100% of it is dropped. act_cyc_per_run_ns: busy workers' vCPU
             cycles per ns of the workers' plus those vCPUs' ksoftirqd
             schedstat run time (both per op, same run)
  tp         per op: io_uring_enter calls (enter), io_uring_submit_req
             (sqe), io_uring_complete (cqe), io_uring_task_add (task_add),
             io_uring_local_work_run (lwr), all syscalls (sys), context
             switches (cs), sched_wakeup (wakeup); g_u_ins and g_k_ins
  ringline   bench-server --metrics-out counters per op over the server's
             life (ops = bytes received / message size)

Per cell: per arm the median [min, max] (n) over runs; portable - uring and
uring2 - uring (the floor) paired by round, median [min, max] over rounds;
and the difference of the arms' medians, (median portable / median uring - 1)
in %, beside the same for uring2 (dom).
"""

import csv
import json
import os
import statistics as st
import sys

ARMS = ("uring", "uring2", "portable")


def num(s):
    try:
        return float(s)
    except (TypeError, ValueError):
        return None


def perf_csv(path):
    """perf stat -x, rows -> list of (cpu or None, event, value, enabled ns,
    percent of the enabled time the counter ran)."""
    out = []
    if not os.path.exists(path):
        return out
    for row in csv.reader(l for l in open(path) if l.strip() and not l.startswith("#")):
        if not row:
            continue
        cpu = None
        if num(row[0]) is None and not row[0].startswith("<"):
            cpu, row = row[0], row[1:]
        if len(row) < 3:
            continue
        out.append((cpu, row[2], num(row[0]), num(row[3]) if len(row) > 3 else None,
                    num(row[4]) if len(row) > 4 else None))
    return out


def perf_rc(logs, n, mode):
    """perf's exit status from perf/<n>-<mode>.times, or None."""
    p = os.path.join(logs, "perf", "%d-%s.times" % (n, mode))
    try:
        return int(open(p).read().split()[2])
    except (OSError, IndexError, ValueError):
        return None


def ncpus(logs, n):
    sn = snaps(logs, n)
    return len([k for k in sn[0]["stat"] if k != "cpu"]) if sn else None


def counted_window(rows, ncpu):
    """The counting window in s from perf's own enabled times: the median
    per-vCPU enabled time for per-vCPU rows (-A), else instructions:u's
    enabled time (summed over the vCPUs by perf -a) / ncpu. None if any
    counter was multiplexed (ran less than 100% of its enabled time)."""
    if any(pct is not None and pct < 100 for _, _, _, _, pct in rows):
        return None
    per_cpu = [en for cpu, _, _, en, _ in rows if cpu is not None and en]
    if per_cpu:
        return st.median(per_cpu) / 1e9
    en = next((en for cpu, ev, _, en, _ in rows if ev == "instructions:u" and en), None)
    return en / ncpu / 1e9 if en and ncpu else None


def snaps(logs, n):
    try:
        a = json.load(open(os.path.join(logs, "snap", "%d-a.json" % n)))
        b = json.load(open(os.path.join(logs, "snap", "%d-b.json" % n)))
    except (OSError, ValueError):
        return None
    return a, b


def ringline_counters(r, logs):
    mp = os.path.join(logs, "metrics", "%d.json" % r["n"])
    try:
        ents = json.load(open(mp))
    except (OSError, ValueError):
        return None
    size = int(r["cell"].split(":")[2])
    recv = next((e["value"] for e in ents if e["name"] == "ringline/bytes" and e.get("op") == "received"), None)
    if not recv:
        return None
    life = recv / size
    return {("%s/%s" % (e["name"], e["op"]) if e.get("op") else e["name"]): e["value"] / life
            for e in ents if e.get("value")}


def per_run(r, logs):
    m = {}
    mode = r["mode"]
    ops_s = r["ops_per_sec"]
    if mode == "none":
        m["cpu"] = r["cpu_ns_per_op"]
    m["cpu@" + mode] = r["cpu_ns_per_op"]
    m["ops@" + mode] = ops_s
    sn = snaps(logs, r["n"])
    act_cpus = set()
    if sn:
        a, b = sn
        win = (b["mono_ns"] - a["mono_ns"]) / 1e9
        tick = 1e9 / a["clk_tck"]
        ta = {t["tid"]: t for t in a["threads"]}
        ut = stt = 0
        wk = {}
        for t in b["threads"]:
            x = ta.get(t["tid"])
            if not x:
                continue
            ut += t["utime"] - x["utime"]
            stt += t["stime"] - x["stime"]
            if t["comm"].startswith("rl-work-"):
                wk[t["tid"]] = (t["run_ns"] - x["run_ns"], t["cpu"])
        ops = ops_s * win
        ka = {t["tid"]: t for t in a.get("ksoftirqd", [])}
        ksoft = 0
        ksoft_cpu = {}
        for t in b.get("ksoftirqd", []):
            x = ka.get(t["tid"])
            if x:
                c = "CPU%d" % t["cpu"]
                ksoft += t["run_ns"] - x["run_ns"]
                ksoft_cpu[c] = ksoft_cpu.get(c, 0) + t["run_ns"] - x["run_ns"]
        if b.get("ksoftirqd") is not None:
            m["ksoft@" + mode] = ksoft / ops
            if mode == "none" and r.get("cpu_ns_per_op") is not None:
                m["ksoft"] = ksoft / ops
                m["cpu_ksoft"] = r["cpu_ns_per_op"] + ksoft / ops
        m["utime@" + mode] = ut * tick / ops
        m["stime@" + mode] = stt * tick / ops
        if wk:
            top = max(v[0] for v in wk.values())
            m["wk_run@" + mode] = sum(v[0] for v in wk.values()) / ops
            m["n_busy@" + mode] = sum(1 for v in wk.values() if v[0] >= 0.05 * top)
            act_cpus = {"CPU%d" % v[1] for v in wk.values() if v[0] >= 0.05 * top}
            m["ksoft_act@" + mode] = sum(ksoft_cpu.get(c, 0) for c in act_cpus) / ops
    rows = perf_csv(os.path.join(logs, "perf", "%d-%s.csv" % (r["n"], mode))) if mode in ("hwc", "tp") else []
    secs = counted_window(rows, ncpus(logs, r["n"])) if rows else None
    if secs:
        m["perf_window_s@" + mode] = secs
    if mode == "hwc" and secs:
        ops = ops_s * secs
        tot, act = {}, {}
        for cpu, ev, v, _, _ in rows:
            if v is None:
                continue
            tot[ev] = tot.get(ev, 0) + v
            if cpu in act_cpus:
                act[ev] = act.get(ev, 0) + v
        for key, ev in (("u_ins", "instructions:u"), ("k_ins", "instructions:k"),
                        ("u_cyc", "cycles:u"), ("k_cyc", "cycles:k")):
            if ev in tot:
                m[key] = tot[ev] / ops
            if ev in act:
                m["act_" + key] = act[ev] / ops
        if all(k in m for k in ("u_ins", "k_ins", "u_cyc", "k_cyc")):
            m["ins"] = m["u_ins"] + m["k_ins"]
            m["cyc"] = m["u_cyc"] + m["k_cyc"]
            m["ipc"] = m["ins"] / m["cyc"]
            m["u_ipc"] = m["u_ins"] / m["u_cyc"]
            m["k_ipc"] = m["k_ins"] / m["k_cyc"]
        # Cycles on the busy workers' vCPUs per ns of the workers' run time
        # (schedstat): below the guest's clock rate when run time includes
        # time the vCPU spent outside guest mode (VM exits) or other threads
        # ran there; a difference between arms is time without guest cycles.
        # ksoftirqd run time on those vCPUs is added to the denominator:
        # its cycles are in the vCPUs' counts.
        if m.get("wk_run@hwc") and "act_u_cyc" in m and "act_k_cyc" in m:
            m["act_cyc_per_run_ns"] = (m["act_u_cyc"] + m["act_k_cyc"]) / (
                m["wk_run@hwc"] + m.get("ksoft_act@hwc", 0))
    if mode == "tp" and secs:
        ops = ops_s * secs
        names = {"instructions:u": "g_u_ins", "instructions:k": "g_k_ins", "context-switches": "cs",
                 "raw_syscalls:sys_enter": "sys", "syscalls:sys_enter_io_uring_enter": "enter",
                 "sched:sched_wakeup": "wakeup", "io_uring:io_uring_submit_req": "sqe",
                 "io_uring:io_uring_complete": "cqe", "io_uring:io_uring_task_add": "task_add",
                 "io_uring:io_uring_local_work_run": "lwr"}
        for cpu, ev, v, _, _ in rows:
            if ev in names and v is not None:
                m[names[ev]] = m.get(names[ev], 0) + v / ops
        if m.get("enter"):
            m["sqe_per_enter"] = m.get("sqe", 0) / m["enter"]
            m["cqe_per_enter"] = m.get("cqe", 0) / m["enter"]
    rc = ringline_counters(r, logs)
    if rc:
        for k, v in rc.items():
            m["rl:" + k] = v
    return m


def summ(v):
    v = sorted(v)
    return st.median(v), v[0], v[-1], len(v)


def main(argv):
    runs_path, logs = argv[1], argv[2]
    jout = argv[argv.index("--json") + 1] if "--json" in argv else None
    runs = [json.loads(l) for l in open(runs_path) if l.strip()]
    def why_drop(r):
        if r.get("error") or r.get("rig_invalid"):
            return r.get("error") or r.get("rig_invalid")
        if r.get("client_rc") != 0:
            return "client_rc %s" % r.get("client_rc")
        if r.get("server_stop") != "ok~0":
            return "server_stop %s" % r.get("server_stop")
        if r["mode"] != "none":
            rc = perf_rc(logs, r["n"], r["mode"])
            if rc != 0:
                return "perf exit %s" % rc
            if r["mode"] in ("hwc", "tp"):
                rows = perf_csv(os.path.join(logs, "perf", "%d-%s.csv" % (r["n"], r["mode"])))
                if not rows or counted_window(rows, ncpus(logs, r["n"])) is None:
                    return "perf counters multiplexed, missing or without a window"
        return None
    for r in runs:
        r["_drop"] = why_drop(r)
    dropped = [r for r in runs if r["_drop"]]
    good = [r for r in runs if not r["_drop"]]
    out = sys.stdout.write
    out("# portable-cpu-split counter totals\n\nCommand: %s\n\n" % " ".join(["portable-cpu-split-analyze.py"] + argv[1:]))
    out("Runs: %d, dropped %d.\n\n" % (len(runs), len(dropped)))
    for r in dropped:
        out("- dropped n=%d %s %s %s round %d: %s\n" % (r["n"], r["cell"], r["arm"], r["mode"], r["idx"],
                                                       r["_drop"]))
    per = {}
    for r in good:
        per[(r["cell"], r["arm"], r["idx"])] = (r, per_run(r, logs))
    cells = []
    for r in good:
        if r["cell"] not in cells:
            cells.append(r["cell"])
    js = {}
    for cell in cells:
        keys = set()
        for (c, a, i), (_, m) in per.items():
            if c == cell:
                keys |= set(m)
        rows = []
        for k in sorted(keys, key=lambda k: (k.startswith("rl:"), "@" in k, k)):
            arm_v = {a: [m[k] for (c, aa, i), (_, m) in per.items() if c == cell and aa == a and k in m]
                     for a in ARMS}
            if not all(arm_v.values()):
                continue
            diffs = {}
            for other in ("portable", "uring2"):
                d = []
                for (c, aa, i), (_, m) in per.items():
                    if c == cell and aa == "uring" and k in m:
                        o = per.get((cell, other, i))
                        if o and k in o[1]:
                            d.append(o[1][k] - m[k])
                diffs[other] = summ(d) if d else None
            rows.append((k, {a: summ(v) for a, v in arm_v.items()}, diffs))
        out("\n## %s\n\n" % cell)
        out("| metric | uring | uring2 | portable | portable - uring | uring2 - uring (floor) | outside floor "
            "| dom portable % | dom uring2 % |\n")
        out("|---|---|---|---|---|---|---|---|---|\n")
        jc = {}
        for k, s, d in rows:
            def f(x):
                return "%.4g [%.4g, %.4g] (%d)" % x
            p, fl = d["portable"], d["uring2"]
            outside = ""
            if p and fl:
                outside = "yes" if (p[0] > fl[2] or p[0] < fl[1]) else "no"
            dom = {o: (100.0 * (s[o][0] / s["uring"][0] - 1) if s["uring"][0] else None)
                   for o in ("portable", "uring2")}
            out("| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n" % (
                k, f(s["uring"]), f(s["uring2"]), f(s["portable"]),
                f(p) if p else "", f(fl) if fl else "", outside,
                *("%+.2f" % dom[o] if dom[o] is not None else "" for o in ("portable", "uring2"))))
            jc[k] = {"arms": s, "portable_minus_uring": p, "floor": fl, "dom_pct": dom}
        js[cell] = jc
    if jout:
        json.dump(js, open(jout, "w"), indent=1)


if __name__ == "__main__":
    main(sys.argv)
