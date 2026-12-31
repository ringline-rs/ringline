"""Per-function attribution of the counter totals for portable-cpu-split.toml.

    python3 -I portable-cpu-split-profile.py RUNS_JSONL SERVER_LOGS_DIR [--top N] [--cell CELL]

Reads each `rec` run's perf/<n>-rec.sym.txt (self overhead per command,
shared object and symbol, one section per event) and scales it to its own
arm's counter totals: a user-mode row ([.]) is its share of the run's printed
user-mode rows times the median of the arm's hwc u_ins (instructions) or
u_cyc (cycles) per op in that cell; kernel rows ([k]) the same with k_ins and
k_cyc. The medians come from portable-cpu-split-analyze.py's per_run, so the
same runs are dropped. The rows perf prints below 0.01% are not in the file;
their share is listed per run as `unprinted` and falls in the remainder.

Rows are grouped by thread class (worker: rl-work-*; server: other
bench-server threads; ksoftirqd; idle: swapper, i.e. interrupts taken in the
idle task; other), mode (u/k) and symbol. Rounds are paired by their order
among an arm's rec runs. A function's portable - uring difference is claimed
only if it has the same sign in every round and its median exceeds the
largest |uring2 - uring| of the same function over the rounds. Per cell and
metric: the hwc gap (median paired portable - uring of the hwc totals), the
sum of claimed differences, and the remainder (gap - claimed). Roles are a
keyword guess on the symbol name, for grouping only.
"""

import importlib.util
import os
import re
import shutil
import statistics as st
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("pcsa", os.path.join(HERE, "portable-cpu-split-analyze.py"))
pcsa = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pcsa)

ARMS = ("uring", "uring2", "portable")
EVENTS = {"cycles": "cyc", "instructions": "ins"}
ROW = re.compile(r"^\s+([0-9.]+)%\s+(.+?)\s{2,}(\S.*?)\s{2,}\[(.)\]\s+(.*\S)\s*$")


def thread_class(comm):
    if comm.startswith("rl-work-"):
        return "worker"
    if comm.startswith("rl-") or comm.startswith("bench-server"):
        return "server"
    if comm.startswith("ksoftirqd"):
        return "ksoftirqd"
    if comm == "swapper":
        return "idle"
    return "other"


ROLES = [
    ("copy", r"memcpy|memmove|rep_movs|copy_user|_copy_to|_copy_from|copy_page"),
    ("tls", r"aes|ghash|gcm|chacha|poly1305|rustls|ringline_tls|seal|encrypt|decrypt"),
    ("io_uring", r"^io_|io_uring|__io_|io_submit|io_issue"),
    ("net", r"tcp_|ip_|iavf|napi|skb|dev_|eth_|inet_|sock_|__sk_|sk_|net_|gro|netif|udp_|nf_|page_pool|pp_"),
    ("sched", r"schedule|sched_|enqueue|dequeue|pick_next|switch_to|finish_task|ttwu|wake_up|try_to_wake"),
    ("mem", r"malloc|free|alloc|kmem_|slab|__rust_dealloc|__rust_alloc|realloc"),
    ("syscall", r"syscall|entry_SYSCALL|do_syscall|__x64_sys"),
    ("receive", r"recv|accumulat|with_data|with_bytes|read"),
    ("send", r"send|pool|slab|guard|write|flush_send"),
    ("completion", r"complet|cqe|drain|dispatch|handle_"),
    ("loop", r"poll_ready|collect_wakeups|executor|run_loop|event_loop|wait|waker|wake|tick|timer"),
]


def role(sym):
    s = sym.lower()
    for name, pat in ROLES:
        if re.search(pat, s):
            return name
    return "other"


_DEMANGLED = {}


def demangle(names):
    """Rust v0 / legacy and C++ names through c++filt when present; crate
    hashes ([0123abcd...]) are dropped."""
    todo = [n for n in set(names) if n not in _DEMANGLED]
    if todo and shutil.which("c++filt"):
        res = subprocess.run(["c++filt"], input="\n".join(todo) + "\n", capture_output=True, text=True)
        outl = res.stdout.splitlines()
        if res.returncode == 0 and len(outl) == len(todo):
            for a, b in zip(todo, outl):
                _DEMANGLED[a] = re.sub(r"\[[0-9a-f]{8,}\]", "", b)
    for n in todo:
        _DEMANGLED.setdefault(n, n)
    return _DEMANGLED


def parse_sym(path):
    """{event: (rows, printed_pct)}; rows: [(pct, class, mode, dso, sym)]."""
    out = {}
    ev = None
    try:
        lines = open(path, errors="replace").read().splitlines()
    except OSError:
        return out
    for line in lines:
        m = re.match(r"^# Samples: \S+ of event '([^']+)'", line)
        if m:
            ev = m.group(1).split(":")[0]
            out[ev] = ([], 0.0)
            continue
        if ev is None:
            continue
        m = ROW.match(line)
        if not m:
            continue
        pct, comm, dso, mode, sym = float(m.group(1)), m.group(2).strip(), m.group(3).strip(), m.group(4), m.group(5)
        rows, tot = out[ev]
        rows.append((pct, thread_class(comm), "u" if mode == "." else "k", dso, sym))
        out[ev] = (rows, tot + pct)
    dm = demangle([r[4] for rows, _ in out.values() for r in rows])
    return {ev: ([(p, c, m, d, dm.get(sy, sy)) for p, c, m, d, sy in rows], tot)
            for ev, (rows, tot) in out.items()}


def scaled(prof, totals):
    """{(event, class, mode, dso, sym): per op}, plus per-run diagnostics."""
    res, diag = {}, {}
    for ev, (rows, printed) in prof.items():
        key = EVENTS.get(ev)
        if not key:
            continue
        mode_pct = {"u": 0.0, "k": 0.0}
        for pct, cls, mode, dso, sym in rows:
            mode_pct[mode] += pct
        diag[ev] = {"printed": printed, "unprinted": max(0.0, 100.0 - printed),
                    "u_pct": mode_pct["u"], "k_pct": mode_pct["k"]}
        for pct, cls, mode, dso, sym in rows:
            tot = totals.get(mode + "_" + key)
            if tot is None or not mode_pct[mode]:
                continue
            k = (key, cls, mode, dso, sym)
            res[k] = res.get(k, 0.0) + pct / mode_pct[mode] * tot
    return res, diag


def main(argv):
    runs_path, logs = argv[1], argv[2]
    top = int(argv[argv.index("--top") + 1]) if "--top" in argv else 40
    only = argv[argv.index("--cell") + 1] if "--cell" in argv else None
    runs = [__import__("json").loads(l) for l in open(runs_path) if l.strip()]
    out = sys.stdout.write
    out("# portable-cpu-split per-function attribution\n\nCommand: %s\n\n"
        % " ".join(["portable-cpu-split-profile.py"] + argv[1:]))

    good = []
    for r in runs:
        bad = r.get("error") or r.get("rig_invalid") or r.get("client_rc") != 0 or r.get("server_stop") != "ok~0"
        if not bad and r["mode"] != "none" and pcsa.perf_rc(logs, r["n"], r["mode"]) != 0:
            bad = True
        if not bad and r["mode"] == "hwc":
            rows = pcsa.perf_csv(os.path.join(logs, "perf", "%d-hwc.csv" % r["n"]))
            bad = not rows or pcsa.counted_window(rows, pcsa.ncpus(logs, r["n"])) is None
        if bad:
            out("- skipped n=%d %s %s %s\n" % (r["n"], r["cell"], r["arm"], r["mode"]))
        else:
            good.append(r)

    cells = []
    for r in good:
        if r["cell"] not in cells and (only is None or r["cell"] == only):
            cells.append(r["cell"])

    for cell in cells:
        # Median hwc totals per arm, and the paired portable - uring and
        # uring2 - uring differences of them (same pairing as the analysis).
        hwc = {a: {} for a in ARMS}
        hwc_by_idx = {a: {} for a in ARMS}
        for r in good:
            if r["cell"] == cell and r["mode"] == "hwc":
                m = pcsa.per_run(r, logs)
                hwc_by_idx[r["arm"]][r["idx"]] = m
                for k in ("u_ins", "k_ins", "u_cyc", "k_cyc"):
                    if k in m:
                        hwc[r["arm"]].setdefault(k, []).append(m[k])
        med = {a: {k: st.median(v) for k, v in hwc[a].items()} for a in ARMS}
        if not all(med[a] for a in ARMS):
            out("\n## %s\n\nno hwc totals for every arm\n" % cell)
            continue

        def gap(k, other):
            d = [hwc_by_idx[other][i][k] - m[k] for i, m in hwc_by_idx["uring"].items()
                 if i in hwc_by_idx[other] and k in m and k in hwc_by_idx[other][i]]
            return st.median(d) if d else None

        recs = {a: sorted((r for r in good if r["cell"] == cell and r["arm"] == a and r["mode"] == "rec"),
                          key=lambda r: r["idx"]) for a in ARMS}
        nrounds = min(len(v) for v in recs.values())
        out("\n## %s\n\nrec rounds paired: %d (uring %s, uring2 %s, portable %s)\n\n"
            % (cell, nrounds, *(",".join(str(r["n"]) for r in recs[a]) for a in ARMS)))
        if nrounds == 0:
            continue
        prof = {a: [] for a in ARMS}
        out("| arm | run | event | printed % | unprinted % | user % | kernel % |\n|---|---|---|---|---|---|---|\n")
        for a in ARMS:
            for r in recs[a][:nrounds]:
                p = parse_sym(os.path.join(logs, "perf", "%d-rec.sym.txt" % r["n"]))
                s, diag = scaled(p, med[a])
                prof[a].append(s)
                for ev, d in diag.items():
                    out("| %s | %d | %s | %.2f | %.2f | %.2f | %.2f |\n"
                        % (a, r["n"], ev, d["printed"], d["unprinted"], d["u_pct"], d["k_pct"]))

        keys = set()
        for a in ARMS:
            for s in prof[a]:
                keys |= set(s)

        def diffs(k, other):
            return [prof[other][i].get(k, 0.0) - prof["uring"][i].get(k, 0.0) for i in range(nrounds)]

        for metric in ("ins", "cyc"):
            for mode in ("u", "k"):
                tk = mode + "_" + metric
                g = gap(tk, "portable")
                fl = gap(tk, "uring2")
                out("\n### %s %s per op\n\n" % ({"u": "user", "k": "kernel"}[mode],
                                                 {"ins": "instructions", "cyc": "cycles"}[metric]))
                out("hwc median per op: uring %.0f, uring2 %.0f, portable %.0f; "
                    "gap portable - uring (paired median) %s; floor uring2 - uring %s\n\n"
                    % (med["uring"].get(tk, 0), med["uring2"].get(tk, 0), med["portable"].get(tk, 0),
                       "%.0f" % g if g is not None else "n/a", "%.0f" % fl if fl is not None else "n/a"))
                rows = []
                for k in keys:
                    if k[0] != metric or k[2] != mode:
                        continue
                    dp, df = diffs(k, "portable"), diffs(k, "uring2")
                    mp = st.median(dp)
                    floor = max(abs(x) for x in df)
                    same = all(x > 0 for x in dp) or all(x < 0 for x in dp)
                    claim = same and abs(mp) > floor
                    vals = [st.median([s.get(k, 0.0) for s in prof[a]]) for a in ARMS]
                    rows.append((k, vals, mp, floor, claim, dp))
                claimed = sum(r[2] for r in rows if r[4])
                total_diff = sum(r[2] for r in rows)
                out("sum of claimed differences %.0f; remainder (gap - claimed) %s; "
                    "sum of all per-function median differences %.0f\n\n"
                    % (claimed, "%.0f" % (g - claimed) if g is not None else "n/a", total_diff))
                # Rollups by class and role.
                roll = {}
                for k, vals, mp, floor, claim, dp in rows:
                    rk = (k[1], role(k[4]))
                    e = roll.setdefault(rk, [0.0, 0.0])
                    e[0] += mp
                    e[1] += mp if claim else 0.0
                out("| class | role | median diff, all rows | claimed rows |\n|---|---|---|---|\n")
                for rk, (d_all, d_cl) in sorted(roll.items(), key=lambda x: -abs(x[1][0]))[:20]:
                    out("| %s | %s | %.0f | %.0f |\n" % (rk[0], rk[1], d_all, d_cl))
                out("\n| class | dso | symbol | uring | uring2 | portable | portable - uring (per round) "
                    "| floor max abs(uring2 - uring) | claimed |\n|---|---|---|---|---|---|---|---|---|\n")
                for k, vals, mp, floor, claim, dp in sorted(rows, key=lambda r: -abs(r[2]))[:top]:
                    out("| %s | %s | `%s` | %.0f | %.0f | %.0f | %.0f (%s) | %.0f | %s |\n"
                        % (k[1], k[3], k[4][:110], vals[0], vals[1], vals[2], mp,
                           ", ".join("%.0f" % x for x in dp), floor, "yes" if claim else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
