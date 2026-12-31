"""Per-function attribution of the counter totals for portable-cpu-split.toml.

    python3 -I portable-cpu-split-profile.py RUNS_JSONL SERVER_LOGS_DIR [--top N] [--cell CELL]

Reads each `rec` run's perf/<n>-rec.sym.txt (self overhead per command,
shared object and symbol, one section per event) and scales it to its own
arm's counter totals: a user-mode row ([.]) is its share of the run's printed
user-mode rows times the median of the arm's hwc u_ins (instructions) or
u_cyc (cycles) per op in that cell; kernel rows ([k]) the same with k_ins and
k_cyc. The medians come from portable-cpu-split-analyze.py's per_run, so the
same runs are dropped. The rows perf prints below 0.01% are not in the file;
their share is listed per run as `unprinted`. Because each row is a share of
the printed rows, the unprinted rows are spread over the printed ones in
proportion and are not in the remainder.

Each run's samples are also converted to per-op figures without scaling:
the event count perf reports times the row's share, divided by the run's
ops/s times the sample duration in its perf header (<n>-rec.header.txt).
The unscaled sum of the user (kernel) rows is printed beside the hwc median,
with a WARNING where they differ by more than 10%: a scaled row then carries
a share of the counter total, not a sampled count, and should be read as such.
Per function and per role both the scaled and the unscaled P - D are printed.

Rows are grouped by thread class (worker: rl-work-*; server: other
bench-server threads; ksoftirqd; idle: swapper, i.e. interrupts taken in the
idle task; other), mode (u/k) and symbol. Rounds are paired by their order
among an arm's rec runs. A function's portable - uring difference is claimed
only if it has the same sign in every round and its median exceeds the
largest |uring2 - uring| of the same function over the rounds. Per cell and
metric: the hwc gap (median paired portable - uring of the hwc totals), the
claimed sum (per round, the sum of the claimed rows' portable - uring; then
the median over rounds), and the remainder (gap - claimed sum).

Roles: user-mode ringline driver symbols are matched first by DRIVER_ROLES,
which define the roles the write-up uses (send, completion, loop, clock); the
rest fall to the keyword list ROLES, a guess for grouping only.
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


# Driver roles, matched case-sensitively on the demangled symbol before ROLES.
# Each pattern names the functions of both drivers that do the same job.
DRIVER_ROLES = [
    # The clock reads, wherever they are called from.
    ("clock", r"clock_gettime|std::time::Instant>::now|Timespec>::now"),
    # CQE handling and op bookkeeping between the ring and the driver: P's
    # UringBackend op table and CQE translation, D's dispatch and engine.
    ("completion", r"handle_completion|on_op_cqe|dispatch_cqe|drain_completions"
                   r"|UringBackend>::(reap|new_op|push_op|finish|flush_overflow|run_backstop|publish_push_retries)"
                   r"|UringBackend as ringline::backend::completion_backend::CompletionBackend>::submit"
                   r"|UringEngine as ringline::backend::uring::engine::Engine>::(push|flush|reap)"
                   r"|sqe::Sqe>::encode"),
    # The send path: building, queueing, submitting and completing sends,
    # and the forward of a received buffer.
    ("send", r"SendBuilder|submit_sends|complete_send|PendingSend|forward_recv_buf|forward_to_conn"
             r"|settle_entr|settle_slab|submit_coalesced_run|InFlightSendSlab|send_completion::"
             r"|SendCopyPool|submit_next_queued|send_inner|>::handle_send|drain_send_completions"
             r"|submit_dirty_sends|sends_outstanding|note_sends_waited|start_send|submit_send"
             r"|keep_send_vecs|finish_zc_slab|GuardBox|attach_send_id|register_send|cancel_send"
             r"|SendCompletion as"),
    # The event loop: the run and wait functions, per-iteration housekeeping,
    # task polling and wakeup collection, and arming receives and hangups.
    # Arming a receive: the portable driver's arm_recv and its backend's
    # start_recv, the io_uring driver's arm_direct_recv_or_close (which
    # builds the receive itself).
    ("loop", r"AsyncEventLoop<.*>>::(run|wait_for_io|poll_ready_tasks|recheck_hangups|finalize_closes"
             r"|arm_deferred_recvs|report_drop_panics|arm_merged_accepts|wake_writable|send_released_fsyncs)$"
             r"|arm_hangups|next_deadline|next_close_deadline|next_close_drain_deadline|next_udp_retry"
             r"|next_connect_retry|>::arm_recv|arm_direct_recv_or_close|UringBackend>::start_recv|collect_wakeups|take_drop_panics|fire_expired_timers"
             r"|drain_ready_queue|READY_QUEUE|WorkerWakes|submit_and_wait"
             r"|CompletionBackend>::wait$|TaskSlab>::(take_ready|park)|return_udp_buffers|retry_disk_pushes"
             r"|push_retries_pending|after_push_retries|rearm_delayed_udp|ConnectRetries>::pop_due"
             r"|ConnectDeadlines>::pop_expired|drain_region_control"),
]


def role(sym, mode="u"):
    if mode == "u":
        for name, pat in DRIVER_ROLES:
            if re.search(pat, sym):
                return name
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
    """{event: (rows, printed_pct)}; rows: [(pct, class, mode, dso, sym)].
    The events' counts are in counts (event -> perf's event count)."""
    out = {}
    counts = {}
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
        m = re.match(r"^# Event count \(approx\.\): (\d+)", line)
        if m:
            counts[ev] = int(m.group(1))
            continue
        m = ROW.match(line)
        if not m:
            continue
        pct, comm, dso, mode, sym = float(m.group(1)), m.group(2).strip(), m.group(3).strip(), m.group(4), m.group(5)
        rows, tot = out[ev]
        rows.append((pct, thread_class(comm), "u" if mode == "." else "k", dso, sym))
        out[ev] = (rows, tot + pct)
    dm = demangle([r[4] for rows, _ in out.values() for r in rows])
    return ({ev: ([(p, c, m, d, dm.get(sy, sy)) for p, c, m, d, sy in rows], tot)
             for ev, (rows, tot) in out.items()}, counts)


def sample_secs(path):
    """The sample duration from a perf report --header-only file, in s."""
    try:
        for line in open(path, errors="replace"):
            m = re.match(r"^# sample duration :\s*([0-9.]+) ms", line)
            if m:
                return float(m.group(1)) / 1000.0
    except OSError:
        pass
    return None


def unscaled(prof, counts, ops):
    """{(event, class, mode, dso, sym): sampled count per op}: the row's share
    of perf's event count, divided by the ops in the sampled window."""
    res = {}
    for ev, (rows, printed) in prof.items():
        key = EVENTS.get(ev)
        if not key or ev not in counts or not ops:
            continue
        for pct, cls, mode, dso, sym in rows:
            k = (key, cls, mode, dso, sym)
            res[k] = res.get(k, 0.0) + pct / 100.0 * counts[ev] / ops
    return res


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
        raw = {a: [] for a in ARMS}
        out("| arm | run | event | printed % | unprinted % | user % | kernel % | sample s |\n"
            "|---|---|---|---|---|---|---|---|\n")
        for a in ARMS:
            for r in recs[a][:nrounds]:
                p, counts = parse_sym(os.path.join(logs, "perf", "%d-rec.sym.txt" % r["n"]))
                secs = sample_secs(os.path.join(logs, "perf", "%d-rec.header.txt" % r["n"]))
                s, diag = scaled(p, med[a])
                prof[a].append(s)
                raw[a].append(unscaled(p, counts, r["ops_per_sec"] * secs if secs else None))
                for ev, d in diag.items():
                    out("| %s | %d | %s | %.2f | %.2f | %.2f | %.2f | %s |\n"
                        % (a, r["n"], ev, d["printed"], d["unprinted"], d["u_pct"], d["k_pct"],
                           "%.3f" % secs if secs else "n/a"))

        keys = set()
        for a in ARMS:
            for s in prof[a] + raw[a]:
                keys |= set(s)

        def diffs(src, k, other):
            return [src[other][i].get(k, 0.0) - src["uring"][i].get(k, 0.0) for i in range(nrounds)]

        def rsum(src, a, i, ks):
            return sum(src[a][i].get(k, 0.0) for k in ks)

        def fmt(x):
            return "%.0f" % x if x is not None else "n/a"

        for metric in ("ins", "cyc"):
            for mode in ("u", "k"):
                tk = mode + "_" + metric
                g = gap(tk, "portable")
                fl = gap(tk, "uring2")
                mkeys = [k for k in keys if k[0] == metric and k[2] == mode]
                out("\n### %s %s per op\n\n" % ({"u": "user", "k": "kernel"}[mode],
                                                   {"ins": "instructions", "cyc": "cycles"}[metric]))
                out("hwc median per op: uring %.0f, uring2 %.0f, portable %.0f; "
                    "gap portable - uring (paired median) %s; floor uring2 - uring %s\n\n"
                    % (med["uring"].get(tk, 0), med["uring2"].get(tk, 0), med["portable"].get(tk, 0),
                       fmt(g), fmt(fl)))
                # Unscaled sampled totals against the counters.
                out("| arm | sampled per op, per round (unscaled) | hwc median | sampled / hwc |\n"
                    "|---|---|---|---|\n")
                warn = []
                for a in ARMS:
                    tots = [rsum(raw, a, i, mkeys) for i in range(nrounds)]
                    h = med[a].get(tk)
                    ratio = st.median(tots) / h if h else None
                    if ratio is not None and abs(ratio - 1) > 0.10:
                        warn.append("%s %.2f" % (a, ratio))
                    out("| %s | %s | %s | %s |\n" % (a, ", ".join("%.0f" % x for x in tots), fmt(h),
                                                     "%.2f" % ratio if ratio is not None else "n/a"))
                rawgap = [rsum(raw, "portable", i, mkeys) - rsum(raw, "uring", i, mkeys) for i in range(nrounds)]
                out("\nsampled gap portable - uring per round (unscaled): %s\n\n"
                    % ", ".join("%.0f" % x for x in rawgap))
                if warn:
                    out("**WARNING: sampled and counted totals differ by more than 10%% (%s). "
                        "Scaled rows are shares of the counter total, not sampled counts.**\n\n"
                        % "; ".join(warn))
                rows = []
                for k in mkeys:
                    dp, df = diffs(prof, k, "portable"), diffs(prof, k, "uring2")
                    mp = st.median(dp)
                    floor = max(abs(x) for x in df)
                    same = all(x > 0 for x in dp) or all(x < 0 for x in dp)
                    claim = same and abs(mp) > floor
                    vals = [st.median([s.get(k, 0.0) for s in prof[a]]) for a in ARMS]
                    rdp = diffs(raw, k, "portable")
                    rows.append((k, vals, mp, floor, claim, dp, rdp))
                claimed_k = [r[0] for r in rows if r[4]]
                claimed_rounds = [rsum(prof, "portable", i, claimed_k) - rsum(prof, "uring", i, claimed_k)
                                  for i in range(nrounds)]
                claimed = st.median(claimed_rounds)
                out("claimed rows, per-round sum of portable - uring: %s; median %.0f; "
                    "remainder (gap - median) %s%s\n\n"
                    % (", ".join("%.0f" % x for x in claimed_rounds), claimed,
                       fmt(g - claimed) if g is not None else "n/a",
                       " (%.0f%% of the gap)" % (100 * abs(g - claimed) / abs(g)) if g else ""))

                def rollup(keyf):
                    groups = {}
                    for row in rows:
                        groups.setdefault(keyf(row[0]), []).append(row)
                    res = []
                    for gk, grp in groups.items():
                        ks = [r[0] for r in grp]
                        cks = [r[0] for r in grp if r[4]]
                        d_all = st.median([rsum(prof, "portable", i, ks) - rsum(prof, "uring", i, ks)
                                           for i in range(nrounds)])
                        d_fl = max(abs(rsum(prof, "uring2", i, ks) - rsum(prof, "uring", i, ks))
                                   for i in range(nrounds))
                        d_cl = st.median([rsum(prof, "portable", i, cks) - rsum(prof, "uring", i, cks)
                                          for i in range(nrounds)])
                        d_raw = st.median([rsum(raw, "portable", i, ks) - rsum(raw, "uring", i, ks)
                                           for i in range(nrounds)])
                        res.append((gk, d_all, d_fl, d_cl, d_raw))
                    return sorted(res, key=lambda x: -abs(x[1]))

                out("| role (all classes) | portable - uring, median of per-round sums | "
                    "floor max abs(uring2 - uring) | claimed rows | unscaled |\n|---|---|---|---|---|\n")
                for gk, d_all, d_fl, d_cl, d_raw in rollup(lambda k: role(k[4], k[2])):
                    out("| %s | %.0f | %.0f | %.0f | %.0f |\n" % (gk, d_all, d_fl, d_cl, d_raw))
                out("\n| class | role | portable - uring, median of per-round sums | "
                    "floor | claimed rows | unscaled |\n|---|---|---|---|---|---|\n")
                for gk, d_all, d_fl, d_cl, d_raw in rollup(lambda k: (k[1], role(k[4], k[2])))[:20]:
                    out("| %s | %s | %.0f | %.0f | %.0f | %.0f |\n" % (gk[0], gk[1], d_all, d_fl, d_cl, d_raw))
                out("\n| class | dso | symbol | role | uring | uring2 | portable | portable - uring (per round) "
                    "| floor max abs(uring2 - uring) | claimed | unscaled portable - uring (per round) |\n"
                    "|---|---|---|---|---|---|---|---|---|---|---|\n")
                for k, vals, mp, floor, claim, dp, rdp in sorted(rows, key=lambda r: (-abs(r[2]), r[0]))[:top]:
                    out("| %s | %s | `%s` | %s | %.0f | %.0f | %.0f | %.0f (%s) | %.0f | %s | %.0f (%s) |\n"
                        % (k[1], k[3], k[4][:110], role(k[4], k[2]), vals[0], vals[1], vals[2], mp,
                           ", ".join("%.0f" % x for x in dp), floor, "yes" if claim else "",
                           st.median(rdp), ", ".join("%.0f" % x for x in rdp)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
