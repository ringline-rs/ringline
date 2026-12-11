#!/usr/bin/env python3
"""Per-arm and per-cell metrics for the RINGLINE-76 arms.

    analyze.py <bakeoff>/cachebench/rack <submitted.txt> [fetch-dir]

Over cachecannon's sample window, per arm: req/s, GET p50/p99 (cachecannon);
from the server guest's rezolus recording: cycles per request on the worker
CPUs (setup.log `mask=`), the housekeeping CPUs (where the SQ threads and,
with async-aff, the io-wq threads are placed), the NIC queue IRQ CPUs and all
CPUs; user and system CPU µs per request on the same groups; worker busy
cores; context switches per request (`scheduler_context_switch`) on the
worker CPUs and on all CPUs; tcp_sendmsg calls (`tcp_packets{transmit}`)
and io_uring_enter (`syscall{op=event}`) per request; from the server's
`exp_send_async` lines, the share of send SQEs and bytes flagged
IOSQE_ASYNC; from threads.tsv, CPU µs per request and context switches per
request of each thread class (worker, iou-wrk, iou-sqp, other), and the
share of each class's CPU time by the CPU group it was last seen on.
Prints one TSV row per arm, then per-cell medians with min-max.
"""
import json, os, re, statistics as st, sys
from datetime import datetime
sys.path.insert(0, sys.argv[1])
import report  # noqa: E402

out = sys.argv[3] if len(sys.argv) > 3 else "/tmp/rl76-fetch"


def series(rez, q, t0, t1):
    r = report.rez_query(rez, q)
    res = r if isinstance(r, list) else r.get("result", [])
    o = {}
    for s in res:
        v = [float(x) for t, x in s["values"] if t0 / 1000 <= float(t) <= t1 / 1000]
        if v:
            o[tuple(sorted(s["metric"].items()))] = st.mean(v)
    return o


def line_rates(d, prefix, t0, t1):
    rows = []
    for line in open(os.path.join(d, "server.log"), errors="replace"):
        if line.startswith(prefix + " "):
            kv = dict(f.split("=", 1) for f in line.split()[1:] if "=" in f)
            rows.append({k: int(v) for k, v in kv.items()})
    if not rows:
        return {}
    a = min(rows, key=lambda r: abs(r["ms"] - t0))
    b = min(rows, key=lambda r: abs(r["ms"] - t1))
    secs = (b["ms"] - a["ms"]) / 1000
    return {k: (b[k] - a[k]) / secs for k in a if k != "ms"} if secs > 0 else {}


def thread_class(comm):
    if comm.startswith("iou-wrk"):
        return "iowrk"
    if comm.startswith("iou-sqp"):
        return "sqp"
    if comm.startswith("rl-work"):
        return "worker"
    return "other"


def threads(d, t0, t1, groups, tck):
    """Per class: CPU seconds/s, context switches/s, CPU share by group."""
    path = os.path.join(d, "threads.tsv")
    if not os.path.exists(path):
        return {}
    by_tid = {}
    for line in open(path):
        f = line.rstrip("\n").split("\t")
        if len(f) != 8 or f[0] == "ms":
            continue
        ms = int(f[0])
        if not (t0 <= ms <= t1):
            continue
        by_tid.setdefault(f[1], []).append((ms, f[2], int(f[3]) + int(f[4]), int(f[5]), int(f[6]) + int(f[7])))
    secs = (t1 - t0) / 1000
    o = {}
    for rows in by_tid.values():
        rows.sort()
        c = thread_class(rows[0][1])
        e = o.setdefault(c, {"cpu": 0.0, "cs": 0.0, "n": 0, **{g: 0.0 for g in groups}, "elsewhere": 0.0})
        e["n"] += 1
        for (_, _, t_a, _, cs_a), (_, _, t_b, cpu_b, cs_b) in zip(rows, rows[1:]):
            dt = (t_b - t_a) / tck
            e["cpu"] += dt / secs
            e["cs"] += (cs_b - cs_a) / secs
            g = next((g for g, cpus in groups.items() if cpu_b in cpus), "elsewhere")
            e[g] += dt / secs
    return o


def arm_row(label, exp):
    d = report.fetch(exp, out)
    row = report.summarise(d)
    row["label"], row["cell"] = label, re.sub(r"^r\d-", "", label)
    ts = []
    for line in open(os.path.join(d, "result.jsonl")):
        if line.startswith("{") and '"sample"' in line:
            o = json.loads(line)
            if o.get("type") == "sample":
                t = re.sub(r"(\.\d{6})\d+", r"\1", o["ts"].replace("Z", "+00:00"))
                ts.append(int(datetime.fromisoformat(t).timestamp() * 1000))
    t0, t1 = ts[0] - 1000, ts[-1]
    rps = row["rps"]
    setup = open(os.path.join(d, "setup.log")).read()
    mask = [int(x) for x in re.search(r"^mask=([\d,]+)", setup, re.M).group(1).split(",")]
    m = re.search(r"placement: server [\d,]+, housekeeping ([\d,]+), nic queues ([\d,]+)", setup)
    hk = [int(c) for c in m.group(1).split(",")]
    irq = [int(c) for c in m.group(2).split(",")]
    groups = {"w": mask, "hk": hk, "irq": irq}
    row["exp_seen"] = " ".join(re.findall(r"exp_(?:send_async|sqpoll|iowq_cpus)=\S*", setup)[:3])
    tlo = re.findall(r"tcp_limit_output_bytes=(\d+) \((kernel|set)\)", setup)
    row["tlo"] = tlo[-1][0] if tlo else "?"
    rez = os.path.join(d, "server.rez")
    cyc = {int(dict(k)["id"]): v for k, v in series(rez, "sum by (id) (rate(cpu_cycles[1s]))", t0, t1).items()}
    for g, cpus in groups.items():
        row[f"{g}_Mcyc"] = sum(cyc.get(c, 0) for c in cpus) / rps / 1e6
    row["all_Mcyc"] = sum(cyc.values()) / rps / 1e6
    use = series(rez, "sum by (state, id) (rate(cpu_usage[1s]))", t0, t1)
    for g, cpus in groups.items():
        for state in ("user", "system"):
            ns = sum(v for k, v in use.items() if dict(k)["state"] == state and int(dict(k)["id"]) in cpus)
            row[f"{g}_{state}_us"] = ns / rps / 1e3
    row["w_cores"] = sum(v for k, v in use.items() if int(dict(k)["id"]) in mask) / 1e9
    row["all_busy_us"] = sum(use.values()) / rps / 1e3
    cs = {int(dict(k)["id"]): v for k, v in series(rez, "sum by (id) (rate(scheduler_context_switch[1s]))", t0, t1).items()}
    row["w_cs"] = sum(cs.get(c, 0) for c in mask) / rps
    row["all_cs"] = sum(cs.values()) / rps
    tcp = series(rez, "sum by (direction) (rate(tcp_packets[1s]))", t0, t1)
    row["sends"] = tcp.get((("direction", "transmit"),), 0) / rps
    sc = series(rez, "sum by (op) (rate(syscall[1s]))", t0, t1)
    row["enter"] = sc.get((("op", "event"),), 0) / rps
    a = line_rates(d, "exp_send_async", t0, t1)
    row["flag_sqe"] = a["flagged_sqes"] / a["send_sqes"] if a.get("send_sqes") else 0
    row["flag_byte"] = a["flagged_bytes"] / a["send_bytes"] if a.get("send_bytes") else 0
    row["send_sqe_req"] = a.get("send_sqes", 0) / rps
    c = line_rates(d, "submit_mid_pass", t0, t1)
    row["zc_runs"] = c.get("tls_send_zc", 0) / rps
    row["zc_refused"] = c.get("zcpool_refused", 0) / rps
    tck = 100
    for line in open(os.path.join(d, "samples.tsv")):
        if line.startswith("# clk_tck="):
            tck = int(line.split("=")[1])
    th = threads(d, t0, t1, groups, tck)
    for cl in ("worker", "iowrk", "sqp", "other"):
        e = th.get(cl, {})
        row[f"{cl}_us"] = e.get("cpu", 0) / rps * 1e6
        row[f"{cl}_cs"] = e.get("cs", 0) / rps
        row[f"{cl}_n"] = e.get("n", 0)
        tot = e.get("cpu", 0) or 1
        row[f"{cl}_where"] = "/".join(f"{g}{100 * e.get(g, 0) / tot:.0f}" for g in ("w", "hk", "irq", "elsewhere"))
    return row


COLS = ["rps", "get_p50", "get_p99", "w_cores", "w_Mcyc", "hk_Mcyc", "irq_Mcyc", "all_Mcyc",
        "w_user_us", "w_system_us", "hk_user_us", "hk_system_us", "irq_system_us", "all_busy_us",
        "w_cs", "all_cs", "sends", "enter", "flag_sqe", "flag_byte", "send_sqe_req",
        "zc_runs", "zc_refused", "worker_us", "iowrk_us", "sqp_us", "other_us",
        "worker_cs", "iowrk_cs", "sqp_cs", "iowrk_n"]
TXT = ["exp_seen", "tlo", "worker_where", "iowrk_where", "sqp_where"]
rows = []
for line in open(sys.argv[2]):
    if not line.strip() or line.startswith("#"):
        continue
    f = line.split()
    if len(f) < 3 or len(f[2]) != 36:
        continue
    try:
        rows.append(arm_row(f[1], f[2]))
    except Exception as e:  # an arm that did not finish
        print(f"# {f[1]} {f[2]}: {e!r}", file=sys.stderr)
print("label\texp\t" + "\t".join(TXT) + "\t" + "\t".join(COLS))
for r in rows:
    print(f"{r['label']}\t{r['exp']}\t" + "\t".join(str(r.get(t, "")) for t in TXT) + "\t" +
          "\t".join(f"{r.get(c, float('nan')):.4g}" for c in COLS))
print()
print("cell\tn\t" + "\t".join(COLS))
cells = {}
for r in rows:
    cells.setdefault(r["cell"], []).append(r)
for c in sorted(cells, key=lambda c: (int(c.rsplit("-", 1)[1]), c)):
    rs = cells[c]
    parts = []
    for col in COLS:
        v = [r[col] for r in rs if col in r]
        parts.append(f"{st.median(v):.4g} [{min(v):.4g}-{max(v):.4g}]" if v else "-")
    print(f"{c}\t{len(rs)}\t" + "\t".join(parts))
