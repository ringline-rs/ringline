#!/usr/bin/env python3
"""Per-arm and per-cell metrics for RINGLINE-77 (modeled on
experiments/tls-run-cap-rl74/analyze.py, with parallel fetch/query,
rl77 cell sorting, and profiled arms kept out of the measured-cell table).

    analyze.py <bakeoff-rack-dir> <submitted.txt> [fetch-dir]

For each arm, over cachecannon's sample window (rack/report.py's window):
req/s and GET p99 (cachecannon); from the server guest's rezolus recording,
cycles per request on the worker CPUs (setup.log `mask=`) and on the NIC
queue IRQ CPUs, worker and IRQ-CPU user and system CPU microseconds per request
(`cpu_usage`, ns/s) and their sum (busy), `tcp_packets{direction=transmit}`
and `syscall{op=event}` (io_uring_enter) per request; from the server's
counter line, TLS zero-copy runs, ZeroCopyHeld checks and refusals per
request. Prints one TSV row per arm, then per-cell medians with [min-max]
for measured cells (n=8) and separately for profiled arms (ringP, awslcP).
"""
import concurrent.futures, json, os, re, statistics as st, sys
from datetime import datetime
sys.path.insert(0, sys.argv[1])
import report  # noqa: E402

out = sys.argv[3] if len(sys.argv) > 3 else "/tmp/rl77-data"
NEED = {"result.jsonl", "samples.tsv", "client_cpu.tsv", "setup.log",
        "server.log", "server.rez", "counters.txt", "ss.txt"}


def fetch_needed(exp, out_dir, need_perf=False):
    d = os.path.join(out_dir, exp)
    os.makedirs(d, exist_ok=True)
    want = set(NEED) | ({"perf.txt", "perf.script.gz"} if need_perf else set())
    missing = [n for n in want if not os.path.exists(os.path.join(d, n))]
    if missing:
        arts = report.artifacts(exp)
        for name in missing:
            if name in arts:
                report.sl("artifact", "download", "-q", "--artifact", arts[name],
                          "-o", os.path.join(d, name))
    return d


def series(rez, q, t0, t1):
    r = report.rez_query(rez, q)
    res = r if isinstance(r, list) else r.get("result", [])
    o = {}
    for s in res:
        v = [float(x) for t, x in s["values"] if t0 / 1000 <= float(t) <= t1 / 1000]
        if v:
            o[tuple(sorted(s["metric"].items()))] = st.mean(v)
    return o


def counters(d, t0, t1):
    rows = []
    for line in open(os.path.join(d, "server.log"), errors="replace"):
        if line.startswith("submit_mid_pass ") and "zcpool_zc_notif_ns=" in line:
            kv = dict(f.split("=", 1) for f in line.split()[1:] if "=" in f)
            rows.append({k: int(v) for k, v in kv.items()})
    if not rows:
        return {}
    a = min(rows, key=lambda r: abs(r["ms"] - t0))
    b = min(rows, key=lambda r: abs(r["ms"] - t1))
    secs = (b["ms"] - a["ms"]) / 1000
    return {k: (b[k] - a[k]) / secs for k in a if k != "ms"} if secs > 0 else {}


def arm_row(item):
    label, exp = item
    is_prof = bool(re.search(r"rl77(ring|awslc)Ps", label))
    d = fetch_needed(exp, out, need_perf=is_prof)
    row = report.summarise(d)
    row["label"], row["cell"] = label, re.sub(r"^r\d+-", "", label)
    row["is_prof"] = is_prof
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
    irq = [int(c) for c in re.search(r"nic queues ([\d,]+)", setup).group(1).split(",")
           if c and int(c) not in mask]
    cap = re.search(r"exp_run_cap=(\S*)", setup +
                    open(os.path.join(d, "server.log"), errors="replace").read())
    row["cap_seen"] = cap.group(1) if cap else "?"
    rez = os.path.join(d, "server.rez")
    cyc = {int(dict(k)["id"]): v for k, v in series(rez, "sum by (id) (rate(cpu_cycles[1s]))", t0, t1).items()}
    row["w_Mcyc"] = sum(cyc.get(c, 0) for c in mask) / rps / 1e6
    row["irq_Mcyc"] = sum(cyc.get(c, 0) for c in irq) / rps / 1e6
    row["w_GHz"] = sum(cyc.get(c, 0) for c in mask) / len(mask) / 1e9
    use = series(rez, "sum by (state, id) (rate(cpu_usage[1s]))", t0, t1)
    for state in ("user", "system"):
        ns = sum(v for k, v in use.items() if dict(k)["state"] == state and int(dict(k)["id"]) in mask)
        row[f"w_{state}_us"] = ns / rps / 1e3
        ns = sum(v for k, v in use.items() if dict(k)["state"] == state and int(dict(k)["id"]) in irq)
        row[f"irq_{state}_us"] = ns / rps / 1e3
    row["busy_us"] = row["w_user_us"] + row["w_system_us"] + row["irq_user_us"] + row["irq_system_us"]
    tcp = series(rez, "sum by (direction) (rate(tcp_packets[1s]))", t0, t1)
    row["sends"] = tcp.get((("direction", "transmit"),), 0) / rps
    sc = series(rez, "sum by (op) (rate(syscall[1s]))", t0, t1)
    row["enter"] = sc.get((("op", "event"),), 0) / rps
    c = counters(d, t0, t1)
    for k, name in (("tls_send_zc", "zc_runs"), ("zcpool_checked", "zc_checked"), ("zcpool_refused", "zc_refused")):
        row[name] = c.get(k, 0) / rps
    row["copied_runs"] = row["zc_checked"] - row["zc_runs"]
    row["shrunk"] = row["zc_runs"] - (row["zc_checked"] - row["zc_refused"])
    return row


COLS = ["rps", "get_p99", "w_Mcyc", "irq_Mcyc", "busy_us", "w_user_us", "w_system_us",
        "irq_user_us", "irq_system_us", "sends", "enter",
        "zc_runs", "zc_checked", "zc_refused", "copied_runs", "shrunk", "w_GHz"]

items = []
for line in open(sys.argv[2]):
    if not line.strip() or line.startswith("#"):
        continue
    f = line.split()
    if len(f) < 3 or len(f[2]) != 36:
        continue
    items.append((f[1], f[2]))

rows = []
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for item, fut in [(it, ex.submit(arm_row, it)) for it in items]:
        try:
            rows.append(fut.result())
        except Exception as e:
            print(f"# {item[0]} {item[1]}: {e}", file=sys.stderr)

print("label\texp\tnote\tcap_seen\t" + "\t".join(COLS))
for r in rows:
    print(f"{r['label']}\t{r['exp']}\t{r.get('note','')}\t{r['cap_seen']}\t" +
          "\t".join(f"{r.get(c, float('nan')):.4g}" for c in COLS))


def cell_key(c):
    m = re.match(r"rl77(ringb|ringP|ring|awslcP|awslc)s(\d+)-.*-(\d+)$", c)
    if not m:
        return (0, 0, 0, c)
    order = {"ring": 0, "ringb": 1, "awslc": 2, "ringP": 3, "awslcP": 4}
    return (int(m.group(3)), int(m.group(2)), order.get(m.group(1), 9), c)


def print_table(title, subset):
    print(f"\n# {title}")
    print("cell\tn\t" + "\t".join(COLS))
    cells = {}
    for r in subset:
        cells.setdefault(r["cell"], []).append(r)
    for c in sorted(cells, key=cell_key):
        rs = cells[c]
        parts = []
        for col in COLS:
            v = [r[col] for r in rs if col in r]
            parts.append(f"{st.median(v):.4g} [{min(v):.4g}-{max(v):.4g}]" if v else "-")
        print(f"{c}\t{len(rs)}\t" + "\t".join(parts))


print_table("Measured cells (profile=0, n=8)", [r for r in rows if not r["is_prof"]])
print_table("Profiled arms (profile=1, not pooled with measured cells)", [r for r in rows if r["is_prof"]])
