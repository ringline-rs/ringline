#!/usr/bin/env python3
"""Per-request kernel-side metrics from a cachebench arm's server rezolus recording.
mine.py <bakeoff rack> <submitted.txt> <fetch dir> [filter]"""
import json, os, re, statistics as st, sys
from datetime import datetime
sys.path.insert(0, sys.argv[1])
import report
out = sys.argv[3]
filt = sys.argv[4] if len(sys.argv) > 4 else ""

def series(rez, q, t0, t1):
    r = report.rez_query(rez, q)
    res = r if isinstance(r, list) else r.get("result", [])
    o = {}
    for s in res:
        v = [float(x) for t, x in s["values"] if t0 / 1000 <= float(t) <= t1 / 1000]
        if v:
            o[tuple(sorted(s["metric"].items()))] = st.mean(v)
    return o

def window(d):
    ts = []
    for line in open(os.path.join(d, "result.jsonl")):
        if '"sample"' in line and line.startswith("{"):
            o = json.loads(line)
            if o.get("type") == "sample":
                t = re.sub(r"(\.\d{6})\d+", r"\1", o["ts"].replace("Z", "+00:00"))
                ts.append(int(datetime.fromisoformat(t).timestamp() * 1000))
    return ts[0] - 1000, ts[-1]

def mine(label, exp):
    d = report.fetch(exp, out)
    row = report.summarise(d)
    t0, t1 = window(d)
    rps = row["rps"]
    setup = open(os.path.join(d, "setup.log")).read()
    mask = {re.search(r"^mask=([\d,]+)", setup, re.M).group(1)}
    mask = [int(x) for x in mask.pop().split(",")]
    rez = os.path.join(d, "server.rez")
    r = {"label": label, "rps": rps}
    def onmask(q, by):
        o = {}
        for k, v in series(rez, q, t0, t1).items():
            k = dict(k)
            if int(k["id"]) in mask:
                o[k.get(by, "")] = o.get(k.get(by, ""), 0) + v
        return o
    for st_, v in onmask("sum by (state, id) (rate(cpu_usage[1s]))", "state").items():
        r[f"cpu_{st_}_us"] = v / rps / 1e3
    for op, v in onmask("sum by (op, id) (rate(syscall[1s]))", "op").items():
        r[f"sys_{op}"] = v / rps
    for rs, v in onmask("sum by (reason, id) (rate(cpu_tlb_flush[1s]))", "reason").items():
        r[f"tlb_{rs}"] = v / rps
    for op, v in onmask("sum by (op, id) (rate(cpu_dtlb_miss[1s]))", "op").items():
        r[f"dtlb_{op}"] = v / rps
    for k, v in onmask("sum by (kind, id) (rate(scheduler_context_switch[1s]))", "kind").items():
        r[f"cs_{k}"] = v / rps
    for k, v in onmask("sum by (kind, id) (rate(softirq_time[1s]))", "kind").items():
        r[f"sirq_{k}_us"] = v / rps / 1e3
    for k, v in onmask("sum by (kind, id) (rate(softirq[1s]))", "kind").items():
        r[f"sirqn_{k}"] = v / rps
    for q, name in (("sum(rate(memory_page_faults[1s]))", "pgfault_all"),
                    ("sum(rate(memory_major_page_faults[1s]))", "pgmaj_all")):
        s = series(rez, q, t0, t1)
        r[name] = sum(s.values()) / rps
    for k, v in series(rez, "sum by (direction) (rate(tcp_packets[1s]))", t0, t1).items():
        r[f"tcp_pkts_{dict(k)['direction']}"] = v / rps
    for k, v in series(rez, "sum by (direction) (rate(tcp_bytes[1s]))", t0, t1).items():
        r[f"tcp_bytes_{dict(k)['direction']}"] = v / rps
    for k, v in series(rez, "sum by (direction) (rate(network_host_packets[1s]))", t0, t1).items():
        r[f"nic_pkts_{dict(k)['direction']}"] = v / rps
    # per-thread cpu of the server
    for k, v in series(rez, "sum by (comm) (rate(task_cpu_usage[1s]))", t0, t1).items():
        r[f"task_{dict(k).get('comm','?')}_us"] = v / rps / 1e3
    return r

rows = []
for line in open(sys.argv[2]):
    f = line.split()
    if len(f) < 3 or len(f[2]) != 36 or filt not in f[1]:
        continue
    try:
        rows.append(mine(f[1], f[2]))
    except Exception as e:
        print(f"# {f[1]}: {e}", file=sys.stderr)
json.dump(rows, sys.stdout, indent=0)
