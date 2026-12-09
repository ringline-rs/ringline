#!/usr/bin/env python3
"""Zero-copy runs per request and what holds the send pool, per cell, from
the server's per-second counter line (cachebench feature tls-send-zc-limit).

    pool.py <bakeoff>/cachebench/rack <arms.json> <submitted.txt> [out-dir]

Fetches artifacts as cells.py does (report.fetch). For each arm, takes the
counter lines nearest the start and end of cachecannon's sample window and
divides each counter's increase by the requests in the window (req/s times
the window). Slot sums are divided by the checks or refusals in the window,
giving the mean slots held at a check or a refusal. Prints the median over a
cell's reps, and the min-max of zc runs/req.
"""
import json, os, re, statistics, sys
from datetime import datetime
sys.path.insert(0, sys.argv[1])
import report  # noqa: E402

arms = json.load(open(sys.argv[2]))
out = sys.argv[4] if len(sys.argv) > 4 else "cachebench-cells"


def window(d):
    ts, res = [], None
    for line in open(os.path.join(d, "result.jsonl")):
        if not line.startswith("{"):
            continue
        o = json.loads(line)
        if o.get("type") == "result":
            res = o
        elif o.get("type") == "sample":
            t = re.sub(r"(\.\d{6})\d+", r"\1", o["ts"].replace("Z", "+00:00"))
            ts.append(int(datetime.fromisoformat(t).timestamp() * 1000))
    return ts[0] - 1000, ts[-1], res["throughput"]


def counters(d):
    rows = []
    for line in open(os.path.join(d, "server.log")):
        if not line.startswith("submit_mid_pass "):
            continue
        kv = dict(f.split("=", 1) for f in line.split()[1:] if "=" in f)
        rows.append({k: int(v) for k, v in kv.items()})
    return rows


def nearest(rows, t):
    return min(rows, key=lambda r: abs(r["ms"] - t))


cells = {}
n = 0
for line in open(sys.argv[3]):
    if not line.strip() or line.startswith("#"):
        continue
    f = line.split()
    label, exp = (f[1], f[2]) if f[0].isdigit() else (f[0], f[1])
    d = report.fetch(exp, out)
    try:
        t0, t1, rps = window(d)
        rows = counters(d)
        a, b = nearest(rows, t0), nearest(rows, t1)
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        print("# unreadable", label, exp)
        continue
    dt = (b["ms"] - a["ms"]) / 1000
    req = rps * dt
    g = lambda k: b.get(k, 0) - a.get(k, 0)
    chk, ref = g("zcpool_checked"), g("zcpool_refused")
    r = {"zc_per_req": g("tls_send_zc") / req,
         "fixed_eq": g("tls_send_zc_fixed") == g("tls_send_zc"),
         "enomem": g("send_zc_enomem"),
         "checks_per_req": chk / req, "refused_frac": ref / chk if chk else 0}
    for k in ("used", "zc", "zc_notif", "copy_run"):
        r[f"{k}@chk"] = g(f"zcpool_{k}_at_check") / chk if chk else 0
        r[f"{k}@ref"] = g(f"zcpool_{k}_at_refusal") / ref if ref else 0
    r["resv@ref"] = g("zcpool_reserved_at_refusal") / ref if ref else 0
    r["queued@ref"] = r["used@ref"] - r["zc@ref"] - r["copy_run@ref"] - r["resv@ref"]
    od, rel = g("zcpool_zc_op_done"), g("zcpool_zc_released")
    r["op_us"] = g("zcpool_zc_op_ns") / od / 1e3 if od else 0
    r["notif_us"] = g("zcpool_zc_notif_ns") / rel / 1e3 if rel else 0
    cells.setdefault(label.split("-", 1)[1], []).append(r)

keys = ["zc_per_req", "checks_per_req", "refused_frac", "used@chk", "zc@chk", "zc_notif@chk",
        "copy_run@chk", "used@ref", "zc@ref", "zc_notif@ref", "copy_run@ref", "resv@ref",
        "queued@ref", "op_us", "notif_us"]
print("\t".join(["cell", "n", "zc_range", "fixed_eq", "enomem"] + keys))
for cell in sorted(cells):
    rs = cells[cell]
    zs = [r["zc_per_req"] for r in rs]
    vals = [cell, str(len(rs)), f"{min(zs):.2f}-{max(zs):.2f}",
            str(all(r["fixed_eq"] for r in rs)), str(sum(r["enomem"] for r in rs))]
    vals += [f"{statistics.median(r[k] for r in rs):.3g}" for k in keys]
    print("\t".join(vals))
