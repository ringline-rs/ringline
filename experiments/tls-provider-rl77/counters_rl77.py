#!/usr/bin/env python3
"""Per-arm and per-cell /proc counters and zero-copy hold times for RINGLINE-77.

    counters_rl77.py cells-rl77.tsv /tmp/rl77-data

Reads counters.txt (via experiments/tls-provider-profile/counters.py) and
server.log's submit_mid_pass lines over cachecannon's sample window for every
arm in cells-rl77.tsv. Keeps profiled arms (ringP, awslcP) separate from the
n=8 measured cells.
"""
import json, os, re, statistics as st, sys
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tls-provider-profile"))
import counters as cmod  # noqa: E402

tsv, data_dir = sys.argv[1], sys.argv[2]


def window(d):
    ts = []
    for line in open(os.path.join(d, "result.jsonl")):
        if line.startswith("{") and '"sample"' in line:
            o = json.loads(line)
            if o.get("type") == "sample":
                t = re.sub(r"(\.\d{6})\d+", r"\1", o["ts"].replace("Z", "+00:00"))
                ts.append(int(datetime.fromisoformat(t).timestamp() * 1000))
    return ts[0] - 1000, ts[-1]


def holdtime(d, t0, t1):
    recs = []
    for line in open(os.path.join(d, "server.log"), errors="replace"):
        if line.startswith("submit_mid_pass ") and "zcpool_zc_notif_ns=" in line:
            kv = dict(f.split("=", 1) for f in line.split()[1:] if "=" in f)
            recs.append({k: int(v) for k, v in kv.items()})
    a = min(recs, key=lambda x: abs(x["ms"] - t0))
    b = min(recs, key=lambda x: abs(x["ms"] - t1))
    D = {k: b[k] - a[k] for k in a}
    secs = (b["ms"] - a["ms"]) / 1000
    ref = D["zcpool_refused"]
    return {
        "notif_ms": D["zcpool_zc_notif_ns"] / max(D["zcpool_zc_released"], 1) / 1e6,
        "op_ms": D["zcpool_zc_op_ns"] / max(D["zcpool_zc_op_done"], 1) / 1e6,
        "zc_held_at_check": D["zcpool_zc_at_check"] / max(D["zcpool_checked"], 1),
        "zc_notif_at_check": D["zcpool_zc_notif_at_check"] / max(D["zcpool_checked"], 1),
        "zc_runs_per_s": D["tls_send_zc"] / secs if secs > 0 else 0,
        "zc_at_refusal": (D["zcpool_zc_at_refusal"] / ref) if ref > 0 else float("nan"),
    }


rows = []
for line in open(tsv):
    if not line.startswith("r"):
        continue
    f = line.rstrip("\n").split("\t")
    if len(f) < 15 or len(f[1]) != 36:
        continue
    label, eid, rps = f[0], f[1], float(f[4])
    d = os.path.join(data_dir, eid)
    setup = open(os.path.join(d, "setup.log")).read()
    mask = [int(x) for x in re.search(r"^mask=([\d,]+)", setup, re.M).group(1).split(",")]
    c = cmod.counters(os.path.join(d, "counters.txt"), rps, mask)
    t0, t1 = window(d)
    h = holdtime(d, t0, t1)
    is_prof = bool(re.search(r"rl77(ring|awslc)Ps", label))
    cell = re.sub(r"^r\d+-", "", label)
    row = {
        "label": label, "exp": eid, "cell": cell, "is_prof": is_prof, "rps": rps,
        "w_user_rez": float(f[9]), "w_sys_rez": float(f[10]),
        "copied_runs": float(f[18]),
        "thr_utime": c.get("thr_utime", float("nan")),
        "thr_stime": c.get("thr_stime", float("nan")),
        "cpu_user_us": c.get("cpu_user_us", float("nan")),
        "cpu_sys_us": c.get("cpu_system_us", float("nan")),
        "cpu_sirq_us": c.get("cpu_softirq_us", float("nan")),
        "thr_minflt": c.get("thr_minflt", float("nan")),
        "thr_vol_cs": c.get("thr_voluntary_ctxt_switches", float("nan")),
        "thr_nvol_cs": c.get("thr_nonvoluntary_ctxt_switches", float("nan")),
        "vm_pgalloc": c.get("vm_pgalloc_normal", float("nan")),
        "vm_pgfault": c.get("vm_pgfault", float("nan")),
        **h,
    }
    rows.append(row)

COLS = ["rps", "w_sys_rez", "thr_stime", "cpu_sys_us", "w_user_rez", "thr_utime",
        "copied_runs", "notif_ms", "op_ms", "zc_held_at_check", "zc_notif_at_check",
        "zc_runs_per_s", "vm_pgalloc", "thr_minflt", "thr_vol_cs", "thr_nvol_cs"]

print("label\texp\t" + "\t".join(COLS))
for r in rows:
    print(f"{r['label']}\t{r['exp']}\t" + "\t".join(f"{r[c]:.4g}" for c in COLS))


def cell_key(c):
    m = re.match(r"rl77(ringb|ringP|ring|awslcP|awslc)s(\d+)-.*-(\d+)$", c)
    if not m:
        return (0, 0, 0, c)
    order = {"ring": 0, "ringb": 1, "awslc": 2, "ringP": 3, "awslcP": 4}
    return (int(m.group(3)), int(m.group(2)), order.get(m.group(1), 9), c)


def show_table(title, subset):
    print(f"\n# {title}")
    print("cell\tn\t" + "\t".join(COLS))
    cells = {}
    for r in subset:
        cells.setdefault(r["cell"], []).append(r)
    for c in sorted(cells, key=cell_key):
        rs = cells[c]
        parts = []
        for col in COLS:
            v = [r[col] for r in rs if r[col] == r[col]]
            parts.append(f"{st.median(v):.4g} [{min(v):.4g}-{max(v):.4g}]" if v else "-")
        print(f"{c}\t{len(rs)}\t" + "\t".join(parts))


show_table("Measured cells (profile=0, n=8)", [r for r in rows if not r["is_prof"]])
show_table("Profiled arms (profile=1, not pooled)", [r for r in rows if r["is_prof"]])
