#!/usr/bin/env python3
"""Per-arm and per-cell rezolus network stats and cachecannon SET fraction
for RINGLINE-77.

    net_stats.py <bakeoff-rack-dir> <submitted.txt> [fetch-dir]

Reads the local artifacts already fetched by analyze.py and prints per-arm and
per-cell medians for:
- tcp_ret: `sum(rate(tcp_retransmit[1s])) / rps`
- nic_tx: `sum by (direction) (rate(network_host_packets[1s]))` transmit / rps
- tcp_rx: `sum by (direction) (rate(tcp_packets[1s]))` receive / rps
- rx_KiB: `sum by (direction) (rate(tcp_bytes[1s]))` receive / rps / 1024
- set_pct: `set.count / (get.count + set.count) * 100` from result.jsonl
"""
import concurrent.futures, json, os, re, statistics as st, sys
from datetime import datetime

sys.path.insert(0, sys.argv[1])
import report  # noqa: E402

out = sys.argv[3] if len(sys.argv) > 3 else "/tmp/rl77-data"


def series(rez, q, t0, t1):
    r = report.rez_query(rez, q)
    res = r if isinstance(r, list) else r.get("result", [])
    o = {}
    for s in res:
        v = [float(x) for t, x in s["values"] if t0 / 1000 <= float(t) <= t1 / 1000]
        if v:
            o[tuple(sorted(s["metric"].items()))] = st.mean(v)
    return o


def arm_row(item):
    label, exp = item
    is_prof = bool(re.search(r"rl77(ring|awslc)Ps", label))
    d = os.path.join(out, exp)
    ts = []
    set_pct = float("nan")
    rps = float("nan")
    for line in open(os.path.join(d, "result.jsonl")):
        if not line.startswith("{"):
            continue
        o = json.loads(line)
        if o.get("type") == "sample":
            t = re.sub(r"(\.\d{6})\d+", r"\1", o["ts"].replace("Z", "+00:00"))
            ts.append(int(datetime.fromisoformat(t).timestamp() * 1000))
        elif o.get("type") == "result":
            rps = float(o["throughput"])
            g = o.get("get", {}).get("count", 0)
            s = o.get("set", {}).get("count", 0)
            if g + s > 0:
                set_pct = 100.0 * s / (g + s)
    t0, t1 = ts[0] - 1000, ts[-1]
    rez = os.path.join(d, "server.rez")
    ret = series(rez, "sum(rate(tcp_retransmit[1s]))", t0, t1)
    nhp = series(rez, "sum by (direction) (rate(network_host_packets[1s]))", t0, t1)
    tp = series(rez, "sum by (direction) (rate(tcp_packets[1s]))", t0, t1)
    tb = series(rez, "sum by (direction) (rate(tcp_bytes[1s]))", t0, t1)
    return {
        "label": label,
        "cell": re.sub(r"^r\d+-", "", label),
        "exp": exp,
        "is_prof": is_prof,
        "rps": rps,
        "tcp_ret": (next(iter(ret.values())) / rps) if ret else 0.0,
        "nic_tx": nhp.get((("direction", "transmit"),), 0.0) / rps,
        "tcp_rx": tp.get((("direction", "receive"),), 0.0) / rps,
        "rx_KiB": tb.get((("direction", "receive"),), 0.0) / rps / 1024.0,
        "set_pct": set_pct,
    }


COLS = ["rps", "tcp_ret", "nic_tx", "tcp_rx", "rx_KiB", "set_pct"]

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
        rows.append(fut.result())

print("label\texp\t" + "\t".join(COLS))
for r in rows:
    print(f"{r['label']}\t{r['exp']}\t" + "\t".join(f"{r[c]:.4g}" for c in COLS))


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
        parts = [f"{st.median([r[col] for r in rs]):.4g} [{min(r[col] for r in rs):.4g}-{max(r[col] for r in rs):.4g}]"
                 for col in COLS]
        print(f"{c}\t{len(rs)}\t" + "\t".join(parts))


print_table("Measured cells (profile=0, n=8)", [r for r in rows if not r["is_prof"]])
print_table("Profiled arms (profile=1, not pooled with measured cells)", [r for r in rows if r["is_prof"]])
