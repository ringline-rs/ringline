#!/usr/bin/env python3
"""Per-arm send-pool admission counters (ringline/send_admission) from the
cachebench server's counter lines (feature send-admission, adm_* fields),
over the client's sample window, as rack/zcpool.py reads the zcpool_* ones.

    adm.py <submitted.txt> <fetch-dir>

Per arm: requests in the window, waited sends per request, admitted sends
per request, mean wait (ms) of a send that waited, mean slots of a send that
waited, and from the per-worker 1 ms samples the mean slots in use, the mean
connections waiting, and the fraction of samples with a connection waiting.
Then per-cell medians.
"""
import sys, json, re, statistics as st, datetime as dt
rows = {}
for l in open(sys.argv[1]):
    if l.startswith('#') or not l.strip():
        continue
    lab, e = l.split()[-2:]
    d = f"{sys.argv[2]}/{e}"
    try:
        S = [json.loads(x) for x in open(f"{d}/result.jsonl") if '"sample"' in x]
    except FileNotFoundError:
        print(lab, e, "missing"); continue
    S = [o for o in S if o.get("type") == "sample"]
    t = [dt.datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", o["ts"].replace("Z", "+00:00"))).timestamp() for o in S]
    reqs = sum(o["req_s"] for o in S); t0 = t[0] - 1; t1 = t[-1]
    C = []
    for x in open(f"{d}/server.log"):
        if "submit_mid_pass" in x and "adm_admitted" in x:
            C.append({k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", x)})
    if not C:
        print(lab, e, "no adm lines"); continue
    def at(tt):
        best = None
        for c in C:
            if c["ms"] / 1000 <= tt: best = c
        return best or C[0]
    a, b = at(t0), at(t1)
    D = {k: b[k] - a[k] for k in b if k.startswith("adm_")}
    w = D["adm_waited"]; s = D["adm_samples"] or 1
    r = dict(reqs=reqs,
             waited_per_req=w / reqs if reqs else 0,
             admitted_per_req=D["adm_admitted"] / reqs if reqs else 0,
             wait_ms=D["adm_wait_ns"] / w / 1e6 if w else 0,
             waited_slots=D["adm_waited_slots"] / w if w else 0,
             used=D["adm_used_sum"] / s,
             waiters=D["adm_waiters_sum"] / s,
             frac_waiting=D["adm_samples_waiting"] / s,
             samples=D["adm_samples"])
    cell = lab.split("-", 1)[1]
    rows.setdefault(cell, []).append(r)
    print(lab, e, " ".join(f"{k}={v:.4g}" for k, v in r.items()))
print()
keys = ["waited_per_req", "admitted_per_req", "wait_ms", "waited_slots", "used", "waiters", "frac_waiting"]
print("cell\tn\t" + "\t".join(keys))
for cell in sorted(rows):
    rs = rows[cell]
    print(cell + "\t" + str(len(rs)) + "\t" + "\t".join(f"{st.median(r[k] for r in rs):.4g}" for k in keys))
