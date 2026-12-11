import json, re, statistics as st, sys
rows = json.load(open(sys.argv[1]))
groups = {}
for r in rows:
    m = re.search(r"rl7\d(\w+?)-", r["label"]); groups.setdefault(m.group(1), []).append(r)
names = sorted(groups)
keys = sorted({k for r in rows for k in r if k != "label"})
minabs = float(sys.argv[2]) if len(sys.argv) > 2 else 0
print("metric\t" + "\t".join(f"{n}(n={len(groups[n])})" for n in names))
for k in keys:
    meds = []
    ok = False
    for n in names:
        v = [r.get(k, 0) for r in groups[n]]
        meds.append((st.median(v), min(v), max(v)))
        if abs(st.median(v)) >= minabs: ok = True
    if not ok: continue
    print(k + "\t" + "\t".join(f"{a:.4g} [{b:.4g}-{c:.4g}]" for a, b, c in meds))
