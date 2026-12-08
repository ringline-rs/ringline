#!/usr/bin/env python3
"""RINGLINE-62 arms: TLS memory tier at 64 KiB, 1 MiB and 4 MiB. ringline
control (RINGLINE_EXP_TLS_ZC=0, twice at 1 MiB for an A-vs-A floor),
ringline zero-copy (65536), and tokio, from one bins (bins-rl62a.tgz).
Each rep shuffled on its own (seed 62). Run with the rl62 rack/arm.toml."""
import json, random, re, subprocess, sys
CTX = "01a23e97-0c6d-7088-8562-f507969fc5ec"
dry = "--dry-run" in sys.argv
GIB = 1 << 30
cells = []
for value in (65536, 1 << 20, 4 << 20):
    common = {"tls": "1", "tier": "memory", "value": str(value), "keys": str(4 * GIB // value),
              "hash_power": "22", "ram": "48G", "zero_copy": "1", "polled": "0"}
    arms = [("ctl", "ringline", "0"), ("zc", "ringline", "65536"), ("tokio", "tokio", "0")]
    if value == 1 << 20:
        arms.append(("ctl2", "ringline", "0"))
    for name, runtime, zc in arms:
        cells.append({**common, "runtime": runtime, "exp_tls_zc": zc,
                      "label": f"rl62{name}-{runtime}-tls-memory-{value}"})
rng = random.Random(62)
out = []
for rep in range(4):
    order = cells[:]; rng.shuffle(order)
    out += [{**c, "bins": "bins-rl62a.tgz", "rack": "rack-rl62.tgz", "label": f"r{rep}-{c['label']}"} for c in order]
json.dump(out, open("/tmp/rl62/arms-rl62.json", "w"), indent=1)
print(f"# {len(cells)} cells x 4 reps = {len(out)} arms")
for arm in out:
    cmd = ["systemslab", "submit", "/tmp/rl62/rackstage/rack/arm.toml", "--context", CTX]
    for k, v in arm.items():
        cmd += ["-p", f"{k}={v}"]
    if dry:
        print(arm["label"]); continue
    r = subprocess.run(cmd, capture_output=True, text=True)
    m = re.search(r"[0-9a-f]{8}-[0-9a-f-]{27}", r.stdout + r.stderr)
    print(arm["label"], m.group(0) if m else f"FAILED {r.stderr.strip()[:200]}", flush=True)
