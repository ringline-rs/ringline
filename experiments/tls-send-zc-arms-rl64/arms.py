#!/usr/bin/env python3
"""RINGLINE-64 rack arms: TLS memory tier at 1 MiB and 4 MiB.

Cells per value:
  mctl   merged main 45687c75 (bins-rl64m), threshold 0
  mzc    merged main, threshold 65536 (unregistered SENDMSG_ZC, half-pool rule)
  tokio  tokio from the same bins
  unreg  this branch (bins-rl64a), threshold 65536, registered off
  unreg2 the same again, for an A-vs-A floor
  fixed  this branch, threshold 65536, registered on (fixed SENDMSG_ZC)
4 reps, each shuffled on its own (seed 64). With --profile, four profiled
1 MiB arms (unreg, fixed, twice each), left out of the cells.
Run from a bakeoff tree with the 0001 patch applied (rack/arm.toml)."""
import json, random, re, subprocess, sys
CTX = "01a23e97-0c6d-7088-8562-f507969fc5ec"
ARM = sys.argv[1]  # path to the patched rack/arm.toml
dry = "--dry-run" in sys.argv
profile = "--profile" in sys.argv
GIB = 1 << 30
CELLS = [("mctl", "ringline", "bins-rl64m.tgz", "0", "0"),
         ("mzc", "ringline", "bins-rl64m.tgz", "65536", "0"),
         ("tokio", "tokio", "bins-rl64m.tgz", "0", "0"),
         ("unreg", "ringline", "bins-rl64a.tgz", "65536", "0"),
         ("unreg2", "ringline", "bins-rl64a.tgz", "65536", "0"),
         ("fixed", "ringline", "bins-rl64a.tgz", "65536", "1")]
def common(value):
    return {"tls": "1", "tier": "memory", "value": str(value), "keys": str(4 * GIB // value),
            "hash_power": "22", "ram": "48G", "zero_copy": "1", "polled": "0",
            "rack": "rack-rl64.tgz"}
out = []
if profile:
    for rep in range(2):
        for name, rt, bins, zc, reg in CELLS:
            if name in ("unreg", "fixed"):
                out.append({**common(1 << 20), "runtime": rt, "bins": bins, "exp_tls_zc": zc,
                            "exp_tls_zc_registered": reg, "profile": "1", "tail_sleep": "600",
                            "label": f"p{rep}-rl64{name}-{rt}-tls-memory-{1 << 20}"})
else:
    cells = []
    for value in (1 << 20, 4 << 20):
        for name, rt, bins, zc, reg in CELLS:
            cells.append({**common(value), "runtime": rt, "bins": bins, "exp_tls_zc": zc,
                          "exp_tls_zc_registered": reg,
                          "label": f"rl64{name}-{rt}-tls-memory-{value}"})
    rng = random.Random(64)
    for rep in range(4):
        order = cells[:]; rng.shuffle(order)
        out += [{**c, "label": f"r{rep}-{c['label']}"} for c in order]
if "--json" in sys.argv:
    path = sys.argv[sys.argv.index("--json") + 1]
    json.dump(out, open(path, "w"), indent=1)
    sys.exit(0)
print(f"# {len(out)} arms", flush=True)
for arm in out:
    cmd = ["systemslab", "submit", ARM, "--context", CTX]
    for k, v in arm.items():
        cmd += ["-p", f"{k}={v}"]
    if dry:
        print(arm["label"]); continue
    r = subprocess.run(cmd, capture_output=True, text=True)
    m = re.search(r"[0-9a-f]{8}-[0-9a-f-]{27}", r.stdout + r.stderr)
    print(arm["label"], m.group(0) if m else f"FAILED {r.stderr.strip()[:200]}", flush=True)
