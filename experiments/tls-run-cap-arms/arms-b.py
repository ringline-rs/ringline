#!/usr/bin/env python3
"""RINGLINE-71 rack arms, batch b: 4 MiB, the run cap with and without
RINGLINE_EXP_RUN_SHRINK (a run ZeroCopyHeld refuses is cut to the prefix it
admits instead of going out copying). bins-rl71b (ringline d674a7f0),
rack-rl71b. Cells: c32 (no shrink, the control against batch a), c32s,
c128s, c512s. 4 reps, each shuffled on its own (seed 72).

Batch a's docstring follows.

RINGLINE-71 rack arms: TLS memory tier, the coalesced send run cap.

One binary (bins-rl71a: ringline 43bcce46, cachebench feature
tls-send-zc-limit), threshold 65536, registered pool on huge pages, the
default ZeroCopyHeld limit, 2048 send slots. The cap comes from
RINGLINE_EXP_RUN_CAP (arm parameter exp_run_cap).

Cells (value: caps); c32b is cap 32 again, the A-vs-A floor:
  256 KiB: c32 c32b c512        (control: 17 records, no cap binds)
  1 MiB:   c32 c32b c64 c128
  4 MiB:   c32 c32b c64 c128 c256 c512
4 reps; each rep's cells, all sizes together, shuffled on its own (seed 71).
Usage: arms.py ARM_TOML [--dry-run] [--json PATH]"""
import json, random, re, subprocess, sys
CTX = "01a23e97-0c6d-7088-8562-f507969fc5ec"
ARM = sys.argv[1]
dry = "--dry-run" in sys.argv
GIB, K, M = 1 << 30, 1 << 10, 1 << 20
BINS = "bins-rl71b.tgz"
CELLS = {4 * M: [("c32", "32", ""), ("c32s", "32", "1"), ("c128s", "128", "1"), ("c512s", "512", "1")]}
def arm(value, name, cap, shrink):
    return {"tls": "1", "tier": "memory", "value": str(value), "keys": str(4 * GIB // value),
            "hash_power": "22", "ram": "48G", "zero_copy": "1", "polled": "0",
            "rack": "rack-rl71b.tgz", "runtime": "ringline", "bins": BINS,
            "send_slots": "2048", "exp_tls_zc": "65536", "exp_tls_zc_registered": "1",
            "exp_tls_zc_pool_pages": "huge", "exp_tls_zc_pool_limit": "",
            "exp_run_cap": cap, "exp_run_shrink": shrink, "label": f"rl71b{name}-ringline-tls-memory-{value}"}
rng = random.Random(72)
out = []
for rep in range(4):
    cells = [arm(v, n, c, sh) for v, cs in CELLS.items() for n, c, sh in cs]
    rng.shuffle(cells)
    out += [{**c, "label": f"r{rep}-{c['label']}"} for c in cells]
if "--json" in sys.argv:
    json.dump(out, open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)
    sys.exit(0)
print(f"# {len(out)} arms", flush=True)
for i, a in enumerate(out):
    cmd = ["systemslab", "submit", ARM, "--context", CTX]
    for k, v in a.items():
        cmd += ["-p", f"{k}={v}"]
    if dry:
        print(i, a["label"]); continue
    r = subprocess.run(cmd, capture_output=True, text=True)
    m = re.search(r"[0-9a-f]{8}-[0-9a-f-]{27}", r.stdout + r.stderr)
    print(i, a["label"], m.group(0) if m else f"FAILED {r.stderr.strip()[:200]}", flush=True)
