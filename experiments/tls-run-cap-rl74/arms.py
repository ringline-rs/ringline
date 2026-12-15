#!/usr/bin/env python3
"""RINGLINE-74 rack arms: the coalesced run cap, 32 against 128, with
multiring, at 1 MiB and 4 MiB TLS replies.

One binary for every arm (bins-rl74: bakeoff rl74 786bdf3, ringline
12c2e211 = main 15737623 + the RINGLINE-71 run cap; cachebench-ringline
feature tls-send-zc-limit). ringline arms run aws-lc-rs; multiring uses
ring (no choice). Threshold 65536, registered pool on huge pages requested,
default ZeroCopyHeld.

Cells; c32b and mrb are the A-vs-A floors:
  1 MiB, 2048 slots: c32 c32b c128 mr mrb
  4 MiB, 2048 slots: c32 c32b c128 mr mrb
  4 MiB, 1024 slots: c32 c32b c128   (RINGLINE-72 splits a 4 MiB reply here)
4 reps; each rep's cells shuffled on its own (seed 74).
Usage: arms.py ARM_TOML [--dry-run] [--json PATH]"""
import json, random, re, subprocess, sys
CTX = "01a23e97-0c6d-7088-8562-f507969fc5ec"
ARM = sys.argv[1]
dry = "--dry-run" in sys.argv
GIB, M = 1 << 30, 1 << 20
BINS = "bins-rl74.tgz"
RACK = "rack-rl74.tgz"
CELLS = [(M, "2048", n) for n in ("c32", "c32b", "c128", "mr", "mrb")] + \
        [(4 * M, "2048", n) for n in ("c32", "c32b", "c128", "mr", "mrb")] + \
        [(4 * M, "1024", n) for n in ("c32", "c32b", "c128")]


def arm(value, slots, name):
    a = {"tls": "1", "tier": "memory", "value": str(value), "keys": str(4 * GIB // value),
         "hash_power": "22", "ram": "48G", "zero_copy": "1", "polled": "0",
         "rack": RACK, "bins": BINS}
    if name.startswith("mr"):
        a.update(runtime="multiring", label=f"rl74{name}-multiring-tls-memory-{value}")
    else:
        cap = re.match(r"c(\d+)", name).group(1)
        a.update(runtime="ringline", tls_provider="aws-lc-rs", send_slots=slots,
                 exp_tls_zc="65536", exp_tls_zc_registered="1",
                 exp_tls_zc_pool_pages="huge", exp_tls_zc_pool_limit="",
                 exp_run_cap=cap, label=f"rl74{name}s{slots}-ringline-tls-memory-{value}")
    return a


rng = random.Random(74)
out = []
for rep in range(4):
    cells = [arm(v, s, n) for v, s, n in CELLS]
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
