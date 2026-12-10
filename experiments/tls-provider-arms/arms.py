#!/usr/bin/env python3
"""RINGLINE-73 rack arms: ring against aws-lc-rs, TLS memory tier.

One binary (bins-rl71b: ringline d674a7f0, RINGLINE-71's build; its
RINGLINE_EXP_* knobs left unset), rack-rl71b, threshold 65536, registered
pool on huge pages, the default ZeroCopyHeld limit, 2048 send slots, run cap
32 (the default). The provider comes from cachebench's --tls-provider (arm
parameter tls_provider); cachebench pins TLS13_AES_128_GCM_SHA256 and X25519
on both providers.

Cells per value (256 KiB, 1 MiB, 4 MiB): ring, ringb (ring again, the A-vs-A
floor), awslc. 4 reps; each rep's 9 cells shuffled on their own (seed 73).
Submitted into the cachebench context, where the bins, rack and certs
artifacts are staged. See PREDICTIONS.md.
Usage: arms.py ARM_TOML [--dry-run] [--json PATH]"""
import json, random, re, subprocess, sys
CTX = "01a23e97-0c6d-7088-8562-f507969fc5ec"
ARM = sys.argv[1]
dry = "--dry-run" in sys.argv
GIB, K, M = 1 << 30, 1 << 10, 1 << 20
BINS = "bins-rl71b.tgz"
SIZES = [256 * K, M, 4 * M]
CELLS = [("ring", "ring"), ("ringb", "ring"), ("awslc", "aws-lc-rs")]
def arm(value, name, provider):
    return {"tls": "1", "tier": "memory", "value": str(value), "keys": str(4 * GIB // value),
            "hash_power": "22", "ram": "48G", "zero_copy": "1", "polled": "0",
            "rack": "rack-rl71b.tgz", "runtime": "ringline", "bins": BINS,
            "send_slots": "2048", "exp_tls_zc": "65536", "exp_tls_zc_registered": "1",
            "exp_tls_zc_pool_pages": "huge", "exp_tls_zc_pool_limit": "",
            "exp_run_cap": "", "exp_run_shrink": "", "tls_provider": provider,
            "label": f"rl73{name}-ringline-tls-memory-{value}"}
rng = random.Random(73)
out = []
for rep in range(4):
    cells = [arm(v, n, p) for v in SIZES for n, p in CELLS]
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
