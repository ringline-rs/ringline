#!/usr/bin/env python3
"""RINGLINE-65 rack arms: TLS memory tier at 1 MiB and 4 MiB, registered
fixed sends on (base-page pool), the TLS zero-copy pool limit.

Cells per value (all from bins-rl65b, threshold 65536 unless noted):
  used    TlsSendZcPoolLimit::PoolUsed (today's rule), 2048 send slots
  used2   the same again, for an A-vs-A floor
  held    TlsSendZcPoolLimit::ZeroCopyHeld, 2048 send slots
  used8k  PoolUsed, 8192 send slots (where the rule stopped binding on EC2)
  off     threshold 0 (zero-copy off), 2048 send slots
4 reps, each shuffled on its own (seed 65). The `used` cells at 4 MiB are
also the pool-fill measurement: the server log's counter line carries the
ringline/tls_zc_pool counters.
Usage: arms.py ARM_TOML [--dry-run] [--json PATH]"""
import json, random, re, subprocess, sys
CTX = "01a23e97-0c6d-7088-8562-f507969fc5ec"
ARM = sys.argv[1]
dry = "--dry-run" in sys.argv
GIB = 1 << 30
BINS = "bins-rl65b.tgz"  # ringline 7fc2bb94; bins-rl65a (650c76ac) never registered the pool under bind_tls
#        name     zc       limit             slots
CELLS = [("used", "65536", "pool-used", "2048"),
         ("used2", "65536", "pool-used", "2048"),
         ("held", "65536", "zero-copy-held", "2048"),
         ("used8k", "65536", "pool-used", "8192"),
         ("off", "0", "pool-used", "2048")]
def common(value):
    return {"tls": "1", "tier": "memory", "value": str(value), "keys": str(4 * GIB // value),
            "hash_power": "22", "ram": "48G", "zero_copy": "1", "polled": "0",
            "rack": "rack-rl65.tgz", "runtime": "ringline", "bins": BINS,
            "exp_tls_zc_registered": "1", "exp_tls_zc_pool_pages": "base"}
# All 4 MiB reps first, then all 1 MiB reps; each rep shuffled on its own.
rng = random.Random(65)
out = []
for value in (4 << 20, 1 << 20):
    cells = [{**common(value), "exp_tls_zc": zc, "exp_tls_zc_pool_limit": limit,
              "send_slots": slots, "label": f"rl65b{name}-ringline-tls-memory-{value}"}
             for name, zc, limit, slots in CELLS]
    for rep in range(4):
        order = cells[:]; rng.shuffle(order)
        out += [{**c, "label": f"r{rep}-{c['label']}"} for c in order]
if "--json" in sys.argv:
    json.dump(out, open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)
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
