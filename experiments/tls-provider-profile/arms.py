#!/usr/bin/env python3
"""RINGLINE-75 rack arms: ring against aws-lc-rs at 1 MiB, with a profile.

RINGLINE-73's 1 MiB arm (bins-rl71b: ringline d674a7f0, its RINGLINE_EXP_*
knobs unset; threshold 65536, registered pool on huge pages, default
ZeroCopyHeld, 2048 send slots, run cap 32) with rack-rl75 (rack-rl71b plus
server-rl75.patch). The provider comes from cachebench's --tls-provider.

Cells: ring, ringb (the A-vs-A floor), awslc unprofiled in every rep;
ringP and awslcP (profile=1) in reps 0 and 1; ringS and awslcS
(profile=stat) in reps 2 and 3. 4 reps, each rep's cells shuffled (seed
75): 20 arms. See PREDICTIONS.md.
Usage: arms.py ARM_TOML [--dry-run] [--json PATH]"""
import json, random, re, subprocess, sys
CTX = "01a23e97-0c6d-7088-8562-f507969fc5ec"
ARM = sys.argv[1]
dry = "--dry-run" in sys.argv
GIB, M = 1 << 30, 1 << 20
VALUE = M
def arm(name, provider, profile):
    return {"tls": "1", "tier": "memory", "value": str(VALUE), "keys": str(4 * GIB // VALUE),
            "hash_power": "22", "ram": "48G", "zero_copy": "1", "polled": "0",
            "rack": "rack-rl75.tgz", "runtime": "ringline", "bins": "bins-rl71b.tgz",
            "send_slots": "2048", "exp_tls_zc": "65536", "exp_tls_zc_registered": "1",
            "exp_tls_zc_pool_pages": "huge", "exp_tls_zc_pool_limit": "",
            "exp_run_cap": "", "exp_run_shrink": "", "tls_provider": provider,
            "profile": profile, "tail_sleep": "30" if profile == "0" else "600",
            "label": f"rl75{name}-ringline-tls-memory-{VALUE}"}
BASE = [("ring", "ring", "0"), ("ringb", "ring", "0"), ("awslc", "aws-lc-rs", "0")]
PROF = [("ringP", "ring", "1"), ("awslcP", "aws-lc-rs", "1")]
STAT = [("ringS", "ring", "stat"), ("awslcS", "aws-lc-rs", "stat")]
rng = random.Random(75)
out = []
for rep in range(4):
    cells = [arm(*c) for c in BASE + (PROF if rep < 2 else STAT)]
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
        print(i, a["label"], a["profile"]); continue
    r = subprocess.run(cmd, capture_output=True, text=True)
    m = re.search(r"[0-9a-f]{8}-[0-9a-f-]{27}", r.stdout + r.stderr)
    print(i, a["label"], m.group(0) if m else f"FAILED {r.stderr.strip()[:200]}", flush=True)
