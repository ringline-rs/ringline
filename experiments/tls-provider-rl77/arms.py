#!/usr/bin/env python3
"""RINGLINE-77 rack arms: aws-lc-rs against ring at 1 and 4 MiB TLS replies,
send pool 2048 and 4096 slots, on RINGLINE-78's server guest
(debian-13-7.3-mainline, base-page registered pool, 2 L3 groups).

Binary and certificates: RINGLINE-74's bins-rl74.tgz and certs.tgz, unchanged.
Rack scripts: rack-rl77.tgz = rack-rl78-2l3.tgz (bakeoff rl78 6ad346a) plus
server-rl77.patch (RINGLINE-75's counters and worker-CPU profile, and an
`ss -tinm` sample of every connection once a second over 10 s of the
measured window). Every arm: TLS zero-copy threshold 65536, the registered
pool requested, default ZeroCopyHeld limit, run cap 32 (exp_run_cap empty).

  arms.py ARM_TOML --context CTX --gate [--dry-run]
      One gate arm: ring, 4 MiB, 4096 slots, profile=1.
  arms.py ARM_TOML --context CTX --sweep [--dry-run] [--json PATH]
      8 reps; each rep holds the 12 measured cells, shuffled on its own
      (seed 77):
        {1 MiB, 4 MiB} x {2048, 4096 slots} x {ring, ringb, awslc}
      plus the profiled arms (profile=1, tail_sleep 600, 4096 slots, not
      measured): ringP and awslcP at 1 MiB in rep 0, at 4 MiB in rep 1,
      shuffled in with that rep's cells.
"""
import json, random, re, subprocess, sys
ARM = sys.argv[1]
dry = "--dry-run" in sys.argv
if "--context" not in sys.argv:
    sys.exit(__doc__)
CTX = sys.argv[sys.argv.index("--context") + 1]
GIB, M = 1 << 30, 1 << 20
BINS, RACK = "bins-rl74.tgz", "rack-rl77.tgz"
IMAGE, PAGES = "debian-13-7.3-mainline", "base"
PROVIDER = {"ring": "ring", "ringb": "ring", "awslc": "aws-lc-rs",
            "ringP": "ring", "awslcP": "aws-lc-rs"}


def arm(value, slots, name, prefix="rl77"):
    prof = name.endswith("P")
    return {"tls": "1", "tier": "memory", "value": str(value), "keys": str(4 * GIB // value),
            "hash_power": "22", "ram": "48G", "zero_copy": "1", "polled": "0",
            "rack": RACK, "bins": BINS, "server_image": IMAGE, "l3_groups": "2",
            "runtime": "ringline", "tls_provider": PROVIDER[name], "send_slots": slots,
            "exp_tls_zc": "65536", "exp_tls_zc_registered": "1",
            "exp_tls_zc_pool_pages": PAGES, "exp_tls_zc_pool_limit": "",
            "exp_run_cap": "",
            "profile": "1" if prof else "0", "tail_sleep": "600" if prof else "30",
            "label": f"{prefix}{name}s{slots}-{IMAGE}-{PAGES}-ringline-tls-memory-{value}"}


if "--gate" in sys.argv:
    out = [arm(4 * M, "4096", "ringP", "gate-rl77")]
elif "--sweep" in sys.argv:
    cells = [(v, s, n) for v in (M, 4 * M) for s in ("2048", "4096")
             for n in ("ring", "ringb", "awslc")]
    rng = random.Random(77)
    out = []
    for rep in range(8):
        r = [arm(v, s, n) for v, s, n in cells]
        if rep == 0:
            r += [arm(M, "4096", "ringP"), arm(M, "4096", "awslcP")]
        if rep == 1:
            r += [arm(4 * M, "4096", "ringP"), arm(4 * M, "4096", "awslcP")]
        rng.shuffle(r)
        out += [{**c, "label": f"r{rep}-{c['label']}"} for c in r]
else:
    sys.exit(__doc__)

if "--json" in sys.argv:
    json.dump(out, open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)
    sys.exit(0)
print(f"# {len(out)} arms", flush=True)
for i, a in enumerate(out):
    cmd = ["systemslab", "submit", ARM, "--context", CTX, "--priority", "-1"]
    for k, v in a.items():
        cmd += ["-p", f"{k}={v}"]
    if dry:
        print(i, a["label"]); continue
    r = subprocess.run(cmd, capture_output=True, text=True)
    m = re.search(r"[0-9a-f]{8}-[0-9a-f-]{27}", r.stdout + r.stderr)
    print(i, a["label"], m.group(0) if m else f"FAILED {r.stderr.strip()[:200]}", flush=True)
