#!/usr/bin/env python3
"""RINGLINE-76 rack arms: TLS memory tier, send offload switches.

One binary (bins-rl76.tgz: cachebench at bakeoff rl76 e22d68a, feature
tls-send-zc-limit, ringline bee30dc0 on main 746a155e), rack-rl76.tgz (the
rack patch that passes RINGLINE_EXP_SEND_ASYNC, RINGLINE_EXP_IOWQ_CPUS,
RINGLINE_EXP_SQPOLL(_CPUS) and sets tcp_limit_output_bytes), aws-lc-rs,
threshold 65536, registered pool on huge pages (refused by the 7.1 probe),
default ZeroCopyHeld, 2048 slots, run cap 32.

Cells (value: names); "baseb" is base again, the A-vs-A floor:
  1 MiB:  base baseb async asyncaff sqpoll tlo131072
  64 KiB: base async sqpoll                      (control)
4 reps; each rep's cells, both sizes together, shuffled on its own (seed 76).
Then one PROFILE=xmit arm each of base, asyncaff, sqpoll, tlo131072 at 1 MiB
(not measured arms: bpftrace runs during their window).
Usage: arms.py ARM_TOML [--dry-run] [--json PATH]"""
import json, random, re, subprocess, sys
CTX = "01a2629d-6122-7084-b9ce-8384bb9b25a4"
ARM = sys.argv[1]
dry = "--dry-run" in sys.argv
GIB, K, M = 1 << 30, 1 << 10, 1 << 20
SW = {"base": {}, "baseb": {}, "async": {"exp_send_async": "1"},
      "asyncaff": {"exp_send_async": "1", "exp_iowq_hk": "1"},
      "sqpoll": {"exp_sqpoll": "1"}, "tlo131072": {"tcp_limit_output_bytes": "131072"}}
CELLS = {M: ["base", "baseb", "async", "asyncaff", "sqpoll", "tlo131072"],
         64 * K: ["base", "async", "sqpoll"]}
def arm(value, name, **extra):
    a = {"tls": "1", "tier": "memory", "value": str(value), "keys": str(4 * GIB // value),
         "hash_power": "22", "ram": "48G", "zero_copy": "1", "polled": "0",
         "rack": "rack-rl76.tgz", "runtime": "ringline", "bins": "bins-rl76.tgz",
         "send_slots": "2048", "exp_tls_zc": "65536", "exp_tls_zc_registered": "1",
         "exp_tls_zc_pool_pages": "huge", "exp_tls_zc_pool_limit": "",
         "tls_provider": "aws-lc-rs", "label": f"rl76{name}-ringline-tls-memory-{value}"}
    a.update(SW[name]); a.update(extra)
    return a
rng = random.Random(76)
out = []
for rep in range(4):
    cells = [arm(v, n) for v, ns in CELLS.items() for n in ns]
    rng.shuffle(cells)
    out += [{**c, "label": f"r{rep}-{c['label']}"} for c in cells]
for n in ["base", "asyncaff", "sqpoll", "tlo131072"]:
    a = arm(M, n, profile="xmit", tail_sleep="120")
    out.append({**a, "label": f"xmit-{a['label']}"})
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
