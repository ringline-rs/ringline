#!/usr/bin/env python3
"""RINGLINE-78 rack arms: coalesced run cap 32 against 128 at 4 MiB TLS on a
server guest whose fixed-buffer probe passes (RINGLINE-74 ran debian-13-7.1,
where it fails).

Same binary and rack scripts as RINGLINE-74 (bins-rl74.tgz, rack-rl74.tgz,
certs.tgz, re-staged on this task's context from context
01a23e97-0c6d-7088-8562-f507969fc5ec, sha256 in PREDICTIONS.md). The arm spec is
RINGLINE-74's with one change: the server guest's image is the parameter
server_image. ringline runs aws-lc-rs, TLS zero-copy threshold 65536, the
registered pool requested, default ZeroCopyHeld limit.

  arms.py ARM_TOML --pilot [--dry-run]
      Two gate arms, c32 4 MiB 2048 slots: debian-13-7.4-rc with a huge-page
      pool, debian-13-7.3-mainline with a base-page pool.
  arms.py ARM_TOML --gate --l3-groups 2 --context CTX [--dry-run]
      One gate arm for the 2-L3-group rerun: c32 4 MiB 2048 slots,
      debian-13-7.3-mainline, base pages.
  arms.py ARM_TOML --sweep IMAGE PAGES [--dry-run] [--json PATH]
      Cells, 4 reps, each rep shuffled on its own (seed 78):
        4 MiB, 2048 slots: c32 c32b c128
        4 MiB, 1024 slots: c32 c32b c128
        4 MiB, 2048 slots, registration off: u32 u128
"""
import json, random, re, subprocess, sys
CTX = "01a26649-1445-7070-b8f4-43c3ec8eb3d2"
ARM = sys.argv[1]
dry = "--dry-run" in sys.argv
GIB, M = 1 << 30, 1 << 20
BINS, RACK = "bins-rl74.tgz", "rack-rl74.tgz"
# --l3-groups 2: the rerun on a 2-L3-group server guest (hv02 resident on).
# rack-rl78-2l3.tgz is rl74 786bdf3 plus only bakeoff 6610251's L3_GROUPS
# placement; rack-45.tgz (6610251 itself) drops RINGLINE_EXP_RUN_CAP.
L3 = sys.argv[sys.argv.index("--l3-groups") + 1] if "--l3-groups" in sys.argv else "3"
if L3 == "2":
    RACK = "rack-rl78-2l3.tgz"
    CTX = sys.argv[sys.argv.index("--context") + 1] if "--context" in sys.argv else sys.exit("--l3-groups 2 needs --context NEW_CONTEXT")


def arm(value, slots, name, image, pages, prefix="rl78"):
    cap = re.match(r"[cu](\d+)", name).group(1)
    reg = "0" if name.startswith("u") else "1"
    return {"tls": "1", "tier": "memory", "value": str(value), "keys": str(4 * GIB // value),
            "hash_power": "22", "ram": "48G", "zero_copy": "1", "polled": "0",
            "rack": RACK, "bins": BINS, "server_image": image, "l3_groups": L3,
            "runtime": "ringline", "tls_provider": "aws-lc-rs", "send_slots": slots,
            "exp_tls_zc": "65536", "exp_tls_zc_registered": reg,
            "exp_tls_zc_pool_pages": pages, "exp_tls_zc_pool_limit": "",
            "exp_run_cap": cap,
            "label": f"{prefix}{name}s{slots}-{image}-{pages}-ringline-tls-memory-{value}"}


if "--pilot" in sys.argv:
    out = [arm(4 * M, "2048", "c32", "debian-13-7.4-rc", "huge", "pilot-rl78"),
           arm(4 * M, "2048", "c32", "debian-13-7.3-mainline", "base", "pilot-rl78")]
elif "--gate" in sys.argv:
    # 2-L3-group rerun: one c32 arm, 4 MiB, 2048 slots, on the sweep's image.
    out = [arm(4 * M, "2048", "c32", "debian-13-7.3-mainline", "base", "gate-rl78")]
elif "--sweep" in sys.argv:
    i = sys.argv.index("--sweep")
    image, pages = sys.argv[i + 1], sys.argv[i + 2]
    cells = [(4 * M, s, n) for s in ("2048", "1024") for n in ("c32", "c32b", "c128")] + \
            [(4 * M, "2048", n) for n in ("u32", "u128")]
    rng = random.Random(78)
    out = []
    for rep in range(4):
        r = [arm(v, s, n, image, pages) for v, s, n in cells]
        rng.shuffle(r)
        out += [{**c, "label": f"r{rep}-{c['label']}"} for c in r]
else:
    sys.exit(__doc__)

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
