# RINGLINE-72 phase 2 A/B: ringline splitting large bounded sends (bins
# bins-rl72p2, ringline 288d2592) against the phase 1 base (bins-rl72b,
# ringline b3f822bc, sends admitted whole). cachebench sends each reply with
# one send_backpressured in both (send_piece 0). Run from bakeoff's
# cachebench directory on branch rl72p2 (rack/arm.toml is unchanged from
# rl72). Writes arms-rl72p2.json.
import random, subprocess, json, sys
C = "01a23e97-0c6d-7088-8562-f507969fc5ec"
GIB = 1 << 30
BINS = {"base": "bins-rl72b.tgz", "base2": "bins-rl72b.tgz", "split": "bins-rl72p2.tgz"}
cells = []
for v in [16 << 20]:
    cells += [("base", v, "2048"), ("base2", v, "2048"), ("split", v, "2048"), ("split", v, "1024")]
for v in [1 << 20, 4 << 20]:
    cells += [("base", v, "2048"), ("split", v, "2048")]
rng = random.Random(7202)
arms = []
for rep in range(4):
    order = cells[:]
    rng.shuffle(order)
    for name, v, slots in order:
        arms.append(dict(rep=rep, cell=name, value=v, slots=slots))
# The base refuses a 16 MiB TLS bounded send at the default 1024-slot pool
# (about 1026 slots, InvalidInput): one arm records that.
arms.append(dict(rep=0, cell="base", value=16 << 20, slots="1024"))
out = []
for a in arms:
    label = f"r{a['rep']}-rl72p2{a['cell']}{a['slots']}-ringline-tls-memory-{a['value']}"
    p = dict(runtime="ringline", tls="1", tier="memory", value=str(a["value"]),
             keys=str(4 * GIB // a["value"]), hash_power="22", ram="48G",
             exp_tls_zc="65536", exp_tls_zc_registered="1", exp_tls_zc_pool_pages="huge",
             send_slots=a["slots"], send_piece="0", bins=BINS[a["cell"]],
             rack="rack-rl72.tgz", label=label)
    cmd = ["systemslab", "submit", "rack/arm.toml", "--context", C, "--name", "cachebench-arm"]
    for k, vv in p.items():
        cmd += ["-p", f"{k}={vv}"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    eid = r.stdout.strip().split("/")[-1]
    print(eid, label, flush=True)
    out.append(dict(id=eid, label=label, **a))
    if r.returncode:
        print(r.stderr)
        sys.exit(1)
json.dump(out, open("arms-rl72p2.json", "w"), indent=1)
