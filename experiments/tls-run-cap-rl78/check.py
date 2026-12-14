#!/usr/bin/env python3
"""Gate check for RINGLINE-78 arms: for each `<n> <label> <experiment id>`
line in a submitted file, fetch server.log and setup.log and report whether
the arm is valid (PREDICTIONS.md, "Gate", and the 2-L3-group addendum):

- c arms: the registered pool was in use (tls_send_zc_registered=true, no
  turned-off line, tls_send_zc_fixed == tls_send_zc > 0); u arms:
  tls_send_zc > 0 and tls_send_zc_fixed == 0.
- every arm: setup.log's `exp_run_cap=` equals the cap in the label (32 for
  c32/c32b/u32, 128 for c128/u128). rack-45.tgz dropped the passthrough, so
  a c128 arm could run at cap 32 with no other sign in the logs.
- with --l3-groups 2: setup.log has the `placement: L3_GROUPS=2` line.

    check.py submitted.txt [fetch-dir] [--l3-groups 2]
"""
import os, re, subprocess, sys
args = [a for a in sys.argv[1:]]
l3 = None
if "--l3-groups" in args:
    i = args.index("--l3-groups"); l3 = args[i + 1]; del args[i:i + 2]
out = args[1] if len(args) > 1 else "/tmp/rl78-fetch"


def fetch(eid, d, name):
    p = os.path.join(d, name)
    if not os.path.exists(p):
        ls = subprocess.run(["systemslab", "artifact", "list", "--experiment", eid, "-H", "-f", "id", "-f", "name"],
                            capture_output=True, text=True).stdout
        ids = [l.split()[0] for l in ls.splitlines() if l.split()[1:2] == [name]]
        if ids:
            subprocess.run(["systemslab", "artifact", "download", "-q", "--artifact", ids[0], "-o", p])
    return open(p, errors="replace").read() if os.path.exists(p) else None


for line in open(args[0]):
    f = line.split()
    if len(f) < 3 or line.startswith("#"):
        continue
    label, eid = f[1], f[2]
    d = os.path.join(out, label); os.makedirs(d, exist_ok=True)
    st = subprocess.run(["systemslab", "experiment", "show", eid], capture_output=True, text=True).stdout
    state = re.search(r"State:\s+(\S+)", st)
    state = state.group(1) if state else "?"
    s, setup = fetch(eid, d, "server.log"), fetch(eid, d, "setup.log")
    if s is None or setup is None:
        print(label, eid, state, "NO server.log" if s is None else "NO setup.log", "INVALID"); continue
    reg = re.search(r"^tls_send_zc_registered=(\S+)", s, re.M)
    off = "tls_send_zc_registered turned off" in s
    last = [l for l in s.splitlines() if l.startswith("submit_mid_pass ")]
    kv = dict(x.split("=", 1) for x in last[-1].split()[1:] if "=" in x) if last else {}
    zc, fx = int(kv.get("tls_send_zc", 0)), int(kv.get("tls_send_zc_fixed", 0))
    want_reg = not re.search(r"rl78u\d+", label)
    ok = (reg and reg.group(1) == "true" and not off and zc > 0 and fx == zc) if want_reg \
        else (zc > 0 and fx == 0)
    want_cap = re.search(r"rl78[cu](\d+)", label).group(1)
    caps = re.findall(r"exp_run_cap=(\S*)", setup)
    cap_ok = bool(caps) and all(c == want_cap for c in caps)
    l3_ok = l3 is None or f"placement: L3_GROUPS={l3}," in setup
    place = re.search(r"placement: server .*", setup)
    print(label, eid, state, f"registered={reg.group(1) if reg else None}",
          f"turned_off={off}", f"tls_send_zc={zc}", f"tls_send_zc_fixed={fx}",
          f"exp_run_cap={','.join(caps) or None}(want {want_cap})",
          f"l3_line={l3_ok}", f"[{place.group(0) if place else 'no placement line'}]",
          "VALID" if ok and cap_ok and l3_ok and state == "success" else "INVALID")
