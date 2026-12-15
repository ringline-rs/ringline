#!/usr/bin/env python3
"""Validity check for RINGLINE-77 arms: for each `<n> <label> <experiment id>`
line in a submitted file, fetch server.log, setup.log, counters.txt and
ss.txt, and report whether the arm is valid (PREDICTIONS.md, "Validity"):

- the registered pool was in use: tls_send_zc_registered=true, no
  turned-off line, tls_send_zc_fixed == tls_send_zc > 0;
- server.log's describe line has the label's provider (tls_provider=ring
  for ring/ringb/ringP, aws-lc-rs for awslc/awslcP);
- setup.log's `exp_run_cap=` is empty (ringline's default, 32);
- setup.log has the `placement: L3_GROUPS=2` line;
- counters.txt has two `== snap` blocks and ss.txt at least 5 `== ss`
  samples with connection lines;
- the experiment's state is success.

    check.py submitted.txt [fetch-dir]
"""
import os, re, subprocess, sys
args = sys.argv[1:]
out = args[1] if len(args) > 1 else "/tmp/rl77-fetch"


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
    cnt, ss = fetch(eid, d, "counters.txt"), fetch(eid, d, "ss.txt")
    if s is None or setup is None:
        print(label, eid, state, "NO server.log" if s is None else "NO setup.log", "INVALID"); continue
    reg = re.search(r"^tls_send_zc_registered=(\S+)", s, re.M)
    off = "tls_send_zc_registered turned off" in s
    last = [l for l in s.splitlines() if l.startswith("submit_mid_pass ")]
    kv = dict(x.split("=", 1) for x in last[-1].split()[1:] if "=" in x) if last else {}
    zc, fx = int(kv.get("tls_send_zc", 0)), int(kv.get("tls_send_zc_fixed", 0))
    reg_ok = bool(reg and reg.group(1) == "true" and not off and zc > 0 and fx == zc)
    want_prov = "aws-lc-rs" if re.search(r"rl77awslc", label) else "ring"
    prov = re.search(r"tls_provider=(\S+)", s)
    prov_ok = bool(prov and prov.group(1) == want_prov)
    caps = re.findall(r"exp_run_cap=(\S*)", setup)
    cap_ok = bool(caps) and all(c in ("", "32") for c in caps)
    l3_ok = "placement: L3_GROUPS=2," in setup
    snaps = (cnt or "").count("== snap")
    ss_n = len(re.findall(r"^== ss ", ss or "", re.M))
    ss_conns = len([l for l in (ss or "").splitlines() if l.startswith("ESTAB") or ":6379" in l])
    inst_ok = snaps == 2 and ss_n >= 5 and ss_conns > 0
    place = re.search(r"placement: server .*", setup)
    print(label, eid, state, f"registered={reg.group(1) if reg else None}",
          f"turned_off={off}", f"tls_send_zc={zc}", f"tls_send_zc_fixed={fx}",
          f"provider={prov.group(1) if prov else None}(want {want_prov})",
          f"exp_run_cap={','.join(caps) if caps else None}", f"l3_line={l3_ok}",
          f"snaps={snaps}", f"ss_samples={ss_n}", f"ss_lines={ss_conns}",
          f"[{place.group(0) if place else 'no placement line'}]",
          "VALID" if reg_ok and prov_ok and cap_ok and l3_ok and inst_ok and state == "success" else "INVALID")
