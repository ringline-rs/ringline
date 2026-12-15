#!/usr/bin/env python3
"""Validity check for RINGLINE-77 arms: for each `<n> <label> <experiment id>`
line in a submitted file, fetch server.log, setup.log, counters.txt and
ss.txt, and report whether the arm is valid (PREDICTIONS.md, "Validity"):

- the registered pool was in use: tls_send_zc_registered=true, no
  turned-off line, tls_send_zc > 0 and 0 <= tls_send_zc_fixed - tls_send_zc <= 4
  (on the last complete submit_mid_pass line; the logger reads tls_send_zc
  before tls_send_zc_fixed while 4 workers concurrently increment both, so a
  live snapshot can read fx = zc + 1);
- server.log's describe line has the label's provider (tls_provider=ring
  for ring/ringb/ringP, aws-lc-rs for awslc/awslcP);
- setup.log's `exp_run_cap=` is empty (ringline's default, 32);
- setup.log has the `placement: L3_GROUPS=2` line, kernel `7.3.4-mainline`,
  and `--send-slots <slots>` when slots != 2048 (server.sh omits the flag at
  its 2048 default); server.log shows all 4 workers allocating `slots * 16448`
  bytes for the TLS zero-copy send pool;
- counters.txt has two `== snap` blocks and ss.txt at least 5 `== ss`
  samples with connection lines;
- for profiled arms (ringP, awslcP), perf.txt and perf.script.gz are non-empty;
- the experiment's state is success.

    check.py submitted.txt [fetch-dir]
"""
import concurrent.futures, os, re, subprocess, sys
args = sys.argv[1:]
out = args[1] if len(args) > 1 else "/tmp/rl77-fetch"


def fetch_many(eid, d, names):
    missing = [n for n in names if not os.path.exists(os.path.join(d, n))]
    if missing:
        ls = subprocess.run(["systemslab", "artifact", "list", "--experiment", eid, "-H", "-f", "id", "-f", "name"],
                            capture_output=True, text=True).stdout
        by_name = {}
        for l in ls.splitlines():
            p = l.split()
            if len(p) >= 2:
                by_name.setdefault(p[1], p[0])
        for name in missing:
            if name in by_name:
                subprocess.run(["systemslab", "artifact", "download", "-q", "--artifact", by_name[name], "-o", os.path.join(d, name)])
    return {n: (None if not os.path.exists(os.path.join(d, n)) else
                (os.path.getsize(os.path.join(d, n)) if n.endswith(".gz") else
                 open(os.path.join(d, n), errors="replace").read()))
            for n in names}


def check_one(item):
    label, eid = item
    d = os.path.join(out, label); os.makedirs(d, exist_ok=True)
    st = subprocess.run(["systemslab", "experiment", "show", eid], capture_output=True, text=True).stdout
    state = re.search(r"State:\s+(\S+)", st)
    state = state.group(1) if state else "?"
    is_prof = bool(re.search(r"rl77(ring|awslc)Ps", label))
    want_files = ["server.log", "setup.log", "counters.txt", "ss.txt"] + (["perf.txt", "perf.script.gz"] if is_prof else [])
    files = fetch_many(eid, d, want_files)
    s, setup, cnt, ss = files["server.log"], files["setup.log"], files["counters.txt"], files["ss.txt"]
    if s is None or setup is None:
        return (label, eid, state, "NO server.log" if s is None else "NO setup.log", "INVALID")
    reg = re.search(r"^tls_send_zc_registered=(\S+)", s, re.M)
    off = "tls_send_zc_registered turned off" in s
    last = [l for l in s.splitlines() if l.startswith("submit_mid_pass ") and "zcpool_zc_notif_ns=" in l]
    kv = dict(x.split("=", 1) for x in last[-1].split()[1:] if "=" in x) if last else {}
    zc, fx = int(kv.get("tls_send_zc", 0)), int(kv.get("tls_send_zc_fixed", 0))
    reg_ok = bool(reg and reg.group(1) == "true" and not off and zc > 0 and 0 <= fx - zc <= 4)
    want_prov = "aws-lc-rs" if re.search(r"rl77awslc", label) else "ring"
    prov = re.search(r"tls_provider=(\S+)", s)
    prov_ok = bool(prov and prov.group(1) == want_prov)
    m_slots = re.search(r"s(\d+)-", label)
    want_slots = int(m_slots.group(1)) if m_slots else None
    slots_m = re.search(r"--send-slots\s+(\d+)", setup)
    slots_seen = slots_m.group(1) if slots_m else "default(2048)"
    pool_bytes = re.findall(r"send pool for TLS zero-copy runs: (\d+) bytes", s)
    want_bytes = str(want_slots * 16448) if want_slots else None
    flag_ok = (slots_m is None) if want_slots == 2048 else (slots_m is not None and slots_m.group(1) == str(want_slots))
    pool_ok = bool(want_bytes and len(pool_bytes) == 4 and all(b == want_bytes for b in pool_bytes))
    slots_ok = flag_ok and pool_ok
    kern_ok = bool(re.search(r"^7\.3\.4-mainline$", setup, re.M))
    caps = re.findall(r"exp_run_cap=(\S*)", setup)
    cap_ok = bool(caps) and all(c in ("", "32") for c in caps)
    l3_ok = "placement: L3_GROUPS=2," in setup
    snaps = (cnt or "").count("== snap")
    ss_n = len(re.findall(r"^== ss ", ss or "", re.M))
    ss_conns = len([l for l in (ss or "").splitlines() if l.startswith("ESTAB") or ":6379" in l])
    inst_ok = snaps == 2 and ss_n >= 5 and ss_conns > 0
    perf_lines = len((files.get("perf.txt") or "").splitlines()) if is_prof else None
    perf_gz = os.path.getsize(os.path.join(d, "perf.script.gz")) if (is_prof and os.path.exists(os.path.join(d, "perf.script.gz"))) else 0
    perf_ok = (not is_prof) or (perf_lines > 0 and perf_gz > 0)
    place = re.search(r"placement: server .*", setup)
    ok = reg_ok and prov_ok and slots_ok and kern_ok and cap_ok and l3_ok and inst_ok and perf_ok and state == "success"
    perf_str = f"perf_lines={perf_lines},gz={perf_gz}" if is_prof else "perf=na"
    return (label, eid, state, f"registered={reg.group(1) if reg else None}",
            f"turned_off={off}", f"tls_send_zc={zc}", f"tls_send_zc_fixed={fx}",
            f"provider={prov.group(1) if prov else None}(want {want_prov})",
            f"slots={slots_seen},pool={pool_bytes[0] if pool_bytes else None}x{len(pool_bytes)}(want {want_slots})",
            f"kern734={kern_ok}",
            f"exp_run_cap={','.join(caps) if caps else None}", f"l3_line={l3_ok}",
            f"snaps={snaps}", f"ss_samples={ss_n}", f"ss_lines={ss_conns}", perf_str,
            f"[{place.group(0) if place else 'no placement line'}]",
            "VALID" if ok else "INVALID")


items = []
for line in open(args[0]):
    f = line.split()
    if len(f) < 3 or line.startswith("#"):
        continue
    items.append((f[1], f[2]))

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for res in ex.map(check_one, items):
        print(*res)
