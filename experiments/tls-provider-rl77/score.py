#!/usr/bin/env python3
"""Reproducible scoring and profile breakdown for RINGLINE-77.

    score.py experiments/tls-provider-rl77 /tmp/rl77-data

Prints:
1. Metering-artifact check: arms with (w_user + w_sys) * rps / 1e6 outside [3.95, 4.05].
2. Pool-size effect (4096 - 2048) per provider and value, plus per-copied-run slope
   (when |delta copied_runs| >= 0.03 per PREDICTIONS.md).
3. Provider contrast (awslc vs ring, awslc vs ringb, floor ringb vs ring) per
   (value, slots) stratum, with medians, paired mean +/- SE, and min-max overlap.
4. OLS regression (y ~ awslc + copied_runs + rep_dummies) with leave-one-out range.
5. Mutually exclusive worker-kernel profile breakdown for the 1 MiB and 4 MiB
   4096-slot profiled pairs.
"""
import collections, json, math, os, re, statistics as st, sys
import numpy as np

exp_dir, data_dir = sys.argv[1], sys.argv[2]
sys.path.insert(0, os.path.join(exp_dir, "..", "tls-provider-profile"))
from prof import load  # noqa: E402


def load_tsv(path):
    rows = {}
    hdr = None
    for line in open(path):
        if line.startswith("label\t"):
            hdr = line.rstrip("\n").split("\t")
            continue
        if hdr and re.match(r"^r\d+-", line):
            f = line.rstrip("\n").split("\t")
            if len(f) == len(hdr):
                rows[f[0]] = dict(zip(hdr, f))
    return rows


cells = load_tsv(os.path.join(exp_dir, "cells-rl77.tsv"))
cnts = load_tsv(os.path.join(exp_dir, "counters-rl77.tsv"))
ss = load_tsv(os.path.join(exp_dir, "ss-rl77.tsv"))

data = []
for lbl, c in cells.items():
    m = re.match(r"r(\d+)-rl77(ringb|ringP|ring|awslcP|awslc)s(\d+)-.*-(\d+)$", lbl)
    rep, prov, slots, val = int(m.group(1)), m.group(2), int(m.group(3)), int(m.group(4))
    r = {"label": lbl, "rep": rep, "prov": prov, "slots": slots, "val": val, "exp": c["exp"]}
    for k in ("rps", "get_p99", "w_Mcyc", "irq_Mcyc", "busy_us", "w_user_us", "w_system_us",
              "irq_user_us", "irq_system_us", "sends", "enter", "zc_runs", "zc_checked",
              "zc_refused", "copied_runs", "w_GHz"):
        r[k] = float(c[k])
    for k in ("thr_stime", "thr_utime", "cpu_sys_us", "notif_ms", "op_ms",
              "zc_held_at_check", "zc_notif_at_check", "zc_runs_per_s", "vm_pgalloc"):
        r[k] = float(cnts[lbl][k])
    for k in ("rtt_med", "cwnd_med", "unacked_med", "unacked_mean", "unacked_nz_frac",
              "unacked_nz_med", "bif_med", "bif_mean", "notsent_med", "notsent_mean",
              "skmem_w_med", "skmem_w_mean", "bretrans_med", "cum_ret_pct", "win_ret_pct", "win_ret_mbps"):
        r[k] = float(ss[lbl][k])
    r["w_cores"] = (r["w_user_us"] + r["w_system_us"]) * r["rps"] / 1e6
    data.append(r)

meas = [r for r in data if not r["prov"].endswith("P")]
prof = [r for r in data if r["prov"].endswith("P")]

print("## 1. Worker busy cores check (metering artifacts)")
weird = [r for r in data if r["w_cores"] < 3.95 or r["w_cores"] > 4.05]
print(f"Total arms: {len(data)}, outside [3.95, 4.05]: {len(weird)}")
for r in sorted(weird, key=lambda x: -x["w_cores"]):
    print(f"  cores={r['w_cores']:.3f} {r['label']} {r['exp']} w_user={r['w_user_us']:.1f} w_sys={r['w_system_us']:.1f} thr_stime={r['thr_stime']:.1f}")


def pair_stats(a_map, b_map):
    ks = sorted(a_map)
    va, vb = [a_map[k] for k in ks], [b_map[k] for k in ks]
    diffs = [b_map[k] - a_map[k] for k in ks]
    dmed = st.median(vb) - st.median(va)
    mn = st.mean(diffs)
    se = st.stdev(diffs) / math.sqrt(len(diffs))
    ov = not (max(va) < min(vb) or max(vb) < min(va))
    return st.median(va), st.median(vb), dmed, mn, se, ov


print("\n## 2. Pool-size effect (4096 - 2048, n=8 measured cells)")
for val in (1048576, 4194304):
    for p in ("ring", "ringb", "awslc"):
        print(f"\n### {val//1048576} MiB {p}")
        for k in ("copied_runs", "w_system_us", "thr_stime", "w_user_us", "thr_utime", "w_Mcyc", "rps", "busy_us", "enter", "vm_pgalloc"):
            a = {r["rep"]: r[k] for r in meas if r["val"] == val and r["slots"] == 2048 and r["prov"] == p}
            b = {r["rep"]: r[k] for r in meas if r["val"] == val and r["slots"] == 4096 and r["prov"] == p}
            ma, mb, dm, mn, se, ov = pair_stats(a, b)
            print(f"  {k:12s}: {ma:8.4g} -> {mb:8.4g}  dmed={dm:+8.4g}  paired={mn:+8.4g}±{se:.3g}  ov={ov}")
        dc_a = {r["rep"]: r["copied_runs"] for r in meas if r["val"] == val and r["slots"] == 2048 and r["prov"] == p}
        dc_b = {r["rep"]: r["copied_runs"] for r in meas if r["val"] == val and r["slots"] == 4096 and r["prov"] == p}
        _, _, dcm, dcmn, _, _ = pair_stats(dc_a, dc_b)
        if abs(dcm) >= 0.03:
            for yk, nm in (("w_system_us", "rezolus"), ("thr_stime", "/proc")):
                ya = {r["rep"]: r[yk] for r in meas if r["val"] == val and r["slots"] == 2048 and r["prov"] == p}
                yb = {r["rep"]: r[yk] for r in meas if r["val"] == val and r["slots"] == 4096 and r["prov"] == p}
                _, _, dym, dymn, _, _ = pair_stats(ya, yb)
                print(f"  -> slope ({nm}): med ratio = {dym/dcm:.1f} us/run, paired-mean ratio = {dymn/dcmn:.1f} us/run")

print("\n## 3. Provider contrasts (awslc vs ring / ringb, floor ringb - ring, n=8)")
for val in (1048576, 4194304):
    for slots in (2048, 4096):
        print(f"\n### {val//1048576} MiB, {slots} slots")
        for k in ("w_system_us", "thr_stime", "cpu_sys_us", "w_user_us", "thr_utime", "w_Mcyc",
                  "rps", "busy_us", "irq_system_us", "get_p99", "sends", "enter", "copied_runs",
                  "notif_ms", "op_ms", "zc_held_at_check", "rtt_med", "cwnd_med",
                  "unacked_mean", "unacked_nz_frac", "bif_mean", "notsent_mean", "skmem_w_mean",
                  "bretrans_med", "cum_ret_pct", "win_ret_pct"):
            rm = {r["rep"]: r[k] for r in meas if r["val"] == val and r["slots"] == slots and r["prov"] == "ring"}
            rb = {r["rep"]: r[k] for r in meas if r["val"] == val and r["slots"] == slots and r["prov"] == "ringb"}
            aw = {r["rep"]: r[k] for r in meas if r["val"] == val and r["slots"] == slots and r["prov"] == "awslc"}
            _, _, f_dm, f_mn, f_se, f_ov = pair_stats(rm, rb)
            _, _, a_dm, a_mn, a_se, a_ov = pair_stats(rm, aw)
            _, _, b_dm, b_mn, b_se, b_ov = pair_stats(rb, aw)
            res_flag = "RESOLVED" if (not a_ov and not b_ov and abs(a_dm) > abs(f_dm) and abs(b_dm) > abs(f_dm)) else "unresolved"
            print(f"  {k:16s} | flr={f_dm:+8.4g} | vs r={a_dm:+8.4g} ({a_mn:+.3g}±{a_se:.2g} ov={str(a_ov)[0]}) | vs rb={b_dm:+8.4g} ({b_mn:+.3g}±{b_se:.2g} ov={str(b_ov)[0]}) | {res_flag}")

print("\n## 4. OLS regression: y ~ awslc + copied_runs + rep_dummies (n=48 measured arms per value)")
for val in (1048576, 4194304):
    sub = [r for r in meas if r["val"] == val]
    for yk in ("w_system_us", "thr_stime"):
        for tag, grp in (("all", sub), ("clean", [r for r in sub if r["w_cores"] <= 4.05])):
            X = np.array([[1.0, 1.0 if r["prov"] == "awslc" else 0.0, r["copied_runs"]] +
                          [1.0 if r["rep"] == rep else 0.0 for rep in range(1, 8)] for r in grp])
            y = np.array([r[yk] for r in grp])
            beta, _, _, _ = np.linalg.lstsq(X, y, rcond=None)
            resid = y - X @ beta
            dof = len(y) - X.shape[1]
            se = np.sqrt(np.diag(((resid @ resid) / dof) * np.linalg.inv(X.T @ X)))
            loo_a, loo_c = [], []
            for i in range(len(grp)):
                bi, _, _, _ = np.linalg.lstsq(np.delete(X, i, 0), np.delete(y, i), rcond=None)
                loo_a.append(bi[1]); loo_c.append(bi[2])
            print(f"  {val//1048576}M {yk:11s} {tag:5s} (n={len(grp)}, dof={dof}): awslc={beta[1]:+6.2f}±{se[1]:.2f} LOO[{min(loo_a):+.2f},{max(loo_a):+.2f}] | copied={beta[2]:+6.1f}±{se[2]:.1f} LOO[{min(loo_c):+.1f},{max(loo_c):+.1f}]")

print("\n## 5. Mutually exclusive kernel profile breakdown (4096-slot profiled pairs, n=1)")
pairs = [
    ("1 MiB 4096 (r0 ringP vs awslcP)", 1048576),
    ("4 MiB 4096 (r1 ringP vs awslcP)", 4194304),
]
for title, val in pairs:
    ra = next(r for r in prof if r["val"] == val and r["prov"] == "ringP")
    rb = next(r for r in prof if r["val"] == val and r["prov"] == "awslcP")
    print(f"\n### {title}")
    print(f"  ringP  {ra['exp']}: rps={ra['rps']:.0f} w_sys_rez={ra['w_system_us']:.1f} thr_stime={ra['thr_stime']:.1f} copied={ra['copied_runs']:.5f}")
    print(f"  awslcP {rb['exp']}: rps={rb['rps']:.0f} w_sys_rez={rb['w_system_us']:.1f} thr_stime={rb['thr_stime']:.1f} copied={rb['copied_runs']:.5f}")
    def classify(exp, rps):
        s, _ = load(os.path.join(data_dir, exp, "perf.script.gz"))
        cats = collections.Counter()
        subs = collections.Counter()
        for comm, per, frames in s:
            if not comm.startswith("rl-work") or not frames or not frames[0][1].startswith("[kernel"):
                continue
            us = per / (rps * 10.0) / 1e3
            syms = [f[0] for f in frames if f[1].startswith("[kernel")]
            if "io_recv" in syms:
                if "skb_copy_datagram_iter" in syms:
                    cats["io_recv: skb_copy_datagram_iter"] += us
                    if "rep_movs_alternative" in syms:
                        subs["io_recv/skb_copy_datagram_iter: rep_movs_alternative"] += us
                elif "tcp_write_xmit" in syms or "__tcp_transmit_skb" in syms:
                    cats["io_recv: ack/xmit"] += us
                else:
                    cats["io_recv: other"] += us
            elif "io_sendmsg_zc" in syms:
                if "tcp_write_xmit" in syms or "__tcp_push_pending_frames" in syms:
                    cats["io_sendmsg_zc: tcp_write_xmit"] += us
                elif "tcp_stream_alloc_skb" in syms or "__alloc_skb" in syms:
                    cats["io_sendmsg_zc: tcp_stream_alloc_skb"] += us
                    if "kmem_cache_alloc_node_noprof" in syms:
                        subs["io_sendmsg_zc/alloc_skb: kmem_cache_alloc_node_noprof"] += us
                    if "memset_orig" in syms:
                        subs["io_sendmsg_zc/alloc_skb: memset_orig"] += us
                elif "skb_zerocopy_iter_stream" in syms or "io_sg_from_iter" in syms:
                    cats["io_sendmsg_zc: skb_zerocopy_iter_stream"] += us
                elif "io_import_reg_vec" in syms:
                    cats["io_sendmsg_zc: io_import_reg_vec"] += us
                elif "release_sock" in syms:
                    cats["io_sendmsg_zc: release_sock"] += us
                else:
                    cats["io_sendmsg_zc: other"] += us
            elif "io_sendmsg" in syms:
                cats["io_sendmsg (copied run)"] += us
            elif "io_send" in syms:
                cats["io_send"] += us
            elif "__io_run_local_work" in syms:
                cats["__io_run_local_work (not recv)"] += us
            elif "do_syscall_64" in syms:
                cats["io_uring_enter / other syscall"] += us
            else:
                cats["non-syscall kernel"] += us
        return cats, subs
    (ca, sa), (cb, sb) = classify(ra["exp"], ra["rps"]), classify(rb["exp"], rb["rps"])
    ta = tb = 0.0
    for k in sorted(set(ca) | set(cb), key=lambda x: -(cb.get(x, 0) + ca.get(x, 0))):
        va, vb = ca.get(k, 0), cb.get(k, 0)
        ta += va; tb += vb
        print(f"  {k:40s} {va:8.2f} {vb:8.2f} {vb-va:+8.2f}")
    dt = tb - ta
    print(f"  {'TOTAL WORKER KERNEL':40s} {ta:8.2f} {tb:8.2f} {dt:+8.2f}")
    zc_a = sum(v for k, v in ca.items() if k.startswith("io_sendmsg_zc:"))
    zc_b = sum(v for k, v in cb.items() if k.startswith("io_sendmsg_zc:"))
    rv_a = sum(v for k, v in ca.items() if k.startswith("io_recv:"))
    rv_b = sum(v for k, v in cb.items() if k.startswith("io_recv:"))
    sm_a = ca.get("io_sendmsg (copied run)", 0.0)
    sm_b = cb.get("io_sendmsg (copied run)", 0.0)
    for nm, a0, b0 in (("subtree io_sendmsg_zc", zc_a, zc_b),
                       ("subtree io_recv", rv_a, rv_b),
                       ("subtree io_sendmsg", sm_a, sm_b),
                       ("sum of 3 subtrees", zc_a + rv_a + sm_a, zc_b + rv_b + sm_b)):
        pct = 100.0 * (b0 - a0) / dt if dt else 0.0
        print(f"  {nm:40s} {a0:8.2f} {b0:8.2f} {b0-a0:+8.2f} ({pct:5.1f}%)")
    for k in sorted(set(sa) | set(sb)):
        va, vb = sa.get(k, 0.0), sb.get(k, 0.0)
        print(f"  sub {k:54s} {va:8.2f} {vb:8.2f} {vb-va:+8.2f}")
