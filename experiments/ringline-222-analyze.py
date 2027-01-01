"""Analysis of ringline-206-cuts.toml runs (RINGLINE-206), extended for
RINGLINE-222.

    python3 -I ringline-222-analyze.py RUNS_JSONL SERVER_LOGS_DIR [--cell CELL] [--top N] [--json OUT] [--rereport DIR]

The four-arm extension of ringline-204-analyze.py, whose run checks, perf
stat parsing (`counters`), profile parsing (`sampled`) and grouping (`group`)
it reuses. Arms: uring, uring2 (the A-vs-A copy), portable (the fix) and
portable-base (the fix's parent); the arms present in the runs are used, so
RINGLINE-204's three-arm runs can be read too. Every difference is paired by
round (the mode's slot, which every arm runs); the floor is uring2 - uring.
Comparisons: portable - portable-base (the change), portable - uring and
portable-base - uring.

Sections, per cell:

0. Off-busy-vCPU rule, as RINGLINE-204: a round (mode, slot) is dropped, every
   arm, when any arm has more than 1% of the guest's user instructions
   (cycles:u where instructions:u is not counted in every arm) outside the
   busy workers' vCPUs. Results are given for all rounds and the rounds kept.
1. CPU per op: the rig's cpu_ns_per_op (server threads' schedstat CPU over
   the rig's window / ops) per mode, primarily from `none` runs (no perf).
2. Counters (perf stat), per op over all vCPUs (all:) and the busy vCPUs
   (act:).
3. Sampled against counted, per rs run: the run's sampled user rows per op
   against its own perf stat count per op (all vCPUs), per event. A WARNING
   is printed where a ratio differs from 1 by more than 10% (the test of
   portable-cpu-split-profile.py): a role figure from such a run is then not
   a sampled count of the counted total, and a claim rests on instructions.
4. Role attribution of user cycles and user instructions per op (rs runs,
   [.] rows, unscaled), by the groups of ringline-204-analyze.py with the
   completion role extended (EXTRA_COMPLETION, below), plus "completion +
   loop" and the total of the sampled user rows. Per group: each arm's median,
   each comparison per round and its median, and the floor (uring2 - uring
   per round; the claim test is the comparison's median against max |floor|).
   The symbols the extra completion patterns match are listed per arm.

RINGLINE-222 adds, to section 4: "allocator (strict)", the sampled rows of
libc's malloc family and Rust's global-allocator shims only (ALLOC_STRICT;
the "allocator" group of ringline-204-analyze.py matches any symbol with
"alloc" or "free" in it), "driver: send + allocator" and "driver: send +
allocator (strict)", and a list of the rows in the allocator groups per arm.
The strict row leaves out `RawVecInner::finish_grow`, which the loose one
counts. It also adds two TLS-send rows: "changed TLS-send functions"
(TLS_SEND_FNS: `DriverCtx::encrypt_tls_send`,
`DriverCtx::release_tls_send_chunks`,
`backend_portable_uring::encrypt_to_chunks` / `release_all` and `PoolChunk`
methods; the role patterns file these under "other ringline" or "payload: tls
record", not the send role), and "send + changed TLS-send functions +
allocator (strict)". In the uring arms the first holds the io_uring driver's
own `encrypt_tls_send`, so it is not like for like there.

The "(in floor)" / "(out floor)" label in the CPU and counter tables compares
the comparison's median with max |uring2 - uring| over rounds (the "floor max
abs" column), not with the signed range of uring2 - uring (changed for
RINGLINE-222's method review). Everything else is RINGLINE-206's script
unchanged.
"""

import importlib.util
import json
import os
import re
import statistics as st
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name, fn):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, fn))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


r204 = _load("r204", "ringline-204-analyze.py")
pcsp = r204.pcsp

ALL_ARMS = ("uring", "uring2", "portable", "portable-base")
COMPS = (("portable", "portable-base"), ("portable", "uring"), ("portable-base", "uring"))
FLOOR = ("uring2", "uring")

# RINGLINE-206: completion-layer functions that the fix (18f37089) or its
# parent (220b7ce6) may leave as symbols of their own, depending on what the
# compiler inlines, and completion work both commits file under other names.
EXTRA_COMPLETION = (r"UringBackend>::(on_cqe|finish_direct|post|collect|on_main)(::|$)"
                    r"|AsyncEventLoop<.*>>::complete_(recv|tls_recv)(::|$)"
                    # The rig's compiler emits drop_glue, older ones drop_in_place;
                    # a crate hash may follow `ringline`.
                    r"|(drop_in_place|drop_glue)(::)?<ringline(\[[0-9a-f]+\])?::backend::portable::uring::Kind>"
                    # Anchored: tracing's NoSubscriber::try_close is in the binary too.
                    r"|UringBackend>::(try_close|maybe_free)(::|$)")
DRIVER_ROLES = [(n, p + "|" + EXTRA_COMPLETION if n == "completion" else p) for n, p in pcsp.DRIVER_ROLES]


# RINGLINE-222: allocation and free proper. libc: malloc, free, realloc,
# calloc and their internals; Rust: the __rust_*/__rdl_* shims.
ALLOC_STRICT = (r"^(__libc_)?(malloc|free|cfree|realloc|calloc)$|^_int_(malloc|free|realloc)|^malloc_consolidate"
                r"|^tcache_|^unlink_chunk"
                # Rust's shims; the rig's compiler prefixes them with `__rustc::`.
                r"|^(__rustc::)?__(rust|rdl|rg)_(alloc|dealloc|realloc|alloc_zeroed|no_alloc_shim_is_unstable\w*)$")


# RINGLINE-222: the TLS-send functions RINGLINE-202 changes that have symbols
# in the rig's binaries (nm). The role patterns put encrypt_tls_send and
# release_tls_send_chunks in "other ringline" and encrypt_to_chunks in
# "payload: tls record", not in send.
TLS_SEND_FNS = (r"DriverCtx>::(encrypt_tls_send|release_tls_send_chunks)(::|$)"
                r"|backend_portable_uring::(encrypt_to_chunks|release_all)(::|$)"
                r"|<ringline::tls::backend_portable_uring::PoolChunk>")


def tls_send_fn(sym):
    return bool(re.search(TLS_SEND_FNS, norm(sym)))


def alloc_strict(sym):
    return bool(re.search(ALLOC_STRICT, norm(sym)))


def norm(sym):
    """Drop LLVM's local-symbol suffixes, so that patterns ending in `$`
    match: `foo.llvm.1234`, `foo [clone .llvm.1234]`, `foo::h0123abcd`."""
    sym = re.sub(r" \[clone \.[^\]]*\]", "", sym)
    sym = re.sub(r"\.llvm\.\d+", "", sym)
    sym = re.sub(r"::h[0-9a-f]{16}$", "", sym)
    return sym


def short(sym):
    """For display: AsyncEventLoop's handler type elided."""
    return re.sub(r"AsyncEventLoop<.*?>>::", "AsyncEventLoop<..>>::", norm(sym))


def group(sym, dso):
    sym = norm(sym)
    g = r204.group(sym, dso, "u")
    if g.startswith("driver:") or g == "allocator" or g == "other" or g == "app: bench-server":
        if dso in ("bench-server",) or dso.startswith("libc"):
            for name, pat in DRIVER_ROLES:
                if re.search(pat, sym):
                    return "driver: " + name
    return g


def extra(sym):
    return bool(re.search(EXTRA_COMPLETION, norm(sym)))


def summ(v):
    v = sorted(v)
    return st.median(v), v[0], v[-1], len(v)


def f4(x):
    return "%.4g [%.4g, %.4g] (%d)" % x if x else ""


def main(argv):
    runs_path, logs = argv[1], argv[2]
    top = int(argv[argv.index("--top") + 1]) if "--top" in argv else 30
    only = argv[argv.index("--cell") + 1] if "--cell" in argv else None
    jout = argv[argv.index("--json") + 1] if "--json" in argv else None
    r204.REREPORT = argv[argv.index("--rereport") + 1] if "--rereport" in argv else None
    runs = [json.loads(l) for l in open(runs_path) if l.strip()]
    arms = [a for a in ALL_ARMS if any(r["arm"] == a for r in runs)]
    comps = [c for c in COMPS if c[0] in arms and c[1] in arms]
    out = sys.stdout.write
    out("# RINGLINE-222 analysis\n\nCommand: %s\n\nArms: %s. Comparisons: %s; floor uring2 - uring.\n\n"
        % (" ".join(["ringline-222-analyze.py"] + argv[1:]), ", ".join(arms),
           ", ".join("%s - %s" % c for c in comps)))
    for r in runs:
        r["_drop"] = r204.why_drop(r, logs)
    good = [r for r in runs if not r["_drop"]]
    out("Runs: %d, dropped %d.\n\n" % (len(runs), len(runs) - len(good)))
    for r in runs:
        if r["_drop"]:
            out("- dropped n=%d %s %s %s slot %d: %s\n" % (r["n"], r["cell"], r["arm"], r["mode"], r["idx"], r["_drop"]))
    cells = []
    for r in good:
        if r["cell"] not in cells and (only is None or r["cell"] == only):
            cells.append(r["cell"])
    js = {}
    for cell in cells:
        jc = js.setdefault(cell, {})
        out("\n# %s\n" % cell)
        cr = [r for r in good if r["cell"] == cell]
        byk = {(r["mode"], r["arm"], r["idx"]): r for r in cr}
        per = {}
        for r in cr:
            if r["mode"] in r204.STAT_MODES:
                m = r204.counters(r, logs)
                if m:
                    per[(r["mode"], r["arm"], r["idx"])] = m

        # 0. Off-busy-vCPU rule.
        out("\n## Off-busy-vCPU user share per round (drop the round if any arm > 1%)\n\n")
        out("| mode | slot | event | %s | dropped |\n|---|---|---|%s---|\n" % (" | ".join(a + " %" for a in arms), "---|" * len(arms)))
        dropped = set()
        for (mode, idx) in sorted({(md, i) for (md, a, i) in per}):
            ev = "instructions:u"
            if not all("all:" + ev in per.get((mode, a, idx), {}) for a in arms):
                ev = "cycles:u"
            sh = {}
            for a in arms:
                m = per.get((mode, a, idx))
                if m and m.get("all:" + ev):
                    sh[a] = 100.0 * (m["all:" + ev] - m.get("act:" + ev, 0.0)) / m["all:" + ev]
            if any(v > 1.0 for v in sh.values()):
                dropped.add((mode, idx))
            out("| %s | %d | %s | %s | %s |\n" % (mode, idx, ev, " | ".join("%.2f" % sh[a] if a in sh else "" for a in arms),
                                                 "yes" if (mode, idx) in dropped else ""))
        jc["dropped_rounds"] = sorted(dropped)

        def paired(vals, a, b, mode):
            """vals: {(mode, arm, idx): value}; a - b per slot both have."""
            return [vals[(mode, a, i)] - vals[(mode, b, i)] for (md, aa, i) in sorted(vals)
                    if md == mode and aa == b and (mode, a, i) in vals]

        def table(title, vals, modes, variant):
            # vals: {(mode, arm, idx): value}
            out("| mode | n per arm | %s | %s | floor uring2 - uring | floor max abs |\n|---|---|%s%s---|---|\n"
                % (" | ".join(arms), " | ".join("%s - %s" % c for c in comps), "---|" * len(arms), "---|" * len(comps)))
            res = {}
            for mode in modes:
                av = {a: [v for (md, aa, i), v in vals.items() if md == mode and aa == a] for a in arms}
                if not all(av.values()):
                    continue
                s = {a: summ(v) for a, v in av.items()}
                d = {c: summ(paired(vals, c[0], c[1], mode)) if paired(vals, c[0], c[1], mode) else None for c in comps}
                fl = summ(paired(vals, *FLOOR, mode)) if "uring2" in arms and paired(vals, *FLOOR, mode) else None
                flag = {}
                for c in comps:
                    if d[c] and fl:
                        # Floor = max |uring2 - uring| over rounds (RINGLINE-222 review item 1);
                        # the signed range [min, max] is not the floor.
                        flag[c] = "out" if abs(d[c][0]) > max(abs(fl[1]), abs(fl[2])) else "in"
                out("| %s | %s | %s | %s | %s | %s |\n" % (
                    mode, "/".join(str(s[a][3]) for a in arms), " | ".join("%.5g" % s[a][0] for a in arms),
                    " | ".join("%s %s" % (f4(d[c]), "(%s floor)" % flag[c] if c in flag else "") for c in comps),
                    f4(fl), "%.4g" % max(abs(fl[1]), abs(fl[2])) if fl else ""))
                res[mode] = dict(arms=s, diffs={"%s-%s" % c: d[c] for c in comps}, floor=fl)
            jc.setdefault(variant, {})[title] = res
            out("\n")

        for variant in ("all rounds", "rounds kept"):
            keep = (lambda md, i: True) if variant == "all rounds" else (lambda md, i: (md, i) not in dropped)
            # 1. CPU per op.
            out("\n## CPU per op (cpu_ns_per_op, ns), %s\n\n" % variant)
            cpu = {(r["mode"], r["arm"], r["idx"]): r["cpu_ns_per_op"] for r in cr
                   if r.get("cpu_ns_per_op") is not None and keep(r["mode"], r["idx"])}
            table("cpu_ns_per_op", cpu, ("none", "hwc", "rs", "miss1"), variant)
            # 2. Counters.
            out("\n## Counters (perf stat), per op, %s\n\n" % variant)
            keys = set()
            for m in per.values():
                keys |= set(m)
            for k in sorted(keys):
                if k == "window_s":
                    continue
                vals = {kk: m[k] for kk, m in per.items() if k in m and keep(kk[0], kk[2])}
                if not vals:
                    continue
                out("### %s\n\n" % k)
                table(k, vals, r204.STAT_MODES, variant)

        # 3. Sampled against counted.
        out("\n## Sampled against counted, rs runs (user [.] rows, all vCPUs, per op)\n\n")
        out("| run | arm | slot | event | sampled | counted | ratio |\n|---|---|---|---|---|---|---|\n")
        profs = {}
        warn = []
        for r in sorted((r for r in cr if r["mode"] == "rs"), key=lambda r: r["n"]):
            prof, secs = r204.sampled(r, logs)
            m = per.get(("rs", r["arm"], r["idx"]))
            if not secs or not m:
                out("| %d | %s | %d | (no profile or counters) ||||\n" % (r["n"], r["arm"], r["idx"]))
                continue
            profs[(r["arm"], r["idx"])] = prof
            for ev in ("cycles:u", "instructions:u"):
                e = prof.get(ev)
                if not e or "per_op" not in e:
                    continue
                u = sum(x[0] for x in e["per_op"] if x[2] == "u")
                c = m.get("all:" + ev)
                ratio = u / c if c else None
                if ratio is not None and abs(ratio - 1) > 0.10:
                    warn.append("run %d %s slot %d %s %.3f" % (r["n"], r["arm"], r["idx"], ev, ratio))
                out("| %d | %s | %d | %s | %.0f | %s | %s |\n" % (r["n"], r["arm"], r["idx"], ev, u,
                                                               "%.0f" % c if c else "not counted",
                                                               "%.3f" % ratio if ratio is not None else ""))
        out("\n")
        if warn:
            out("**WARNING: sampled and counted totals differ by more than 10%% (%s). A role figure from these runs "
                "is not a sampled count of the counted total; claims rest on instructions.**\n\n" % "; ".join(warn))
        else:
            out("Every rs run's sampled user total is within 10% of its counted total.\n\n")
        jc["sampling_warnings"] = warn

        # 4. Role attribution.
        for ev in ("instructions:u", "cycles:u"):
            for which in ("kept", "all"):
                slots = sorted({i for (a, i) in profs if all((b, i) in profs for b in arms)})
                if which == "kept":
                    slots = [i for i in slots if ("rs", i) not in dropped]
                n = len(slots)
                if n < 2:
                    continue
                vals = {a: [] for a in arms}
                for a in arms:
                    for i in slots:
                        e = profs[(a, i)].get(ev, {})
                        d = {}
                        for v, c, md, dso, sym in e.get("per_op", []):
                            if md == "u":
                                d[(c, dso, sym)] = d.get((c, dso, sym), 0.0) + v
                        vals[a].append(d)
                grp = {}
                for a in arms:
                    for d in vals[a]:
                        for k in d:
                            grp.setdefault(group(k[2], k[1]), set()).add(k)
                gnames = sorted(grp)
                combos = [(g, grp[g]) for g in gnames]
                combos.append(("driver: completion + loop", grp.get("driver: completion", set()) | grp.get("driver: loop", set())))
                strict = {k for ks in grp.values() for k in ks if alloc_strict(k[2])}
                combos.append(("allocator (strict)", strict))
                combos.append(("driver: send + allocator", grp.get("driver: send", set()) | grp.get("allocator", set())))
                combos.append(("driver: send + allocator (strict)", grp.get("driver: send", set()) | strict))
                tsf = {k for ks in grp.values() for k in ks if tls_send_fn(k[2])}
                combos.append(("changed TLS-send functions", tsf))
                combos.append(("send + changed TLS-send functions + allocator (strict)",
                               grp.get("driver: send", set()) | tsf | strict))
                combos.append(("total sampled user", set().union(*grp.values()) if grp else set()))
                out("\n## User %s per op by role, rs rounds %s: %d (slots %s)\n\n" % (ev, which, n, ",".join(map(str, slots))))
                counted = {a: [per[("rs", a, i)].get("all:" + ev) for i in slots] for a in arms}
                if all(x is not None for a in arms for x in counted[a]):
                    out("counted %s per op in the same runs (perf stat, all vCPUs): %s\n\n" % (ev, "; ".join(
                        "%s - %s per round %s" % (c[0], c[1], ", ".join("%.0f" % (x - y) for x, y in zip(counted[c[0]], counted[c[1]])))
                        for c in comps + ([FLOOR] if "uring2" in arms else []))))
                out("| group | %s | %s | floor uring2 - uring per round | floor max abs |\n|---|%s%s---|---|\n"
                    % (" | ".join(arms), " | ".join("%s - %s per round (median)" % c for c in comps),
                       "---|" * len(arms), "---|" * len(comps)))
                gres = {}
                for gname, ks in combos:
                    s = {a: [sum(d.get(k, 0.0) for k in ks) for d in vals[a]] for a in arms}
                    dc = {c: [s[c[0]][j] - s[c[1]][j] for j in range(n)] for c in comps}
                    fl = [s["uring2"][j] - s["uring"][j] for j in range(n)] if "uring2" in arms else []
                    flm = max(abs(x) for x in fl) if fl else None
                    out("| %s | %s | %s | %s | %s |\n" % (
                        gname, " | ".join("%.0f" % st.median(s[a]) for a in arms),
                        " | ".join("%s (%.0f)%s" % (", ".join("%.0f" % x for x in dc[c]), st.median(dc[c]),
                                                    " *" if flm is not None and abs(st.median(dc[c])) > flm and
                                                    (all(x > 0 for x in dc[c]) or all(x < 0 for x in dc[c])) else "")
                                   for c in comps),
                        ", ".join("%.0f" % x for x in fl), "%.0f" % flm if flm is not None else ""))
                    gres[gname] = dict(arms={a: st.median(s[a]) for a in arms}, diffs={"%s-%s" % c: dc[c] for c in comps},
                                       floor=fl, floor_max=flm)
                out("\n`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.\n\n")
                jc["roles_%s_%s" % (ev, which)] = gres
                # The symbols the extra completion patterns match, for all
                # rounds and for the rounds kept.
                xs = sorted({k for a in arms for d in vals[a] for k in d if extra(k[2])})
                out("Symbols matched by EXTRA_COMPLETION, %s rounds (median per op per arm):\n\n| class | dso | symbol | %s |\n|---|---|---|%s\n"
                    % (which, " | ".join(arms), "---|" * len(arms)))
                for k in xs:
                    out("| %s | %s | `%s` | %s |\n" % (k[0], k[1], short(k[2])[:120], " | ".join(
                        "%.0f" % st.median([d.get(k, 0.0) for d in vals[a]]) for a in arms)))
                # RINGLINE-222: the rows of the allocator groups.
                xs = sorted(grp.get("allocator", set()) | strict)
                out("\nRows in the allocator group or allocator (strict), %s rounds (median per op per arm; S = strict):\n\n| class | dso | symbol | S | %s |\n|---|---|---|---|%s\n"
                    % (which, " | ".join(arms), "---|" * len(arms)))
                for k in xs:
                    out("| %s | %s | `%s` | %s | %s |\n" % (k[0], k[1], short(k[2])[:120], "S" if alloc_strict(k[2]) else "", " | ".join(
                        "%.0f" % st.median([d.get(k, 0.0) for d in vals[a]]) for a in arms)))
                # Rows with the largest portable - portable-base (or the first comparison).
                c0 = comps[0]
                keys = set()
                for a in arms:
                    for d in vals[a]:
                        keys |= set(d)
                rows = []
                for k in keys:
                    dp = [vals[c0[0]][j].get(k, 0.0) - vals[c0[1]][j].get(k, 0.0) for j in range(n)]
                    fl = [vals["uring2"][j].get(k, 0.0) - vals["uring"][j].get(k, 0.0) for j in range(n)] if "uring2" in arms else [0.0]
                    rows.append((k, st.median(dp), dp, max(abs(x) for x in fl)))
                out("\nRows by |%s - %s| (median), top %d:\n\n| class | dso | symbol | group | %s | %s - %s per round (median) | floor max abs |\n|---|---|---|---|%s---|---|\n"
                    % (c0[0], c0[1], top, " | ".join(arms), c0[0], c0[1], "---|" * len(arms)))
                for k, mp, dp, fl in sorted(rows, key=lambda r: -abs(r[1]))[:top]:
                    out("| %s | %s | `%s` | %s | %s | %s (%.0f) | %.0f |\n" % (
                        k[0], k[1], short(k[2])[:110], group(k[2], k[1]),
                        " | ".join("%.0f" % st.median([d.get(k, 0.0) for d in vals[a]]) for a in arms),
                        ", ".join("%.0f" % x for x in dp), mp, fl))
    if jout:
        json.dump(js, open(jout, "w"), indent=1, default=str)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
