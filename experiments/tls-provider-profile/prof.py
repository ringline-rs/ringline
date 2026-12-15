#!/usr/bin/env python3
"""Profile tables from rack-rl75 perf.script.gz files (perf record -e cpu-clock
-F 997 -g -C <workers>, 10 s). Each sample's period (ns) is its CPU time.

prof.py rps1:script1.gz[,rps2:script2.gz] -- rpsB:scriptB.gz[,...] [topN]
Prints per-request µs (CPU time / (req/s * seconds)) for group A, group B and
B - A: kernel/user totals by comm, kernel self time by symbol, and kernel
inclusive time by any frame (a function counted once per sample if anywhere
on the kernel part of the stack)."""
import collections, gzip, re, sys

HDR = re.compile(r"^(\S.*?)\s+(\d+)\s+\[(\d+)\]\s+([\d.]+):\s+(\d+)\s+(\S+):")
FRM = re.compile(r"^\s+([0-9a-f]+)\s+(.*)\s+\(([^()]*)\)$")

def load(path):
    samples = []  # (comm, period, frames[(sym, dso)] leaf first)
    cur = None
    t_first = t_last = None
    for line in gzip.open(path, "rt", errors="replace"):
        line = line.rstrip("\n")
        m = HDR.match(line)
        if m:
            if cur: samples.append(cur)
            t = float(m.group(4))
            t_first = t if t_first is None else t_first
            t_last = t
            cur = (m.group(1), int(m.group(5)), [])
            continue
        f = FRM.match(line)
        if f and cur is not None:
            sym = re.sub(r"\+0x[0-9a-f]+$", "", f.group(2))
            cur[2].append((sym, f.group(3)))
    if cur: samples.append(cur)
    return samples, (t_last - t_first) if t_first is not None else 0

def iskern(dso):
    return dso.startswith("[kernel") or dso.endswith(".ko") or dso == "[unknown]" and False

def group_kind(comm):
    return "worker" if comm.startswith("rl-work") else comm.split("/")[0]

def stats(spec):
    tot = collections.Counter(); kself = collections.Counter(); kincl = collections.Counter()
    uself = collections.Counter(); cover = collections.Counter()
    n = 0
    for item in spec.split(","):
        rps, path = item.split(":", 1)
        rps = float(rps)
        s, span = load(path)
        secs = 10.0
        n += 1
        scale = 1.0 / (rps * secs) / 1e3  # ns -> µs per request
        for comm, per, frames in s:
            g = group_kind(comm)
            if not frames:
                tot[(g, "noframe")] += per * scale; continue
            leaf_sym, leaf_dso = frames[0]
            k = leaf_dso.startswith("[kernel")
            tot[(g, "kernel" if k else "user")] += per * scale
            if k:
                cover["k_all"] += 1
                if leaf_sym != "[unknown]": cover["k_sym"] += 1
                kself[(g, leaf_sym)] += per * scale
                seen = set()
                for sym, dso in frames:
                    if not dso.startswith("[kernel"): break
                    if sym not in seen:
                        seen.add(sym); kincl[(g, sym)] += per * scale
            else:
                cover["u_all"] += 1
                if leaf_sym != "[unknown]": cover["u_sym"] += 1
                uself[(g, leaf_sym, leaf_dso.rsplit("/", 1)[-1])] += per * scale
    for c in (tot, kself, kincl, uself):
        for k in c: c[k] /= n
    return tot, kself, kincl, uself, cover, n

if __name__ == "__main__":
    argv = sys.argv[1:]
    i = argv.index("--")
    A, B = argv[i - 1], argv[i + 1]
    top = int(argv[i + 2]) if len(argv) > i + 2 else 40
    a, b = stats(A), stats(B)
    print(f"# runs A={a[5]} B={b[5]}; symbol coverage A: kernel {a[4]['k_sym']}/{a[4]['k_all']}, user {a[4]['u_sym']}/{a[4]['u_all']}; B: kernel {b[4]['k_sym']}/{b[4]['k_all']}, user {b[4]['u_sym']}/{b[4]['u_all']}")
    def table(title, ca, cb, n, sortdiff=True):
        print(f"\n## {title} (µs/req: A, B, B-A)")
        keys = set(ca) | set(cb)
        ks = sorted(keys, key=lambda k: -abs(cb.get(k, 0) - ca.get(k, 0)) if sortdiff else -cb.get(k, 0))
        for k in ks[:n]:
            print(f"{ca.get(k,0):8.2f} {cb.get(k,0):8.2f} {cb.get(k,0)-ca.get(k,0):+8.2f}  {' | '.join(map(str, k))}")
    table("CPU time by task group and mode", a[0], b[0], 30, sortdiff=False)
    table("kernel inclusive, largest differences", a[2], b[2], top)
    table("kernel self, largest differences", a[1], b[1], top)
    table("kernel inclusive, largest in B", a[2], b[2], top, sortdiff=False)
    table("user self, largest differences", a[3], b[3], 25)
