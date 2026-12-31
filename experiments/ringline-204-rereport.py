"""Re-report ringline-204-ipc.toml perf.data files with no percent limit (RINGLINE-204).

    python3 -I ringline-204-rereport.py PERF_DATA_DIR SYMFS OUT_DIR

PERF_DATA_DIR is perf-data.tgz extracted (the perf/ directory). SYMFS holds
the guest's binaries at their guest paths: home/anvil/out/<arm>/bench-server
(the bins artifact) and usr/lib/x86_64-linux-gnu/libc.so.6, which may be the
debug file of the guest's libc (same build id) for its local symbols; its
program headers are taken from LIBC_ELF (default the host's
/usr/lib/x86_64-linux-gnu/libc.so.6, which must have the same build id).

Why: the guest's sym.txt was cut at --percent-limit 0.01, so its rows
understate the samples, and the guest's libc is stripped, so memcpy shows as
raw addresses. Local `perf report --symfs` and `perf script ... sym`
segfault on these files (perf 7.3.8), so this runs `perf script -F
event,comm,ip,dsoff,period` and symbolizes the file offsets itself from
`nm -n` and the ELF's PT_LOAD headers.

Writes OUT_DIR/<n>-<mode>.sym.txt in the format of the guest's sym.txt
(`--sort comm,dso,sym`, every row, no limit), which
ringline-204-analyze.py reads with --rereport OUT_DIR. Mode: kernel when the
IP is a kernel address or 0 (the guest's report prints IP 0 as `[k]`),
otherwise user. Rows the tool cannot symbolize print as the hex dso offset.
Also writes OUT_DIR/<n>-<mode>.check.txt: per event the sample count and
event count against the guest's sym.txt header, and the guest's printed share.
"""

import bisect
import collections
import os
import re
import subprocess
import sys

KBASE = 0xFFFF800000000000
LINE = re.compile(r"^\s*(\S.*?)\s+(\d+)\s+(\S+):\s+([0-9a-f]+)\s+\((.*)\+0x([0-9a-f]+)\)\s*$")
LINE_NOOFF = re.compile(r"^\s*(\S.*?)\s+(\d+)\s+(\S+):\s+([0-9a-f]+)\s+\((.*)\)\s*$")


class Elf:
    def __init__(self, path, phdr_path=None):
        self.syms = []
        self.names = []
        self.loads = []
        ph = subprocess.run(["readelf", "-lW", phdr_path or path], capture_output=True, text=True).stdout
        for l in ph.splitlines():
            f = l.split()
            if f and f[0] == "LOAD":
                off, va, fsz = int(f[1], 16), int(f[2], 16), int(f[4], 16)
                self.loads.append((off, va, fsz))
        nm = subprocess.run(["nm", "-n", "--defined-only", path], capture_output=True, text=True).stdout
        for l in nm.splitlines():
            f = l.split(None, 2)
            if len(f) == 3 and f[1] in "tTwWiI":
                self.syms.append(int(f[0], 16))
                self.names.append(f[2])

    def resolve(self, off):
        va = off
        for o, v, s in self.loads:
            if o <= off < o + s:
                va = off - o + v
                break
        i = bisect.bisect_right(self.syms, va) - 1
        if i < 0:
            return "0x%016x" % off
        return self.names[i]


def main(argv):
    pdir, symfs, out = argv[1], argv[2], argv[3]
    libc_elf = os.environ.get("LIBC_ELF", "/usr/lib/x86_64-linux-gnu/libc.so.6")
    os.makedirs(out, exist_ok=True)
    elves = {}

    def elf(dso):
        if dso not in elves:
            p = os.path.join(symfs, dso.lstrip("/"))
            elves[dso] = Elf(p, libc_elf if dso.endswith("libc.so.6") else None) if os.path.exists(p) else None
        return elves[dso]

    for fn in sorted(os.listdir(pdir)):
        if not fn.endswith(".data"):
            continue
        base = fn[:-5]
        res = subprocess.run(["perf", "script", "-i", os.path.join(pdir, fn), "-F", "event,comm,ip,dsoff,period", "--hide-call-graph"],
                             capture_output=True, text=True)
        if res.returncode != 0:
            sys.stderr.write("%s: perf script rc %d\n" % (fn, res.returncode))
            continue
        cnt = collections.defaultdict(lambda: collections.Counter())
        nsamp = collections.Counter()
        cache = {}
        for l in res.stdout.splitlines():
            m = LINE.match(l)
            if m:
                comm, period, ev, ip, dso, off = m.groups()
                off = int(off, 16)
            else:
                m = LINE_NOOFF.match(l)
                if not m:
                    continue
                comm, period, ev, ip, dso = m.groups()
                off = None
            ip = int(ip, 16)
            mode = "k" if ip >= KBASE or ip == 0 else "."
            if mode == "k":
                dso_s = "[kernel.kallsyms]" if "kallsyms" in dso or ip == 0 else os.path.basename(dso)
                sym = "kernel"
            else:
                dso_s = os.path.basename(dso)
                key = (dso, off)
                if key not in cache:
                    e = elf(dso) if off is not None else None
                    cache[key] = e.resolve(off) if e else ("0x%016x" % off if off is not None else "0x%x" % ip)
                sym = cache[key]
            cnt[ev][(comm, dso_s, mode, sym)] += int(period)
            nsamp[ev] += 1
        with open(os.path.join(out, base + ".sym.txt"), "w") as f:
            f.write("# Re-reported by ringline-204-rereport.py, no percent limit\n#\n# Total Lost Samples: 0\n#\n")
            for ev, c in cnt.items():
                tot = sum(c.values())
                f.write("# Samples: %d of event '%s'\n# Event count (approx.): %d\n#\n" % (nsamp[ev], ev, tot))
                for (comm, dso, mode, sym), v in c.most_common():
                    f.write("    %.6f%%  %-15s  %-24s  [%s] %s\n" % (100.0 * v / tot, comm, dso, mode, sym))
                f.write("\n")
        # Compare with the guest's report.
        g = os.path.join(os.path.dirname(os.path.abspath(pdir)), "..", "sl", "perf", base + ".sym.txt")
        gpath = os.environ.get("GUEST_PERF_DIR")
        if gpath:
            g = os.path.join(gpath, base + ".sym.txt")
        lines = []
        if os.path.exists(g):
            gev = None
            gs = {}
            for l in open(g, errors="replace"):
                mm = re.match(r"^# Samples: (\S+) of event '([^']+)'", l)
                if mm:
                    gev = mm.group(2)
                    gs[gev] = {"samples": mm.group(1), "count": None, "printed": 0.0}
                    continue
                mm = re.match(r"^# Event count \(approx\.\): (\d+)", l)
                if mm and gev:
                    gs[gev]["count"] = int(mm.group(1))
                    continue
                mm = re.match(r"^\s+([0-9.]+)%\s", l)
                if mm and gev:
                    gs[gev]["printed"] += float(mm.group(1))
            for ev, c in cnt.items():
                x = gs.get(ev, {})
                lines.append("%s %s local_samples=%d local_count=%d guest_samples=%s guest_count=%s guest_printed_pct=%.2f unprinted_pct=%.2f\n"
                             % (base, ev, nsamp[ev], sum(c.values()), x.get("samples"), x.get("count"),
                                x.get("printed", 0.0), 100.0 - x.get("printed", 0.0)))
        with open(os.path.join(out, base + ".check.txt"), "w") as f:
            f.writelines(lines)
        sys.stdout.write("".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
