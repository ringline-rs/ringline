#!/usr/bin/env python3
"""Per-arm and per-cell TCP socket state from ss.txt for RINGLINE-77.

    ss_analyze.py cells-rl77.tsv /tmp/rl77-data

Parses `ss -tinmH state established '( sport = :6379 )'` snapshots (10 samples
of 128 connections per arm). Missing `unacked:`, `notsent:`, or `bytes_retrans:`
fields are read as 0 (`ss` omits zero-valued fields).

Per arm reports:
- medians over all connection-samples of rtt (ms), cwnd (segs), unacked (segs),
  bytes_in_flight (unacked * mss), notsent (bytes), skmem w (wmem_queued, bytes),
  and bytes_retrans (cumulative bytes since connection start);
- also means of unacked and bytes_in_flight (since median unacked is often 0
  when >50% of connections are between replies at the instant of sampling!),
  the fraction of samples with unacked > 0, and conditional median unacked|unacked>0;
- cumulative retransmit ratio: sum(bytes_retrans)/sum(bytes_sent) at the last sample (%);
- windowed retransmit ratio over the ~9 s between sample 1 and sample 10, matched
  by peer port: sum(delta bytes_retrans)/sum(delta bytes_sent) (%) and delta bytes_retrans/s.

Keeps profiled arms (ringP, awslcP) separate from the n=8 measured cells.
"""
import os, re, statistics as st, sys

tsv, data_dir = sys.argv[1], sys.argv[2]

RE_RTT = re.compile(r"\brtt:([\d.]+)/")
RE_CWND = re.compile(r"\bcwnd:(\d+)")
RE_MSS = re.compile(r"\bmss:(\d+)")
RE_UNACKED = re.compile(r"\bunacked:(\d+)")
RE_NOTSENT = re.compile(r"\bnotsent:(\d+)")
RE_W = re.compile(r"skmem:\([^)]*,w(\d+),")
RE_BRETRANS = re.compile(r"\bbytes_retrans:(\d+)")
RE_BSENT = re.compile(r"\bbytes_sent:(\d+)")
RE_DELIV = re.compile(r"\bdelivery_rate\s+(\d+)bps")


def parse_ss(path):
    samples = []
    cur = None
    pending_peer = None
    for line in open(path, errors="replace"):
        if line.startswith("== ss "):
            cur = {"ms": int(line.split()[2]), "conns": []}
            samples.append(cur)
            pending_peer = None
            continue
        if cur is None:
            continue
        if ":6379" in line and not line.startswith("\t") and not line.startswith(" "):
            f = line.split()
            # Recv-Q Send-Q Local Peer
            pending_peer = f[3] if len(f) >= 4 else None
            continue
        if "skmem:" in line:
            rtt = float(RE_RTT.search(line).group(1)) if RE_RTT.search(line) else None
            cwnd = int(RE_CWND.search(line).group(1)) if RE_CWND.search(line) else None
            mss = int(RE_MSS.search(line).group(1)) if RE_MSS.search(line) else 1448
            # ss omits unacked:, notsent:, bytes_retrans: when zero
            unacked = int(RE_UNACKED.search(line).group(1)) if RE_UNACKED.search(line) else 0
            notsent = int(RE_NOTSENT.search(line).group(1)) if RE_NOTSENT.search(line) else 0
            w = int(RE_W.search(line).group(1)) if RE_W.search(line) else 0
            bretrans = int(RE_BRETRANS.search(line).group(1)) if RE_BRETRANS.search(line) else 0
            bsent = int(RE_BSENT.search(line).group(1)) if RE_BSENT.search(line) else 0
            if rtt is not None and cwnd is not None:
                cur["conns"].append({
                    "peer": pending_peer,
                    "rtt": rtt,
                    "cwnd": cwnd,
                    "mss": mss,
                    "unacked": unacked,
                    "bif": unacked * mss,
                    "notsent": notsent,
                    "w": w,
                    "bretrans": bretrans,
                    "bsent": bsent,
                })
            pending_peer = None
    return samples


def summarise_arm(path):
    samples = parse_ss(path)
    all_c = [c for s in samples for c in s["conns"]]
    rtts = [c["rtt"] for c in all_c]
    cwnds = [c["cwnd"] for c in all_c]
    unackeds = [c["unacked"] for c in all_c]
    bifs = [c["bif"] for c in all_c]
    notsents = [c["notsent"] for c in all_c]
    ws = [c["w"] for c in all_c]
    bret = [c["bretrans"] for c in all_c]
    nz_unacked = [u for u in unackeds if u > 0]

    # Last sample cumulative retransmit %
    last_c = samples[-1]["conns"] if samples else []
    cum_ret = sum(c["bretrans"] for c in last_c)
    cum_sent = sum(c["bsent"] for c in last_c)
    cum_ret_pct = 100.0 * cum_ret / cum_sent if cum_sent > 0 else 0.0

    # Windowed delta (first to last sample, matched by peer)
    win_ret_pct = float("nan")
    win_ret_mbps = float("nan")
    if len(samples) >= 2:
        first_m = {c["peer"]: c for c in samples[0]["conns"] if c["peer"]}
        last_m = {c["peer"]: c for c in samples[-1]["conns"] if c["peer"]}
        dt = (samples[-1]["ms"] - samples[0]["ms"]) / 1000.0
        dr = ds = 0
        for p, lc in last_m.items():
            fc = first_m.get(p)
            if fc and lc["bsent"] >= fc["bsent"] and lc["bretrans"] >= fc["bretrans"]:
                dr += lc["bretrans"] - fc["bretrans"]
                ds += lc["bsent"] - fc["bsent"]
        if ds > 0:
            win_ret_pct = 100.0 * dr / ds
        if dt > 0:
            win_ret_mbps = dr * 8.0 / dt / 1e6

    return {
        "n_obs": len(all_c),
        "rtt_med": st.median(rtts),
        "cwnd_med": st.median(cwnds),
        "unacked_med": st.median(unackeds),
        "unacked_mean": st.mean(unackeds),
        "unacked_nz_frac": len(nz_unacked) / len(unackeds) if unackeds else 0.0,
        "unacked_nz_med": st.median(nz_unacked) if nz_unacked else 0.0,
        "bif_med": st.median(bifs),
        "bif_mean": st.mean(bifs),
        "notsent_med": st.median(notsents),
        "notsent_mean": st.mean(notsents),
        "skmem_w_med": st.median(ws),
        "skmem_w_mean": st.mean(ws),
        "bretrans_med": st.median(bret),
        "cum_ret_pct": cum_ret_pct,
        "win_ret_pct": win_ret_pct,
        "win_ret_mbps": win_ret_mbps,
    }


rows = []
for line in open(tsv):
    if not line.startswith("r"):
        continue
    f = line.rstrip("\n").split("\t")
    if len(f) < 15 or len(f[1]) != 36:
        continue
    label, eid, rps = f[0], f[1], float(f[4])
    d = os.path.join(data_dir, eid)
    s = summarise_arm(os.path.join(d, "ss.txt"))
    is_prof = bool(re.search(r"rl77(ring|awslc)Ps", label))
    cell = re.sub(r"^r\d+-", "", label)
    rows.append({"label": label, "exp": eid, "cell": cell, "is_prof": is_prof, "rps": rps, **s})

COLS = ["rps", "rtt_med", "cwnd_med", "unacked_med", "unacked_mean", "unacked_nz_frac",
        "unacked_nz_med", "bif_med", "bif_mean", "notsent_med", "notsent_mean",
        "skmem_w_med", "skmem_w_mean", "bretrans_med", "cum_ret_pct", "win_ret_pct", "win_ret_mbps"]

print("label\texp\t" + "\t".join(COLS))
for r in rows:
    print(f"{r['label']}\t{r['exp']}\t" + "\t".join(f"{r[c]:.4g}" for c in COLS))


def cell_key(c):
    m = re.match(r"rl77(ringb|ringP|ring|awslcP|awslc)s(\d+)-.*-(\d+)$", c)
    if not m:
        return (0, 0, 0, c)
    order = {"ring": 0, "ringb": 1, "awslc": 2, "ringP": 3, "awslcP": 4}
    return (int(m.group(3)), int(m.group(2)), order.get(m.group(1), 9), c)


def show_table(title, subset):
    print(f"\n# {title}")
    print("cell\tn\t" + "\t".join(COLS))
    cells = {}
    for r in subset:
        cells.setdefault(r["cell"], []).append(r)
    for c in sorted(cells, key=cell_key):
        rs = cells[c]
        parts = []
        for col in COLS:
            v = [r[col] for r in rs if r[col] == r[col]]
            parts.append(f"{st.median(v):.4g} [{min(v):.4g}-{max(v):.4g}]" if v else "-")
        print(f"{c}\t{len(rs)}\t" + "\t".join(parts))


show_table("Measured cells (profile=0, n=8)", [r for r in rows if not r["is_prof"]])
show_table("Profiled arms (profile=1, not pooled)", [r for r in rows if r["is_prof"]])
