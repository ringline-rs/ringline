#!/usr/bin/env python3
"""Tabulate the duration of the four disk tests that stalled, across earlier
test-suite runs.

Usage: disk-stall-history.py <meta file> <suite dir>

<meta file> has one line per experiment, whitespace-separated:
    <experiment id> <driver> <state> <host id> <shape> <image>
(`systemslab experiment show` gives the host id; fields may be missing).
disk-stall-history-runs.txt is the file used for the journal entry.
<suite dir> holds `<experiment id>.suite`, each a run's `suite.out` artifact
(cargo-nextest output).

For every run it reads the nextest `PASS|FAIL|TIMEOUT [ Ns]` lines of the four
tests below and prints one row per run, then one row per host, driver and
image: runs containing at least one of the four tests, how many of them had
the slowest of the four over 10 s and over 30 s, the median and the maximum of
that slowest time, and per test how many runs had it over 10 s. A run whose
suite.out contains none of the four (a partial or failed build) is counted
separately and not in the table.
"""
import os
import re
import statistics
import sys
from collections import defaultdict

TESTS = {
    "dsync": "direct_io a_direct_dsync_file_round_trips_and_its_fsync_future_resolves",
    "queued": "direct_io a_close_with_an_operation_queued_finishes_it_on_the_closed_file",
    "bound": "disk_io_in_flight_bound operations_past_max_commands_in_flight_are_refused",
    "unit": "event_loop::tests::an_fsync_on_an_o_direct_file_waits_for_an_earlier_write",
}
LINE = re.compile(r"^\s+(PASS|FAIL|TIMEOUT|SIGKILL|SIGABRT|SIGSEGV|LEAK|FLAKY)\s+"
                  r"\[\s*([0-9.]+)s\]\s+(?:\(\s*\d+/\s*\d+\)\s+)?(.*\S)\s*$")


def main():
    meta_path, suite_dir = sys.argv[1], sys.argv[2]
    meta = {}
    for line in open(meta_path):
        p = line.split()
        if not p:
            continue
        p += ["?"] * (6 - len(p))
        meta[p[0]] = p
    groups = defaultdict(list)
    files = sorted(f for f in os.listdir(suite_dir) if f.endswith(".suite"))
    empty = defaultdict(int)
    print("# run driver state host image " + " ".join(TESTS) + " slowest")
    for f in files:
        eid = f[: -len(".suite")]
        m = meta.get(eid, [eid, "?", "?", "?", "?", "?"])
        times = {}
        for line in open(os.path.join(suite_dir, f), errors="replace"):
            x = LINE.match(line)
            if not x:
                continue
            for key, name in TESTS.items():
                if x.group(3).endswith(name):
                    times[key] = max(times.get(key, 0.0), float(x.group(2)))
        host = m[3][:8] if m[3] != "?" else "unknown"
        image = m[5] if m[5] != "?" else "unrecorded"
        if not times:
            empty[(host, m[1], image)] += 1
            continue
        slowest = max(times.values())
        cols = " ".join("%.2f" % times[k] if k in times else "-" for k in TESTS)
        print(f"{eid} {m[1]} {m[2]} {host} {image} {cols} {slowest:.2f}")
        groups[(host, m[1], image)].append((slowest, times))
    print()
    print("# host driver image runs >10s >30s median max " +
          " ".join(f"{k}>10s" for k in TESTS))
    total = 0
    for key in sorted(groups):
        rows = groups[key]
        total += len(rows)
        s = [r[0] for r in rows]
        per = " ".join(str(sum(1 for r in rows if r[1].get(k, 0) > 10)) for k in TESTS)
        print(f"{key[0]} {key[1]} {key[2]} {len(rows)} {sum(x > 10 for x in s)} "
              f"{sum(x > 30 for x in s)} {statistics.median(s):.2f} {max(s):.2f} {per}")
    print(f"# suite files {len(files)}, with at least one of the tests {total}, "
          f"with none {sum(empty.values())}")
    for key in sorted(empty):
        print(f"#   none: {key[0]} {key[1]} {key[2]} {empty[key]}")


if __name__ == "__main__":
    main()
