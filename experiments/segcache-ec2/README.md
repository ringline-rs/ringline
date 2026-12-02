# segcache EC2 pilot

`../segcache-ec2-pilot.toml` runs the closed-loop segcache cells (4, 8 and 16
server workers; 256 B, 1 KiB and 4 KiB values; 128 connections) on a
`c8g.4xlarge` server and a `c8g.8xlarge` client, 8 interleaved runs per cell.
`analyze.py` applies the validity gates and prints the run-to-run spread h per
cell and metric; it exits nonzero unless every cell has at least two valid runs
and every h is under 2.5%.

## Pilot of 2026-12-02 (SystemsLab experiment `01a237d5`, commit `a477ddac`)

All 72 runs were valid. The largest h was 1.09% (p99 at 4 workers, 256 B); every
other cell and metric was at or under 0.96%.

| workers | value | ops/s | server CPU µs/op | p50 µs | p99 µs |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 256 | 302,739 | 6.81 | 416.1 | 538.1 |
| 4 | 1024 | 301,801 | 7.01 | 416.2 | 540.5 |
| 4 | 4096 | 295,051 | 8.05 | 420.2 | 553.1 |
| 8 | 256 | 303,787 | 8.41 | 415.7 | 538.6 |
| 8 | 1024 | 302,600 | 8.64 | 416.0 | 546.4 |
| 8 | 4096 | 294,672 | 9.92 | 420.8 | 553.9 |
| 16 | 256 | 304,639 | 9.05 | 415.5 | 540.0 |
| 16 | 1024 | 303,632 | 9.32 | 415.7 | 542.3 |
| 16 | 4096 | 296,563 | 10.53 | 418.8 | 547.3 |

Medians of 8 runs. Throughput and p50 are flat across worker counts and value
sizes, so the server did not set them. Neither host was CPU-bound: rezolus
recorded about 3.2 busy cores of 32 on the client and 2.8 of 16 on the server,
averaged over the experiment. The client sent and received about 260,000
packets per second. Both instances were in one /20 subnet, so the pair was in
one availability zone, with no placement group. The cause of the ~416 µs round
trip is not identified; an EC2 packet-rate allowance would produce this shape,
and the ENA `pps_allowance_exceeded` counter (`ethtool -S`) would show it, but
the pilot did not record it.

On this rig throughput and latency do not separate server builds; server CPU
per operation does, since it moves with worker count and value size. The June
2026 0.1.3 run in `BENCHMARKS.md` (with a cluster placement group) reached
804k ops/s at 149 µs p50 on the 4-worker, 256 B cell.
