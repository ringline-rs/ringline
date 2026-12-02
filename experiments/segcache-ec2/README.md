# segcache EC2 pilot

`../segcache-ec2-pilot.toml` runs the closed-loop segcache cells (4, 8 and 16
server workers; 256 B, 1 KiB and 4 KiB values; 128 connections) on a
`c8g.4xlarge` server and a `c8g.8xlarge` client, 8 interleaved runs per cell.
`analyze.py` applies the validity gates and prints the run-to-run spread h per
cell and metric; it exits nonzero unless every cell has at least two valid runs
and every h is under 2.5%.

## Pilot of 2026-12-02 (commit `a477ddac`)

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

Medians of 8 runs. Throughput varied by 3.3% and p50 by 1.3% across the nine
cells, while server CPU per operation varied by 55% (6.81 to 10.53 µs). In
rezolus's 60 s samples over the runs, the server had 2.0 to 3.4 of its 16
vCPUs busy and the client 2.7 to 3.5 of its 32. Both instances were in one /20
subnet (172.31.0.0/20), so in one availability zone, with no placement
group. What sets the ~416 µs round trip is not identified. An EC2 packet-rate
allowance would give this shape; the ENA `pps_allowance_exceeded` counter
(`ethtool -S`) would show it, and the pilot did not record it.

On this pair, a change to the server is unlikely to move throughput or p50
unless it changes what bounds them; server CPU per operation moves with worker
count and value size. The June 2026 0.1.3 run in `BENCHMARKS.md`, with a
cluster placement group, reached 803,916 ops/s at 149 µs p50 on the 4-worker,
256 B cell.
