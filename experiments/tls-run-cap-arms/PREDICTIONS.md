# RINGLINE-71 predictions, written before any arm

Setup: the rack cachebench arm (`arm-rl71.toml`, a server guest on hv02 and
cachecannon on hv01), TLS, memory tier, 4 workers, 128 connections, one
request in flight each, 90/10 GET/SET, ringline with 2048 send slots of
16448 bytes, TLS zero-copy threshold 65536, the registered send pool on
huge pages, the default `ZeroCopyHeld` limit. One binary (ringline 43bcce46,
cachebench feature `tls-send-zc-limit`); the run cap comes from
`RINGLINE_EXP_RUN_CAP`.

## Records per reply and sends per reply

A GET reply is the value plus a few bytes of RESP framing, sealed in one
call, so all of its records are queued when the first run is built:
17 records at 256 KiB, 65 at 1 MiB, 257 at 4 MiB. A run takes
`min(cap, records left)` slots; a single record left over goes out alone
(a run needs two). A SET reply is one send.

Predicted sends per request (0.9 x sends per GET + 0.1), the count rezolus
reports as `tcp_packets{direction=transmit}` per request:

| value | cap 32 | 64 | 128 | 256 | 512 |
|---|---|---|---|---|---|
| 256 KiB | 1.00 | - | - | - | 1.00 |
| 1 MiB | 2.80 | 1.90 | 1.00 | - | - |
| 4 MiB | 8.20 | 4.60 | 2.80 | 1.90 | 1.00 |

Cap 512 at 4 MiB is the case where the trailing record joins the run (257
slots in one run). Cap 128 at 1 MiB is the same for 65 records.

## Cost

- If the per-send fixed cost explains the EC2 gap, worker-CPU cycles per
  request fall linearly in the sends removed, by roughly the EC2 slope
  (69-80 K cycles per send), and the drop is mostly worker system time. The
  rack CPU and guest differ from EC2, so the slope can differ; the shape
  (linear in sends removed, mostly system time) is the prediction.
- Worker CPUs are saturated at 1 MiB and 4 MiB, so req/s rises by about the
  fraction worker cycles per request fall: at 4 MiB, cap 512 against cap 32,
  removing 7.2 sends per request, about 8 x 75 K / 5.15 M, roughly 10%.
- `io_uring_enter` per request falls with the sends.

## Refutation

- Sends per request fall as tabulated but worker cycles per request do not
  move beyond the A-vs-A floor (cap 32 against cap 32 again): the per-send
  cost is not what costs the time.
- Sends per request do not fall as tabulated: the reply is not all queued
  when runs are built, or something else splits runs.

## Confounds to report

- `ZeroCopyHeld` admits a run while `(zc slots held + run) * 2 <= 2048`. A
  257-slot run is admitted only while zero-copy runs hold at most 767
  slots; a refused run goes out as a copying `sendmsg`, which copies the
  run's bytes in the kernel. The `tls_zc_pool` refusals per request are
  reported per cell. If refusals rise with the cap, the copying sends can
  cancel the saving.

## Control

256 KiB: 17 records, below every cap, so cap 32 and cap 512 must match
within the floor on every metric.
