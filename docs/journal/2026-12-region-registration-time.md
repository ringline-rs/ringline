# Region registration time at 50 GiB (RINGLINE-141)

Status: closed (2026-12-29). The 58–59 s mode is explained; the 87–89 s mode was not reproduced, with or without the NVMe passthrough. The three-job follow-up 01a2b92d-1858-71d0-01ca-b9915f61503e was never scheduled and was cancelled with no job started; its runs ran as three one-job experiments (01a2c2e1-ac03-7145-2cef-93b6c5901e73, 01a2c2e1-aef4-7126-39f6-89baf7114d4a, 01a2c2e1-b52c-7144-51b2-f9aaeead2b79; `experiments/region-reg-nvme-one.toml`).
Results doc: autobahn `experiments/ringline-141-region-registration`.

## Question

In bakeoff's cachebench ringline server, the BAKEOFF-54 rack arms took 58–89 s from start to "regions registered". Where does that time go?

## Measured

Experiment 01a2b848-0a7d-7124-5b1a-264daa8020ae ran `experiments/region-reg-bench.rs`. Setup:

- hv02, z1.c guest with 2 slots, debian-13-7.1, Linux 7.1.13
- 2 workers
- 4 runs per arm

At 50 GiB in 1 GiB regions with `fixed_buffer_sends` on, the time to ready is 59.1 s p50 (58.5–59.9). It splits into three parts:

- **Zeroing the mapping:** 25.9 s. This is the application's memset of a fresh MADV_NOHUGEPAGE mapping, at about 0.52 s per GiB.
- **Probe:** 1.1–2.2 s.
- **Register loop:** 31.5 s.

With fbs=0 the register loop takes 0.91 s. It is linear, at about 18 ms per GiB.

With fbs on, the loop is quadratic: 0.57, 2.0, 7.6 and 31.5 s at 6, 12, 24 and 50 GiB. Each region costs about one read of `/proc/self/smaps`, and a read costs about 13.5 ms per GiB mapped. The `Runtime::register_region` path makes that read for every region, through `fixed_send::in_base_pages`. The config-time path reads smaps once for all regions.

Worker count barely matters at 24 GiB: the loop takes 7.45, 7.55 and 7.70 s at 1, 2 and 4 workers.

The 87–89 s mode seen in 4 of the 12 arms was not reproduced: all 9 runs at 50 GiB with fbs on were at or under 59.9 s. In the BAKEOFF-54 logs, the first `segment sealed=-1` line's `ms=` (a clock that starts after the memset) is 33,690–35,418 in the 8 fast arms and 63,708–65,619 in the 4 slow ones. Inferred from that and the ready times: the slow mode's extra ~30 s falls after the memset. A whole-process doubling of smaps reads would account for it (also inferred; single reads were seen at about ×2 in the sweep, but none of the 810 region registrations at 6 GiB and above with fbs on was).

The follow-up added the arms' NVMe passthrough (the 990 PRO in lsblk) in three fresh guests, four runs each at 50 GiB: cold fbs on, warm fbs on, fbs off, warm fbs on. All 9 runs with fbs on were fast: ready 58.97 s p50 (58.57–59.86), the three cold runs at 59.85, 59.86 and 58.97 s. Touch was 25.9–26.3 s, the register loop 31.49–31.65 s, and no region, loop or post-loop smaps read doubled. The probe doubled (2.23 s against 1.11 s) in 4 of the 9, cold or warm, which accounts for the 1.1 s spread in ready. With fbs off, ready was 26.84–27.00 s. Against the guest without passthrough, ready differs by 0.11 s p50, within the 1.4 s floor. So the slow mode is not reproduced. It is not refuted for passthrough: at the arms' 4-in-12 rate, three fast cold runs happen by chance about 30% of the time. SMT (the arms turn it off) and the arms' `taskset` were not tested.

## Follow-ups

- RINGLINE-143: stop reading smaps once per region.
- BAKEOFF-63: cachebench should register its regions at config time, and should measure whether its memset is needed.
