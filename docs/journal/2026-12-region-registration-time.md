# Region registration time at 50 GiB (RINGLINE-141)

Status: open. The three-job follow-up 01a2b92d-1858-71d0-01ca-b9915f61503e was never scheduled and was cancelled on 2026-12-29 with no job started; the same runs are queued as three one-job experiments (01a2c2e1-ac03-7145-2cef-93b6c5901e73, 01a2c2e1-aef4-7126-39f6-89baf7114d4a, 01a2c2e1-b52c-7144-51b2-f9aaeead2b79; `experiments/region-reg-nvme-one.toml`).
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

The 87–89 s mode seen in 4 of the 12 arms was not reproduced: all 9 runs at 50 GiB with fbs on were at or under 59.9 s. The BAKEOFF-54 logs place the slow mode's extra ~30 s after the memset: the first `segment sealed=-1` line's `ms=` (a clock that starts after the memset) is 33,690–35,418 in the 8 fast arms and 63,708–65,619 in the 4 slow ones. A whole-process doubling of smaps reads would account for it (inferred; single reads were seen at exactly ×2 in the sweep). The follow-up adds the arms' NVMe passthrough.

## Follow-ups

- RINGLINE-143: stop reading smaps once per region.
- BAKEOFF-63: cachebench should register its regions at config time, and should measure whether its memset is needed.
