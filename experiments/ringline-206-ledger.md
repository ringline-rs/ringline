# RINGLINE-206 ledger

SystemsLab https://systemslab.wuff.haus, context 01a2cdcb-c5c5-701a-ad29-097c2682d788 (prediction and refutation in its description, written before the first submission).

| # | experiment id | spec | parameters | state |
|---|---|---|---|---|
| 1 | 01a2cdcb-e18c-7122-79f4-3fe1be403649 | experiments/portable-cpu-split-build.toml at b9e630ae | ref=18f370893d735d300554f4b13f5df7d56da98c48 base_ref=220b7ce69c73bba84fdb9ccb124643712a8b62ae | success (build.log: right commit per arm, `backend ok` for all four; bins.tgz 01a2ce45-dc08-73ec-306e-e07a8d8e27ff, build.log 01a2ce45-e1a5-7399-6ffa-e60dfc30b1ef) |
| 2 | 01a2ce4a-15a9-71eb-1b6f-d349a8acb401 | experiments/ringline-206-cuts.toml at cffa3385 | bins_artifact=01a2ce45-dc08-73ec-306e-e07a8d8e27ff label=meas (modes hwc rs hwc rs miss1 none x4, 288 runs, budget_s 11000) | success (2027-01-01; 288 runs; results in autobahn doc `experiments/ringline-206-portable-completion-cuts` v1 and `experiments/ringline-206-analysis.md`) |
