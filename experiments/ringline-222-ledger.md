# RINGLINE-222 ledger

SystemsLab https://systemslab.wuff.haus, context 01a2d189-cf4a-7095-95c5-e8ef77dfb01a (prediction and refutation in its description, written before the first submission).

| # | experiment id | spec | parameters | state |
|---|---|---|---|---|
| 1 | 01a2d189-e9a4-71bf-10fc-a5cca03e8821 | experiments/portable-cpu-split-build.toml at 2c83a6db | ref=e665eecf02d94a2c6d3de2af32ca2b62ad32f3c1 base_ref=2c83a6db877f443da21e79fcadb50e1b047cfd77 | success (build.log 01a2d18b-d5c7-73e7-3340-e8c08dcd5148: uring/portable at e665eecf, portable-base at 2c83a6db, `backend ok` for all four, uring2 sha256 = uring; bins.tgz 01a2d18b-d01f-73ae-5347-ddbeb2d76131) |
| 2 | 01a2d18d-0152-7189-b593-103fecdccea0 | experiments/ringline-206-cuts.toml at 1a3c87db (unchanged since cffa3385) | bins_artifact=01a2d18b-d01f-73ae-5347-ddbeb2d76131 label=ringline-222 cells="tls:512:16384 region:64:57344 fwd:64:16384" (modes hwc rs hwc rs miss1 none x4, 288 runs planned, budget_s 11000) | success (completed 2027-01-01T19:49Z; 288 of 288 runs; runs.jsonl 01a2d2ca-cb21-7342-18ee-4c74aa75e208, server-logs.tgz 01a2d2cc-38fe-73c3-c3df-e9236299d445, client.log 01a2d2ca-cb76-735f-5031-131b75d9cf6e; analysis in experiments/ringline-222-analysis.md) |
