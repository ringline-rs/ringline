# RINGLINE-204 analysis

Command: ringline-204-analyze.py e2/runs.jsonl e2/sl --rereport e2/rr2 --top 60 --json e2/a.json

Runs: 96, dropped 0.


# tls:512:16384

## Off-busy-vCPU user share per round (rule: drop the round if any arm > 1%)

| mode | slot | event | uring % | uring2 % | portable % | dropped |
|---|---|---|---|---|---|---|
| rm1 | 1 | cycles:u | 0.29 | 0.14 | 0.14 |  |
| rm1 | 3 | cycles:u | 0.14 | 0.02 | 0.14 |  |
| rm1 | 5 | cycles:u | 0.14 | 0.14 | 0.14 |  |
| rm1 | 7 | cycles:u | 0.14 | 0.14 | 0.14 |  |
| rm1 | 9 | cycles:u | 0.13 | 0.14 | 0.14 |  |
| rm1 | 11 | cycles:u | 0.07 | 0.19 | 0.14 |  |
| rm1 | 13 | cycles:u | 0.14 | 0.15 | 0.02 |  |
| rm1 | 15 | cycles:u | 0.05 | 0.14 | 0.12 |  |
| rm2 | 2 | instructions:u | 0.11 | 0.19 | 0.21 |  |
| rm2 | 4 | instructions:u | 0.18 | 0.07 | 0.17 |  |
| rm2 | 6 | instructions:u | 0.18 | 0.21 | 0.18 |  |
| rm2 | 8 | instructions:u | 0.18 | 0.18 | 0.20 |  |
| rm2 | 10 | instructions:u | 0.18 | 0.17 | 0.19 |  |
| rm2 | 12 | instructions:u | 0.03 | 0.19 | 0.01 |  |
| rm2 | 14 | instructions:u | 0.18 | 0.18 | 0.19 |  |
| rm2 | 16 | instructions:u | 0.18 | 0.21 | 0.18 |  |

## Counters (perf stat), per op unless named, all rounds

| mode | metric | uring | uring2 | portable | portable - uring | uring2 - uring (floor) | outside floor | dom portable % | dom uring2 % |
|---|---|---|---|---|---|---|---|---|---|
| rm1 | act:cycles:u | 6.414e+04 [6.354e+04, 6.51e+04] (8) | 6.408e+04 [6.363e+04, 6.466e+04] (8) | 6.763e+04 [6.743e+04, 6.881e+04] (8) | 3494 [2886, 4916] (8) | 74.42 [-597.8, 459.5] (8) | yes | +5.45 | -0.08 |
| rm1 | act:dram_refill | 122.3 [120.5, 122.6] (8) | 121.7 [120.1, 122.4] (8) | 131.1 [130.1, 132.1] (8) | 9.258 [7.474, 9.922] (8) | -0.3501 [-1.601, 0.8311] (8) | yes | +7.16 | -0.47 |
| rm1 | act:l2d_miss | 283 [280.3, 285] (8) | 283.8 [280.2, 285.4] (8) | 343 [339.1, 345.3] (8) | 60.05 [56.41, 63.48] (8) | 1.529 [-4.797, 3.376] (8) | yes | +21.19 | +0.26 |
| rm1 | all:cycles:u | 6.421e+04 [6.364e+04, 6.518e+04] (8) | 6.415e+04 [6.372e+04, 6.475e+04] (8) | 6.773e+04 [6.753e+04, 6.889e+04] (8) | 3520 [2888, 4970] (8) | 65.27 [-678.4, 522.1] (8) | yes | +5.48 | -0.09 |
| rm1 | all:dram_refill | 122.3 [120.6, 122.6] (8) | 121.7 [120.1, 122.4] (8) | 131.1 [130.1, 132.1] (8) | 9.249 [7.474, 9.859] (8) | -0.3492 [-1.601, 0.7689] (8) | yes | +7.15 | -0.47 |
| rm1 | all:l2d_miss | 283.4 [280.3, 285.1] (8) | 283.9 [280.3, 285.5] (8) | 343.1 [339.2, 345.4] (8) | 60.04 [56.31, 63.49] (8) | 1.438 [-4.802, 3.379] (8) | yes | +21.08 | +0.18 |
| rm2 | act:cycles:u | 6.413e+04 [6.362e+04, 6.458e+04] (8) | 6.416e+04 [6.343e+04, 6.483e+04] (8) | 6.813e+04 [6.74e+04, 6.883e+04] (8) | 4052 [2940, 4556] (8) | 29.59 [-530.4, 635.5] (8) | yes | +6.23 | +0.05 |
| rm2 | act:instructions:u | 9.433e+04 [9.428e+04, 9.445e+04] (8) | 9.431e+04 [9.424e+04, 9.434e+04] (8) | 9.557e+04 [9.555e+04, 9.561e+04] (8) | 1227 [1119, 1323] (8) | -41.79 [-123.9, 35.88] (8) | yes | +1.31 | -0.03 |
| rm2 | act:l1d_miss | 1630 [1625, 1634] (8) | 1628 [1625, 1634] (8) | 1701 [1696, 1704] (8) | 71.04 [67.72, 76.1] (8) | -1.633 [-9.317, 7.295] (8) | yes | +4.39 | -0.13 |
| rm2 | act:l1d_miss_pki | 17.28 [17.22, 17.3] (8) | 17.27 [17.22, 17.32] (8) | 17.8 [17.75, 17.84] (8) | 0.5184 [0.4899, 0.578] (8) | -0.00914 [-0.07605, 0.07935] (8) | yes | +3.01 | -0.08 |
| rm2 | act:u_ipc | 1.471 [1.46, 1.483] (8) | 1.47 [1.455, 1.487] (8) | 1.403 [1.388, 1.418] (8) | -0.06963 [-0.08102, -0.04585] (8) | -0.001304 [-0.01505, 0.01108] (8) | yes | -4.62 | -0.09 |
| rm2 | all:cycles:u | 6.422e+04 [6.367e+04, 6.461e+04] (8) | 6.425e+04 [6.352e+04, 6.493e+04] (8) | 6.824e+04 [6.75e+04, 6.885e+04] (8) | 4048 [2943, 4630] (8) | 22.41 [-532.9, 634] (8) | yes | +6.25 | +0.03 |
| rm2 | all:instructions:u | 9.449e+04 [9.431e+04, 9.462e+04] (8) | 9.448e+04 [9.431e+04, 9.454e+04] (8) | 9.574e+04 [9.558e+04, 9.58e+04] (8) | 1250 [1122, 1343] (8) | -24.03 [-175.6, 180.4] (8) | yes | +1.32 | -0.01 |
| rm2 | all:l1d_miss | 1630 [1625, 1634] (8) | 1628 [1626, 1636] (8) | 1702 [1696, 1704] (8) | 71.21 [67.73, 76.1] (8) | -1.632 [-8.004, 8.647] (8) | yes | +4.40 | -0.13 |
| rm2 | all:u_ipc | 1.472 [1.46, 1.484] (8) | 1.47 [1.455, 1.487] (8) | 1.403 [1.388, 1.418] (8) | -0.06953 [-0.08096, -0.0458] (8) | -0.001265 [-0.01502, 0.01101] (8) | yes | -4.63 | -0.12 |

## Counters (perf stat), per op unless named, rounds kept

| mode | metric | uring | uring2 | portable | portable - uring | uring2 - uring (floor) | outside floor | dom portable % | dom uring2 % |
|---|---|---|---|---|---|---|---|---|---|
| rm1 | act:cycles:u | 6.414e+04 [6.354e+04, 6.51e+04] (8) | 6.408e+04 [6.363e+04, 6.466e+04] (8) | 6.763e+04 [6.743e+04, 6.881e+04] (8) | 3494 [2886, 4916] (8) | 74.42 [-597.8, 459.5] (8) | yes | +5.45 | -0.08 |
| rm1 | act:dram_refill | 122.3 [120.5, 122.6] (8) | 121.7 [120.1, 122.4] (8) | 131.1 [130.1, 132.1] (8) | 9.258 [7.474, 9.922] (8) | -0.3501 [-1.601, 0.8311] (8) | yes | +7.16 | -0.47 |
| rm1 | act:l2d_miss | 283 [280.3, 285] (8) | 283.8 [280.2, 285.4] (8) | 343 [339.1, 345.3] (8) | 60.05 [56.41, 63.48] (8) | 1.529 [-4.797, 3.376] (8) | yes | +21.19 | +0.26 |
| rm1 | all:cycles:u | 6.421e+04 [6.364e+04, 6.518e+04] (8) | 6.415e+04 [6.372e+04, 6.475e+04] (8) | 6.773e+04 [6.753e+04, 6.889e+04] (8) | 3520 [2888, 4970] (8) | 65.27 [-678.4, 522.1] (8) | yes | +5.48 | -0.09 |
| rm1 | all:dram_refill | 122.3 [120.6, 122.6] (8) | 121.7 [120.1, 122.4] (8) | 131.1 [130.1, 132.1] (8) | 9.249 [7.474, 9.859] (8) | -0.3492 [-1.601, 0.7689] (8) | yes | +7.15 | -0.47 |
| rm1 | all:l2d_miss | 283.4 [280.3, 285.1] (8) | 283.9 [280.3, 285.5] (8) | 343.1 [339.2, 345.4] (8) | 60.04 [56.31, 63.49] (8) | 1.438 [-4.802, 3.379] (8) | yes | +21.08 | +0.18 |
| rm2 | act:cycles:u | 6.413e+04 [6.362e+04, 6.458e+04] (8) | 6.416e+04 [6.343e+04, 6.483e+04] (8) | 6.813e+04 [6.74e+04, 6.883e+04] (8) | 4052 [2940, 4556] (8) | 29.59 [-530.4, 635.5] (8) | yes | +6.23 | +0.05 |
| rm2 | act:instructions:u | 9.433e+04 [9.428e+04, 9.445e+04] (8) | 9.431e+04 [9.424e+04, 9.434e+04] (8) | 9.557e+04 [9.555e+04, 9.561e+04] (8) | 1227 [1119, 1323] (8) | -41.79 [-123.9, 35.88] (8) | yes | +1.31 | -0.03 |
| rm2 | act:l1d_miss | 1630 [1625, 1634] (8) | 1628 [1625, 1634] (8) | 1701 [1696, 1704] (8) | 71.04 [67.72, 76.1] (8) | -1.633 [-9.317, 7.295] (8) | yes | +4.39 | -0.13 |
| rm2 | act:l1d_miss_pki | 17.28 [17.22, 17.3] (8) | 17.27 [17.22, 17.32] (8) | 17.8 [17.75, 17.84] (8) | 0.5184 [0.4899, 0.578] (8) | -0.00914 [-0.07605, 0.07935] (8) | yes | +3.01 | -0.08 |
| rm2 | act:u_ipc | 1.471 [1.46, 1.483] (8) | 1.47 [1.455, 1.487] (8) | 1.403 [1.388, 1.418] (8) | -0.06963 [-0.08102, -0.04585] (8) | -0.001304 [-0.01505, 0.01108] (8) | yes | -4.62 | -0.09 |
| rm2 | all:cycles:u | 6.422e+04 [6.367e+04, 6.461e+04] (8) | 6.425e+04 [6.352e+04, 6.493e+04] (8) | 6.824e+04 [6.75e+04, 6.885e+04] (8) | 4048 [2943, 4630] (8) | 22.41 [-532.9, 634] (8) | yes | +6.25 | +0.03 |
| rm2 | all:instructions:u | 9.449e+04 [9.431e+04, 9.462e+04] (8) | 9.448e+04 [9.431e+04, 9.454e+04] (8) | 9.574e+04 [9.558e+04, 9.58e+04] (8) | 1250 [1122, 1343] (8) | -24.03 [-175.6, 180.4] (8) | yes | +1.32 | -0.01 |
| rm2 | all:l1d_miss | 1630 [1625, 1634] (8) | 1628 [1626, 1636] (8) | 1702 [1696, 1704] (8) | 71.21 [67.73, 76.1] (8) | -1.632 [-8.004, 8.647] (8) | yes | +4.40 | -0.13 |
| rm2 | all:u_ipc | 1.472 [1.46, 1.484] (8) | 1.47 [1.455, 1.487] (8) | 1.403 [1.388, 1.418] (8) | -0.06953 [-0.08096, -0.0458] (8) | -0.001265 [-0.01502, 0.01101] (8) | yes | -4.63 | -0.12 |

## Sampled against counted, per run (all vCPUs, per op)

| run | arm | mode | slot | event | lost | user sampled | user counted | user ratio | kernel sampled | kernel counted | kernel ratio | other-mode % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | uring | rm1 | 1 | cycles:u | 0 | 62924 | 63723 | 0.987 |  |  |  | 0.39 |
| 1 | uring | rm1 | 1 | dram_refill | 0 | 120 | 121 | 0.993 |  |  |  | 0.26 |
| 1 | uring | rm1 | 1 | l2d_miss | 0 | 281 | 284 | 0.992 |  |  |  | 0.65 |
| 2 | uring2 | rm1 | 1 | cycles:u | 0 | 61164 | 63719 | 0.960 |  |  |  | 0.41 |
| 2 | uring2 | rm1 | 1 | l2d_miss | 0 | 283 | 286 | 0.990 |  |  |  | 0.75 |
| 2 | uring2 | rm1 | 1 | dram_refill | 0 | 116 | 121 | 0.954 |  |  |  | 0.38 |
| 3 | portable | rm1 | 1 | cycles:u | 0 | 65685 | 67821 | 0.969 |  |  |  | 0.46 |
| 3 | portable | rm1 | 1 | l2d_miss | 0 | 329 | 343 | 0.959 |  |  |  | 0.55 |
| 3 | portable | rm1 | 1 | dram_refill | 0 | 124 | 130 | 0.948 |  |  |  | 0.42 |
| 4 | uring2 | rm2 | 2 | l1d_miss | 0 | 1622 | 1630 | 0.995 |  |  |  | 0.42 |
| 4 | uring2 | rm2 | 2 | cycles:u | 0 | 63014 | 63525 | 0.992 |  |  |  | 0.36 |
| 5 | portable | rm2 | 2 | cycles:u | 0 | 67290 | 68305 | 0.985 |  |  |  | 0.28 |
| 5 | portable | rm2 | 2 | l1d_miss | 0 | 1693 | 1699 | 0.997 |  |  |  | 0.18 |
| 6 | uring | rm2 | 2 | l1d_miss | 0 | 1616 | 1625 | 0.995 |  |  |  | 0.38 |
| 6 | uring | rm2 | 2 | cycles:u | 0 | 63236 | 63675 | 0.993 |  |  |  | 0.44 |
| 7 | portable | rm1 | 3 | l2d_miss | 0 | 330 | 342 | 0.967 |  |  |  | 0.68 |
| 7 | portable | rm1 | 3 | cycles:u | 0 | 66641 | 67585 | 0.986 |  |  |  | 0.40 |
| 7 | portable | rm1 | 3 | dram_refill | 0 | 131 | 131 | 0.996 |  |  |  | 0.45 |
| 8 | uring | rm1 | 3 | cycles:u | 0 | 63467 | 64698 | 0.981 |  |  |  | 0.41 |
| 8 | uring | rm1 | 3 | l2d_miss | 0 | 280 | 282 | 0.994 |  |  |  | 0.55 |
| 8 | uring | rm1 | 3 | dram_refill | 0 | 121 | 122 | 0.992 |  |  |  | 0.28 |
| 9 | uring2 | rm1 | 3 | cycles:u | 0 | 63428 | 64019 | 0.991 |  |  |  | 0.42 |
| 9 | uring2 | rm1 | 3 | l2d_miss | 0 | 281 | 284 | 0.989 |  |  |  | 1.05 |
| 9 | uring2 | rm1 | 3 | dram_refill | 0 | 121 | 122 | 0.988 |  |  |  | 0.33 |
| 10 | portable | rm2 | 4 | cycles:u | 0 | 67725 | 68325 | 0.991 |  |  |  | 0.29 |
| 10 | portable | rm2 | 4 | l1d_miss | 0 | 1695 | 1700 | 0.997 |  |  |  | 0.20 |
| 11 | uring2 | rm2 | 4 | l1d_miss | 0 | 1624 | 1630 | 0.997 |  |  |  | 0.31 |
| 11 | uring2 | rm2 | 4 | cycles:u | 0 | 64051 | 64349 | 0.995 |  |  |  | 0.37 |
| 12 | uring | rm2 | 4 | cycles:u | 0 | 63715 | 64236 | 0.992 |  |  |  | 0.34 |
| 12 | uring | rm2 | 4 | l1d_miss | 0 | 1623 | 1630 | 0.995 |  |  |  | 0.39 |
| 13 | uring | rm1 | 5 | cycles:u | 0 | 61527 | 64264 | 0.957 |  |  |  | 0.38 |
| 13 | uring | rm1 | 5 | dram_refill | 0 | 122 | 122 | 1.000 |  |  |  | 0.16 |
| 13 | uring | rm1 | 5 | l2d_miss | 0 | 276 | 280 | 0.983 |  |  |  | 0.63 |
| 14 | portable | rm1 | 5 | l2d_miss | 0 | 336 | 344 | 0.978 |  |  |  | 0.64 |
| 14 | portable | rm1 | 5 | cycles:u | 0 | 66925 | 67667 | 0.989 |  |  |  | 0.42 |
| 14 | portable | rm1 | 5 | dram_refill | 0 | 130 | 130 | 0.996 |  |  |  | 0.42 |
| 15 | uring2 | rm1 | 5 | cycles:u | 0 | 63113 | 64638 | 0.976 |  |  |  | 0.45 |
| 15 | uring2 | rm1 | 5 | dram_refill | 0 | 122 | 122 | 0.998 |  |  |  | 0.22 |
| 15 | uring2 | rm1 | 5 | l2d_miss | 0 | 282 | 284 | 0.992 |  |  |  | 0.63 |
| 16 | uring2 | rm2 | 6 | cycles:u | 0 | 63601 | 64126 | 0.992 |  |  |  | 0.40 |
| 16 | uring2 | rm2 | 6 | l1d_miss | 0 | 1613 | 1626 | 0.992 |  |  |  | 0.38 |
| 17 | uring | rm2 | 6 | cycles:u | 0 | 63550 | 64338 | 0.988 |  |  |  | 0.40 |
| 17 | uring | rm2 | 6 | l1d_miss | 0 | 1625 | 1634 | 0.994 |  |  |  | 0.42 |
| 18 | portable | rm2 | 6 | l1d_miss | 0 | 1697 | 1703 | 0.997 |  |  |  | 0.22 |
| 18 | portable | rm2 | 6 | cycles:u | 0 | 67964 | 68345 | 0.994 |  |  |  | 0.34 |
| 19 | uring | rm1 | 7 | cycles:u | 0 | 62742 | 63638 | 0.986 |  |  |  | 0.41 |
| 19 | uring | rm1 | 7 | dram_refill | 0 | 123 | 123 | 1.000 |  |  |  | 0.15 |
| 19 | uring | rm1 | 7 | l2d_miss | 0 | 282 | 285 | 0.990 |  |  |  | 0.59 |
| 20 | uring2 | rm1 | 7 | cycles:u | 0 | 62543 | 63819 | 0.980 |  |  |  | 0.45 |
| 20 | uring2 | rm1 | 7 | l2d_miss | 0 | 278 | 280 | 0.990 |  |  |  | 0.79 |
| 20 | uring2 | rm1 | 7 | dram_refill | 0 | 120 | 121 | 0.992 |  |  |  | 0.40 |
| 21 | portable | rm1 | 7 | cycles:u | 0 | 66060 | 67527 | 0.978 |  |  |  | 0.35 |
| 21 | portable | rm1 | 7 | l2d_miss | 0 | 332 | 345 | 0.962 |  |  |  | 0.55 |
| 21 | portable | rm1 | 7 | dram_refill | 0 | 127 | 130 | 0.980 |  |  |  | 0.30 |
| 22 | uring2 | rm2 | 8 | l1d_miss | 0 | 1621 | 1627 | 0.996 |  |  |  | 0.31 |
| 22 | uring2 | rm2 | 8 | cycles:u | 0 | 64042 | 64457 | 0.994 |  |  |  | 0.32 |
| 23 | portable | rm2 | 8 | l1d_miss | 0 | 1695 | 1701 | 0.997 |  |  |  | 0.22 |
| 23 | portable | rm2 | 8 | cycles:u | 0 | 67110 | 67971 | 0.987 |  |  |  | 0.29 |
| 24 | uring | rm2 | 8 | l1d_miss | 0 | 1623 | 1630 | 0.996 |  |  |  | 0.34 |
| 24 | uring | rm2 | 8 | cycles:u | 0 | 63476 | 63823 | 0.995 |  |  |  | 0.32 |
| 25 | portable | rm1 | 9 | cycles:u | 0 | 67156 | 68172 | 0.985 |  |  |  | 0.40 |
| 25 | portable | rm1 | 9 | l2d_miss | 0 | 335 | 343 | 0.978 |  |  |  | 0.66 |
| 25 | portable | rm1 | 9 | dram_refill | 0 | 132 | 132 | 0.997 |  |  |  | 0.37 |
| 26 | uring | rm1 | 9 | cycles:u | 0 | 61751 | 65180 | 0.947 |  |  |  | 0.34 |
| 26 | uring | rm1 | 9 | l2d_miss | 0 | 278 | 282 | 0.987 |  |  |  | 0.73 |
| 26 | uring | rm1 | 9 | dram_refill | 0 | 118 | 123 | 0.964 |  |  |  | 0.41 |
| 27 | uring2 | rm1 | 9 | dram_refill | 0 | 122 | 122 | 0.997 |  |  |  | 0.19 |
| 27 | uring2 | rm1 | 9 | cycles:u | 0 | 63124 | 64753 | 0.975 |  |  |  | 0.37 |
| 27 | uring2 | rm1 | 9 | l2d_miss | 0 | 281 | 284 | 0.989 |  |  |  | 0.69 |
| 28 | portable | rm2 | 10 | l1d_miss | 0 | 1690 | 1696 | 0.997 |  |  |  | 0.21 |
| 28 | portable | rm2 | 10 | cycles:u | 0 | 66448 | 67497 | 0.984 |  |  |  | 0.22 |
| 29 | uring2 | rm2 | 10 | cycles:u | 0 | 63513 | 64021 | 0.992 |  |  |  | 0.33 |
| 29 | uring2 | rm2 | 10 | l1d_miss | 0 | 1621 | 1628 | 0.996 |  |  |  | 0.32 |
| 30 | uring | rm2 | 10 | cycles:u | 0 | 64146 | 64554 | 0.994 |  |  |  | 0.34 |
| 30 | uring | rm2 | 10 | l1d_miss | 0 | 1622 | 1628 | 0.996 |  |  |  | 0.29 |
| 31 | uring | rm1 | 11 | cycles:u | 0 | 62039 | 64151 | 0.967 |  |  |  | 0.32 |
| 31 | uring | rm1 | 11 | l2d_miss | 0 | 277 | 283 | 0.980 |  |  |  | 0.55 |
| 31 | uring | rm1 | 11 | dram_refill | 0 | 121 | 122 | 0.987 |  |  |  | 0.29 |
| 32 | portable | rm1 | 11 | l2d_miss | 0 | 301 | 339 | 0.889 |  |  |  | 0.70 |
| 32 | portable | rm1 | 11 | cycles:u | 0 | 59502 | 67788 | 0.878 |  |  |  | 0.54 |
| 32 | portable | rm1 | 11 | dram_refill | 0 | 113 | 131 | 0.863 |  |  |  | 0.46 |
| 33 | uring2 | rm1 | 11 | cycles:u | 0 | 62866 | 64285 | 0.978 |  |  |  | 0.40 |
| 33 | uring2 | rm1 | 11 | l2d_miss | 0 | 280 | 284 | 0.987 |  |  |  | 0.64 |
| 33 | uring2 | rm1 | 11 | dram_refill | 0 | 121 | 122 | 0.999 |  |  |  | 0.18 |
| 34 | uring2 | rm2 | 12 | l1d_miss | 0 | 1620 | 1628 | 0.995 |  |  |  | 0.40 |
| 34 | uring2 | rm2 | 12 | cycles:u | 0 | 64238 | 64927 | 0.989 |  |  |  | 0.33 |
| 35 | uring | rm2 | 12 | cycles:u | 0 | 63857 | 64609 | 0.988 |  |  |  | 0.35 |
| 35 | uring | rm2 | 12 | l1d_miss | 0 | 1623 | 1630 | 0.996 |  |  |  | 0.31 |
| 36 | portable | rm2 | 12 | cycles:u | 0 | 68166 | 68852 | 0.990 |  |  |  | 0.28 |
| 36 | portable | rm2 | 12 | l1d_miss | 0 | 1699 | 1702 | 0.998 |  |  |  | 0.18 |
| 37 | uring | rm1 | 13 | cycles:u | 0 | 63507 | 64278 | 0.988 |  |  |  | 0.39 |
| 37 | uring | rm1 | 13 | l2d_miss | 0 | 282 | 284 | 0.992 |  |  |  | 0.65 |
| 37 | uring | rm1 | 13 | dram_refill | 0 | 121 | 121 | 0.997 |  |  |  | 0.26 |
| 38 | uring2 | rm1 | 13 | cycles:u | 0 | 63074 | 63840 | 0.988 |  |  |  | 0.44 |
| 38 | uring2 | rm1 | 13 | dram_refill | 0 | 119 | 120 | 0.994 |  |  |  | 0.20 |
| 38 | uring2 | rm1 | 13 | l2d_miss | 0 | 281 | 283 | 0.992 |  |  |  | 0.78 |
| 39 | portable | rm1 | 13 | l2d_miss | 0 | 336 | 344 | 0.975 |  |  |  | 0.65 |
| 39 | portable | rm1 | 13 | cycles:u | 0 | 67067 | 67550 | 0.993 |  |  |  | 0.46 |
| 39 | portable | rm1 | 13 | dram_refill | 0 | 129 | 131 | 0.988 |  |  |  | 0.40 |
| 40 | uring2 | rm2 | 14 | cycles:u | 0 | 64021 | 64642 | 0.990 |  |  |  | 0.37 |
| 40 | uring2 | rm2 | 14 | l1d_miss | 0 | 1620 | 1627 | 0.996 |  |  |  | 0.30 |
| 41 | portable | rm2 | 14 | cycles:u | 0 | 67311 | 67967 | 0.990 |  |  |  | 0.36 |
| 41 | portable | rm2 | 14 | l1d_miss | 0 | 1698 | 1704 | 0.997 |  |  |  | 0.29 |
| 42 | uring | rm2 | 14 | l1d_miss | 0 | 1623 | 1629 | 0.996 |  |  |  | 0.34 |
| 42 | uring | rm2 | 14 | cycles:u | 0 | 63352 | 64166 | 0.987 |  |  |  | 0.34 |
| 43 | portable | rm1 | 15 | l2d_miss | 0 | 319 | 343 | 0.930 |  |  |  | 0.74 |
| 43 | portable | rm1 | 15 | cycles:u | 0 | 65677 | 68892 | 0.953 |  |  |  | 0.43 |
| 43 | portable | rm1 | 15 | dram_refill | 0 | 131 | 132 | 0.988 |  |  |  | 0.47 |
| 44 | uring | rm1 | 15 | cycles:u | 0 | 63369 | 63923 | 0.991 |  |  |  | 0.36 |
| 44 | uring | rm1 | 15 | l2d_miss | 0 | 282 | 285 | 0.991 |  |  |  | 0.64 |
| 44 | uring | rm1 | 15 | dram_refill | 0 | 122 | 122 | 0.996 |  |  |  | 0.27 |
| 45 | uring2 | rm1 | 15 | cycles:u | 0 | 63600 | 64445 | 0.987 |  |  |  | 0.46 |
| 45 | uring2 | rm1 | 15 | l2d_miss | 0 | 283 | 285 | 0.992 |  |  |  | 0.70 |
| 45 | uring2 | rm1 | 15 | dram_refill | 0 | 121 | 122 | 0.993 |  |  |  | 0.30 |
| 46 | portable | rm2 | 16 | cycles:u | 0 | 67588 | 68172 | 0.991 |  |  |  | 0.34 |
| 46 | portable | rm2 | 16 | l1d_miss | 0 | 1697 | 1703 | 0.996 |  |  |  | 0.25 |
| 47 | uring2 | rm2 | 16 | l1d_miss | 0 | 1605 | 1636 | 0.981 |  |  |  | 0.38 |
| 47 | uring2 | rm2 | 16 | cycles:u | 0 | 63516 | 64141 | 0.990 |  |  |  | 0.39 |
| 48 | uring | rm2 | 16 | l1d_miss | 0 | 1620 | 1627 | 0.996 |  |  |  | 0.36 |
| 48 | uring | rm2 | 16 | cycles:u | 0 | 63456 | 64210 | 0.988 |  |  |  | 0.36 |

- rm1: 69 of 72 ratios within 10% of 1 -> FAILS
- rm2: 48 of 48 ratios within 10% of 1 -> passes

## Rule 8: round class by D's `_aesni_ctr32_ghash_6x` cycles:u row (late at >= 42000 per op)

The cut-off was derived from the cipher group, not this row, so the class cannot flag a late round; see the journal entry.

| mode | slot | D cipher cycles:u per op | class |
|---|---|---|---|
| rm1 | 1 | 23701 | normal |
| rm1 | 3 | 27193 | normal |
| rm1 | 5 | 19331 | normal |
| rm1 | 7 | 21378 | normal |
| rm1 | 9 | 24885 | normal |
| rm1 | 11 | 18257 | normal |
| rm1 | 13 | 28147 | normal |
| rm1 | 15 | 28298 | normal |
| rm2 | 2 | 31686 | normal |
| rm2 | 4 | 32381 | normal |
| rm2 | 6 | 31629 | normal |
| rm2 | 8 | 32654 | normal |
| rm2 | 10 | 32103 | normal |
| rm2 | 12 | 32905 | normal |
| rm2 | 14 | 32470 | normal |
| rm2 | 16 | 32278 | normal |

## User cycles:u per op by function, rm1 runs ([.] rows, unscaled), rounds kept: 8 (slots 1,3,5,7,9,11,13,15)

counted cycles:u per op (perf stat, same runs, all vCPUs): portable - uring per round 4099, 2888, 3403, 3889, 2992, 3637, 3272, 4970 (median 3520); uring2 - uring -4, -678, 374, 181, -428, 134, -438, 522

sampled [.] portable - uring per round: 2761, 3173, 5398, 3319, 5404, -2537, 3560, 2308

claimed rows: 78; claimed sum per round 5232, 3110, 4781, 2360, 4384, 6025, 4775, 3899 (median 4580); remainder (counted gap - claimed) per round -1134, -222, -1378, 1528, -1393, -2388, -1503, 1070 (median -1256)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| payload: cipher | 30193 | 27588 | -2999, -5776, 2554, 2837, -2966, -1220, -1831, -12573 | -2398 | 5280 | 0 |
| driver: completion | 1243 | 3556 | 2484, 2086, 2363, 1711, 2362, 2623, 2384, 2091 | 2362 | 251 | 2276 |
| driver: send | 2867 | 4601 | 1876, 854, 1856, 539, 1686, 2542, 1825, 1258 | 1755 | 968 | 1662 |
| payload: tls record | 6481 | 7236 | 813, 545, 803, -628, 779, 703, 830, 1443 | 791 | 1194 | 66 |
| driver: loop | 1058 | 1511 | 491, 50, 521, 29, 372, 624, 446, 377 | 411 | 385 | 473 |
| payload: copy | 14583 | 15943 | -577, 6360, -2923, 50, 2838, -8978, -831, 9643 | -263 | 2941 | 56 |
| app: bench-server | 939 | 1155 | 276, -159, 279, -197, 179, 501, 361, -116 | 227 | 484 | 0 |
| driver: other ringline | 3964 | 4068 | 362, -470, -73, -810, 94, 703, 281, 310 | 188 | 1038 | -8 |
| allocator | 331 | 286 | -32, -190, -5, -4, -34, -77, 49, -137 | -33 | 79 | 7 |
| other | 568 | 577 | 100, -140, 7, -239, 66, 55, 56, -36 | 31 | 223 | 20 |
| driver: clock | 25 | 46 | 39, 18, 27, 28, 13, 8, -19, 52 | 23 | 14 | 0 |
| other dso: [vdso] | 29 | 32 | 4, 0, -10, 0, 18, 4, 6, 3 | 3 | 13 | 0 |
| other dso: libsystemd-shared-257.so | 5 | 3 | -31, -2, -3, 4, 0, -7, 2, -5 | -3 | 31 | 0 |
| other dso: rezolus | 3 | 3 | 2, -3, 4, 0, -3, -2, 0, 0 | 0 | 4 | 0 |
| other dso: libdbus-1.so.3.38.3 | 0 | 0 | -10, 0, 0, 0, 0, -2, 0, 0 | 0 | 10 | 0 |
| other dso: libunistring.so.5.2.0 | 0 | 0 | 0, 0, 0, 0, -2, 0, 0, 0 | 0 | 2 | 0 |
| other dso: sleep | 0 | 0 | 2, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libsystemd-core-257.so | 0 | 0 | -7, 0, 0, 0, 0, -2, 0, 0 | 0 | 7 | 0 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | -28, 0, 0, 0, 2, -12, 2, -2 | 0 | 28 | 0 |
| other dso: libldap.so.2.0.200 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: perf | 0 | 0 | 0, 0, -2, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: dbus-daemon | 0 | 0 | -2, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: libpython3.13.so.1.0 | 0 | 0 | -2, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: libp11-kit.so.0.4.1 | 0 | 0 | 0, 0, 0, 0, 0, 0, -2, 0 | 0 | 2 | 0 |
| other dso: libopencsd.so.1.5.5 | 0 | 0 | 2, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: systemd-journald | 0 | 0 | 0, 0, 0, -2, 0, -2, 0, 0 | 0 | 2 | 0 |
| other dso: libtasn1.so.6.6.4 | 0 | 0 | 0, 0, 0, 0, 0, 2, 0, 0 | 0 | 0 | 0 |
| other dso: libmount.so.1.1.0 | 0 | 0 | 0, 0, 0, 0, 0, -2, 0, 0 | 0 | 2 | 0 |
| other dso: libbabeltrace.so.1.0.0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: sudoers.so | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 1: 4099; 128%; -67%; driver; 3: 2888; 88%; 39%; driver; 5: 3403; 138%; 13%; driver; 7: 3889; 39%; 58%; payload; 9: 2992; 151%; 22%; driver; 11: 3637; 179%; -261%; driver; 13: 3272; 150%; -56%; driver; 15: 4970; 82%; -30%; driver

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 24293 | 24073 | 21477 | -2376 (-3022, -5677, 2107, 2965, -3089, -933, -1729, -12497) | 5209 |  |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 1043 | 1043 (1072, 936, 1159, 806, 1102, 1178, 999, 1014) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: completion | 0 | 0 | 949 | 949 (965, 892, 984, 914, 1047, 986, 864, 933) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::dis` | driver: completion | 864 | 930 | 0 | -864 (-870, -874, -937, -907, -847, -859, -720, -722) | 225 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 818 | 872 | 0 | -818 (-823, -886, -908, -782, -909, -719, -813, -786) | 232 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 749 | 749 (846, 730, 786, 582, 690, 782, 767, 703) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 699 | 699 (717, 586, 696, 524, 762, 703, 705, 597) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 658 | 658 (656, 607, 731, 561, 660, 752, 725, 541) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 616 | 717 | 0 | -616 (-634, -701, -597, -682, -729, -524, -576, -478) | 257 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 572 | 572 (568, 523, 572, 476, 619, 646, 587, 572) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 501 | 501 (561, 493, 460, 457, 509, 631, 525, 451) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_uring::feed_tls_received` | payload: tls record | 491 | 574 | 0 | -491 (-471, -480, -505, -603, -545, -503, -479, -429) | 266 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 481 | 481 (499, 382, 582, 312, 497, 521, 465, 369) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_start` | driver: other ringline | 0 | 0 | 445 | 445 (478, 398, 471, 317, 419, 490, 528, 412) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arrival_feed_start` | driver: other ringline | 412 | 446 | 0 | -412 (-331, -426, -429, -423, -408, -389, -416, -379) | 185 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 402 | 402 (461, 366, 434, 289, 424, 500, 380, 309) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 382 | 382 (482, 391, 374, 321, 371, 435, 428, 327) | 0 | yes |
| worker | bench-server | `<ringline_tls::conn::UnbufferedConnectionCommon<ringline_tls::server::server_conn::ServerConnectionD` | payload: tls record | 1241 | 1428 | 1537 | 314 (208, 142, 289, -144, 409, 530, 483, 340) | 326 |  |
| worker | libc.so.6 | `__memmove_avx_unaligned_erms` | payload: copy | 14541 | 14411 | 15842 | -307 (-610, 6292, -2982, -3, 2770, -9042, -848, 9631) | 2953 |  |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 279 | 279 (318, 264, 285, 236, 272, 343, 313, 210) | 0 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 151 | 197 | 450 | 264 (293, 186, 323, 131, 309, 415, 236, 160) | 75 | yes |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 251 | 286 | 0 | -251 (-239, -303, -266, -264, -269, -211, -206, -218) | 125 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued_inner` | driver: send | 238 | 265 | 0 | -238 (-216, -293, -272, -281, -234, -242, -234, -213) | 111 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 0 | 0 | 235 | 235 (278, 236, 232, 215, 240, 280, 235, 196) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 216 | 244 | 0 | -216 (-227, -241, -206, -260, -241, -152, -187, -164) | 172 | yes |
| worker | bench-server | `<bench_server::run_ringline::EchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accep` | app: bench-server | 916 | 1042 | 1123 | 212 (249, -160, 264, -206, 175, 506, 345, -120) | 441 |  |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 183 | 205 | 0 | -183 (-169, -204, -175, -241, -179, -142, -203, -187) | 49 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 171 | 168 | 0 | -171 (-174, -211, -168, -167, -196, -135, -173, -138) | 45 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 170 | 170 (183, 139, 168, 131, 182, 173, 182, 155) | 0 | yes |
| worker | bench-server | `ringline::tls::unbuffered::encrypt_chunk` | payload: tls record | 762 | 796 | 800 | 154 (228, -69, 176, -189, -42, 238, 180, 131) | 319 |  |
| worker | bench-server | `<alloc::collections::vec_deque::VecDeque<ringline::backend::portable::driver::PendingSend>>::push_ba` | driver: send | 0 | 0 | 141 | 141 (128, 153, 170, 123, 131, 155, 150, 106) | 0 | yes |
| worker | bench-server | `<ringline_tls::crypto::aws_lc_rs::tls13::GcmMessageEncrypter as ringline_tls::crypto::cipher::Messag` | payload: cipher | 720 | 757 | 871 | 139 (156, 103, 239, -102, 191, 123, 35, 173) | 196 |  |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::send` | driver: other ringline | 606 | 634 | 401 | -137 (-127, -303, -135, -368, -113, -43, -140, -185) | 253 |  |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 132 | 156 | 0 | -132 (-122, -142, -144, -177, -141, -112, -109, -123) | 82 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::uring::driver::DirectRecv>>` | other | 130 | 133 | 0 | -130 (-106, -170, -128, -132, -120, -133, -128, -135) | 99 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_hangups` | driver: loop | 0 | 0 | 124 | 124 (121, 128, 135, 72, 124, 146, 101, 124) | 0 | yes |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 448 | 487 | 305 | -120 (-149, -193, -95, -201, -119, -120, -89, -74) | 158 |  |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 379 | 425 | 484 | 118 (133, -10, 58, -23, 105, 131, 223, 174) | 289 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 114 | 114 (132, 111, 117, 136, 106, 102, 136, 108) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 112 | 112 (125, 106, 101, 150, 85, 114, 127, 110) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::run` | driver: loop | 108 | 108 | 0 | -108 (-92, -125, -73, -83, -127, -100, -116, -125) | 35 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::portable::driver::InFlightRecv>>` | other | 0 | 0 | 103 | 103 (98, 83, 104, 99, 101, 113, 106, 111) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::defer_finalize_close` | driver: other ringline | 98 | 115 | 0 | -98 (-92, -113, -95, -141, -101, -107, -85, -64) | 65 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::mark_send_dirty` | driver: other ringline | 0 | 0 | 92 | 92 (95, 72, 94, 97, 103, 88, 90, 58) | 0 | yes |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 520 | 577 | 645 | 86 (211, -52, 162, 11, 70, 298, 97, 75) | 308 |  |
| worker | bench-server | `<ringline::runtime::io::SendHalf>::send` | driver: other ringline | 2 | 3 | 87 | 85 (113, 62, 83, 44, 87, 92, 124, 69) | 10 | yes |
| worker | bench-server | `ringline::tls::tls_recv_arm` | payload: tls record | 40 | 49 | 113 | 74 (81, 53, 67, 69, 78, 76, 72, 77) | 24 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 102 | 114 | 165 | 73 (106, -7, 85, -19, 60, 150, 92, 15) | 64 |  |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 69 | 70 | 0 | -69 (-71, -68, -73, -63, -99, -61, -64, -73) | 24 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 68 | 68 (95, 63, 71, 53, 88, 93, 65, 55) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_uring::encrypt_to_sends` | payload: tls record | 68 | 61 | 0 | -68 (-80, -64, -47, -67, -73, -28, -69, -74) | 37 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sends_outstanding` | driver: send | 0 | 0 | 64 | 64 (77, 63, 50, 35, 85, 102, 65, 55) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_portable_uring::encrypt_to_chunks` | payload: tls record | 0 | 0 | 64 | 64 (69, 37, 65, 62, 71, 35, 76, 57) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 63 | 63 (58, 58, 78, 53, 76, 72, 48, 69) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::` | driver: completion | 138 | 167 | 202 | 62 (66, 62, 100, 41, 58, 62, 89, 25) | 62 |  |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::copy_echo_loop::{closure#0}::{clo` | driver: other ringline | 348 | 371 | 391 | 59 (73, -67, 78, 8, 13, 279, 83, 45) | 115 |  |
| worker | bench-server | `<ringline_tls::common_state::CommonState>::write_plaintext` | payload: tls record | 197 | 244 | 249 | 59 (56, 7, 75, 10, 46, 127, 108, 62) | 70 |  |
| worker | libc.so.6 | `__memmove_avx_unaligned` | payload: copy | 42 | 53 | 91 | 56 (36, 68, 59, 53, 68, 64, 17, 10) | 21 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::get_or_init` | other | 140 | 126 | 71 | -55 (-60, -42, -111, -132, -20, -101, -49, 7) | 94 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_dirty_sends` | driver: send | 0 | 0 | 52 | 52 (46, 28, 65, 55, 50, 63, 58, 37) | 0 | yes |

## User l2d_miss per op by function, rm1 runs ([.] rows, unscaled), rounds kept: 8 (slots 1,3,5,7,9,11,13,15)

counted l2d_miss per op (perf stat, same runs, all vCPUs): portable - uring per round 59, 60, 63, 60, 61, 56, 60, 58 (median 60); uring2 - uring 2, 2, 3, -5, 2, 1, -1, 0

sampled [.] portable - uring per round: 47, 50, 61, 50, 57, 24, 54, 37

claimed rows: 80; claimed sum per round 30, 33, 39, 25, 39, 48, 38, 31 (median 36); remainder (counted gap - claimed) per round 29, 27, 24, 36, 22, 8, 22, 27 (median 26)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| driver: completion | 8 | 25 | 15, 16, 18, 14, 19, 19, 17, 15 | 17 | 3 | 16 |
| driver: send | 20 | 33 | 10, 12, 16, 8, 15, 20, 14, 10 | 13 | 9 | 13 |
| payload: copy | 73 | 79 | 9, 9, -9, 20, 16, -39, -3, 35 | 9 | 42 | 0 |
| payload: tls record | 39 | 46 | 4, 9, 7, 1, 7, 10, 8, 7 | 7 | 11 | 1 |
| driver: loop | 7 | 11 | 2, 3, 4, 1, 4, 6, 4, 4 | 4 | 4 | 4 |
| app: bench-server | 7 | 9 | 0, 2, 3, -0, 2, 3, 3, 1 | 2 | 4 | 0 |
| payload: cipher | 96 | 98 | 6, -1, 20, 8, -9, -2, 5, -37 | 2 | 16 | 0 |
| driver: other ringline | 27 | 29 | 1, 0, 1, -1, 2, 6, 5, 1 | 1 | 10 | 0 |
| other | 4 | 4 | 1, 0, 0, -1, 0, 1, 1, -0 | 0 | 3 | 1 |
| allocator | 2 | 1 | -0, -0, -0, -0, -0, -0, 0, -1 | -0 | 1 | 0 |
| driver: clock | 0 | 0 | 0, 0, 0, 0, 0, 0, -0, 0 | 0 | 0 | 0 |
| other dso: [vdso] | 0 | 0 | 0, 0, -0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 0 | -0, -0, -0, 0, 0, -0, -0, 0 | -0 | 0 | 0 |
| other dso: rezolus | 0 | 0 | -0, 0, 0, 0, -0, -0, -0, 0 | -0 | 0 | 0 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | -0, 0, 0, 0, 0, -0, 0, 0 | 0 | 0 | 0 |
| other dso: dbus-daemon | 0 | 0 | -0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libselinux.so.1 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libdbus-1.so.3.38.3 | 0 | 0 | -0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: perf | 0 | 0 | -0, 0, -0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: systemd-journald | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libsystemd-core-257.so | 0 | 0 | -0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libsudo_util.so.0.0.0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libglib-2.0.so.0.8400.4 | 0 | 0 | -0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 1: 59; 47%; 32%; Indeterminate; 3: 60; 53%; 28%; driver; 5: 63; 62%; 29%; driver; 7: 60; 36%; 49%; Indeterminate; 9: 61; 66%; 24%; driver; 11: 56; 90%; -54%; driver; 13: 60; 65%; 17%; driver; 15: 58; 54%; 9%; driver

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | libc.so.6 | `__memmove_avx_unaligned_erms` | payload: copy | 73 | 60 | 79 | 8 (8, 8, -10, 20, 16, -39, -3, 35) | 42 |  |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 8 | 8 (7, 8, 9, 7, 9, 10, 8, 7) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: completion | 0 | 0 | 6 | 6 (6, 6, 7, 6, 7, 7, 6, 6) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 6 | 6 | 0 | -6 (-6, -5, -6, -5, -6, -4, -6, -7) | 3 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 6 | 6 (5, 5, 6, 4, 6, 6, 6, 5) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::dis` | driver: completion | 5 | 6 | 0 | -5 (-6, -5, -6, -5, -6, -5, -5, -5) | 2 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 5 | 5 (4, 5, 6, 4, 6, 5, 5, 4) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 5 | 5 (4, 4, 5, 4, 6, 6, 5, 5) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 4 | 5 | 0 | -4 (-4, -4, -4, -4, -5, -4, -4, -4) | 2 | yes |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 4 | 4 (4, 4, 4, 4, 5, 5, 5, 4) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_uring::feed_tls_received` | payload: tls record | 4 | 4 | 0 | -4 (-4, -3, -4, -4, -5, -3, -4, -4) | 3 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_start` | driver: other ringline | 0 | 0 | 4 | 4 (3, 3, 4, 3, 4, 4, 4, 4) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 4 | 4 (3, 3, 4, 3, 4, 5, 4, 4) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 4 | 4 (3, 3, 4, 2, 4, 4, 4, 3) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arrival_feed_start` | driver: other ringline | 3 | 3 | 0 | -3 (-2, -3, -3, -3, -3, -3, -3, -3) | 2 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 3 | 3 (3, 3, 3, 2, 3, 3, 3, 3) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 3 | 3 (3, 3, 3, 2, 4, 3, 3, 3) | 0 | yes |
| worker | bench-server | `<ringline_tls::conn::UnbufferedConnectionCommon<ringline_tls::server::server_conn::ServerConnectionD` | payload: tls record | 9 | 10 | 11 | 2 (1, 3, 2, 1, 2, 4, 3, 2) | 4 |  |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 3, 3, 2) | 0 | yes |
| worker | bench-server | `<bench_server::run_ringline::EchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accep` | app: bench-server | 7 | 8 | 9 | 2 (0, 2, 3, -0, 2, 3, 3, 1) | 4 |  |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 2 | 2 | 0 | -2 (-2, -2, -2, -2, -2, -2, -2, -2) | 1 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 1 | 1 | 3 | 2 (2, 2, 2, 1, 3, 3, 2, 2) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 2 | 2 | 0 | -2 (-2, -1, -2, -2, -2, -1, -2, -2) | 1 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued_inner` | driver: send | 2 | 2 | 0 | -2 (-1, -1, -2, -2, -2, -2, -1, -2) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 2, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 67 | 62 | 66 | -1 (4, -5, 15, 7, -12, -5, 2, -38) | 17 |  |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `ringline::tls::unbuffered::encrypt_chunk` | payload: tls record | 6 | 6 | 7 | 1 (1, 1, 2, -0, 1, 2, 2, 1) | 3 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_hangups` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline_tls::crypto::aws_lc_rs::tls13::GcmMessageEncrypter as ringline_tls::crypto::cipher::Messag` | payload: cipher | 5 | 5 | 6 | 1 (1, 1, 1, -0, 2, 1, 1, 1) | 2 |  |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 3 | 4 | 4 | 1 (1, 1, 1, 0, 1, 1, 2, 1) | 2 |  |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<alloc::collections::vec_deque::VecDeque<ringline::backend::portable::driver::PendingSend>>::push_ba` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::uring::driver::DirectRecv>>` | other | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::send` | driver: other ringline | 4 | 5 | 4 | -1 (-1, -1, -0, -1, -0, -0, 0, -1) | 2 |  |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::defer_finalize_close` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 4 | 4 | 4 | 1 (1, 1, 1, -0, 1, 2, 1, 1) | 2 |  |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::portable::driver::InFlightRecv>>` | other | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::SendHalf>::send` | driver: other ringline | 0 | 0 | 1 | 1 (1, 0, 1, 0, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 3 | 3 | 2 | -1 (-1, -1, -0, -1, -1, -1, -1, -1) | 1 |  |
| worker | bench-server | `aead_aes_gcm_seal_scatter_impl` | payload: cipher | 4 | 5 | 5 | 1 (-0, 1, 2, 1, 0, 1, 1, 0) | 1 |  |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::mark_send_dirty` | driver: other ringline | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 1 | 1 | 1 | 1 (1, 0, 1, -0, 1, 1, 1, 0) | 1 |  |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 0, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `ringline::tls::tls_recv_arm` | payload: tls record | 0 | 0 | 1 | 1 (1, 0, 0, 0, 1, 1, 1, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sends_outstanding` | driver: send | 0 | 0 | 1 | 1 (0, 1, 0, 0, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::` | driver: completion | 1 | 1 | 1 | 1 (0, 1, 1, 1, 1, 1, 0, 0) | 1 |  |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::run` | driver: loop | 0 | 0 | 0 | -0 (-0, -0, -1, -0, -1, -0, -1, -1) | 0 | yes |
| worker | bench-server | `ringline_tls::msgs::message::outbound::read_opaque_message_header` | payload: tls record | 5 | 5 | 5 | 0 (-0, 1, 1, 0, 1, -0, -0, 1) | 1 |  |
| worker | bench-server | `<ringline_tls::conn::unbuffered::ReadTraffic<ringline_tls::server::server_conn::ServerConnectionData` | payload: tls record | 1 | 1 | 2 | 0 (1, 0, -0, 1, 1, -0, -0, 1) | 1 |  |
| worker | bench-server | `aws_lc_0_47_0_EVP_AEAD_CTX_seal_scatter` | payload: tls record | 2 | 3 | 3 | 0 (0, 0, 1, 0, 1, 1, -0, 1) | 1 |  |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -1, -0, -1, -0, -0, -1) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::copy_echo_loop::{closure#0}::{clo` | driver: other ringline | 2 | 3 | 3 | 0 (1, 0, 0, 0, 0, 2, 1, 0) | 1 |  |
| worker | bench-server | `<ringline_tls::common_state::CommonState>::write_plaintext` | payload: tls record | 1 | 2 | 2 | 0 (0, 1, 1, -0, 0, 1, 1, 0) | 1 |  |
| worker | bench-server | `_aesni_ctr32_6x` | payload: cipher | 4 | 4 | 4 | 0 (0, 1, 0, -1, 0, 1, 1, 0) | 1 |  |
| worker | libc.so.6 | `__memmove_avx_unaligned` | payload: copy | 0 | 0 | 1 | 0 (0, 1, 0, 0, 1, 0, 0, 0) | 0 | yes |

## User dram_refill per op by function, rm1 runs ([.] rows, unscaled), rounds kept: 8 (slots 1,3,5,7,9,11,13,15)

counted dram_refill per op (perf stat, same runs, all vCPUs): portable - uring per round 10, 9, 8, 7, 9, 9, 10, 10 (median 9); uring2 - uring 1, 0, -0, -2, -0, -1, -1, -0

sampled [.] portable - uring per round: 4, 9, 8, 5, 13, -7, 9, 9

claimed rows: 69; claimed sum per round 10, 8, 9, 7, 6, 11, 9, 9 (median 9); remainder (counted gap - claimed) per round -0, 1, -1, 1, 3, -2, 1, 0 (median 1)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| payload: copy | 60 | 55 | -10, -6, -13, -8, 24, -16, -6, 1 | -7 | 25 | 0 |
| driver: completion | 2 | 6 | 4, 4, 4, 3, 4, 5, 4, 4 | 4 | 1 | 4 |
| driver: send | 5 | 8 | 3, 2, 4, 2, 2, 4, 3, 3 | 3 | 2 | 3 |
| payload: tls record | 15 | 16 | 2, 1, 2, 1, 2, 2, 2, 2 | 2 | 2 | 1 |
| payload: cipher | 28 | 28 | 2, 8, 10, 6, -18, -5, 2, -4 | 2 | 17 | 0 |
| driver: loop | 2 | 2 | 1, 1, 1, 1, 0, 1, 1, 1 | 1 | 1 | 1 |
| driver: other ringline | 8 | 9 | 1, -1, 0, 0, -0, 1, 2, 1 | 1 | 2 | 0 |
| app: bench-server | 1 | 2 | 1, 0, 1, 0, -0, 1, 0, 0 | 0 | 1 | 0 |
| other | 1 | 1 | -0, -0, -0, -0, -0, -0, 0, 0 | -0 | 0 | 0 |
| driver: clock | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| allocator | 0 | 0 | 0, 0, 0, 0, -0, -0, 0, -0 | 0 | 0 | 0 |
| other dso: [vdso] | 0 | 0 | 0, 0, 0, 0, 0, -0, 0, 0 | 0 | 0 | 0 |
| other dso: rezolus | 0 | 0 | 0, 0, 0, 0, 0, -0, -0, 0 | 0 | 0 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 0 | -0, -0, -0, 0, 0, -0, 0, 0 | -0 | 0 | 0 |
| other dso: perf | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | -0, 0, 0, 0, 0, -0, 0, 0 | 0 | 0 | 0 |
| other dso: dbus-daemon | 0 | 0 | 0, 0, 0, 0, 0, -0, 0, 0 | 0 | 0 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 1: 10; 95%; -61%; driver; 3: 9; 71%; 36%; driver; 5: 8; 108%; -20%; driver; 7: 7; 88%; -22%; driver; 9: 9; 58%; 92%; both; 11: 9; 124%; -213%; driver; 13: 10; 101%; -22%; driver; 15: 10; 101%; -15%; driver

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | libc.so.6 | `__memmove_avx_unaligned_erms` | payload: copy | 60 | 63 | 55 | -7 (-10, -6, -13, -8, 24, -16, -6, 1) | 25 |  |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: completion | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 16 | 11 | 16 | 2 (2, 8, 9, 6, -18, -4, 2, -5) | 17 |  |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::dis` | driver: completion | 2 | 2 | 0 | -2 (-2, -2, -2, -2, -2, -2, -2, -2) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 2 | 2 | 0 | -2 (-2, -2, -2, -1, -2, -2, -2, -2) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_uring::feed_tls_received` | payload: tls record | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_start` | driver: other ringline | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline_tls::conn::UnbufferedConnectionCommon<ringline_tls::server::server_conn::ServerConnectionD` | payload: tls record | 3 | 3 | 4 | 1 (1, 0, 1, 1, 1, 1, 1, 1) | 1 |  |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arrival_feed_start` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 1 | 1 | 1 | 1 (0, 0, 1, 1, 0, 0, 1, 1) | 1 |  |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -1, -0, -0, -1, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 1, 1, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued_inner` | driver: send | 0 | 0 | 0 | -0 (-0, -1, -0, -0, -1, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 0 | 0 | 0 | -0 (-0, -1, -0, -0, -1, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 0 | 0 | 1 | 0 (0, 0, 0, 0, 0, 1, 0, 0) | 0 | yes |
| worker | bench-server | `<bench_server::run_ringline::EchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accep` | app: bench-server | 1 | 1 | 2 | 0 (1, 0, 1, 0, -0, 1, 0, 0) | 1 |  |
| worker | bench-server | `<ringline_tls::crypto::aws_lc_rs::tls13::GcmMessageEncrypter as ringline_tls::crypto::cipher::Messag` | payload: cipher | 1 | 1 | 2 | 0 (0, 0, 1, 0, 1, 0, 0, 0) | 0 |  |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::get_or_init` | other | 0 | 0 | 0 | -0 (-0, -0, -1, -1, -0, -0, -0, -0) | 0 |  |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_hangups` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `ringline::tls::unbuffered::encrypt_chunk` | payload: tls record | 1 | 2 | 2 | 0 (0, -0, 0, 0, -0, 0, 0, 0) | 1 |  |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::send` | driver: other ringline | 1 | 1 | 1 | -0 (-0, -1, -0, -0, -0, -0, -0, -0) | 1 |  |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::copy_echo_loop::{closure#0}::{clo` | driver: other ringline | 0 | 1 | 1 | 0 (0, 0, 0, 0, -0, 0, 0, 0) | 0 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::uring::driver::DirectRecv>>` | other | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::` | driver: completion | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline_tls::common_state::CommonState>::write_plaintext` | payload: tls record | 0 | 0 | 1 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::SendHalf>::send` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::defer_finalize_close` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `aws_lc_0_47_0_aesni_gcm_decrypt` | payload: cipher | 1 | 1 | 1 | -0 (-0, -0, -0, -0, 0, -0, -0, 0) | 0 |  |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::portable::driver::InFlightRecv>>` | other | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 1 | 1 | 1 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 1 |  |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 1 | 1 | 1 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 |  |
| worker | bench-server | `<ringline::backend::uring::sqe::Sqe>::encode` | driver: completion | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `ringline::tls::tls_recv_arm` | payload: tls record | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sends_outstanding` | driver: send | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `ringline_tls::msgs::message::outbound::read_opaque_message_header` | payload: tls record | 2 | 3 | 3 | -0 (-0, -0, 0, -0, 1, -0, -0, 0) | 1 |  |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arrival_feed_end` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_end` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<alloc::collections::vec_deque::VecDeque<ringline::backend::portable::driver::PendingSend>>::push_ba` | driver: send | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline_tls::conn::unbuffered::WriteTraffic<ringline_tls::server::server_conn::ServerConnectionDat` | payload: tls record | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 |  |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::mark_send_dirty` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |

## User cycles:u per op by function, rm2 runs ([.] rows, unscaled), rounds kept: 8 (slots 2,4,6,8,10,12,14,16)

counted cycles:u per op (perf stat, same runs, all vCPUs): portable - uring per round 4630, 4089, 4007, 4148, 2943, 4244, 3802, 3963 (median 4048); uring2 - uring -150, 113, -212, 634, -533, 319, 476, -69

sampled [.] portable - uring per round: 4054, 4010, 4414, 3634, 2302, 4309, 3959, 4132

claimed rows: 80; claimed sum per round 3503, 3874, 2573, 3832, 3485, 4232, 3483, 2430 (median 3494); remainder (counted gap - claimed) per round 1127, 216, 1435, 316, -542, 12, 319, 1532 (median 317)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| driver: completion | 1587 | 3291 | 1634, 1876, 1246, 2031, 1598, 1888, 1767, 1198 | 1700 | 316 | 1710 |
| driver: send | 2621 | 4103 | 1385, 1647, 1075, 1466, 1473, 1735, 1468, 1246 | 1467 | 263 | 1475 |
| payload: copy | 10217 | 10760 | 529, 645, -810, 1212, 547, 1742, -28, -899 | 538 | 959 | 0 |
| driver: loop | 1077 | 1349 | 274, 309, 287, 214, 305, 293, 263, 207 | 281 | 127 | 305 |
| payload: cipher | 37102 | 36579 | 225, -694, 2970, -1401, -1043, -1627, 368, 2732 | -234 | 2150 | 0 |
| payload: tls record | 5281 | 5268 | -91, -88, 521, -183, -267, -31, 270, 310 | -60 | 253 | -10 |
| allocator | 537 | 470 | -56, -27, -148, 52, -186, -26, -174, -58 | -57 | 198 | 7 |
| app: bench-server | 879 | 917 | 71, 46, 18, 78, 53, 41, 33, 57 | 49 | 90 | 0 |
| other | 570 | 546 | 21, 29, -35, -91, -44, -31, 3, -73 | -33 | 102 | 53 |
| driver: other ringline | 3814 | 3811 | 71, 246, -711, 233, -152, 325, -16, -593 | 27 | 523 | -82 |
| driver: clock | 25 | 32 | -12, 7, 4, 16, 13, 7, -1, 16 | 7 | 14 | 0 |
| other dso: [vdso] | 28 | 30 | 2, 14, -3, 7, 2, -3, 4, -12 | 2 | 22 | 0 |
| other dso: libsystemd-shared-257.so | 3 | 4 | 0, 0, -2, 2, -2, -2, 2, 2 | 0 | 3 | 0 |
| other dso: rezolus | 3 | 3 | 0, -2, 0, 0, 0, 2, -2, -2 | 0 | 2 | 0 |
| other dso: perf | 0 | 0 | 0, 2, 0, 0, 0, 0, 0, 0 | 0 | 3 | 0 |
| other dso: libbrotlicommon.so.1.1.0 | 0 | 0 | 0, 0, 0, 2, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libp11-kit.so.0.4.1 | 0 | 0 | 0, 0, 0, 0, 0, -2, 0, 0 | 0 | 2 | 0 |
| other dso: systemd-journald | 0 | 0 | 2, 0, 2, -2, 2, 0, 0, 0 | 0 | 2 | 0 |
| other dso: libtasn1.so.6.6.4 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: libkeyutils.so.1.10 | 0 | 0 | 0, 0, 0, -2, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: libk5crypto.so.3.1 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: libsudo_util.so.0.0.0 | 0 | 0 | 0, 0, 0, -2, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: python3.13 | 0 | 0 | 0, 0, 0, 0, 0, -2, 0, 0 | 0 | 2 | 0 |
| other dso: libm.so.6 | 0 | 0 | 0, 0, 0, 0, 0, 0, 2, 0 | 0 | 0 | 0 |
| other dso: libselinux.so.1 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0, 0, 0, 0, 2, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libglib-2.0.so.0.8400.4 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 2: 4630; 72%; 14%; driver; 4: 4089; 100%; -3%; driver; 6: 4007; 47%; 67%; payload; 8: 4148; 95%; -9%; driver; 10: 2943; 110%; -26%; driver; 12: 4244; 100%; 2%; driver; 14: 3802; 92%; 16%; driver; 16: 3963; 52%; 54%; both

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: completion | 0 | 0 | 1180 | 1180 (1276, 1181, 899, 1247, 1203, 1178, 1025, 804) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::dis` | driver: completion | 1132 | 1106 | 0 | -1132 (-1265, -1124, -1313, -924, -1176, -1045, -947, -1141) | 254 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 767 | 767 (778, 723, 817, 647, 714, 755, 816, 872) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 665 | 665 (675, 742, 623, 658, 538, 706, 672, 571) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 653 | 653 (659, 648, 612, 666, 674, 662, 565, 546) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 620 | 559 | 0 | -620 (-663, -642, -637, -632, -555, -608, -581, -596) | 129 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 597 | 594 | 0 | -597 (-587, -523, -608, -644, -557, -533, -619, -627) | 111 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 582 | 582 (512, 586, 616, 579, 589, 544, 600, 571) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_uring::feed_tls_received` | payload: tls record | 533 | 515 | 0 | -533 (-538, -534, -543, -532, -530, -518, -509, -570) | 113 | yes |
| worker | libc.so.6 | `__memmove_avx_unaligned_erms` | payload: copy | 10170 | 9837 | 10691 | 516 (495, 615, -868, 1218, 537, 1696, -87, -959) | 974 |  |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 488 | 488 (514, 478, 423, 530, 498, 500, 476, 409) | 0 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 331 | 324 | 790 | 452 (438, 467, 134, 583, 484, 516, 355, 133) | 128 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_start` | driver: other ringline | 0 | 0 | 437 | 437 (473, 480, 371, 435, 440, 476, 414, 406) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 425 | 425 (428, 478, 471, 398, 354, 423, 402, 443) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arrival_feed_start` | driver: other ringline | 396 | 419 | 0 | -396 (-395, -398, -466, -365, -447, -392, -359, -498) | 88 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 356 | 356 (372, 432, 327, 400, 341, 393, 335, 340) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 346 | 346 (368, 364, 339, 347, 315, 407, 344, 330) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 342 | 342 (345, 320, 357, 338, 419, 395, 337, 315) | 0 | yes |
| worker | bench-server | `<alloc::collections::vec_deque::VecDeque<ringline::backend::portable::driver::PendingSend>>::push_ba` | driver: send | 0 | 0 | 282 | 282 (298, 298, 189, 284, 354, 281, 253, 198) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 248 | 248 (177, 249, 275, 247, 259, 228, 256, 241) | 0 | yes |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 233 | 215 | 0 | -233 (-232, -238, -234, -231, -257, -221, -224, -233) | 50 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued_inner` | driver: send | 215 | 222 | 0 | -215 (-235, -196, -215, -234, -216, -217, -195, -214) | 41 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 0 | 0 | 184 | 184 (219, 208, 180, 177, 158, 272, 188, 181) | 0 | yes |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 419 | 421 | 263 | -170 (-196, -209, -208, -124, -242, -110, -143, -137) | 87 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 167 | 171 | 0 | -167 (-133, -186, -217, -189, -148, -142, -188, -123) | 70 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 162 | 156 | 0 | -162 (-178, -174, -141, -145, -150, -177, -176, -138) | 48 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 156 | 156 | 0 | -156 (-154, -182, -122, -172, -148, -132, -183, -157) | 52 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 151 | 145 | 0 | -151 (-159, -143, -174, -120, -148, -141, -160, -154) | 26 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 147 | 147 (156, 156, 147, 144, 148, 135, 165, 136) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::mark_send_dirty` | driver: other ringline | 0 | 0 | 144 | 144 (133, 131, 154, 189, 165, 197, 125, 92) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 139 | 139 (142, 168, 121, 182, 142, 133, 121, 136) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::send` | driver: other ringline | 458 | 452 | 328 | -131 (-99, -180, -130, -212, -158, -102, -132, -92) | 43 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::uring::driver::DirectRecv>>` | other | 115 | 124 | 0 | -115 (-109, -110, -131, -167, -95, -139, -117, -112) | 29 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::portable::driver::InFlightRecv>>` | other | 0 | 0 | 104 | 104 (103, 110, 87, 114, 106, 90, 97, 106) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::defer_finalize_close` | driver: other ringline | 98 | 97 | 0 | -98 (-92, -110, -70, -110, -124, -104, -88, -78) | 40 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 97 | 97 (95, 74, 114, 82, 95, 98, 109, 120) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_portable_uring::encrypt_to_chunks` | payload: tls record | 0 | 0 | 87 | 87 (68, 70, 89, 84, 90, 90, 75, 92) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_uring::encrypt_to_sends` | payload: tls record | 86 | 79 | 0 | -86 (-83, -86, -76, -86, -86, -99, -88, -86) | 21 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::run` | driver: loop | 85 | 94 | 0 | -85 (-90, -83, -74, -105, -88, -96, -72, -67) | 28 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 85 | 85 (100, 93, 63, 93, 77, 100, 74, 62) | 0 | yes |
| worker | libc.so.6 | `__libc_free` | allocator | 250 | 215 | 171 | -79 (-41, -78, -79, -35, -98, -3, -169, -96) | 81 |  |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 78 | 71 | 0 | -78 (-83, -81, -77, -79, -76, -59, -71, -107) | 66 | yes |
| worker | bench-server | `<ringline::runtime::io::SendHalf>::send` | driver: other ringline | 1 | 3 | 77 | 77 (81, 70, 91, 72, 90, 63, 75, 78) | 5 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::get_or_init` | other | 130 | 119 | 52 | -77 (-15, -70, -45, -61, -144, -111, -83, -96) | 87 |  |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 95 | 91 | 159 | 72 (75, 82, 73, 46, 70, 43, 84, 47) | 33 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_hangups` | driver: loop | 0 | 0 | 70 | 70 (82, 84, 61, 49, 60, 86, 72, 67) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::submit_or_queue` | driver: other ringline | 68 | 59 | 0 | -68 (-73, -55, -79, -55, -71, -71, -66, -54) | 23 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 65 | 65 (65, 65, 94, 53, 65, 61, 67, 39) | 0 | yes |
| worker | bench-server | `aws_lc_0_47_0_EVP_AEAD_CTX_open` | payload: tls record | 523 | 543 | 468 | -64 (-67, -61, 88, -174, -108, -169, -8, 12) | 79 |  |
| worker | bench-server | `aws_lc_0_47_0_aes_hw_encrypt` | payload: cipher | 900 | 993 | 837 | -64 (-59, -113, 236, -212, -69, -212, 71, 171) | 190 |  |
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 32330 | 32595 | 32193 | -62 (546, -227, 1797, -632, -447, -778, 103, 1890) | 1120 |  |
| worker | bench-server | `_aesni_ctr32_6x` | payload: cipher | 476 | 451 | 441 | -61 (-97, -25, 159, -19, -117, -148, -117, 153) | 204 |  |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::append` | driver: other ringline | 310 | 322 | 368 | 60 (60, 87, -38, 76, 46, 103, 60, -12) | 87 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sends_outstanding` | driver: send | 0 | 0 | 55 | 55 (53, 58, 59, 60, 62, 49, 46, 35) | 0 | yes |
| worker | bench-server | `ringline_tls::msgs::message::outbound::read_opaque_message_header` | payload: tls record | 524 | 509 | 474 | -50 (-54, -86, 218, -100, -46, -220, -9, 207) | 119 |  |
| worker | bench-server | `<ringline_tls::crypto::aws_lc_rs::tls13::GcmMessageEncrypter as ringline_tls::crypto::cipher::Messag` | payload: cipher | 527 | 538 | 498 | -49 (-84, -26, 155, -77, -92, -72, 83, 111) | 180 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_dirty_sends` | driver: send | 0 | 0 | 48 | 48 (58, 60, 31, 47, 49, 42, 33, 62) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::dra` | driver: completion | 45 | 47 | 0 | -45 (-61, -33, -46, -46, -47, -31, -31, -43) | 19 | yes |
| worker | bench-server | `<ringline::runtime::io::SendCompletion as core::ops::drop::Drop>::drop` | driver: send | 105 | 77 | 68 | -44 (13, -89, -75, -68, -24, 15, -16, -65) | 72 |  |
| worker | bench-server | `ringline::tls::tls_recv_arm` | payload: tls record | 44 | 47 | 90 | 44 (30, 50, 58, 69, 38, 62, 34, 38) | 12 | yes |

## User l1d_miss per op by function, rm2 runs ([.] rows, unscaled), rounds kept: 8 (slots 2,4,6,8,10,12,14,16)

counted l1d_miss per op (perf stat, same runs, all vCPUs): portable - uring per round 74, 70, 69, 71, 68, 72, 75, 76 (median 71); uring2 - uring 5, -0, -8, -3, -0, -3, -3, 9

sampled [.] portable - uring per round: 77, 72, 73, 72, 68, 75, 76, 77

claimed rows: 73; claimed sum per round 83, 77, 59, 64, 70, 82, 78, 75 (median 76); remainder (counted gap - claimed) per round -9, -7, 10, 7, -2, -11, -3, 1 (median -2)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| driver: send | 69 | 113 | 45, 47, 37, 43, 43, 48, 45, 46 | 45 | 3 | 48 |
| driver: completion | 62 | 93 | 33, 30, 30, 30, 31, 32, 34, 29 | 31 | 6 | 31 |
| driver: other ringline | 120 | 111 | -1, -6, -25, -11, -13, -6, -9, -5 | -7 | 16 | -8 |
| driver: loop | 26 | 32 | 6, 5, 7, 5, 7, 7, 7, 4 | 6 | 3 | 7 |
| other | 18 | 14 | -2, -4, -2, -4, -4, -6, -5, -4 | -4 | 3 | -3 |
| allocator | 18 | 14 | -1, -5, -3, -2, -8, -3, -9, -2 | -3 | 5 | 0 |
| app: bench-server | 22 | 25 | 2, 1, 2, 3, 3, -1, 1, 5 | 2 | 3 | 0 |
| payload: cipher | 840 | 842 | -24, 2, 28, 16, 13, -16, 1, -4 | 2 | 32 | 0 |
| payload: tls record | 117 | 119 | -4, 1, 2, 9, 3, -4, 7, -1 | 1 | 7 | -1 |
| payload: copy | 325 | 331 | 23, -0, -2, -19, -8, 24, 2, 9 | 1 | 22 | 1 |
| other dso: [vdso] | 1 | 1 | -0, 0, 0, 0, -0, 0, 0, 0 | 0 | 0 | 0 |
| driver: clock | 1 | 1 | -0, -0, -0, 0, -0, -0, -0, 0 | -0 | 0 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 2: 74; 112%; -7%; driver; 4: 70; 110%; 5%; driver; 6: 69; 71%; 40%; driver; 8: 71; 95%; 10%; driver; 10: 68; 102%; 11%; driver; 12: 72; 112%; 6%; driver; 14: 75; 104%; 15%; driver; 16: 76; 96%; 6%; driver

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::dis` | driver: completion | 47 | 47 | 0 | -47 (-47, -50, -48, -48, -48, -46, -45, -45) | 4 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: completion | 0 | 0 | 42 | 42 (43, 42, 39, 42, 43, 41, 43, 40) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_uring::feed_tls_received` | payload: tls record | 18 | 17 | 0 | -18 (-17, -18, -18, -19, -18, -17, -18, -19) | 4 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 17 | 17 (18, 15, 19, 16, 17, 19, 18, 17) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 17 | 17 (17, 16, 17, 18, 18, 18, 17, 17) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 17 | 17 (17, 19, 16, 16, 14, 17, 18, 16) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 16 | 16 | 0 | -16 (-17, -16, -17, -18, -15, -16, -14, -17) | 3 | yes |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 15 | 15 (16, 15, 14, 15, 14, 15, 15, 14) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arrival_feed_start` | driver: other ringline | 15 | 14 | 0 | -15 (-12, -13, -16, -15, -16, -13, -15, -15) | 3 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 14 | 15 | 29 | 14 (15, 15, 9, 14, 15, 16, 14, 14) | 2 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 14 | 14 (14, 14, 15, 14, 14, 13, 14, 15) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_start` | driver: other ringline | 0 | 0 | 13 | 13 (14, 15, 12, 13, 13, 13, 12, 15) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 11 | 11 | 0 | -11 (-12, -11, -13, -11, -11, -11, -11, -12) | 1 | yes |
| worker | bench-server | `<alloc::collections::vec_deque::VecDeque<ringline::backend::portable::driver::PendingSend>>::push_ba` | driver: send | 0 | 0 | 11 | 11 (11, 13, 8, 10, 11, 10, 11, 10) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 11 | 11 (10, 12, 10, 12, 10, 10, 11, 12) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 9 | 9 (10, 8, 9, 9, 9, 10, 11, 9) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 9 | 9 (9, 9, 10, 9, 11, 10, 9, 9) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 8 | 8 (7, 7, 9, 8, 7, 8, 8, 7) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 7 | 7 (6, 6, 8, 7, 7, 6, 7, 6) | 0 | yes |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 6 | 6 | 0 | -6 (-6, -6, -6, -6, -7, -6, -5, -6) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::mark_send_dirty` | driver: other ringline | 0 | 0 | 6 | 6 (5, 5, 6, 6, 6, 6, 6, 6) | 0 | yes |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 10 | 10 | 5 | -5 (-6, -5, -6, -4, -6, -5, -6, -4) | 2 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued_inner` | driver: send | 5 | 5 | 0 | -5 (-5, -5, -5, -5, -5, -5, -5, -5) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 0 | 0 | 5 | 5 (4, 4, 5, 4, 5, 5, 4, 5) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 4 | 4 (4, 4, 4, 6, 4, 5, 4, 5) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 4 | 4 | 0 | -4 (-4, -3, -4, -4, -4, -4, -5, -4) | 1 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 4 | 4 | 0 | -4 (-4, -4, -5, -4, -4, -4, -5, -3) | 1 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 4 | 4 | 0 | -4 (-4, -3, -4, -4, -4, -4, -4, -4) | 1 | yes |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 25 | 25 | 21 | -4 (-2, -4, -6, -5, -5, -4, -3, -3) | 4 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 4 | 4 | 0 | -4 (-4, -4, -3, -4, -4, -3, -4, -3) | 1 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::get_or_init` | other | 5 | 5 | 2 | -4 (-1, -2, -1, -4, -6, -5, -4, -3) | 3 | yes |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::` | driver: completion | 7 | 8 | 4 | -3 (-2, -2, -3, -5, -3, -4, -4, -4) | 1 | yes |
| worker | libc.so.6 | `__libc_free` | allocator | 9 | 9 | 6 | -3 (-2, -4, -2, -3, -5, -2, -7, -3) | 4 |  |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::uring::driver::DirectRecv>>` | other | 3 | 3 | 0 | -3 (-3, -2, -3, -3, -2, -4, -3, -3) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 3 | 3 (3, 2, 3, 3, 3, 3, 3, 3) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 3 | 3 | 0 | -3 (-2, -3, -3, -3, -3, -2, -3, -3) | 2 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::defer_finalize_close` | driver: other ringline | 3 | 2 | 0 | -3 (-2, -2, -2, -3, -3, -2, -3, -3) | 1 | yes |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::send` | driver: other ringline | 11 | 10 | 8 | -3 (-2, -4, -3, -4, -2, -2, -2, -3) | 2 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 2 | 2 (3, 2, 2, 2, 2, 3, 3, 2) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::submit_or_queue` | driver: other ringline | 2 | 2 | 0 | -2 (-2, -2, -3, -2, -3, -3, -3, -2) | 1 | yes |
| worker | bench-server | `ringline::tls::backend_uring::encrypt_to_sends` | payload: tls record | 2 | 2 | 0 | -2 (-3, -2, -3, -2, -2, -2, -2, -2) | 1 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::portable::driver::InFlightRecv>>` | other | 0 | 0 | 2 | 2 (2, 3, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_portable_uring::encrypt_to_chunks` | payload: tls record | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 3 | 2 | 5 | 2 (3, 1, 3, 2, 3, 2, 2, 2) | 1 | yes |
| worker | bench-server | `<bench_server::run_ringline::EchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accep` | app: bench-server | 21 | 22 | 24 | 2 (3, 1, 1, 3, 3, -1, 1, 6) | 3 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_hangups` | driver: loop | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 1, 2) | 0 | yes |
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 768 | 765 | 769 | 2 (-12, 3, 13, 11, 7, -9, -4, 0) | 16 |  |
| worker | bench-server | `<ringline::runtime::io::SendHalf>::send` | driver: other ringline | 0 | 0 | 2 | 2 (2, 1, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 1, 1) | 0 | yes |
| worker | bench-server | `aead_aes_gcm_seal_scatter_impl` | payload: cipher | 7 | 7 | 8 | 2 (-3, 1, 3, 2, 2, 0, 2, 1) | 3 |  |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::append` | driver: other ringline | 10 | 11 | 12 | 1 (3, 1, -1, 2, 2, 1, 2, 1) | 3 |  |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::queue_built_sends` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -1, -2, -2, -1, -2, -2, -1) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 1, 2, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::dra` | driver: completion | 1 | 2 | 0 | -1 (-2, -1, -1, -2, -2, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sends_outstanding` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_dirty_sends` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 2, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::queue_recv_idle` | driver: other ringline | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::rearms_after_completion` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -2, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_end` | driver: other ringline | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |

## User cycles:u per op by function, rm1 runs ([.] rows, unscaled), rounds normal: 8 (slots 1,3,5,7,9,11,13,15)

counted cycles:u per op (perf stat, same runs, all vCPUs): portable - uring per round 4099, 2888, 3403, 3889, 2992, 3637, 3272, 4970 (median 3520); uring2 - uring -4, -678, 374, 181, -428, 134, -438, 522

sampled [.] portable - uring per round: 2761, 3173, 5398, 3319, 5404, -2537, 3560, 2308

claimed rows: 78; claimed sum per round 5232, 3110, 4781, 2360, 4384, 6025, 4775, 3899 (median 4580); remainder (counted gap - claimed) per round -1134, -222, -1378, 1528, -1393, -2388, -1503, 1070 (median -1256)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| payload: cipher | 30193 | 27588 | -2999, -5776, 2554, 2837, -2966, -1220, -1831, -12573 | -2398 | 5280 | 0 |
| driver: completion | 1243 | 3556 | 2484, 2086, 2363, 1711, 2362, 2623, 2384, 2091 | 2362 | 251 | 2276 |
| driver: send | 2867 | 4601 | 1876, 854, 1856, 539, 1686, 2542, 1825, 1258 | 1755 | 968 | 1662 |
| payload: tls record | 6481 | 7236 | 813, 545, 803, -628, 779, 703, 830, 1443 | 791 | 1194 | 66 |
| driver: loop | 1058 | 1511 | 491, 50, 521, 29, 372, 624, 446, 377 | 411 | 385 | 473 |
| payload: copy | 14583 | 15943 | -577, 6360, -2923, 50, 2838, -8978, -831, 9643 | -263 | 2941 | 56 |
| app: bench-server | 939 | 1155 | 276, -159, 279, -197, 179, 501, 361, -116 | 227 | 484 | 0 |
| driver: other ringline | 3964 | 4068 | 362, -470, -73, -810, 94, 703, 281, 310 | 188 | 1038 | -8 |
| allocator | 331 | 286 | -32, -190, -5, -4, -34, -77, 49, -137 | -33 | 79 | 7 |
| other | 568 | 577 | 100, -140, 7, -239, 66, 55, 56, -36 | 31 | 223 | 20 |
| driver: clock | 25 | 46 | 39, 18, 27, 28, 13, 8, -19, 52 | 23 | 14 | 0 |
| other dso: [vdso] | 29 | 32 | 4, 0, -10, 0, 18, 4, 6, 3 | 3 | 13 | 0 |
| other dso: libsystemd-shared-257.so | 5 | 3 | -31, -2, -3, 4, 0, -7, 2, -5 | -3 | 31 | 0 |
| other dso: rezolus | 3 | 3 | 2, -3, 4, 0, -3, -2, 0, 0 | 0 | 4 | 0 |
| other dso: libdbus-1.so.3.38.3 | 0 | 0 | -10, 0, 0, 0, 0, -2, 0, 0 | 0 | 10 | 0 |
| other dso: libunistring.so.5.2.0 | 0 | 0 | 0, 0, 0, 0, -2, 0, 0, 0 | 0 | 2 | 0 |
| other dso: sleep | 0 | 0 | 2, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libsystemd-core-257.so | 0 | 0 | -7, 0, 0, 0, 0, -2, 0, 0 | 0 | 7 | 0 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | -28, 0, 0, 0, 2, -12, 2, -2 | 0 | 28 | 0 |
| other dso: libldap.so.2.0.200 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: perf | 0 | 0 | 0, 0, -2, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: dbus-daemon | 0 | 0 | -2, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: libpython3.13.so.1.0 | 0 | 0 | -2, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: libp11-kit.so.0.4.1 | 0 | 0 | 0, 0, 0, 0, 0, 0, -2, 0 | 0 | 2 | 0 |
| other dso: libopencsd.so.1.5.5 | 0 | 0 | 2, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: systemd-journald | 0 | 0 | 0, 0, 0, -2, 0, -2, 0, 0 | 0 | 2 | 0 |
| other dso: libtasn1.so.6.6.4 | 0 | 0 | 0, 0, 0, 0, 0, 2, 0, 0 | 0 | 0 | 0 |
| other dso: libmount.so.1.1.0 | 0 | 0 | 0, 0, 0, 0, 0, -2, 0, 0 | 0 | 2 | 0 |
| other dso: libbabeltrace.so.1.0.0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: sudoers.so | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 1: 4099; 128%; -67%; driver; 3: 2888; 88%; 39%; driver; 5: 3403; 138%; 13%; driver; 7: 3889; 39%; 58%; payload; 9: 2992; 151%; 22%; driver; 11: 3637; 179%; -261%; driver; 13: 3272; 150%; -56%; driver; 15: 4970; 82%; -30%; driver

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 24293 | 24073 | 21477 | -2376 (-3022, -5677, 2107, 2965, -3089, -933, -1729, -12497) | 5209 |  |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 1043 | 1043 (1072, 936, 1159, 806, 1102, 1178, 999, 1014) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: completion | 0 | 0 | 949 | 949 (965, 892, 984, 914, 1047, 986, 864, 933) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::dis` | driver: completion | 864 | 930 | 0 | -864 (-870, -874, -937, -907, -847, -859, -720, -722) | 225 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 818 | 872 | 0 | -818 (-823, -886, -908, -782, -909, -719, -813, -786) | 232 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 749 | 749 (846, 730, 786, 582, 690, 782, 767, 703) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 699 | 699 (717, 586, 696, 524, 762, 703, 705, 597) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 658 | 658 (656, 607, 731, 561, 660, 752, 725, 541) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 616 | 717 | 0 | -616 (-634, -701, -597, -682, -729, -524, -576, -478) | 257 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 572 | 572 (568, 523, 572, 476, 619, 646, 587, 572) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 501 | 501 (561, 493, 460, 457, 509, 631, 525, 451) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_uring::feed_tls_received` | payload: tls record | 491 | 574 | 0 | -491 (-471, -480, -505, -603, -545, -503, -479, -429) | 266 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 481 | 481 (499, 382, 582, 312, 497, 521, 465, 369) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_start` | driver: other ringline | 0 | 0 | 445 | 445 (478, 398, 471, 317, 419, 490, 528, 412) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arrival_feed_start` | driver: other ringline | 412 | 446 | 0 | -412 (-331, -426, -429, -423, -408, -389, -416, -379) | 185 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 402 | 402 (461, 366, 434, 289, 424, 500, 380, 309) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 382 | 382 (482, 391, 374, 321, 371, 435, 428, 327) | 0 | yes |
| worker | bench-server | `<ringline_tls::conn::UnbufferedConnectionCommon<ringline_tls::server::server_conn::ServerConnectionD` | payload: tls record | 1241 | 1428 | 1537 | 314 (208, 142, 289, -144, 409, 530, 483, 340) | 326 |  |
| worker | libc.so.6 | `__memmove_avx_unaligned_erms` | payload: copy | 14541 | 14411 | 15842 | -307 (-610, 6292, -2982, -3, 2770, -9042, -848, 9631) | 2953 |  |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 279 | 279 (318, 264, 285, 236, 272, 343, 313, 210) | 0 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 151 | 197 | 450 | 264 (293, 186, 323, 131, 309, 415, 236, 160) | 75 | yes |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 251 | 286 | 0 | -251 (-239, -303, -266, -264, -269, -211, -206, -218) | 125 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued_inner` | driver: send | 238 | 265 | 0 | -238 (-216, -293, -272, -281, -234, -242, -234, -213) | 111 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 0 | 0 | 235 | 235 (278, 236, 232, 215, 240, 280, 235, 196) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 216 | 244 | 0 | -216 (-227, -241, -206, -260, -241, -152, -187, -164) | 172 | yes |
| worker | bench-server | `<bench_server::run_ringline::EchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accep` | app: bench-server | 916 | 1042 | 1123 | 212 (249, -160, 264, -206, 175, 506, 345, -120) | 441 |  |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 183 | 205 | 0 | -183 (-169, -204, -175, -241, -179, -142, -203, -187) | 49 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 171 | 168 | 0 | -171 (-174, -211, -168, -167, -196, -135, -173, -138) | 45 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 170 | 170 (183, 139, 168, 131, 182, 173, 182, 155) | 0 | yes |
| worker | bench-server | `ringline::tls::unbuffered::encrypt_chunk` | payload: tls record | 762 | 796 | 800 | 154 (228, -69, 176, -189, -42, 238, 180, 131) | 319 |  |
| worker | bench-server | `<alloc::collections::vec_deque::VecDeque<ringline::backend::portable::driver::PendingSend>>::push_ba` | driver: send | 0 | 0 | 141 | 141 (128, 153, 170, 123, 131, 155, 150, 106) | 0 | yes |
| worker | bench-server | `<ringline_tls::crypto::aws_lc_rs::tls13::GcmMessageEncrypter as ringline_tls::crypto::cipher::Messag` | payload: cipher | 720 | 757 | 871 | 139 (156, 103, 239, -102, 191, 123, 35, 173) | 196 |  |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::send` | driver: other ringline | 606 | 634 | 401 | -137 (-127, -303, -135, -368, -113, -43, -140, -185) | 253 |  |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 132 | 156 | 0 | -132 (-122, -142, -144, -177, -141, -112, -109, -123) | 82 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::uring::driver::DirectRecv>>` | other | 130 | 133 | 0 | -130 (-106, -170, -128, -132, -120, -133, -128, -135) | 99 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_hangups` | driver: loop | 0 | 0 | 124 | 124 (121, 128, 135, 72, 124, 146, 101, 124) | 0 | yes |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 448 | 487 | 305 | -120 (-149, -193, -95, -201, -119, -120, -89, -74) | 158 |  |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 379 | 425 | 484 | 118 (133, -10, 58, -23, 105, 131, 223, 174) | 289 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 114 | 114 (132, 111, 117, 136, 106, 102, 136, 108) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 112 | 112 (125, 106, 101, 150, 85, 114, 127, 110) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::run` | driver: loop | 108 | 108 | 0 | -108 (-92, -125, -73, -83, -127, -100, -116, -125) | 35 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::portable::driver::InFlightRecv>>` | other | 0 | 0 | 103 | 103 (98, 83, 104, 99, 101, 113, 106, 111) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::defer_finalize_close` | driver: other ringline | 98 | 115 | 0 | -98 (-92, -113, -95, -141, -101, -107, -85, -64) | 65 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::mark_send_dirty` | driver: other ringline | 0 | 0 | 92 | 92 (95, 72, 94, 97, 103, 88, 90, 58) | 0 | yes |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 520 | 577 | 645 | 86 (211, -52, 162, 11, 70, 298, 97, 75) | 308 |  |
| worker | bench-server | `<ringline::runtime::io::SendHalf>::send` | driver: other ringline | 2 | 3 | 87 | 85 (113, 62, 83, 44, 87, 92, 124, 69) | 10 | yes |
| worker | bench-server | `ringline::tls::tls_recv_arm` | payload: tls record | 40 | 49 | 113 | 74 (81, 53, 67, 69, 78, 76, 72, 77) | 24 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 102 | 114 | 165 | 73 (106, -7, 85, -19, 60, 150, 92, 15) | 64 |  |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 69 | 70 | 0 | -69 (-71, -68, -73, -63, -99, -61, -64, -73) | 24 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 68 | 68 (95, 63, 71, 53, 88, 93, 65, 55) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_uring::encrypt_to_sends` | payload: tls record | 68 | 61 | 0 | -68 (-80, -64, -47, -67, -73, -28, -69, -74) | 37 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sends_outstanding` | driver: send | 0 | 0 | 64 | 64 (77, 63, 50, 35, 85, 102, 65, 55) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_portable_uring::encrypt_to_chunks` | payload: tls record | 0 | 0 | 64 | 64 (69, 37, 65, 62, 71, 35, 76, 57) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 63 | 63 (58, 58, 78, 53, 76, 72, 48, 69) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::` | driver: completion | 138 | 167 | 202 | 62 (66, 62, 100, 41, 58, 62, 89, 25) | 62 |  |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::copy_echo_loop::{closure#0}::{clo` | driver: other ringline | 348 | 371 | 391 | 59 (73, -67, 78, 8, 13, 279, 83, 45) | 115 |  |
| worker | bench-server | `<ringline_tls::common_state::CommonState>::write_plaintext` | payload: tls record | 197 | 244 | 249 | 59 (56, 7, 75, 10, 46, 127, 108, 62) | 70 |  |
| worker | libc.so.6 | `__memmove_avx_unaligned` | payload: copy | 42 | 53 | 91 | 56 (36, 68, 59, 53, 68, 64, 17, 10) | 21 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::get_or_init` | other | 140 | 126 | 71 | -55 (-60, -42, -111, -132, -20, -101, -49, 7) | 94 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_dirty_sends` | driver: send | 0 | 0 | 52 | 52 (46, 28, 65, 55, 50, 63, 58, 37) | 0 | yes |

## User l2d_miss per op by function, rm1 runs ([.] rows, unscaled), rounds normal: 8 (slots 1,3,5,7,9,11,13,15)

counted l2d_miss per op (perf stat, same runs, all vCPUs): portable - uring per round 59, 60, 63, 60, 61, 56, 60, 58 (median 60); uring2 - uring 2, 2, 3, -5, 2, 1, -1, 0

sampled [.] portable - uring per round: 47, 50, 61, 50, 57, 24, 54, 37

claimed rows: 80; claimed sum per round 30, 33, 39, 25, 39, 48, 38, 31 (median 36); remainder (counted gap - claimed) per round 29, 27, 24, 36, 22, 8, 22, 27 (median 26)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| driver: completion | 8 | 25 | 15, 16, 18, 14, 19, 19, 17, 15 | 17 | 3 | 16 |
| driver: send | 20 | 33 | 10, 12, 16, 8, 15, 20, 14, 10 | 13 | 9 | 13 |
| payload: copy | 73 | 79 | 9, 9, -9, 20, 16, -39, -3, 35 | 9 | 42 | 0 |
| payload: tls record | 39 | 46 | 4, 9, 7, 1, 7, 10, 8, 7 | 7 | 11 | 1 |
| driver: loop | 7 | 11 | 2, 3, 4, 1, 4, 6, 4, 4 | 4 | 4 | 4 |
| app: bench-server | 7 | 9 | 0, 2, 3, -0, 2, 3, 3, 1 | 2 | 4 | 0 |
| payload: cipher | 96 | 98 | 6, -1, 20, 8, -9, -2, 5, -37 | 2 | 16 | 0 |
| driver: other ringline | 27 | 29 | 1, 0, 1, -1, 2, 6, 5, 1 | 1 | 10 | 0 |
| other | 4 | 4 | 1, 0, 0, -1, 0, 1, 1, -0 | 0 | 3 | 1 |
| allocator | 2 | 1 | -0, -0, -0, -0, -0, -0, 0, -1 | -0 | 1 | 0 |
| driver: clock | 0 | 0 | 0, 0, 0, 0, 0, 0, -0, 0 | 0 | 0 | 0 |
| other dso: [vdso] | 0 | 0 | 0, 0, -0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 0 | -0, -0, -0, 0, 0, -0, -0, 0 | -0 | 0 | 0 |
| other dso: rezolus | 0 | 0 | -0, 0, 0, 0, -0, -0, -0, 0 | -0 | 0 | 0 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | -0, 0, 0, 0, 0, -0, 0, 0 | 0 | 0 | 0 |
| other dso: dbus-daemon | 0 | 0 | -0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libselinux.so.1 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libdbus-1.so.3.38.3 | 0 | 0 | -0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: perf | 0 | 0 | -0, 0, -0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: systemd-journald | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libsystemd-core-257.so | 0 | 0 | -0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libsudo_util.so.0.0.0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libglib-2.0.so.0.8400.4 | 0 | 0 | -0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 1: 59; 47%; 32%; Indeterminate; 3: 60; 53%; 28%; driver; 5: 63; 62%; 29%; driver; 7: 60; 36%; 49%; Indeterminate; 9: 61; 66%; 24%; driver; 11: 56; 90%; -54%; driver; 13: 60; 65%; 17%; driver; 15: 58; 54%; 9%; driver

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | libc.so.6 | `__memmove_avx_unaligned_erms` | payload: copy | 73 | 60 | 79 | 8 (8, 8, -10, 20, 16, -39, -3, 35) | 42 |  |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 8 | 8 (7, 8, 9, 7, 9, 10, 8, 7) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: completion | 0 | 0 | 6 | 6 (6, 6, 7, 6, 7, 7, 6, 6) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 6 | 6 | 0 | -6 (-6, -5, -6, -5, -6, -4, -6, -7) | 3 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 6 | 6 (5, 5, 6, 4, 6, 6, 6, 5) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::dis` | driver: completion | 5 | 6 | 0 | -5 (-6, -5, -6, -5, -6, -5, -5, -5) | 2 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 5 | 5 (4, 5, 6, 4, 6, 5, 5, 4) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 5 | 5 (4, 4, 5, 4, 6, 6, 5, 5) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 4 | 5 | 0 | -4 (-4, -4, -4, -4, -5, -4, -4, -4) | 2 | yes |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 4 | 4 (4, 4, 4, 4, 5, 5, 5, 4) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_uring::feed_tls_received` | payload: tls record | 4 | 4 | 0 | -4 (-4, -3, -4, -4, -5, -3, -4, -4) | 3 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_start` | driver: other ringline | 0 | 0 | 4 | 4 (3, 3, 4, 3, 4, 4, 4, 4) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 4 | 4 (3, 3, 4, 3, 4, 5, 4, 4) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 4 | 4 (3, 3, 4, 2, 4, 4, 4, 3) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arrival_feed_start` | driver: other ringline | 3 | 3 | 0 | -3 (-2, -3, -3, -3, -3, -3, -3, -3) | 2 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 3 | 3 (3, 3, 3, 2, 3, 3, 3, 3) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 3 | 3 (3, 3, 3, 2, 4, 3, 3, 3) | 0 | yes |
| worker | bench-server | `<ringline_tls::conn::UnbufferedConnectionCommon<ringline_tls::server::server_conn::ServerConnectionD` | payload: tls record | 9 | 10 | 11 | 2 (1, 3, 2, 1, 2, 4, 3, 2) | 4 |  |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 3, 3, 2) | 0 | yes |
| worker | bench-server | `<bench_server::run_ringline::EchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accep` | app: bench-server | 7 | 8 | 9 | 2 (0, 2, 3, -0, 2, 3, 3, 1) | 4 |  |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 2 | 2 | 0 | -2 (-2, -2, -2, -2, -2, -2, -2, -2) | 1 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 1 | 1 | 3 | 2 (2, 2, 2, 1, 3, 3, 2, 2) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 2 | 2 | 0 | -2 (-2, -1, -2, -2, -2, -1, -2, -2) | 1 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued_inner` | driver: send | 2 | 2 | 0 | -2 (-1, -1, -2, -2, -2, -2, -1, -2) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 2, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 67 | 62 | 66 | -1 (4, -5, 15, 7, -12, -5, 2, -38) | 17 |  |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `ringline::tls::unbuffered::encrypt_chunk` | payload: tls record | 6 | 6 | 7 | 1 (1, 1, 2, -0, 1, 2, 2, 1) | 3 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_hangups` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline_tls::crypto::aws_lc_rs::tls13::GcmMessageEncrypter as ringline_tls::crypto::cipher::Messag` | payload: cipher | 5 | 5 | 6 | 1 (1, 1, 1, -0, 2, 1, 1, 1) | 2 |  |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 3 | 4 | 4 | 1 (1, 1, 1, 0, 1, 1, 2, 1) | 2 |  |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<alloc::collections::vec_deque::VecDeque<ringline::backend::portable::driver::PendingSend>>::push_ba` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::uring::driver::DirectRecv>>` | other | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::send` | driver: other ringline | 4 | 5 | 4 | -1 (-1, -1, -0, -1, -0, -0, 0, -1) | 2 |  |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::defer_finalize_close` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 4 | 4 | 4 | 1 (1, 1, 1, -0, 1, 2, 1, 1) | 2 |  |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::portable::driver::InFlightRecv>>` | other | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::SendHalf>::send` | driver: other ringline | 0 | 0 | 1 | 1 (1, 0, 1, 0, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 3 | 3 | 2 | -1 (-1, -1, -0, -1, -1, -1, -1, -1) | 1 |  |
| worker | bench-server | `aead_aes_gcm_seal_scatter_impl` | payload: cipher | 4 | 5 | 5 | 1 (-0, 1, 2, 1, 0, 1, 1, 0) | 1 |  |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::mark_send_dirty` | driver: other ringline | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 1 | 1 | 1 | 1 (1, 0, 1, -0, 1, 1, 1, 0) | 1 |  |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 0, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `ringline::tls::tls_recv_arm` | payload: tls record | 0 | 0 | 1 | 1 (1, 0, 0, 0, 1, 1, 1, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sends_outstanding` | driver: send | 0 | 0 | 1 | 1 (0, 1, 0, 0, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::` | driver: completion | 1 | 1 | 1 | 1 (0, 1, 1, 1, 1, 1, 0, 0) | 1 |  |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::run` | driver: loop | 0 | 0 | 0 | -0 (-0, -0, -1, -0, -1, -0, -1, -1) | 0 | yes |
| worker | bench-server | `ringline_tls::msgs::message::outbound::read_opaque_message_header` | payload: tls record | 5 | 5 | 5 | 0 (-0, 1, 1, 0, 1, -0, -0, 1) | 1 |  |
| worker | bench-server | `<ringline_tls::conn::unbuffered::ReadTraffic<ringline_tls::server::server_conn::ServerConnectionData` | payload: tls record | 1 | 1 | 2 | 0 (1, 0, -0, 1, 1, -0, -0, 1) | 1 |  |
| worker | bench-server | `aws_lc_0_47_0_EVP_AEAD_CTX_seal_scatter` | payload: tls record | 2 | 3 | 3 | 0 (0, 0, 1, 0, 1, 1, -0, 1) | 1 |  |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -1, -0, -1, -0, -0, -1) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::copy_echo_loop::{closure#0}::{clo` | driver: other ringline | 2 | 3 | 3 | 0 (1, 0, 0, 0, 0, 2, 1, 0) | 1 |  |
| worker | bench-server | `<ringline_tls::common_state::CommonState>::write_plaintext` | payload: tls record | 1 | 2 | 2 | 0 (0, 1, 1, -0, 0, 1, 1, 0) | 1 |  |
| worker | bench-server | `_aesni_ctr32_6x` | payload: cipher | 4 | 4 | 4 | 0 (0, 1, 0, -1, 0, 1, 1, 0) | 1 |  |
| worker | libc.so.6 | `__memmove_avx_unaligned` | payload: copy | 0 | 0 | 1 | 0 (0, 1, 0, 0, 1, 0, 0, 0) | 0 | yes |

## User dram_refill per op by function, rm1 runs ([.] rows, unscaled), rounds normal: 8 (slots 1,3,5,7,9,11,13,15)

counted dram_refill per op (perf stat, same runs, all vCPUs): portable - uring per round 10, 9, 8, 7, 9, 9, 10, 10 (median 9); uring2 - uring 1, 0, -0, -2, -0, -1, -1, -0

sampled [.] portable - uring per round: 4, 9, 8, 5, 13, -7, 9, 9

claimed rows: 69; claimed sum per round 10, 8, 9, 7, 6, 11, 9, 9 (median 9); remainder (counted gap - claimed) per round -0, 1, -1, 1, 3, -2, 1, 0 (median 1)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| payload: copy | 60 | 55 | -10, -6, -13, -8, 24, -16, -6, 1 | -7 | 25 | 0 |
| driver: completion | 2 | 6 | 4, 4, 4, 3, 4, 5, 4, 4 | 4 | 1 | 4 |
| driver: send | 5 | 8 | 3, 2, 4, 2, 2, 4, 3, 3 | 3 | 2 | 3 |
| payload: tls record | 15 | 16 | 2, 1, 2, 1, 2, 2, 2, 2 | 2 | 2 | 1 |
| payload: cipher | 28 | 28 | 2, 8, 10, 6, -18, -5, 2, -4 | 2 | 17 | 0 |
| driver: loop | 2 | 2 | 1, 1, 1, 1, 0, 1, 1, 1 | 1 | 1 | 1 |
| driver: other ringline | 8 | 9 | 1, -1, 0, 0, -0, 1, 2, 1 | 1 | 2 | 0 |
| app: bench-server | 1 | 2 | 1, 0, 1, 0, -0, 1, 0, 0 | 0 | 1 | 0 |
| other | 1 | 1 | -0, -0, -0, -0, -0, -0, 0, 0 | -0 | 0 | 0 |
| driver: clock | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| allocator | 0 | 0 | 0, 0, 0, 0, -0, -0, 0, -0 | 0 | 0 | 0 |
| other dso: [vdso] | 0 | 0 | 0, 0, 0, 0, 0, -0, 0, 0 | 0 | 0 | 0 |
| other dso: rezolus | 0 | 0 | 0, 0, 0, 0, 0, -0, -0, 0 | 0 | 0 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 0 | -0, -0, -0, 0, 0, -0, 0, 0 | -0 | 0 | 0 |
| other dso: perf | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | -0, 0, 0, 0, 0, -0, 0, 0 | 0 | 0 | 0 |
| other dso: dbus-daemon | 0 | 0 | 0, 0, 0, 0, 0, -0, 0, 0 | 0 | 0 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 1: 10; 95%; -61%; driver; 3: 9; 71%; 36%; driver; 5: 8; 108%; -20%; driver; 7: 7; 88%; -22%; driver; 9: 9; 58%; 92%; both; 11: 9; 124%; -213%; driver; 13: 10; 101%; -22%; driver; 15: 10; 101%; -15%; driver

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | libc.so.6 | `__memmove_avx_unaligned_erms` | payload: copy | 60 | 63 | 55 | -7 (-10, -6, -13, -8, 24, -16, -6, 1) | 25 |  |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: completion | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 16 | 11 | 16 | 2 (2, 8, 9, 6, -18, -4, 2, -5) | 17 |  |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::dis` | driver: completion | 2 | 2 | 0 | -2 (-2, -2, -2, -2, -2, -2, -2, -2) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 2 | 2 | 0 | -2 (-2, -2, -2, -1, -2, -2, -2, -2) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_uring::feed_tls_received` | payload: tls record | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_start` | driver: other ringline | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline_tls::conn::UnbufferedConnectionCommon<ringline_tls::server::server_conn::ServerConnectionD` | payload: tls record | 3 | 3 | 4 | 1 (1, 0, 1, 1, 1, 1, 1, 1) | 1 |  |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arrival_feed_start` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 1 | 1 | 1 | 1 (0, 0, 1, 1, 0, 0, 1, 1) | 1 |  |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -1, -0, -0, -1, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 1, 1, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued_inner` | driver: send | 0 | 0 | 0 | -0 (-0, -1, -0, -0, -1, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 0 | 0 | 0 | -0 (-0, -1, -0, -0, -1, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 0 | 0 | 1 | 0 (0, 0, 0, 0, 0, 1, 0, 0) | 0 | yes |
| worker | bench-server | `<bench_server::run_ringline::EchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accep` | app: bench-server | 1 | 1 | 2 | 0 (1, 0, 1, 0, -0, 1, 0, 0) | 1 |  |
| worker | bench-server | `<ringline_tls::crypto::aws_lc_rs::tls13::GcmMessageEncrypter as ringline_tls::crypto::cipher::Messag` | payload: cipher | 1 | 1 | 2 | 0 (0, 0, 1, 0, 1, 0, 0, 0) | 0 |  |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::get_or_init` | other | 0 | 0 | 0 | -0 (-0, -0, -1, -1, -0, -0, -0, -0) | 0 |  |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_hangups` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `ringline::tls::unbuffered::encrypt_chunk` | payload: tls record | 1 | 2 | 2 | 0 (0, -0, 0, 0, -0, 0, 0, 0) | 1 |  |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::send` | driver: other ringline | 1 | 1 | 1 | -0 (-0, -1, -0, -0, -0, -0, -0, -0) | 1 |  |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::copy_echo_loop::{closure#0}::{clo` | driver: other ringline | 0 | 1 | 1 | 0 (0, 0, 0, 0, -0, 0, 0, 0) | 0 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::uring::driver::DirectRecv>>` | other | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::` | driver: completion | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline_tls::common_state::CommonState>::write_plaintext` | payload: tls record | 0 | 0 | 1 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::SendHalf>::send` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::defer_finalize_close` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `aws_lc_0_47_0_aesni_gcm_decrypt` | payload: cipher | 1 | 1 | 1 | -0 (-0, -0, -0, -0, 0, -0, -0, 0) | 0 |  |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::portable::driver::InFlightRecv>>` | other | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 1 | 1 | 1 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 1 |  |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 1 | 1 | 1 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 |  |
| worker | bench-server | `<ringline::backend::uring::sqe::Sqe>::encode` | driver: completion | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `ringline::tls::tls_recv_arm` | payload: tls record | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sends_outstanding` | driver: send | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `ringline_tls::msgs::message::outbound::read_opaque_message_header` | payload: tls record | 2 | 3 | 3 | -0 (-0, -0, 0, -0, 1, -0, -0, 0) | 1 |  |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arrival_feed_end` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_end` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<alloc::collections::vec_deque::VecDeque<ringline::backend::portable::driver::PendingSend>>::push_ba` | driver: send | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline_tls::conn::unbuffered::WriteTraffic<ringline_tls::server::server_conn::ServerConnectionDat` | payload: tls record | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 |  |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::mark_send_dirty` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0, 0) | 0 | yes |

## User cycles:u per op by function, rm2 runs ([.] rows, unscaled), rounds normal: 8 (slots 2,4,6,8,10,12,14,16)

counted cycles:u per op (perf stat, same runs, all vCPUs): portable - uring per round 4630, 4089, 4007, 4148, 2943, 4244, 3802, 3963 (median 4048); uring2 - uring -150, 113, -212, 634, -533, 319, 476, -69

sampled [.] portable - uring per round: 4054, 4010, 4414, 3634, 2302, 4309, 3959, 4132

claimed rows: 80; claimed sum per round 3503, 3874, 2573, 3832, 3485, 4232, 3483, 2430 (median 3494); remainder (counted gap - claimed) per round 1127, 216, 1435, 316, -542, 12, 319, 1532 (median 317)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| driver: completion | 1587 | 3291 | 1634, 1876, 1246, 2031, 1598, 1888, 1767, 1198 | 1700 | 316 | 1710 |
| driver: send | 2621 | 4103 | 1385, 1647, 1075, 1466, 1473, 1735, 1468, 1246 | 1467 | 263 | 1475 |
| payload: copy | 10217 | 10760 | 529, 645, -810, 1212, 547, 1742, -28, -899 | 538 | 959 | 0 |
| driver: loop | 1077 | 1349 | 274, 309, 287, 214, 305, 293, 263, 207 | 281 | 127 | 305 |
| payload: cipher | 37102 | 36579 | 225, -694, 2970, -1401, -1043, -1627, 368, 2732 | -234 | 2150 | 0 |
| payload: tls record | 5281 | 5268 | -91, -88, 521, -183, -267, -31, 270, 310 | -60 | 253 | -10 |
| allocator | 537 | 470 | -56, -27, -148, 52, -186, -26, -174, -58 | -57 | 198 | 7 |
| app: bench-server | 879 | 917 | 71, 46, 18, 78, 53, 41, 33, 57 | 49 | 90 | 0 |
| other | 570 | 546 | 21, 29, -35, -91, -44, -31, 3, -73 | -33 | 102 | 53 |
| driver: other ringline | 3814 | 3811 | 71, 246, -711, 233, -152, 325, -16, -593 | 27 | 523 | -82 |
| driver: clock | 25 | 32 | -12, 7, 4, 16, 13, 7, -1, 16 | 7 | 14 | 0 |
| other dso: [vdso] | 28 | 30 | 2, 14, -3, 7, 2, -3, 4, -12 | 2 | 22 | 0 |
| other dso: libsystemd-shared-257.so | 3 | 4 | 0, 0, -2, 2, -2, -2, 2, 2 | 0 | 3 | 0 |
| other dso: rezolus | 3 | 3 | 0, -2, 0, 0, 0, 2, -2, -2 | 0 | 2 | 0 |
| other dso: perf | 0 | 0 | 0, 2, 0, 0, 0, 0, 0, 0 | 0 | 3 | 0 |
| other dso: libbrotlicommon.so.1.1.0 | 0 | 0 | 0, 0, 0, 2, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libp11-kit.so.0.4.1 | 0 | 0 | 0, 0, 0, 0, 0, -2, 0, 0 | 0 | 2 | 0 |
| other dso: systemd-journald | 0 | 0 | 2, 0, 2, -2, 2, 0, 0, 0 | 0 | 2 | 0 |
| other dso: libtasn1.so.6.6.4 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: libkeyutils.so.1.10 | 0 | 0 | 0, 0, 0, -2, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: libk5crypto.so.3.1 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: libsudo_util.so.0.0.0 | 0 | 0 | 0, 0, 0, -2, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: python3.13 | 0 | 0 | 0, 0, 0, 0, 0, -2, 0, 0 | 0 | 2 | 0 |
| other dso: libm.so.6 | 0 | 0 | 0, 0, 0, 0, 0, 0, 2, 0 | 0 | 0 | 0 |
| other dso: libselinux.so.1 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0, 0, 0, 0, 2, 0, 0, 0 | 0 | 0 | 0 |
| other dso: libglib-2.0.so.0.8400.4 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 2: 4630; 72%; 14%; driver; 4: 4089; 100%; -3%; driver; 6: 4007; 47%; 67%; payload; 8: 4148; 95%; -9%; driver; 10: 2943; 110%; -26%; driver; 12: 4244; 100%; 2%; driver; 14: 3802; 92%; 16%; driver; 16: 3963; 52%; 54%; both

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: completion | 0 | 0 | 1180 | 1180 (1276, 1181, 899, 1247, 1203, 1178, 1025, 804) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::dis` | driver: completion | 1132 | 1106 | 0 | -1132 (-1265, -1124, -1313, -924, -1176, -1045, -947, -1141) | 254 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 767 | 767 (778, 723, 817, 647, 714, 755, 816, 872) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 665 | 665 (675, 742, 623, 658, 538, 706, 672, 571) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 653 | 653 (659, 648, 612, 666, 674, 662, 565, 546) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 620 | 559 | 0 | -620 (-663, -642, -637, -632, -555, -608, -581, -596) | 129 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 597 | 594 | 0 | -597 (-587, -523, -608, -644, -557, -533, -619, -627) | 111 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 582 | 582 (512, 586, 616, 579, 589, 544, 600, 571) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_uring::feed_tls_received` | payload: tls record | 533 | 515 | 0 | -533 (-538, -534, -543, -532, -530, -518, -509, -570) | 113 | yes |
| worker | libc.so.6 | `__memmove_avx_unaligned_erms` | payload: copy | 10170 | 9837 | 10691 | 516 (495, 615, -868, 1218, 537, 1696, -87, -959) | 974 |  |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 488 | 488 (514, 478, 423, 530, 498, 500, 476, 409) | 0 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 331 | 324 | 790 | 452 (438, 467, 134, 583, 484, 516, 355, 133) | 128 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_start` | driver: other ringline | 0 | 0 | 437 | 437 (473, 480, 371, 435, 440, 476, 414, 406) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 425 | 425 (428, 478, 471, 398, 354, 423, 402, 443) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arrival_feed_start` | driver: other ringline | 396 | 419 | 0 | -396 (-395, -398, -466, -365, -447, -392, -359, -498) | 88 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 356 | 356 (372, 432, 327, 400, 341, 393, 335, 340) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 346 | 346 (368, 364, 339, 347, 315, 407, 344, 330) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 342 | 342 (345, 320, 357, 338, 419, 395, 337, 315) | 0 | yes |
| worker | bench-server | `<alloc::collections::vec_deque::VecDeque<ringline::backend::portable::driver::PendingSend>>::push_ba` | driver: send | 0 | 0 | 282 | 282 (298, 298, 189, 284, 354, 281, 253, 198) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 248 | 248 (177, 249, 275, 247, 259, 228, 256, 241) | 0 | yes |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 233 | 215 | 0 | -233 (-232, -238, -234, -231, -257, -221, -224, -233) | 50 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued_inner` | driver: send | 215 | 222 | 0 | -215 (-235, -196, -215, -234, -216, -217, -195, -214) | 41 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 0 | 0 | 184 | 184 (219, 208, 180, 177, 158, 272, 188, 181) | 0 | yes |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 419 | 421 | 263 | -170 (-196, -209, -208, -124, -242, -110, -143, -137) | 87 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 167 | 171 | 0 | -167 (-133, -186, -217, -189, -148, -142, -188, -123) | 70 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 162 | 156 | 0 | -162 (-178, -174, -141, -145, -150, -177, -176, -138) | 48 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 156 | 156 | 0 | -156 (-154, -182, -122, -172, -148, -132, -183, -157) | 52 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 151 | 145 | 0 | -151 (-159, -143, -174, -120, -148, -141, -160, -154) | 26 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 147 | 147 (156, 156, 147, 144, 148, 135, 165, 136) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::mark_send_dirty` | driver: other ringline | 0 | 0 | 144 | 144 (133, 131, 154, 189, 165, 197, 125, 92) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 139 | 139 (142, 168, 121, 182, 142, 133, 121, 136) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::send` | driver: other ringline | 458 | 452 | 328 | -131 (-99, -180, -130, -212, -158, -102, -132, -92) | 43 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::uring::driver::DirectRecv>>` | other | 115 | 124 | 0 | -115 (-109, -110, -131, -167, -95, -139, -117, -112) | 29 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::portable::driver::InFlightRecv>>` | other | 0 | 0 | 104 | 104 (103, 110, 87, 114, 106, 90, 97, 106) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::defer_finalize_close` | driver: other ringline | 98 | 97 | 0 | -98 (-92, -110, -70, -110, -124, -104, -88, -78) | 40 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 97 | 97 (95, 74, 114, 82, 95, 98, 109, 120) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_portable_uring::encrypt_to_chunks` | payload: tls record | 0 | 0 | 87 | 87 (68, 70, 89, 84, 90, 90, 75, 92) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_uring::encrypt_to_sends` | payload: tls record | 86 | 79 | 0 | -86 (-83, -86, -76, -86, -86, -99, -88, -86) | 21 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::run` | driver: loop | 85 | 94 | 0 | -85 (-90, -83, -74, -105, -88, -96, -72, -67) | 28 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 85 | 85 (100, 93, 63, 93, 77, 100, 74, 62) | 0 | yes |
| worker | libc.so.6 | `__libc_free` | allocator | 250 | 215 | 171 | -79 (-41, -78, -79, -35, -98, -3, -169, -96) | 81 |  |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 78 | 71 | 0 | -78 (-83, -81, -77, -79, -76, -59, -71, -107) | 66 | yes |
| worker | bench-server | `<ringline::runtime::io::SendHalf>::send` | driver: other ringline | 1 | 3 | 77 | 77 (81, 70, 91, 72, 90, 63, 75, 78) | 5 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::get_or_init` | other | 130 | 119 | 52 | -77 (-15, -70, -45, -61, -144, -111, -83, -96) | 87 |  |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 95 | 91 | 159 | 72 (75, 82, 73, 46, 70, 43, 84, 47) | 33 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_hangups` | driver: loop | 0 | 0 | 70 | 70 (82, 84, 61, 49, 60, 86, 72, 67) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::submit_or_queue` | driver: other ringline | 68 | 59 | 0 | -68 (-73, -55, -79, -55, -71, -71, -66, -54) | 23 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 65 | 65 (65, 65, 94, 53, 65, 61, 67, 39) | 0 | yes |
| worker | bench-server | `aws_lc_0_47_0_EVP_AEAD_CTX_open` | payload: tls record | 523 | 543 | 468 | -64 (-67, -61, 88, -174, -108, -169, -8, 12) | 79 |  |
| worker | bench-server | `aws_lc_0_47_0_aes_hw_encrypt` | payload: cipher | 900 | 993 | 837 | -64 (-59, -113, 236, -212, -69, -212, 71, 171) | 190 |  |
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 32330 | 32595 | 32193 | -62 (546, -227, 1797, -632, -447, -778, 103, 1890) | 1120 |  |
| worker | bench-server | `_aesni_ctr32_6x` | payload: cipher | 476 | 451 | 441 | -61 (-97, -25, 159, -19, -117, -148, -117, 153) | 204 |  |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::append` | driver: other ringline | 310 | 322 | 368 | 60 (60, 87, -38, 76, 46, 103, 60, -12) | 87 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sends_outstanding` | driver: send | 0 | 0 | 55 | 55 (53, 58, 59, 60, 62, 49, 46, 35) | 0 | yes |
| worker | bench-server | `ringline_tls::msgs::message::outbound::read_opaque_message_header` | payload: tls record | 524 | 509 | 474 | -50 (-54, -86, 218, -100, -46, -220, -9, 207) | 119 |  |
| worker | bench-server | `<ringline_tls::crypto::aws_lc_rs::tls13::GcmMessageEncrypter as ringline_tls::crypto::cipher::Messag` | payload: cipher | 527 | 538 | 498 | -49 (-84, -26, 155, -77, -92, -72, 83, 111) | 180 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_dirty_sends` | driver: send | 0 | 0 | 48 | 48 (58, 60, 31, 47, 49, 42, 33, 62) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::dra` | driver: completion | 45 | 47 | 0 | -45 (-61, -33, -46, -46, -47, -31, -31, -43) | 19 | yes |
| worker | bench-server | `<ringline::runtime::io::SendCompletion as core::ops::drop::Drop>::drop` | driver: send | 105 | 77 | 68 | -44 (13, -89, -75, -68, -24, 15, -16, -65) | 72 |  |
| worker | bench-server | `ringline::tls::tls_recv_arm` | payload: tls record | 44 | 47 | 90 | 44 (30, 50, 58, 69, 38, 62, 34, 38) | 12 | yes |

## User l1d_miss per op by function, rm2 runs ([.] rows, unscaled), rounds normal: 8 (slots 2,4,6,8,10,12,14,16)

counted l1d_miss per op (perf stat, same runs, all vCPUs): portable - uring per round 74, 70, 69, 71, 68, 72, 75, 76 (median 71); uring2 - uring 5, -0, -8, -3, -0, -3, -3, 9

sampled [.] portable - uring per round: 77, 72, 73, 72, 68, 75, 76, 77

claimed rows: 73; claimed sum per round 83, 77, 59, 64, 70, 82, 78, 75 (median 76); remainder (counted gap - claimed) per round -9, -7, 10, 7, -2, -11, -3, 1 (median -2)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| driver: send | 69 | 113 | 45, 47, 37, 43, 43, 48, 45, 46 | 45 | 3 | 48 |
| driver: completion | 62 | 93 | 33, 30, 30, 30, 31, 32, 34, 29 | 31 | 6 | 31 |
| driver: other ringline | 120 | 111 | -1, -6, -25, -11, -13, -6, -9, -5 | -7 | 16 | -8 |
| driver: loop | 26 | 32 | 6, 5, 7, 5, 7, 7, 7, 4 | 6 | 3 | 7 |
| other | 18 | 14 | -2, -4, -2, -4, -4, -6, -5, -4 | -4 | 3 | -3 |
| allocator | 18 | 14 | -1, -5, -3, -2, -8, -3, -9, -2 | -3 | 5 | 0 |
| app: bench-server | 22 | 25 | 2, 1, 2, 3, 3, -1, 1, 5 | 2 | 3 | 0 |
| payload: cipher | 840 | 842 | -24, 2, 28, 16, 13, -16, 1, -4 | 2 | 32 | 0 |
| payload: tls record | 117 | 119 | -4, 1, 2, 9, 3, -4, 7, -1 | 1 | 7 | -1 |
| payload: copy | 325 | 331 | 23, -0, -2, -19, -8, 24, 2, 9 | 1 | 22 | 1 |
| other dso: [vdso] | 1 | 1 | -0, 0, 0, 0, -0, 0, 0, 0 | 0 | 0 | 0 |
| driver: clock | 1 | 1 | -0, -0, -0, 0, -0, -0, -0, 0 | -0 | 0 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 2: 74; 112%; -7%; driver; 4: 70; 110%; 5%; driver; 6: 69; 71%; 40%; driver; 8: 71; 95%; 10%; driver; 10: 68; 102%; 11%; driver; 12: 72; 112%; 6%; driver; 14: 75; 104%; 15%; driver; 16: 76; 96%; 6%; driver

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::dis` | driver: completion | 47 | 47 | 0 | -47 (-47, -50, -48, -48, -48, -46, -45, -45) | 4 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: completion | 0 | 0 | 42 | 42 (43, 42, 39, 42, 43, 41, 43, 40) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_uring::feed_tls_received` | payload: tls record | 18 | 17 | 0 | -18 (-17, -18, -18, -19, -18, -17, -18, -19) | 4 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 17 | 17 (18, 15, 19, 16, 17, 19, 18, 17) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 17 | 17 (17, 16, 17, 18, 18, 18, 17, 17) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 17 | 17 (17, 19, 16, 16, 14, 17, 18, 16) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 16 | 16 | 0 | -16 (-17, -16, -17, -18, -15, -16, -14, -17) | 3 | yes |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 15 | 15 (16, 15, 14, 15, 14, 15, 15, 14) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arrival_feed_start` | driver: other ringline | 15 | 14 | 0 | -15 (-12, -13, -16, -15, -16, -13, -15, -15) | 3 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 14 | 15 | 29 | 14 (15, 15, 9, 14, 15, 16, 14, 14) | 2 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 14 | 14 (14, 14, 15, 14, 14, 13, 14, 15) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_start` | driver: other ringline | 0 | 0 | 13 | 13 (14, 15, 12, 13, 13, 13, 12, 15) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 11 | 11 | 0 | -11 (-12, -11, -13, -11, -11, -11, -11, -12) | 1 | yes |
| worker | bench-server | `<alloc::collections::vec_deque::VecDeque<ringline::backend::portable::driver::PendingSend>>::push_ba` | driver: send | 0 | 0 | 11 | 11 (11, 13, 8, 10, 11, 10, 11, 10) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 11 | 11 (10, 12, 10, 12, 10, 10, 11, 12) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 9 | 9 (10, 8, 9, 9, 9, 10, 11, 9) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 9 | 9 (9, 9, 10, 9, 11, 10, 9, 9) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 8 | 8 (7, 7, 9, 8, 7, 8, 8, 7) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 7 | 7 (6, 6, 8, 7, 7, 6, 7, 6) | 0 | yes |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 6 | 6 | 0 | -6 (-6, -6, -6, -6, -7, -6, -5, -6) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::mark_send_dirty` | driver: other ringline | 0 | 0 | 6 | 6 (5, 5, 6, 6, 6, 6, 6, 6) | 0 | yes |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 10 | 10 | 5 | -5 (-6, -5, -6, -4, -6, -5, -6, -4) | 2 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued_inner` | driver: send | 5 | 5 | 0 | -5 (-5, -5, -5, -5, -5, -5, -5, -5) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 0 | 0 | 5 | 5 (4, 4, 5, 4, 5, 5, 4, 5) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 4 | 4 (4, 4, 4, 6, 4, 5, 4, 5) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 4 | 4 | 0 | -4 (-4, -3, -4, -4, -4, -4, -5, -4) | 1 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::encrypt_tls_send` | driver: other ringline | 4 | 4 | 0 | -4 (-4, -4, -5, -4, -4, -4, -5, -3) | 1 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 4 | 4 | 0 | -4 (-4, -3, -4, -4, -4, -4, -4, -4) | 1 | yes |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 25 | 25 | 21 | -4 (-2, -4, -6, -5, -5, -4, -3, -3) | 4 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 4 | 4 | 0 | -4 (-4, -4, -3, -4, -4, -3, -4, -3) | 1 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::get_or_init` | other | 5 | 5 | 2 | -4 (-1, -2, -1, -4, -6, -5, -4, -3) | 3 | yes |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::` | driver: completion | 7 | 8 | 4 | -3 (-2, -2, -3, -5, -3, -4, -4, -4) | 1 | yes |
| worker | libc.so.6 | `__libc_free` | allocator | 9 | 9 | 6 | -3 (-2, -4, -2, -3, -5, -2, -7, -3) | 4 |  |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::uring::driver::DirectRecv>>` | other | 3 | 3 | 0 | -3 (-3, -2, -3, -3, -2, -4, -3, -3) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 3 | 3 (3, 2, 3, 3, 3, 3, 3, 3) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 3 | 3 | 0 | -3 (-2, -3, -3, -3, -3, -2, -3, -3) | 2 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::defer_finalize_close` | driver: other ringline | 3 | 2 | 0 | -3 (-2, -2, -2, -3, -3, -2, -3, -3) | 1 | yes |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::send` | driver: other ringline | 11 | 10 | 8 | -3 (-2, -4, -3, -4, -2, -2, -2, -3) | 2 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 2 | 2 (3, 2, 2, 2, 2, 3, 3, 2) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::submit_or_queue` | driver: other ringline | 2 | 2 | 0 | -2 (-2, -2, -3, -2, -3, -3, -3, -2) | 1 | yes |
| worker | bench-server | `ringline::tls::backend_uring::encrypt_to_sends` | payload: tls record | 2 | 2 | 0 | -2 (-3, -2, -3, -2, -2, -2, -2, -2) | 1 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::portable::driver::InFlightRecv>>` | other | 0 | 0 | 2 | 2 (2, 3, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `ringline::tls::backend_portable_uring::encrypt_to_chunks` | payload: tls record | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 3 | 2 | 5 | 2 (3, 1, 3, 2, 3, 2, 2, 2) | 1 | yes |
| worker | bench-server | `<bench_server::run_ringline::EchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accep` | app: bench-server | 21 | 22 | 24 | 2 (3, 1, 1, 3, 3, -1, 1, 6) | 3 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_hangups` | driver: loop | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 1, 2) | 0 | yes |
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 768 | 765 | 769 | 2 (-12, 3, 13, 11, 7, -9, -4, 0) | 16 |  |
| worker | bench-server | `<ringline::runtime::io::SendHalf>::send` | driver: other ringline | 0 | 0 | 2 | 2 (2, 1, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 1, 1) | 0 | yes |
| worker | bench-server | `aead_aes_gcm_seal_scatter_impl` | payload: cipher | 7 | 7 | 8 | 2 (-3, 1, 3, 2, 2, 0, 2, 1) | 3 |  |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::append` | driver: other ringline | 10 | 11 | 12 | 1 (3, 1, -1, 2, 2, 1, 2, 1) | 3 |  |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::queue_built_sends` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -1, -2, -2, -1, -2, -2, -1) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 1, 2, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::EchoHandler>>::dra` | driver: completion | 1 | 2 | 0 | -1 (-2, -1, -1, -2, -2, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sends_outstanding` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_dirty_sends` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 2, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::queue_recv_idle` | driver: other ringline | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::rearms_after_completion` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -2, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_end` | driver: other ringline | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |

# fwd:2048:1024

## Off-busy-vCPU user share per round (rule: drop the round if any arm > 1%)

| mode | slot | event | uring % | uring2 % | portable % | dropped |
|---|---|---|---|---|---|---|
| rm1 | 1 | cycles:u | 0.09 | 0.04 | 0.04 |  |
| rm1 | 3 | cycles:u | 15.61 | 0.04 | 0.03 | yes |
| rm1 | 5 | cycles:u | 0.25 | 0.04 | 0.04 |  |
| rm1 | 7 | cycles:u | 0.04 | 0.04 | 0.04 |  |
| rm1 | 9 | cycles:u | 0.04 | 0.06 | 0.05 |  |
| rm1 | 11 | cycles:u | 0.26 | 0.06 | 0.04 |  |
| rm1 | 13 | cycles:u | 0.13 | 0.05 | 0.15 |  |
| rm1 | 15 | cycles:u | 0.05 | 0.10 | 0.04 |  |
| rm2 | 2 | instructions:u | 0.01 | 0.01 | 0.01 |  |
| rm2 | 4 | instructions:u | 0.01 | 0.01 | 0.15 |  |
| rm2 | 6 | instructions:u | 0.01 | 0.01 | 0.01 |  |
| rm2 | 8 | instructions:u | 0.03 | 0.01 | 0.15 |  |
| rm2 | 10 | instructions:u | 0.01 | 0.14 | 0.01 |  |
| rm2 | 12 | instructions:u | 0.01 | 0.01 | 0.01 |  |
| rm2 | 14 | instructions:u | 0.01 | 0.01 | 0.24 |  |
| rm2 | 16 | instructions:u | 0.01 | 0.01 | 0.02 |  |

## Counters (perf stat), per op unless named, all rounds

| mode | metric | uring | uring2 | portable | portable - uring | uring2 - uring (floor) | outside floor | dom portable % | dom uring2 % |
|---|---|---|---|---|---|---|---|---|---|
| rm1 | act:cycles:u | 4496 [4454, 4573] (8) | 4466 [4389, 4573] (8) | 5645 [5516, 5737] (8) | 1153 [998.1, 1238] (8) | -21.89 [-184.3, 103.4] (8) | yes | +25.54 | -0.68 |
| rm1 | act:dram_refill | 11.56 [11.16, 12.98] (8) | 11.95 [11.35, 12.64] (8) | 15.8 [15.61, 16.19] (8) | 4.239 [3.21, 4.467] (8) | 0.4922 [-1.627, 1.136] (8) | yes | +36.73 | +3.38 |
| rm1 | act:l2d_miss | 75.63 [74.85, 76.94] (8) | 76.03 [74.54, 78.73] (8) | 114.6 [113, 117.6] (8) | 38.44 [36.48, 42.08] (8) | 0.2389 [-2.23, 3.003] (8) | yes | +51.54 | +0.53 |
| rm1 | all:cycles:u | 4499 [4460, 5419] (8) | 4469 [4391, 4575] (8) | 5647 [5518, 5739] (8) | 1150 [154.2, 1238] (8) | -25.15 [-1028, 103.4] (8) | yes | +25.50 | -0.67 |
| rm1 | all:dram_refill | 11.56 [11.16, 14.17] (8) | 11.95 [11.35, 12.64] (8) | 15.8 [15.62, 16.19] (8) | 4.24 [2.016, 4.467] (8) | 0.4914 [-2.821, 1.136] (8) | yes | +36.71 | +3.38 |
| rm1 | all:l2d_miss | 76.15 [75.06, 77.96] (8) | 76.04 [74.54, 78.75] (8) | 114.6 [113, 117.6] (8) | 38.43 [35.04, 42.06] (8) | -0.2381 [-2.204, 2.986] (8) | yes | +50.51 | -0.15 |
| rm2 | act:cycles:u | 4461 [4400, 4537] (8) | 4459 [4403, 4607] (8) | 5730 [5602, 5789] (8) | 1253 [1152, 1347] (8) | -24.97 [-61.9, 207.1] (8) | yes | +28.44 | -0.04 |
| rm2 | act:instructions:u | 4540 [4518, 4564] (8) | 4528 [4513, 4561] (8) | 5748 [5676, 5757] (8) | 1194 [1149, 1239] (8) | -6.491 [-41.71, 33.74] (8) | yes | +26.61 | -0.25 |
| rm2 | act:l1d_miss | 147.9 [144, 150.7] (8) | 146.5 [143.6, 151.1] (8) | 229.4 [222.2, 231.7] (8) | 80.52 [77.41, 85.4] (8) | -2.904 [-4.026, 6.293] (8) | yes | +55.10 | -0.91 |
| rm2 | act:l1d_miss_pki | 32.54 [31.86, 33.12] (8) | 32.34 [31.74, 33.13] (8) | 39.87 [39.15, 40.33] (8) | 7.195 [6.814, 7.978] (8) | -0.4274 [-0.8301, 1.143] (8) | yes | +22.54 | -0.59 |
| rm2 | act:u_ipc | 1.016 [1.004, 1.032] (8) | 1.015 [0.9833, 1.036] (8) | 1.004 [0.9943, 1.013] (8) | -0.01094 [-0.03597, 0.002243] (8) | 0.0008021 [-0.04355, 0.01557] (8) | no | -1.14 | -0.03 |
| rm2 | all:cycles:u | 4463 [4402, 4539] (8) | 4461 [4410, 4609] (8) | 5732 [5604, 5792] (8) | 1255 [1152, 1351] (8) | -22.59 [-62.03, 207] (8) | yes | +28.43 | -0.04 |
| rm2 | all:instructions:u | 4540 [4519, 4565] (8) | 4529 [4513, 4567] (8) | 5753 [5676, 5764] (8) | 1198 [1149, 1239] (8) | -6.484 [-41.71, 39.67] (8) | yes | +26.70 | -0.25 |
| rm2 | all:l1d_miss | 147.9 [144, 150.7] (8) | 146.6 [143.6, 151.1] (8) | 229.4 [222.2, 231.7] (8) | 80.52 [77.41, 85.4] (8) | -2.907 [-4.025, 6.339] (8) | yes | +55.10 | -0.91 |
| rm2 | all:u_ipc | 1.015 [1.003, 1.031] (8) | 1.015 [0.9829, 1.036] (8) | 1.004 [0.994, 1.013] (8) | -0.01051 [-0.03514, 0.00229] (8) | 0.0008066 [-0.04349, 0.01578] (8) | no | -1.13 | -0.03 |

## Counters (perf stat), per op unless named, rounds kept

| mode | metric | uring | uring2 | portable | portable - uring | uring2 - uring (floor) | outside floor | dom portable % | dom uring2 % |
|---|---|---|---|---|---|---|---|---|---|
| rm1 | act:cycles:u | 4496 [4454, 4511] (7) | 4472 [4405, 4573] (7) | 5646 [5516, 5737] (7) | 1155 [1019, 1238] (7) | -4.101 [-106.2, 103.4] (7) | yes | +25.59 | -0.53 |
| rm1 | act:dram_refill | 11.5 [11.16, 12.01] (7) | 12.09 [11.54, 12.64] (7) | 15.74 [15.61, 16.08] (7) | 4.25 [3.85, 4.467] (7) | 0.5275 [-0.04812, 1.136] (7) | yes | +36.84 | +5.10 |
| rm1 | act:l2d_miss | 75.73 [75.05, 76.94] (7) | 75.63 [74.54, 78.73] (7) | 114.9 [113, 117.6] (7) | 38.62 [36.48, 42.08] (7) | -0.09362 [-2.23, 3.003] (7) | yes | +51.68 | -0.14 |
| rm1 | all:cycles:u | 4499 [4460, 4523] (7) | 4475 [4407, 4575] (7) | 5649 [5518, 5739] (7) | 1151 [1019, 1238] (7) | -12.8 [-115.7, 103.4] (7) | yes | +25.56 | -0.53 |
| rm1 | all:dram_refill | 11.5 [11.16, 12.01] (7) | 12.09 [11.54, 12.64] (7) | 15.74 [15.62, 16.09] (7) | 4.25 [3.85, 4.467] (7) | 0.5261 [-0.04784, 1.136] (7) | yes | +36.83 | +5.09 |
| rm1 | all:l2d_miss | 75.76 [75.06, 76.95] (7) | 75.63 [74.54, 78.75] (7) | 114.9 [113, 117.6] (7) | 38.59 [36.49, 42.06] (7) | -0.09591 [-2.204, 2.986] (7) | yes | +51.63 | -0.17 |
| rm2 | act:cycles:u | 4461 [4400, 4537] (8) | 4459 [4403, 4607] (8) | 5730 [5602, 5789] (8) | 1253 [1152, 1347] (8) | -24.97 [-61.9, 207.1] (8) | yes | +28.44 | -0.04 |
| rm2 | act:instructions:u | 4540 [4518, 4564] (8) | 4528 [4513, 4561] (8) | 5748 [5676, 5757] (8) | 1194 [1149, 1239] (8) | -6.491 [-41.71, 33.74] (8) | yes | +26.61 | -0.25 |
| rm2 | act:l1d_miss | 147.9 [144, 150.7] (8) | 146.5 [143.6, 151.1] (8) | 229.4 [222.2, 231.7] (8) | 80.52 [77.41, 85.4] (8) | -2.904 [-4.026, 6.293] (8) | yes | +55.10 | -0.91 |
| rm2 | act:l1d_miss_pki | 32.54 [31.86, 33.12] (8) | 32.34 [31.74, 33.13] (8) | 39.87 [39.15, 40.33] (8) | 7.195 [6.814, 7.978] (8) | -0.4274 [-0.8301, 1.143] (8) | yes | +22.54 | -0.59 |
| rm2 | act:u_ipc | 1.016 [1.004, 1.032] (8) | 1.015 [0.9833, 1.036] (8) | 1.004 [0.9943, 1.013] (8) | -0.01094 [-0.03597, 0.002243] (8) | 0.0008021 [-0.04355, 0.01557] (8) | no | -1.14 | -0.03 |
| rm2 | all:cycles:u | 4463 [4402, 4539] (8) | 4461 [4410, 4609] (8) | 5732 [5604, 5792] (8) | 1255 [1152, 1351] (8) | -22.59 [-62.03, 207] (8) | yes | +28.43 | -0.04 |
| rm2 | all:instructions:u | 4540 [4519, 4565] (8) | 4529 [4513, 4567] (8) | 5753 [5676, 5764] (8) | 1198 [1149, 1239] (8) | -6.484 [-41.71, 39.67] (8) | yes | +26.70 | -0.25 |
| rm2 | all:l1d_miss | 147.9 [144, 150.7] (8) | 146.6 [143.6, 151.1] (8) | 229.4 [222.2, 231.7] (8) | 80.52 [77.41, 85.4] (8) | -2.907 [-4.025, 6.339] (8) | yes | +55.10 | -0.91 |
| rm2 | all:u_ipc | 1.015 [1.003, 1.031] (8) | 1.015 [0.9829, 1.036] (8) | 1.004 [0.994, 1.013] (8) | -0.01051 [-0.03514, 0.00229] (8) | 0.0008066 [-0.04349, 0.01578] (8) | no | -1.13 | -0.03 |

## Sampled against counted, per run (all vCPUs, per op)

| run | arm | mode | slot | event | lost | user sampled | user counted | user ratio | kernel sampled | kernel counted | kernel ratio | other-mode % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 49 | uring | rm1 | 1 | l2d_miss | 0 | 67 | 75 | 0.891 |  |  |  | 1.06 |
| 49 | uring | rm1 | 1 | dram_refill | 0 | 11 | 11 | 0.991 |  |  |  | 0.50 |
| 49 | uring | rm1 | 1 | cycles:u | 0 | 4434 | 4500 | 0.985 |  |  |  | 1.36 |
| 50 | uring2 | rm1 | 1 | l2d_miss | 0 | 74 | 77 | 0.954 |  |  |  | 0.84 |
| 50 | uring2 | rm1 | 1 | cycles:u | 0 | 4394 | 4445 | 0.989 |  |  |  | 1.07 |
| 50 | uring2 | rm1 | 1 | dram_refill | 0 | 12 | 12 | 0.999 |  |  |  | 0.04 |
| 51 | portable | rm1 | 1 | l2d_miss | 0 | 115 | 115 | 0.995 |  |  |  | 0.48 |
| 51 | portable | rm1 | 1 | dram_refill | 0 | 16 | 16 | 1.000 |  |  |  | 0.01 |
| 51 | portable | rm1 | 1 | cycles:u | 0 | 5620 | 5649 | 0.995 |  |  |  | 0.44 |
| 52 | uring2 | rm2 | 2 | l1d_miss | 0 | 145 | 147 | 0.989 |  |  |  | 1.08 |
| 52 | uring2 | rm2 | 2 | cycles:u | 0 | 4520 | 4609 | 0.981 |  |  |  | 1.87 |
| 53 | portable | rm2 | 2 | l1d_miss | 0 | 227 | 229 | 0.990 |  |  |  | 0.93 |
| 53 | portable | rm2 | 2 | cycles:u | 0 | 5683 | 5736 | 0.991 |  |  |  | 0.88 |
| 54 | uring | rm2 | 2 | l1d_miss | 0 | 142 | 144 | 0.989 |  |  |  | 1.02 |
| 54 | uring | rm2 | 2 | cycles:u | 0 | 4328 | 4402 | 0.983 |  |  |  | 1.66 |
| 55 | portable | rm1 | 3 | l2d_miss | 0 | 89 | 113 | 0.792 |  |  |  | 0.34 |
| 55 | portable | rm1 | 3 | dram_refill | 0 | 16 | 16 | 1.000 |  |  |  | 0.00 |
| 55 | portable | rm1 | 3 | cycles:u | 0 | 5550 | 5573 | 0.996 |  |  |  | 0.33 |
| 56 | uring | rm1 | 3 | l2d_miss | 0 | 75 | 78 | 0.961 |  |  |  | 0.61 |
| 56 | uring | rm1 | 3 | dram_refill | 0 | 14 | 14 | 1.019 |  |  |  | 0.05 |
| 56 | uring | rm1 | 3 | cycles:u | 0 | 5487 | 5419 | 1.013 |  |  |  | 0.65 |
| 57 | uring2 | rm1 | 3 | l2d_miss | 0 | 70 | 78 | 0.897 |  |  |  | 0.76 |
| 57 | uring2 | rm1 | 3 | dram_refill | 0 | 11 | 11 | 0.999 |  |  |  | 0.04 |
| 57 | uring2 | rm1 | 3 | cycles:u | 0 | 4343 | 4391 | 0.989 |  |  |  | 1.03 |
| 58 | portable | rm2 | 4 | l1d_miss | 0 | 222 | 229 | 0.967 |  |  |  | 0.91 |
| 58 | portable | rm2 | 4 | cycles:u | 0 | 5704 | 5761 | 0.990 |  |  |  | 0.87 |
| 59 | uring2 | rm2 | 4 | l1d_miss | 0 | 143 | 144 | 0.989 |  |  |  | 1.02 |
| 59 | uring2 | rm2 | 4 | cycles:u | 0 | 4396 | 4466 | 0.984 |  |  |  | 1.52 |
| 60 | uring | rm2 | 4 | l1d_miss | 0 | 146 | 148 | 0.990 |  |  |  | 0.98 |
| 60 | uring | rm2 | 4 | cycles:u | 0 | 4326 | 4410 | 0.981 |  |  |  | 1.83 |
| 61 | uring | rm1 | 5 | l2d_miss | 0 | 67 | 76 | 0.885 |  |  |  | 0.89 |
| 61 | uring | rm1 | 5 | dram_refill | 0 | 11 | 11 | 1.000 |  |  |  | 0.23 |
| 61 | uring | rm1 | 5 | cycles:u | 0 | 4448 | 4523 | 0.983 |  |  |  | 1.38 |
| 62 | portable | rm1 | 5 | l2d_miss | 0 | 108 | 118 | 0.918 |  |  |  | 0.40 |
| 62 | portable | rm1 | 5 | dram_refill | 0 | 16 | 16 | 0.999 |  |  |  | 0.02 |
| 62 | portable | rm1 | 5 | cycles:u | 0 | 5637 | 5669 | 0.994 |  |  |  | 0.52 |
| 63 | uring2 | rm1 | 5 | l2d_miss | 0 | 69 | 75 | 0.921 |  |  |  | 0.75 |
| 63 | uring2 | rm1 | 5 | dram_refill | 0 | 12 | 12 | 0.998 |  |  |  | 0.16 |
| 63 | uring2 | rm1 | 5 | cycles:u | 0 | 4362 | 4407 | 0.990 |  |  |  | 0.95 |
| 64 | uring2 | rm2 | 6 | l1d_miss | 0 | 142 | 144 | 0.991 |  |  |  | 0.82 |
| 64 | uring2 | rm2 | 6 | cycles:u | 0 | 4422 | 4500 | 0.983 |  |  |  | 1.70 |
| 65 | uring | rm2 | 6 | l1d_miss | 0 | 146 | 148 | 0.989 |  |  |  | 1.08 |
| 65 | uring | rm2 | 6 | cycles:u | 0 | 4377 | 4459 | 0.982 |  |  |  | 1.81 |
| 66 | portable | rm2 | 6 | l1d_miss | 0 | 223 | 226 | 0.987 |  |  |  | 1.30 |
| 66 | portable | rm2 | 6 | cycles:u | 0 | 5669 | 5727 | 0.990 |  |  |  | 0.92 |
| 67 | uring | rm1 | 7 | l2d_miss | 0 | 70 | 75 | 0.931 |  |  |  | 0.80 |
| 67 | uring | rm1 | 7 | dram_refill | 0 | 12 | 12 | 1.000 |  |  |  | 0.12 |
| 67 | uring | rm1 | 7 | cycles:u | 0 | 4419 | 4471 | 0.988 |  |  |  | 1.13 |
| 68 | uring2 | rm1 | 7 | l2d_miss | 0 | 72 | 76 | 0.957 |  |  |  | 0.82 |
| 68 | uring2 | rm1 | 7 | dram_refill | 0 | 13 | 13 | 0.999 |  |  |  | 0.06 |
| 68 | uring2 | rm1 | 7 | cycles:u | 0 | 4512 | 4575 | 0.986 |  |  |  | 1.30 |
| 69 | portable | rm1 | 7 | l2d_miss | 0 | 96 | 115 | 0.836 |  |  |  | 0.42 |
| 69 | portable | rm1 | 7 | dram_refill | 0 | 16 | 16 | 1.001 |  |  |  | 0.03 |
| 69 | portable | rm1 | 7 | cycles:u | 0 | 5589 | 5622 | 0.994 |  |  |  | 0.49 |
| 70 | uring2 | rm2 | 8 | l1d_miss | 0 | 146 | 148 | 0.988 |  |  |  | 1.20 |
| 70 | uring2 | rm2 | 8 | cycles:u | 0 | 4361 | 4453 | 0.979 |  |  |  | 2.01 |
| 71 | portable | rm2 | 8 | l1d_miss | 0 | 220 | 232 | 0.948 |  |  |  | 0.73 |
| 71 | portable | rm2 | 8 | cycles:u | 0 | 5690 | 5746 | 0.990 |  |  |  | 0.84 |
| 72 | uring | rm2 | 8 | l1d_miss | 0 | 147 | 151 | 0.972 |  |  |  | 1.28 |
| 72 | uring | rm2 | 8 | cycles:u | 0 | 4407 | 4504 | 0.979 |  |  |  | 2.12 |
| 73 | portable | rm1 | 9 | l2d_miss | 0 | 95 | 115 | 0.827 |  |  |  | 0.39 |
| 73 | portable | rm1 | 9 | dram_refill | 0 | 16 | 16 | 1.002 |  |  |  | 0.01 |
| 73 | portable | rm1 | 9 | cycles:u | 0 | 5491 | 5518 | 0.995 |  |  |  | 0.35 |
| 74 | uring | rm1 | 9 | l2d_miss | 0 | 70 | 77 | 0.919 |  |  |  | 0.81 |
| 74 | uring | rm1 | 9 | dram_refill | 0 | 12 | 12 | 0.997 |  |  |  | 0.33 |
| 74 | uring | rm1 | 9 | cycles:u | 0 | 4450 | 4499 | 0.989 |  |  |  | 1.03 |
| 75 | uring2 | rm1 | 9 | l2d_miss | 0 | 72 | 75 | 0.958 |  |  |  | 0.81 |
| 75 | uring2 | rm1 | 9 | cycles:u | 0 | 4459 | 4520 | 0.987 |  |  |  | 1.15 |
| 75 | uring2 | rm1 | 9 | dram_refill | 0 | 12 | 12 | 0.998 |  |  |  | 0.18 |
| 76 | portable | rm2 | 10 | l1d_miss | 0 | 219 | 222 | 0.986 |  |  |  | 1.21 |
| 76 | portable | rm2 | 10 | cycles:u | 0 | 5554 | 5604 | 0.991 |  |  |  | 0.79 |
| 77 | uring2 | rm2 | 10 | l1d_miss | 0 | 149 | 151 | 0.987 |  |  |  | 1.15 |
| 77 | uring2 | rm2 | 10 | cycles:u | 0 | 4317 | 4410 | 0.979 |  |  |  | 1.97 |
| 78 | uring | rm2 | 10 | l1d_miss | 0 | 144 | 145 | 0.992 |  |  |  | 0.78 |
| 78 | uring | rm2 | 10 | cycles:u | 0 | 4361 | 4440 | 0.982 |  |  |  | 1.71 |
| 79 | uring | rm1 | 11 | l2d_miss | 0 | 71 | 76 | 0.940 |  |  |  | 1.00 |
| 79 | uring | rm1 | 11 | dram_refill | 0 | 12 | 12 | 1.001 |  |  |  | 0.18 |
| 79 | uring | rm1 | 11 | cycles:u | 0 | 4421 | 4488 | 0.985 |  |  |  | 1.17 |
| 80 | portable | rm1 | 11 | l2d_miss | 0 | 104 | 114 | 0.910 |  |  |  | 0.35 |
| 80 | portable | rm1 | 11 | dram_refill | 0 | 16 | 16 | 1.000 |  |  |  | 0.04 |
| 80 | portable | rm1 | 11 | cycles:u | 0 | 5608 | 5645 | 0.993 |  |  |  | 0.53 |
| 81 | uring2 | rm1 | 11 | l2d_miss | 0 | 73 | 79 | 0.929 |  |  |  | 0.81 |
| 81 | uring2 | rm1 | 11 | dram_refill | 0 | 12 | 12 | 1.000 |  |  |  | 0.03 |
| 81 | uring2 | rm1 | 11 | cycles:u | 0 | 4415 | 4475 | 0.987 |  |  |  | 1.25 |
| 82 | uring2 | rm2 | 12 | l1d_miss | 0 | 144 | 145 | 0.991 |  |  |  | 0.79 |
| 82 | uring2 | rm2 | 12 | cycles:u | 0 | 4428 | 4502 | 0.984 |  |  |  | 1.62 |
| 83 | uring | rm2 | 12 | l1d_miss | 0 | 146 | 148 | 0.989 |  |  |  | 1.07 |
| 83 | uring | rm2 | 12 | cycles:u | 0 | 4451 | 4539 | 0.981 |  |  |  | 1.90 |
| 84 | portable | rm2 | 12 | l1d_miss | 0 | 225 | 227 | 0.992 |  |  |  | 0.80 |
| 84 | portable | rm2 | 12 | cycles:u | 0 | 5642 | 5691 | 0.991 |  |  |  | 0.82 |
| 85 | uring | rm1 | 13 | l2d_miss | 0 | 74 | 77 | 0.973 |  |  |  | 0.77 |
| 85 | uring | rm1 | 13 | dram_refill | 0 | 11 | 11 | 1.004 |  |  |  | 0.15 |
| 85 | uring | rm1 | 13 | cycles:u | 0 | 4394 | 4460 | 0.985 |  |  |  | 1.36 |
| 86 | uring2 | rm1 | 13 | l2d_miss | 0 | 73 | 76 | 0.955 |  |  |  | 0.91 |
| 86 | uring2 | rm1 | 13 | dram_refill | 0 | 12 | 12 | 1.000 |  |  |  | 0.14 |
| 86 | uring2 | rm1 | 13 | cycles:u | 0 | 4433 | 4501 | 0.985 |  |  |  | 1.42 |
| 87 | portable | rm1 | 13 | l2d_miss | 0 | 113 | 113 | 0.996 |  |  |  | 0.40 |
| 87 | portable | rm1 | 13 | dram_refill | 0 | 16 | 16 | 0.998 |  |  |  | 0.20 |
| 87 | portable | rm1 | 13 | cycles:u | 0 | 5640 | 5677 | 0.993 |  |  |  | 0.40 |
| 88 | uring2 | rm2 | 14 | l1d_miss | 0 | 145 | 147 | 0.990 |  |  |  | 0.97 |
| 88 | uring2 | rm2 | 14 | cycles:u | 0 | 4366 | 4450 | 0.981 |  |  |  | 1.85 |
| 89 | portable | rm2 | 14 | l1d_miss | 0 | 227 | 230 | 0.988 |  |  |  | 1.19 |
| 89 | portable | rm2 | 14 | cycles:u | 0 | 5640 | 5697 | 0.990 |  |  |  | 0.85 |
| 90 | uring | rm2 | 14 | l1d_miss | 0 | 147 | 148 | 0.989 |  |  |  | 1.05 |
| 90 | uring | rm2 | 14 | cycles:u | 0 | 4380 | 4466 | 0.981 |  |  |  | 1.88 |
| 91 | portable | rm1 | 15 | l2d_miss | 0 | 105 | 114 | 0.920 |  |  |  | 0.43 |
| 91 | portable | rm1 | 15 | dram_refill | 0 | 16 | 16 | 1.001 |  |  |  | 0.02 |
| 91 | portable | rm1 | 15 | cycles:u | 0 | 5706 | 5739 | 0.994 |  |  |  | 0.52 |
| 92 | uring | rm1 | 15 | l2d_miss | 0 | 76 | 77 | 0.990 |  |  |  | 0.94 |
| 92 | uring | rm1 | 15 | dram_refill | 0 | 11 | 12 | 0.999 |  |  |  | 0.04 |
| 92 | uring | rm1 | 15 | cycles:u | 0 | 4437 | 4501 | 0.986 |  |  |  | 1.33 |
| 93 | uring2 | rm1 | 15 | l2d_miss | 0 | 74 | 75 | 0.992 |  |  |  | 0.75 |
| 93 | uring2 | rm1 | 15 | dram_refill | 0 | 13 | 13 | 1.001 |  |  |  | 0.12 |
| 93 | uring2 | rm1 | 15 | cycles:u | 0 | 4423 | 4463 | 0.991 |  |  |  | 0.83 |
| 94 | portable | rm2 | 16 | l1d_miss | 0 | 226 | 230 | 0.985 |  |  |  | 1.39 |
| 94 | portable | rm2 | 16 | cycles:u | 0 | 5726 | 5792 | 0.989 |  |  |  | 1.09 |
| 95 | uring2 | rm2 | 16 | l1d_miss | 0 | 145 | 147 | 0.988 |  |  |  | 1.19 |
| 95 | uring2 | rm2 | 16 | cycles:u | 0 | 4374 | 4455 | 0.982 |  |  |  | 1.77 |
| 96 | uring | rm2 | 16 | l1d_miss | 0 | 148 | 150 | 0.988 |  |  |  | 1.20 |
| 96 | uring | rm2 | 16 | cycles:u | 0 | 4411 | 4517 | 0.976 |  |  |  | 2.30 |

- rm1: 66 of 72 ratios within 10% of 1 -> FAILS
- rm2: 48 of 48 ratios within 10% of 1 -> passes

## User cycles:u per op by function, rm1 runs ([.] rows, unscaled), rounds kept: 7 (slots 1,5,7,9,11,13,15)

counted cycles:u per op (perf stat, same runs, all vCPUs): portable - uring per round 1149, 1146, 1151, 1019, 1157, 1217, 1238 (median 1151); uring2 - uring -55, -116, 103, 21, -13, 41, -38

sampled [.] portable - uring per round: 1187, 1189, 1170, 1041, 1187, 1246, 1269

claimed rows: 90; claimed sum per round 1424, 1475, 1293, 1303, 1420, 1518, 1417 (median 1420); remainder (counted gap - claimed) per round -276, -329, -142, -284, -263, -301, -179 (median -276)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| driver: send | 1271 | 1905 | 625, 547, 726, 477, 500, 690, 716 | 625 | 80 | 648 |
| driver: completion | 432 | 919 | 418, 508, 482, 447, 493, 505, 487 | 487 | 84 | 532 |
| payload: copy | 741 | 870 | 191, 195, 91, 224, 174, 93, 82 | 174 | 69 | 176 |
| driver: other ringline | 1035 | 948 | -82, -138, -81, -153, -96, -5, -46 | -82 | 157 | -48 |
| driver: loop | 279 | 324 | 29, 63, 49, 42, 91, 57, 24 | 49 | 70 | 62 |
| other | 311 | 355 | 45, 106, 13, 38, 49, -7, 60 | 45 | 40 | 54 |
| app: bench-server | 312 | 276 | -22, -73, -93, -14, -23, -76, -36 | -36 | 63 | 0 |
| other dso: [vdso] | 38 | 23 | -18, -16, -16, -15, -7, -12, -13 | -15 | 12 | 0 |
| driver: clock | 15 | 13 | -0, -5, -4, -7, 0, -2, -8 | -4 | 11 | 0 |
| allocator | 4 | 8 | 0, 2, 4, 4, 6, 2, 3 | 3 | 2 | 5 |
| other dso: libsystemd-shared-257.so | 0 | 1 | 0, 1, -0, -0, 0, 0, 1 | 0 | 1 | 0 |
| other dso: rezolus | 0 | 0 | -0, -0, 0, 0, 0, -0, -0 | -0 | 0 | 0 |
| other dso: python3.13 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 | 0 | 2 | 0 |
| other dso: systemd-journald | 0 | 0 | 0, -0, 0, -0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: perf | 0 | 0 | -0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 1: 1149; 86%; 17%; driver; 5: 1146; 85%; 17%; driver; 7: 1151; 102%; 8%; driver; 9: 1019; 79%; 22%; driver; 11: 1157; 85%; 15%; driver; 13: 1217; 102%; 8%; driver; 15: 1238; 95%; 7%; driver

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 383 | 383 (383, 385, 366, 369, 365, 402, 400) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit_small_gather` | driver: send | 0 | 0 | 263 | 263 (277, 249, 263, 216, 206, 312, 308) | 0 | yes |
| worker | bench-server | `ringline::backend::portable::conn_io::forward_recv_buf_zero_copy` | driver: send | 0 | 0 | 252 | 252 (247, 252, 253, 246, 252, 254, 240) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHandler` | driver: completion | 206 | 200 | 0 | -206 (-218, -205, -206, -208, -191, -211, -198) | 23 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHand` | driver: completion | 0 | 0 | 194 | 194 (188, 194, 190, 194, 192, 215, 208) | 0 | yes |
| worker | libc.so.6 | `__memmove_avx_unaligned_erms` | payload: copy | 593 | 572 | 720 | 162 (170, 162, 81, 191, 180, 122, 75) | 71 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 145 | 145 (156, 152, 123, 140, 145, 153, 133) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 140 | 140 (151, 128, 112, 136, 140, 154, 142) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 122 | 122 (122, 120, 134, 122, 114, 119, 126) | 0 | yes |
| worker | bench-server | `<ringline::handler::SendBuilder>::submit_small_gather` | driver: send | 120 | 122 | 0 | -120 (-120, -114, -114, -129, -122, -120, -123) | 8 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 105 | 105 (111, 105, 93, 89, 90, 127, 126) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 101 | 103 | 0 | -101 (-97, -95, -101, -83, -102, -103, -101) | 19 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 85 | 91 | 0 | -85 (-85, -97, -104, -89, -79, -82, -84) | 17 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 76 | 76 (77, 76, 78, 75, 90, 70, 67) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 73 | 73 (91, 74, 65, 65, 71, 86, 73) | 0 | yes |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 67 | 64 | 0 | -67 (-65, -67, -54, -67, -69, -63, -68) | 19 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 67 | 67 (63, 67, 71, 70, 68, 56, 60) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 58 | 55 | 0 | -58 (-63, -59, -52, -58, -53, -45, -63) | 8 | yes |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::` | driver: completion | 134 | 149 | 76 | -58 (-78, -26, -41, -78, -63, -52, -58) | 59 |  |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit` | driver: send | 0 | 0 | 54 | 54 (53, 51, 54, 61, 59, 54, 48) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 53 | 53 (53, 51, 55, 64, 60, 39, 46) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 52 | 48 | 0 | -52 (-46, -52, -51, -57, -45, -53, -66) | 27 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::guard` | driver: send | 0 | 0 | 52 | 52 (44, 52, 48, 59, 54, 41, 57) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::forward_recv_buf` | driver: send | 336 | 350 | 292 | -48 (-48, -53, 65, -47, -54, -67, -21) | 42 |  |
| worker | bench-server | `<ringline::handler::SendBuilder>::guard` | driver: send | 46 | 44 | 0 | -46 (-40, -52, -51, -46, -46, -42, -47) | 9 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 46 | 46 (46, 48, 41, 42, 61, 51, 39) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::sqe::Sqe>::encode` | driver: completion | 82 | 95 | 34 | -45 (-56, -45, -39, -50, -38, -32, -51) | 20 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 39 | 41 | 0 | -39 (-53, -48, -37, -44, -39, -38, -36) | 10 | yes |
| worker | bench-server | `<bytes::bytes_mut::BytesMut>::split_to` | other | 117 | 123 | 152 | 38 (38, 80, 8, 44, 35, 4, 42) | 16 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHandler` | driver: loop | 37 | 32 | 0 | -37 (-48, -40, -31, -34, -32, -42, -37) | 18 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::record_arrival` | driver: other ringline | 36 | 29 | 0 | -36 (-37, -31, -37, -41, -36, -28, -28) | 17 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::record_arrival` | driver: other ringline | 0 | 0 | 34 | 34 (39, 35, 32, 27, 34, 31, 39) | 0 | yes |
| worker | bench-server | `<ringline::buffer::send_copy::SendCopyPool>::copy_in_gather` | driver: send | 137 | 138 | 163 | 34 (34, 10, 54, -4, -20, 51, 56) | 37 |  |
| worker | bench-server | `<ringline::guard::GuardBox as core::ops::drop::Drop>::drop` | driver: send | 0 | 0 | 33 | 33 (35, 33, 43, 33, 31, 31, 28) | 0 | yes |
| worker | bench-server | `<bench_server::run_ringline::ForwardEchoHandler as ringline::runtime::handler::AsyncEventHandler>::o` | app: bench-server | 288 | 275 | 254 | -32 (-18, -69, -88, -8, -19, -63, -32) | 60 |  |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHand` | driver: loop | 0 | 0 | 32 | 32 (30, 41, 32, 30, 38, 35, 31) | 0 | yes |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 93 | 92 | 61 | -32 (-34, -29, -22, -36, -31, -32, -38) | 15 | yes |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::attach_received` | driver: other ringline | 282 | 290 | 266 | -29 (2, -9, -32, -34, -29, -12, -33) | 25 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sends_outstanding` | driver: send | 0 | 0 | 29 | 29 (29, 26, 22, 21, 29, 33, 30) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::submit_or_queue` | driver: other ringline | 27 | 30 | 0 | -27 (-43, -24, -21, -32, -27, -26, -30) | 11 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued_inner` | driver: send | 26 | 25 | 0 | -26 (-29, -24, -24, -30, -28, -26, -26) | 4 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 36 | 34 | 59 | 25 (14, 25, 17, 25, 24, 28, 27) | 11 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 105 | 107 | 85 | -24 (-24, -34, -28, -7, 13, -35, 11) | 21 |  |
| worker | bench-server | `<ringline::handler::SendBuilder>::submit` | driver: send | 22 | 22 | 0 | -22 (-22, -22, -14, -21, -24, -31, -20) | 8 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::complete` | driver: send | 40 | 35 | 20 | -20 (-29, -10, -17, -29, -25, -14, -20) | 14 | yes |
| worker | bench-server | `core::ptr::drop_glue::<[core::option::Option<ringline::guard::GuardBox>; 8: usize]>` | driver: send | 14 | 15 | 34 | 18 (16, 20, 35, 18, 17, 13, 23) | 6 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 17 | 17 (18, 16, 15, 17, 11, 23, 22) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::defer_finalize_close` | driver: other ringline | 17 | 21 | 0 | -17 (-12, -22, -16, -18, -17, -17, -15) | 9 | yes |
| worker | bench-server | `ringline::guard::guard_as_bytes::<ringline::backend::portable::conn_io::AccumulatorGuard>` | driver: other ringline | 0 | 0 | 15 | 15 (11, 13, 14, 15, 18, 17, 16) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHand` | driver: loop | 0 | 0 | 14 | 14 (14, 19, 8, 13, 14, 15, 19) | 0 | yes |
| worker | libc.so.6 | `__memmove_avx_unaligned` | payload: copy | 21 | 21 | 32 | 14 (17, 14, 14, 16, 2, 2, 12) | 9 | yes |
| worker | bench-server | `ringline::guard::guard_as_bytes::<ringline::backend::uring::conn_io::AccumulatorGuard>` | driver: other ringline | 13 | 15 | 0 | -13 (-18, -13, -19, -15, -13, -13, -13) | 5 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 33 | 25 | 19 | -13 (-11, -9, -14, -13, -18, -10, -17) | 22 |  |
| worker | bench-server | `<ringline::runtime::io::SendCompletion as core::ops::drop::Drop>::drop` | driver: send | 20 | 15 | 7 | -13 (-8, -13, -14, -11, -15, -20, -7) | 9 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::free_index` | driver: send | 38 | 35 | 51 | 12 (17, 12, 11, 8, 11, 16, 23) | 8 | yes |
| worker | bench-server | `ringline::runtime::io::arrival_mark` | driver: other ringline | 13 | 13 | 23 | 11 (13, 5, 11, 1, 2, 12, 14) | 6 | yes |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::forward_echo_loop::{closure#0}::{` | driver: other ringline | 100 | 98 | 109 | 11 (20, -4, 21, -5, 11, 13, 3) | 14 |  |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::data` | driver: other ringline | 24 | 26 | 17 | -11 (-6, -13, 3, -11, -8, -13, -16) | 5 |  |
| worker | [vdso] | `0x0000000000000cde` | other dso: [vdso] | 29 | 23 | 18 | -11 (-14, -13, -11, -14, -6, -10, -9) | 13 |  |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::start_recv` | driver: loop | 0 | 0 | 10 | 10 (10, 6, 10, 10, 9, 14, 9) | 0 | yes |

## User l2d_miss per op by function, rm1 runs ([.] rows, unscaled), rounds kept: 7 (slots 1,5,7,9,11,13,15)

counted l2d_miss per op (perf stat, same runs, all vCPUs): portable - uring per round 40, 42, 40, 38, 39, 36, 37 (median 39); uring2 - uring 2, -1, 1, -1, 3, -0, -2

sampled [.] portable - uring per round: 47, 41, 27, 25, 33, 38, 29

claimed rows: 106; claimed sum per round 45, 41, 27, 27, 33, 38, 30 (median 33); remainder (counted gap - claimed) per round -5, 1, 13, 12, 5, -2, 7 (median 5)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| driver: send | 23 | 39 | 21, 18, 14, 13, 16, 16, 14 | 16 | 2 | 16 |
| driver: completion | 10 | 17 | 9, 9, 6, 6, 7, 9, 8 | 8 | 1 | 8 |
| payload: copy | 10 | 16 | 9, 7, 4, 5, 5, 7, 3 | 5 | 1 | 5 |
| other | 4 | 7 | 3, 3, 1, 1, 2, 2, 2 | 2 | 1 | 2 |
| driver: loop | 3 | 5 | 2, 2, 1, 1, 2, 2, 1 | 2 | 2 | 2 |
| app: bench-server | 4 | 5 | 2, 1, 1, 1, 1, 1, 1 | 1 | 1 | 1 |
| driver: other ringline | 15 | 15 | 2, 1, -0, -2, -0, 1, 0 | 0 | 2 | 0 |
| allocator | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| driver: clock | 0 | 0 | 0, -0, -0, -0, -0, -0, -0 | -0 | 0 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 0 | 0, -0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: [vdso] | 1 | 1 | 0, 0, -0, -0, 0, 0, -0 | 0 | 0 | 0 |
| other dso: rezolus | 0 | 0 | 0, 0, 0, -0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: python3.13 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: perf | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: sleep | 0 | 0 | 0, 0, -0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 1: 40; 87%; 22%; driver; 5: 42; 70%; 18%; driver; 7: 40; 52%; 9%; driver; 9: 38; 46%; 13%; Indeterminate; 11: 39; 64%; 13%; driver; 13: 36; 78%; 18%; driver; 15: 37; 61%; 9%; driver

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 9 | 9 (9, 9, 8, 7, 8, 10, 9) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit_small_gather` | driver: send | 0 | 0 | 8 | 8 (9, 8, 8, 8, 8, 9, 8) | 0 | yes |
| worker | libc.so.6 | `__memmove_avx_unaligned_erms` | payload: copy | 8 | 8 | 13 | 5 (7, 6, 3, 5, 5, 6, 3) | 1 | yes |
| worker | bench-server | `ringline::backend::portable::conn_io::forward_recv_buf_zero_copy` | driver: send | 0 | 0 | 4 | 4 (5, 4, 4, 4, 4, 4, 4) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHandler` | driver: completion | 4 | 4 | 0 | -4 (-4, -4, -4, -4, -4, -4, -4) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHand` | driver: completion | 0 | 0 | 4 | 4 (4, 4, 3, 3, 4, 4, 4) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 3 | 3 (3, 3, 3, 2, 3, 4, 3) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 3 | 3 (3, 3, 3, 3, 3, 3, 3) | 0 | yes |
| worker | bench-server | `<ringline::handler::SendBuilder>::submit_small_gather` | driver: send | 3 | 3 | 0 | -3 (-3, -3, -3, -3, -3, -3, -3) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 2 | 2 (3, 2, 2, 2, 2, 3, 3) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::` | driver: completion | 3 | 4 | 1 | -2 (-2, -2, -2, -2, -2, -2, -2) | 1 | yes |
| worker | bench-server | `<ringline::buffer::send_copy::SendCopyPool>::copy_in_gather` | driver: send | 3 | 3 | 5 | 2 (3, 3, 2, 2, 2, 2, 1) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::forward_recv_buf` | driver: send | 5 | 5 | 3 | -2 (-2, -2, -1, -1, -2, -2, -2) | 1 | yes |
| worker | bench-server | `<ringline::backend::uring::sqe::Sqe>::encode` | driver: completion | 2 | 2 | 0 | -2 (-1, -1, -2, -1, -2, -2, -2) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -2) | 0 | yes |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -2) | 0 | yes |
| worker | bench-server | `<bench_server::run_ringline::ForwardEchoHandler as ringline::runtime::handler::AsyncEventHandler>::o` | app: bench-server | 3 | 3 | 4 | 1 (2, 1, 1, 1, 1, 1, 1) | 1 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::submit_or_queue` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<bytes::bytes_mut::BytesMut>::split_to` | other | 2 | 2 | 3 | 1 (1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::guard` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sends_outstanding` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::handler::SendBuilder>::guard` | driver: send | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::forward_echo_loop::{closure#0}::{` | driver: other ringline | 1 | 1 | 2 | 1 (1, 1, 1, 0, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHand` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 0, 0, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::complete` | driver: send | 1 | 1 | 0 | -1 (-0, -0, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 1 | 1 (0, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 0, 0, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued_inner` | driver: send | 1 | 1 | 0 | -1 (-1, -0, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHandler` | driver: loop | 1 | 0 | 0 | -1 (-1, -1, -0, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::record_arrival` | driver: other ringline | 1 | 0 | 0 | -1 (-1, -0, -1, -1, -0, -0, -1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 1 | 1 (1, 1, 0, 0, 0, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::record_arrival` | driver: other ringline | 0 | 0 | 1 | 1 (1, 1, 1, 0, 0, 1, 1) | 0 | yes |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 2 | 2 | 1 | -0 (-0, -0, -1, -0, -0, -0, -1) | 0 | yes |
| worker | bench-server | `<ringline::guard::GuardBox as core::ops::drop::Drop>::drop` | driver: send | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::detach_for_recv` | driver: other ringline | 0 | 0 | 1 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::defer_finalize_close` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::free_index` | driver: send | 1 | 1 | 1 | 0 (1, 1, 0, 0, 1, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::handler::SendBuilder>::submit` | driver: send | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::buffer::send_copy::SendCopyPool>::release` | driver: send | 1 | 1 | 1 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | libc.so.6 | `__memset_avx2_unaligned_erms` | payload: copy | 2 | 2 | 2 | 0 (1, 1, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHand` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `ringline::guard::guard_as_bytes::<ringline::backend::portable::conn_io::AccumulatorGuard>` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `ringline::guard::guard_as_bytes::<ringline::backend::uring::conn_io::AccumulatorGuard>` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | libc.so.6 | `__memmove_avx_unaligned` | payload: copy | 0 | 0 | 1 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued` | driver: send | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `ringline::runtime::io::arrival_mark` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::PendingSend>::unsent` | driver: send | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::SendCompletion as core::ops::drop::Drop>::drop` | driver: send | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 1 | 1 | 1 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |

## User dram_refill per op by function, rm1 runs ([.] rows, unscaled), rounds kept: 7 (slots 1,5,7,9,11,13,15)

counted dram_refill per op (perf stat, same runs, all vCPUs): portable - uring per round 4, 4, 4, 4, 4, 4, 4 (median 4); uring2 - uring 0, 1, 1, -0, 1, 0, 1

sampled [.] portable - uring per round: 5, 4, 4, 4, 4, 4, 4

claimed rows: 62; claimed sum per round 5, 5, 5, 5, 5, 4, 5 (median 5); remainder (counted gap - claimed) per round -1, -1, -1, -1, -1, -0, -1 (median -1)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| driver: send | 2 | 6 | 4, 4, 4, 4, 4, 4, 4 | 4 | 1 | 4 |
| driver: completion | 2 | 2 | 1, 0, 0, 1, 0, 1, 0 | 0 | 0 | 0 |
| driver: other ringline | 4 | 4 | 0, -0, -0, 0, -0, -1, -1 | -0 | 1 | 0 |
| payload: copy | 1 | 1 | -0, -0, -0, -0, -0, 0, 0 | -0 | 0 | 0 |
| driver: loop | 1 | 1 | 0, 0, -0, 0, 0, -0, -0 | 0 | 0 | 0 |
| app: bench-server | 0 | 0 | -0, -0, -0, -0, -0, 0, -0 | -0 | 0 | 0 |
| other | 1 | 1 | -0, 0, 0, 0, 0, -0, 0 | 0 | 0 | 0 |
| other dso: [vdso] | 0 | 0 | -0, -0, -0, -0, -0, 0, 0 | -0 | 0 | 0 |
| driver: clock | 0 | 0 | -0, -0, 0, -0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: rezolus | 0 | 0 | -0, 0, 0, -0, -0, -0, -0 | -0 | 0 | 0 |
| allocator | 0 | 0 | 0, -0, -0, -0, -0, 0, 0 | -0 | 0 | 0 |
| other dso: systemd-journald | 0 | 0 | 0, 0, 0, 0, 0, 0, -0 | 0 | 0 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: perf | 0 | 0 | 0, 0, 0, 0, -0, 0, 0 | 0 | 0 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 1: 4; 108%; -2%; driver; 5: 4; 102%; -5%; driver; 7: 4; 107%; -4%; driver; 9: 4; 109%; -6%; driver; 11: 4; 104%; -4%; driver; 13: 4; 88%; 11%; driver; 15: 4; 97%; 2%; driver

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::forward_recv_buf` | driver: send | 1 | 1 | 3 | 2 (2, 2, 2, 2, 2, 1, 2) | 0 | yes |
| worker | bench-server | `ringline::backend::portable::conn_io::forward_recv_buf_zero_copy` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 0, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::` | driver: completion | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit_small_gather` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 0 | 0 (0, 0, 1, 0, 1, 1, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::sqe::Sqe>::encode` | driver: completion | 0 | 1 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHand` | driver: completion | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHandler` | driver: completion | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `core::ptr::drop_glue::<[core::option::Option<ringline::guard::GuardBox>; 8: usize]>` | driver: send | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::guard::GuardBox as core::ops::drop::Drop>::drop` | driver: send | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::handler::SendBuilder>::submit_small_gather` | driver: send | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit` | driver: send | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<bytes::bytes_mut::BytesMut>::reserve_inner` | other | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 |  |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::detach_for_recv` | driver: other ringline | 1 | 1 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 |  |
| worker | libc.so.6 | `__memmove_avx_unaligned_erms` | payload: copy | 1 | 1 | 1 | -0 (-0, -0, -0, -0, -0, 0, 0) | 0 |  |
| worker | bench-server | `<bench_server::run_ringline::ForwardEchoHandler as ringline::runtime::handler::AsyncEventHandler>::o` | app: bench-server | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, 0, -0) | 0 |  |
| worker | bench-server | `bytes::bytes_mut::shared_v_drop` | other | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::runtime::task::TaskSlab>::park` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::handler::SendBuilder>::guard` | driver: send | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `core::ptr::drop_glue::<core::option::Option<ringline::backend::uring::driver::DirectRecv>>` | other | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 |  |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::guard` | driver: send | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::reclaim` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 |  |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::start_recv` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::record_arrival` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::buffer::send_copy::SendCopyPool>::copy_in_gather` | driver: send | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 |  |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::record_arrival` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ring::Ring>::submit_recv_direct` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `ringline::guard::guard_drop::<ringline::backend::portable::conn_io::AccumulatorGuard>` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::attach_received` | driver: other ringline | 1 | 1 | 1 | 0 (0, 0, 0, -0, 0, 0, 0) | 0 |  |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 |  |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::submit_or_queue` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `ringline::runtime::io::park_recv` | driver: other ringline | 0 | 0 | 0 | -0 (0, -0, -0, 0, -0, -0, -0) | 0 |  |
| worker | bench-server | `<ringline::handler::SendBuilder>::submit` | driver: send | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 |  |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::data` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, 0, -0, -0, -0) | 0 |  |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, 0) | 0 |  |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHandler` | driver: loop | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 |  |
| worker | bench-server | `ringline::guard::guard_as_bytes::<ringline::backend::portable::conn_io::AccumulatorGuard>` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `bench_server::run_ringline::resend_refused::{closure#0}` | app: bench-server | 0 | 0 | 0 | -0 (0, -0, 0, -0, -0, -0, -0) | 0 |  |
| worker | bench-server | `ringline::guard::guard_as_bytes::<ringline::backend::uring::conn_io::AccumulatorGuard>` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::forward_recv_over_cap` | driver: other ringline | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, -0, -0) | 0 |  |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::compact_at_message_start` | driver: other ringline | 0 | 0 | 0 | -0 (0, -0, -0, 0, -0, -0, -0) | 0 |  |
| worker | bench-server | `ringline::runtime::waker::current_worker` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::connection::ConnectionTable>::get_mut` | driver: other ringline | 0 | 0 | 0 | -0 (0, -0, -0, -0, -0, -0, -0) | 0 |  |
| worker | libc.so.6 | `__memset_avx2_unaligned_erms` | payload: copy | 0 | 0 | 0 | -0 (-0, -0, -0, -0, -0, 0, 0) | 0 |  |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `ringline::runtime::io::arrival_mark` | driver: other ringline | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 |  |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHand` | driver: loop | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `core::ptr::drop_glue::<ringline::runtime::task::TaskSlot>` | other | 0 | 0 | 0 | 0 (0, 0, 0, 0, 0, 0, 0) | 0 | yes |

## User cycles:u per op by function, rm2 runs ([.] rows, unscaled), rounds kept: 8 (slots 2,4,6,8,10,12,14,16)

counted cycles:u per op (perf stat, same runs, all vCPUs): portable - uring per round 1334, 1351, 1268, 1242, 1164, 1152, 1231, 1274 (median 1255); uring2 - uring 207, 57, 41, -51, -29, -37, -16, -62

sampled [.] portable - uring per round: 1355, 1377, 1292, 1283, 1193, 1191, 1259, 1315

claimed rows: 96; claimed sum per round 1444, 1368, 1344, 1400, 1297, 1303, 1368, 1353 (median 1360); remainder (counted gap - claimed) per round -110, -17, -76, -157, -133, -151, -137, -78 (median -122)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| driver: completion | 380 | 906 | 530, 494, 531, 525, 507, 514, 544, 573 | 527 | 45 | 543 |
| driver: send | 1209 | 1709 | 615, 477, 480, 461, 585, 650, 460, 508 | 494 | 91 | 511 |
| payload: copy | 709 | 909 | 199, 241, 238, 238, 216, 144, 172, 212 | 214 | 66 | 207 |
| driver: loop | 318 | 411 | 98, 100, 94, 110, 25, 61, 100, 65 | 96 | 45 | 112 |
| driver: other ringline | 1007 | 948 | -50, 1, -58, -35, -74, -124, 21, -103 | -54 | 67 | -57 |
| app: bench-server | 364 | 321 | -50, 4, -11, -99, -37, -60, -66, 37 | -43 | 91 | 0 |
| other | 337 | 373 | 13, 67, 27, 93, -11, 13, 44, 35 | 31 | 26 | 39 |
| other dso: [vdso] | 41 | 28 | -4, -13, -15, -13, -12, -15, -16, -15 | -14 | 14 | -12 |
| allocator | 7 | 16 | 11, 11, 6, 4, 5, 12, 5, 5 | 6 | 7 | 5 |
| driver: clock | 18 | 14 | -5, -4, 0, -3, -11, -6, -5, -2 | -4 | 7 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 1 | 0, -0, 0, 1, -1, 0, 0, -0 | 0 | 1 | 0 |
| other dso: rezolus | 0 | 0 | -1, -0, 1, 0, 0, 1, -0, 0 | 0 | 1 | 0 |
| other dso: perf | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: systemd-journald | 0 | 0 | 0, 0, -0, 0, -0, 0, 0, -0 | 0 | 0 | 0 |
| other dso: libselinux.so.1 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 2: 1334; 89%; 15%; driver; 4: 1351; 79%; 18%; driver; 6: 1268; 83%; 19%; driver; 8: 1242; 85%; 19%; driver; 10: 1164; 89%; 19%; driver; 12: 1152; 95%; 13%; driver; 14: 1231; 91%; 14%; driver; 16: 1274; 82%; 17%; driver

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 342 | 342 (358, 326, 341, 352, 344, 319, 329, 356) | 0 | yes |
| worker | bench-server | `ringline::backend::portable::conn_io::forward_recv_buf_zero_copy` | driver: send | 0 | 0 | 261 | 261 (268, 243, 257, 263, 260, 265, 273, 258) | 0 | yes |
| worker | libc.so.6 | `__memmove_avx_unaligned_erms` | payload: copy | 571 | 567 | 751 | 198 (191, 213, 206, 202, 194, 108, 162, 203) | 84 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit_small_gather` | driver: send | 0 | 0 | 198 | 198 (239, 162, 188, 155, 219, 200, 201, 196) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 192 | 192 (233, 169, 189, 160, 254, 217, 179, 196) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHandler` | driver: completion | 189 | 194 | 0 | -189 (-180, -201, -185, -187, -174, -192, -198, -190) | 20 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHand` | driver: completion | 0 | 0 | 182 | 182 (178, 164, 189, 177, 160, 198, 188, 186) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 143 | 143 (145, 157, 137, 164, 114, 134, 167, 140) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 121 | 121 (126, 123, 140, 132, 120, 109, 120, 117) | 0 | yes |
| worker | bench-server | `<ringline::handler::SendBuilder>::submit_small_gather` | driver: send | 119 | 117 | 0 | -119 (-128, -130, -106, -120, -140, -93, -118, -118) | 21 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 101 | 98 | 0 | -101 (-104, -104, -104, -94, -96, -98, -98, -118) | 19 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 89 | 89 (81, 100, 88, 99, 93, 83, 90, 85) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 86 | 86 (97, 76, 85, 78, 89, 87, 82, 87) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 83 | 85 | 0 | -83 (-81, -79, -85, -103, -74, -92, -81, -93) | 24 | yes |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::forward_recv_buf` | driver: send | 336 | 338 | 268 | -71 (-68, -24, -83, -50, -68, -74, -77, -84) | 20 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 66 | 66 (59, 74, 63, 58, 66, 67, 76, 70) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 62 | 62 (63, 66, 57, 62, 66, 61, 61, 64) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 61 | 65 | 0 | -61 (-59, -64, -60, -70, -59, -62, -59, -70) | 15 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 57 | 57 (49, 58, 55, 63, 46, 55, 62, 63) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit` | driver: send | 0 | 0 | 57 | 57 (55, 67, 56, 67, 56, 58, 51, 57) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 56 | 56 (58, 56, 56, 52, 73, 62, 45, 54) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHand` | driver: loop | 0 | 0 | 55 | 55 (53, 55, 53, 56, 36, 57, 56, 56) | 0 | yes |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 54 | 59 | 0 | -54 (-54, -55, -61, -50, -56, -51, -54, -63) | 15 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 51 | 57 | 0 | -51 (-54, -47, -53, -58, -50, -49, -51, -46) | 22 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::guard` | driver: send | 0 | 0 | 50 | 50 (48, 55, 49, 61, 44, 50, 51, 50) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 45 | 38 | 0 | -45 (-30, -40, -32, -46, -45, -48, -45, -47) | 14 | yes |
| worker | bench-server | `<bench_server::run_ringline::ForwardEchoHandler as ringline::runtime::handler::AsyncEventHandler>::o` | app: bench-server | 342 | 340 | 298 | -45 (-54, 12, -16, -90, -39, -51, -59, 43) | 94 |  |
| worker | bench-server | `<ringline::handler::SendBuilder>::guard` | driver: send | 44 | 42 | 0 | -44 (-42, -43, -45, -50, -48, -42, -43, -48) | 10 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHandler` | driver: loop | 42 | 41 | 0 | -42 (-41, -37, -48, -43, -47, -43, -41, -39) | 14 | yes |
| worker | bench-server | `<bytes::bytes_mut::BytesMut>::split_to` | other | 129 | 123 | 167 | 39 (15, 64, 32, 78, 21, 36, 41, 47) | 15 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::record_arrival` | driver: other ringline | 35 | 30 | 0 | -35 (-34, -23, -39, -45, -34, -32, -35, -35) | 16 | yes |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 79 | 83 | 52 | -32 (-35, -34, -28, -17, -29, -37, -34, -7) | 21 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::record_arrival` | driver: other ringline | 0 | 0 | 30 | 30 (27, 37, 33, 28, 34, 30, 29, 28) | 0 | yes |
| worker | bench-server | `<ringline::guard::GuardBox as core::ops::drop::Drop>::drop` | driver: send | 0 | 0 | 26 | 26 (22, 37, 29, 26, 23, 25, 31, 24) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued_inner` | driver: send | 23 | 24 | 0 | -23 (-20, -30, -24, -17, -25, -24, -22, -18) | 10 | yes |
| worker | bench-server | `<ringline::handler::SendBuilder>::submit` | driver: send | 22 | 25 | 0 | -22 (-22, -22, -22, -23, -26, -17, -18, -29) | 10 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::submit_or_queue` | driver: other ringline | 22 | 30 | 0 | -22 (-34, -24, -21, -19, -26, -20, -14, -23) | 16 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sends_outstanding` | driver: send | 0 | 0 | 21 | 21 (28, 17, 26, 16, 23, 27, 18, 20) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::sqe::Sqe>::encode` | driver: completion | 69 | 73 | 45 | -21 (-20, -30, -30, -21, -41, -18, -8, -11) | 20 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHand` | driver: loop | 0 | 0 | 21 | 21 (23, 27, 23, 27, 13, 16, 18, 16) | 0 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 104 | 107 | 82 | -20 (-18, -11, -35, -21, -10, 10, -37, -40) | 24 |  |
| worker | bench-server | `core::ptr::drop_glue::<[core::option::Option<ringline::guard::GuardBox>; 8: usize]>` | driver: send | 13 | 14 | 30 | 18 (14, 22, 19, 18, 15, 14, 20, 18) | 15 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_hangups` | driver: loop | 0 | 0 | 17 | 17 (24, 20, 16, 16, 20, 17, 16, 17) | 0 | yes |
| worker | bench-server | `ringline::guard::guard_as_bytes::<ringline::backend::uring::conn_io::AccumulatorGuard>` | driver: other ringline | 16 | 17 | 0 | -16 (-22, -15, -13, -15, -13, -18, -18, -22) | 6 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 35 | 32 | 20 | -16 (-9, -17, -12, -16, -27, -16, -16, -18) | 9 | yes |
| worker | bench-server | `ringline::guard::guard_as_bytes::<ringline::backend::portable::conn_io::AccumulatorGuard>` | driver: other ringline | 0 | 0 | 16 | 16 (13, 15, 16, 17, 17, 18, 18, 16) | 0 | yes |
| worker | libc.so.6 | `__memset_avx2_unaligned_erms` | payload: copy | 118 | 122 | 130 | 16 (-0, 17, 17, 17, 14, 22, 5, 0) | 16 |  |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 15 | 15 (19, 12, 15, 16, 13, 13, 16, 16) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::defer_finalize_close` | driver: other ringline | 15 | 16 | 0 | -15 (-12, -17, -18, -16, -11, -16, -15, -12) | 10 | yes |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 39 | 37 | 25 | -14 (-16, -4, -29, -18, -8, -14, -6, -14) | 13 | yes |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 51 | 51 | 38 | -13 (-13, -13, -19, -2, -17, -15, -6, -9) | 6 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::complete` | driver: send | 35 | 34 | 20 | -12 (-11, -27, -25, -11, -13, -8, -17, -8) | 10 | yes |
| worker | [vdso] | `0x0000000000000cde` | other dso: [vdso] | 33 | 30 | 21 | -12 (-7, -10, -12, -13, -12, -8, -15, -12) | 10 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::free_index` | driver: send | 33 | 35 | 45 | 11 (12, 21, 15, 9, 10, 13, 9, 11) | 12 |  |
| worker | bench-server | `<ringline::runtime::io::SendCompletion as core::ops::drop::Drop>::drop` | driver: send | 17 | 16 | 5 | -11 (-11, -18, -11, -11, -15, -9, -15, -9) | 8 | yes |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::` | driver: completion | 109 | 122 | 97 | -11 (-22, -13, -3, -21, -18, -9, -8, 0) | 26 |  |
| worker | bench-server | `<ringline::backend::portable::driver::PendingSend>::unsent` | driver: send | 0 | 0 | 11 | 11 (11, 10, 11, 13, 19, 13, 8, 8) | 0 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::get_or_init` | other | 25 | 28 | 14 | -11 (-8, -11, -12, -7, -17, -12, -10, -8) | 13 |  |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::start_recv` | driver: loop | 0 | 0 | 11 | 11 (10, 10, 11, 13, 7, 12, 9, 12) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: loop | 0 | 0 | 10 | 10 (15, 11, 10, 10, 10, 8, 13, 10) | 0 | yes |

## User l1d_miss per op by function, rm2 runs ([.] rows, unscaled), rounds kept: 8 (slots 2,4,6,8,10,12,14,16)

counted l1d_miss per op (perf stat, same runs, all vCPUs): portable - uring per round 85, 82, 79, 81, 77, 79, 82, 80 (median 81); uring2 - uring 3, -4, -4, -3, 6, -3, -2, -3

sampled [.] portable - uring per round: 85, 76, 77, 73, 76, 79, 80, 79

claimed rows: 102; claimed sum per round 85, 80, 82, 78, 77, 81, 84, 83 (median 82); remainder (counted gap - claimed) per round 0, 2, -3, 3, -0, -2, -2, -3 (median -1)

| group | uring | portable | portable - uring per round | median | floor max abs(uring2 - uring) | claimed rows' sum (median) |
|---|---|---|---|---|---|---|
| driver: send | 46 | 82 | 38, 36, 36, 36, 36, 38, 36, 35 | 36 | 3 | 37 |
| driver: completion | 17 | 36 | 19, 19, 18, 19, 18, 18, 20, 20 | 19 | 2 | 19 |
| payload: copy | 21 | 35 | 15, 14, 14, 13, 14, 13, 15, 14 | 14 | 3 | 14 |
| app: bench-server | 11 | 14 | 2, 4, 4, 0, 3, 4, 3, 7 | 3 | 3 | 4 |
| other | 11 | 14 | 4, 3, 3, 4, 2, 3, 3, 3 | 3 | 1 | 3 |
| driver: loop | 11 | 13 | 5, 2, 3, 1, 2, 3, 2, 2 | 2 | 2 | 4 |
| driver: other ringline | 28 | 28 | 1, -2, -1, -1, 1, 0, 1, -1 | -0 | 4 | 0 |
| allocator | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |
| other dso: [vdso] | 1 | 1 | 0, -0, -0, -0, -0, -0, -0, -0 | -0 | 0 | 0 |
| driver: clock | 1 | 1 | -0, -0, 0, -0, -0, -0, -0, -0 | -0 | 0 | 0 |
| other dso: perf | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 | 0 | 0 | 0 |

per round (slot: counted gap; driver share; payload share; majority): 2: 85; 74%; 17%; driver; 4: 82; 68%; 17%; driver; 6: 79; 72%; 18%; driver; 8: 81; 68%; 16%; driver; 10: 77; 72%; 18%; driver; 12: 79; 74%; 16%; driver; 14: 82; 72%; 19%; driver; 16: 80; 68%; 17%; driver

| class | dso | symbol | group | uring | uring2 | portable | portable - uring (per round) | floor | claimed |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 15 | 15 (15, 15, 14, 14, 14, 14, 15, 15) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 14 | 14 (14, 14, 13, 13, 14, 14, 14, 14) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit_small_gather` | driver: send | 0 | 0 | 13 | 13 (14, 13, 14, 13, 13, 13, 14, 13) | 0 | yes |
| worker | libc.so.6 | `__memmove_avx_unaligned_erms` | payload: copy | 16 | 16 | 28 | 12 (12, 12, 12, 11, 13, 11, 13, 12) | 3 | yes |
| worker | bench-server | `ringline::backend::portable::conn_io::forward_recv_buf_zero_copy` | driver: send | 0 | 0 | 10 | 10 (10, 9, 10, 9, 9, 10, 10, 9) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHandler` | driver: completion | 6 | 6 | 0 | -6 (-6, -6, -6, -6, -6, -5, -6, -6) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHand` | driver: completion | 0 | 0 | 6 | 6 (7, 6, 6, 6, 6, 6, 6, 6) | 0 | yes |
| worker | bench-server | `<ringline::handler::SendBuilder>::submit_small_gather` | driver: send | 5 | 5 | 0 | -5 (-5, -5, -5, -4, -5, -5, -5, -5) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 5 | 5 (5, 5, 5, 5, 5, 5, 5, 5) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 4 | 4 (4, 4, 4, 4, 4, 4, 4, 4) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 4 | 4 (4, 4, 4, 4, 4, 4, 4, 4) | 0 | yes |
| worker | bench-server | `<bench_server::run_ringline::ForwardEchoHandler as ringline::runtime::handler::AsyncEventHandler>::o` | app: bench-server | 10 | 9 | 13 | 4 (2, 5, 5, 1, 3, 4, 3, 7) | 3 | yes |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::forward_recv_buf` | driver: send | 11 | 11 | 8 | -3 (-3, -3, -4, -3, -4, -4, -3, -4) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 3 | 3 (3, 4, 3, 3, 4, 3, 3, 4) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 3 | 3 (3, 4, 3, 3, 3, 3, 3, 3) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::arm_direct_recv_or_close` | driver: loop | 3 | 3 | 0 | -3 (-3, -4, -3, -3, -3, -3, -3, -3) | 1 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: send | 2 | 3 | 0 | -2 (-2, -2, -2, -3, -3, -2, -3, -3) | 1 | yes |
| worker | bench-server | `<ringline::backend::uring::sqe::Sqe>::encode` | driver: completion | 4 | 4 | 2 | -2 (-2, -2, -3, -2, -3, -3, -2, -3) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 2 | 2 (2, 3, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: completion | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<bytes::bytes_mut::BytesMut>::split_to` | other | 4 | 4 | 6 | 2 (2, 3, 2, 3, 2, 2, 2, 2) | 1 | yes |
| worker | bench-server | `<ringline::buffer::send_copy::SendCopyPool>::copy_in_gather` | driver: send | 6 | 6 | 8 | 2 (2, 2, 2, 2, 3, 2, 3, 2) | 1 | yes |
| worker | bench-server | `ringline::backend::uring::driver::submit_coalesced_run` | driver: send | 2 | 2 | 0 | -2 (-2, -2, -2, -2, -2, -2, -2, -3) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::` | driver: completion | 6 | 7 | 4 | -2 (-3, -2, -2, -1, -2, -2, -2, -2) | 1 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandler<0` | driver: loop | 2 | 2 | 0 | -2 (-2, -2, -2, -3, -2, -2, -2, -2) | 1 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::abort_drain_pending` | driver: other ringline | 2 | 2 | 0 | -2 (-2, -2, -2, -2, -2, -2, -2, -2) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::guard` | driver: send | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit` | driver: send | 0 | 0 | 2 | 2 (2, 2, 2, 2, 2, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHand` | driver: loop | 0 | 0 | 2 | 2 (2, 1, 2, 2, 1, 2, 2, 2) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::ctx::DriverCtx>::submit_or_queue` | driver: other ringline | 2 | 2 | 0 | -2 (-2, -2, -1, -1, -2, -1, -1, -2) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHandler` | driver: loop | 1 | 1 | 0 | -1 (-1, -1, -2, -2, -1, -1, -2, -1) | 0 | yes |
| worker | bench-server | `<ringline::handler::SendBuilder>::guard` | driver: send | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::BytesEchoHandle` | driver: loop | 0 | 0 | 1 | 1 (2, 1, 1, 1, 1, 2, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::make_ctx` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | libc.so.6 | `__memset_avx2_unaligned_erms` | payload: copy | 4 | 4 | 5 | 1 (2, 1, 1, 1, 1, 2, 2, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_hangups` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sends_outstanding` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::guard::GuardBox as core::ops::drop::Drop>::drop` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::complete` | driver: send | 2 | 1 | 1 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::PendingSend>::unsent` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::submit_next_queued_inner` | driver: send | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 1 | yes |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 1 | 1 | 2 | 1 (1, 0, 1, 1, 0, 2, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::handler::SendBuilder>::submit` | driver: send | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::record_arrival` | driver: other ringline | 1 | 1 | 0 | -1 (-1, -1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::record_arrival` | driver: other ringline | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<bench_server::run_ringline::ForwardEchoHand` | driver: loop | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::free_index` | driver: send | 1 | 1 | 2 | 1 (1, 1, 1, 1, 1, 1, 0, 1) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::SendCompletion as core::ops::drop::Drop>::drop` | driver: send | 1 | 1 | 0 | -1 (-0, -1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::forward_echo_loop::{closure#0}::{` | driver: other ringline | 3 | 3 | 4 | 1 (1, 0, 1, 0, 1, 1, 1, 1) | 1 | yes |
| worker | libc.so.6 | `__memmove_avx_unaligned` | payload: copy | 1 | 1 | 1 | 1 (1, 1, 1, 1, 1, 0, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::backend::uring::driver::Driver>::defer_finalize_close` | driver: other ringline | 1 | 1 | 0 | -1 (-0, -1, -1, -1, -1, -1, -1, -1) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_dirty_sends` | driver: send | 0 | 0 | 1 | 1 (1, 1, 1, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 1 | 1 | 1 | -1 (-1, -1, -1, -0, -1, -0, -1, -1) | 1 | yes |
| worker | bench-server | `ringline::guard::guard_as_bytes::<ringline::backend::portable::conn_io::AccumulatorGuard>` | driver: other ringline | 0 | 0 | 1 | 1 (1, 1, 0, 1, 1, 1, 1, 1) | 0 | yes |
| worker | bench-server | `ringline::runtime::io::arrival_mark` | driver: other ringline | 0 | 0 | 1 | 0 (0, 0, 1, 1, 0, 1, 0, 1) | 0 | yes |
| worker | bench-server | `ringline::guard::guard_as_bytes::<ringline::backend::uring::conn_io::AccumulatorGuard>` | driver: other ringline | 0 | 1 | 0 | -0 (-1, -1, -0, -0, -0, -1, -0, -0) | 0 | yes |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::Completi` | driver: loop | 0 | 0 | 0 | 0 (1, 1, 0, 0, 0, 0, 0, 0) | 0 | yes |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 2 | 2 | 1 | -0 (-0, -0, -1, -1, -0, -0, -0, -1) | 1 |  |
| worker | bench-server | `<ringline::buffer::send_copy::SendCopyPool>::release` | driver: send | 1 | 1 | 2 | 0 (1, 1, 0, 1, 0, 0, 0, 0) | 0 | yes |
