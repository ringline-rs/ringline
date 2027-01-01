# RINGLINE-222 analysis

Command: ringline-222-analyze.py /tmp/rl222-data/runs.jsonl /tmp/rl222-data/logs --json /tmp/rl222-data/out.json

Arms: uring, uring2, portable, portable-base. Comparisons: portable - portable-base, portable - uring, portable-base - uring; floor uring2 - uring.

Runs: 288, dropped 0.


# tls:512:16384

## Off-busy-vCPU user share per round (drop the round if any arm > 1%)

| mode | slot | event | uring % | uring2 % | portable % | portable-base % | dropped |
|---|---|---|---|---|---|---|---|
| hwc | 1 | instructions:u | 0.05 | 0.00 | 0.00 | 0.00 |  |
| hwc | 3 | instructions:u | 0.00 | 0.00 | 0.00 | 0.00 |  |
| hwc | 7 | instructions:u | 0.00 | 0.00 | 0.00 | 0.00 |  |
| hwc | 9 | instructions:u | 0.00 | 0.00 | 0.00 | 0.00 |  |
| hwc | 13 | instructions:u | 0.00 | 0.00 | 0.00 | 0.00 |  |
| hwc | 15 | instructions:u | 0.00 | 0.00 | 0.00 | 0.00 |  |
| hwc | 19 | instructions:u | 0.00 | 0.00 | 0.00 | 0.00 |  |
| hwc | 21 | instructions:u | 0.00 | 0.00 | 0.00 | 0.00 |  |
| miss1 | 5 | instructions:u | 0.00 | 0.00 | 0.00 | 0.00 |  |
| miss1 | 11 | instructions:u | 0.00 | 0.00 | 0.00 | 0.00 |  |
| miss1 | 17 | instructions:u | 0.00 | 0.00 | 0.00 | 0.00 |  |
| miss1 | 23 | instructions:u | 0.00 | 0.00 | 0.00 | 0.00 |  |
| rs | 2 | instructions:u | 0.18 | 0.18 | 0.07 | 0.20 |  |
| rs | 4 | instructions:u | 0.19 | 0.18 | 0.19 | 0.18 |  |
| rs | 8 | instructions:u | 0.18 | 0.18 | 0.16 | 0.21 |  |
| rs | 10 | instructions:u | 0.18 | 0.19 | 0.19 | 0.03 |  |
| rs | 14 | instructions:u | 8.09 | 0.19 | 0.18 | 0.19 | yes |
| rs | 16 | instructions:u | 0.19 | 0.18 | 0.18 | 0.13 |  |
| rs | 20 | instructions:u | 0.19 | 0.17 | 0.19 | 0.18 |  |
| rs | 22 | instructions:u | 0.18 | 0.11 | 0.21 | 0.18 |  |

## CPU per op (cpu_ns_per_op, ns), all rounds

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| none | 4/4/4/4 | 52846 | 52567 | 54058 | 53742 | 251.5 [143.6, 614.8] (4) (in floor) | 1345 [519.2, 1654] (4) (out floor) | 896 [299.4, 1510] (4) (out floor) | -219.8 [-568.2, 158.1] (4) | 568.2 |
| hwc | 8/8/8/8 | 52182 | 52106 | 53571 | 53694 | -74.17 [-561.9, 778.4] (8) (in floor) | 1166 [-39.77, 2014] (8) (in floor) | 1500 [-156.8, 1800] (8) (in floor) | -43.23 [-1714, 1031] (8) | 1714 |
| rs | 8/8/8/8 | 54728 | 54333 | 55793 | 55883 | -51.87 [-555.8, 960.3] (8) (in floor) | 953.9 [-1052, 2755] (8) (in floor) | 1113 [-1131, 2861] (8) (in floor) | -76.74 [-2515, 1337] (8) | 2515 |
| miss1 | 4/4/4/4 | 52402 | 52754 | 53895 | 53997 | -34.27 [-773.7, 187.3] (4) (in floor) | 1303 [1052, 2148] (4) (out floor) | 1596 [1309, 1961] (4) (out floor) | 161.3 [48.9, 1150] (4) | 1150 |


## Counters (perf stat), per op, all rounds

### act:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.2438e+05 | 1.2474e+05 | 1.2494e+05 | 1.2395e+05 | 27.33 [-1740, 2597] (8) (in floor) | -140.5 [-2286, 2192] (8) (in floor) | -857.2 [-1536, 754.6] (8) (in floor) | 233.6 [-2314, 2831] (8) | 2831 |
| rs | 8/8/8/8 | 1.2694e+05 | 1.2574e+05 | 1.2565e+05 | 1.2592e+05 | -147.2 [-2383, 2079] (8) (in floor) | -1298 [-3480, 447.3] (8) (in floor) | -1990 [-3302, 853.4] (8) (in floor) | -1634 [-4406, 349.9] (8) | 4406 |

### act:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 62855 | 62793 | 66395 | 66532 | -198 [-719.1, 2201] (8) (in floor) | 3464 [-741.6, 6273] (8) (in floor) | 3723 [-560.9, 4073] (8) (in floor) | -293.6 [-4717, 607.6] (8) | 4717 |
| miss1 | 4/4/4/4 | 63373 | 63515 | 67133 | 67401 | -365 [-872.8, 292.1] (4) (in floor) | 3857 [3456, 3972] (4) (out floor) | 4236 [3651, 4329] (4) (out floor) | 202 [-128.6, 471] (4) | 471 |
| rs | 8/8/8/8 | 63507 | 63553 | 67500 | 67640 | 193.5 [-968.3, 726.3] (8) (in floor) | 3754 [283.4, 4945] (8) (out floor) | 4013 [-2.686, 4845] (8) (out floor) | 146.7 [-3351, 694.2] (8) | 3351 |

### act:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 119 | 118.08 | 128.9 | 128.96 | 0.1183 [-1.929, 1.198] (4) (in floor) | 9.848 [8.028, 11.75] (4) (out floor) | 9.868 [9.448, 10.78] (4) (out floor) | -0.7505 [-1.593, 1.354] (4) | 1.593 |

### act:dram_refill_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1.2556 | 1.2462 | 1.3497 | 1.3457 | 0.00641 [-0.01445, 0.01679] (4) (in floor) | 0.09352 [0.07542, 0.1144] (4) (out floor) | 0.08923 [0.08437, 0.09886] (4) (out floor) | -0.007298 [-0.017, 0.01423] (4) | 0.017 |

### act:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 91.268 | 91.588 | 104.74 | 111.48 | -10.36 [-56.31, 4.088] (4) (out floor) | 13.02 [-39.07, 15.99] (4) (out floor) | 20.21 [11.9, 23.58] (4) (out floor) | 0.3208 [-1.463, 1.521] (4) | 1.521 |

### act:dtlb_l1_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 0.96306 | 0.96679 | 1.0968 | 1.1633 | -0.1042 [-0.5857, 0.04737] (4) (out floor) | 0.129 [-0.4162, 0.161] (4) (out floor) | 0.2002 [0.1136, 0.2355] (4) (out floor) | 0.003526 [-0.01558, 0.01667] (4) | 0.01667 |

### act:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 41948 | 41892 | 42287 | 41582 | 89.83 [-1473, 2169] (8) (in floor) | -30.7 [-1531, 1728] (8) (in floor) | -191.7 [-884.1, 774.9] (8) (in floor) | 168.2 [-1523, 1904] (8) | 1904 |

### act:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 94587 | 94602 | 95295 | 95660 | -370.6 [-601, -342.9] (8) (out floor) | 699.3 [418.4, 872] (8) (out floor) | 1070 [1013, 1247] (8) (out floor) | 16.18 [-24.5, 191.9] (8) | 191.9 |
| miss1 | 4/4/4/4 | 94775 | 94755 | 95450 | 95834 | -366.1 [-408.4, -302.8] (4) (out floor) | 671 [659.6, 782.1] (4) (out floor) | 1056 [1029, 1085] (4) (out floor) | -13.73 [-61.99, 14.74] (4) | 61.99 |
| rs | 8/8/8/8 | 94070 | 94091 | 94788 | 95123 | -328.3 [-395.7, 483.1] (8) (out floor) | 719 [485.7, 1725] (8) (out floor) | 1029 [881.4, 1241] (8) (out floor) | 16.69 [-146.1, 215.5] (8) | 215.5 |

### act:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.33743 | 0.33603 | 0.33832 | 0.33623 | 0.001012 [-0.007136, 0.01043] (8) (in floor) | 9.186e-05 [-0.006123, 0.007752] (8) (in floor) | -0.00102 [-0.003785, 0.00413] (8) (in floor) | -0.0001102 [-0.005884, 0.007496] (8) | 0.007496 |

### act:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1625.4 | 1624.6 | 1699.8 | 1696.5 | 2.028 [-0.3863, 5.086] (4) (in floor) | 74.07 [70.98, 80.54] (4) (out floor) | 72.63 [70.17, 75.46] (4) (out floor) | -0.7654 [-1.999, 5.004] (4) | 5.004 |

### act:l1d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 17.151 | 17.146 | 17.8 | 17.705 | 0.08719 [0.06651, 0.1185] (4) (out floor) | 0.6461 [0.6243, 0.7225] (4) (out floor) | 0.5673 [0.5409, 0.6039] (4) (out floor) | -0.00446 [-0.01214, 0.05013] (4) | 0.05013 |

### act:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 281.23 | 279.56 | 331.42 | 333.22 | -2.056 [-10.99, 3.192] (4) (in floor) | 50.19 [43.69, 51.74] (4) (out floor) | 52.24 [48.55, 54.68] (4) (out floor) | -1.676 [-3.472, 1.638] (4) | 3.472 |

### act:l2d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 2.9676 | 2.9503 | 3.4707 | 3.4774 | -0.009094 [-0.1023, 0.04822] (4) (in floor) | 0.5031 [0.4368, 0.5215] (4) (out floor) | 0.5122 [0.4733, 0.539] (4) (out floor) | -0.01726 [-0.0347, 0.01682] (4) | 0.0347 |

### act:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.5051 | 1.5069 | 1.4353 | 1.438 | -0.001257 [-0.05413, 0.009876] (8) (in floor) | -0.06875 [-0.1304, 0.02628] (8) (in floor) | -0.069 [-0.07628, 0.02784] (8) (in floor) | 0.007059 [-0.01482, 0.1059] (8) | 0.1059 |
| miss1 | 4/4/4/4 | 1.4954 | 1.492 | 1.4225 | 1.4218 | 0.001824 [-0.01068, 0.01325] (4) (in floor) | -0.07448 [-0.07964, -0.06738] (4) (out floor) | -0.07824 [-0.08064, -0.06509] (4) (out floor) | -0.005178 [-0.01093, 0.002498] (4) | 0.01093 |
| rs | 8/8/8/8 | 1.4814 | 1.4806 | 1.4044 | 1.4062 | -0.007236 [-0.01615, 0.01494] (8) (in floor) | -0.07141 [-0.09907, 0.001287] (8) (in floor) | -0.07335 [-0.09243, 0.01323] (8) (out floor) | -0.004018 [-0.01622, 0.07199] (8) | 0.07199 |

### all:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.6185e+05 | 1.6202e+05 | 1.6247e+05 | 1.6223e+05 | 173.8 [-1972, 2675] (8) (in floor) | -527.9 [-1209, 4537] (8) (in floor) | 232.1 [-1185, 1862] (8) (in floor) | -120.4 [-2007, 640] (8) | 2007 |
| rs | 8/8/8/8 | 1.6685e+05 | 1.6464e+05 | 1.6563e+05 | 1.6516e+05 | 280.6 [-448.1, 1767] (8) (in floor) | -137.6 [-7802, 1930] (8) (in floor) | -1130 [-7676, 1676] (8) (in floor) | -1035 [-9269, 989.1] (8) | 9269 |

### all:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 62868 | 62805 | 66408 | 66545 | -198.5 [-720.1, 2201] (8) (in floor) | 3465 [-741.7, 6274] (8) (in floor) | 3724 [-561.1, 4073] (8) (in floor) | -293.6 [-4717, 607] (8) | 4717 |
| miss1 | 4/4/4/4 | 63384 | 63527 | 67145 | 67413 | -365.1 [-872.7, 292.3] (4) (in floor) | 3858 [3456, 3971] (4) (out floor) | 4236 [3652, 4329] (4) (out floor) | 201.3 [-128.7, 471.3] (4) | 471.3 |
| rs | 8/8/8/8 | 63600 | 63651 | 67604 | 67732 | 207 [-1014, 669.2] (8) (in floor) | 3747 [-1.297e+04, 4975] (8) (in floor) | 4000 [-1.326e+04, 4887] (8) (in floor) | 143.8 [-1.66e+04, 666.9] (8) | 1.66e+04 |

### all:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 119.01 | 118.09 | 128.91 | 128.97 | 0.1184 [-1.929, 1.198] (4) (in floor) | 9.848 [8.027, 11.75] (4) (out floor) | 9.868 [9.449, 10.78] (4) (out floor) | -0.7509 [-1.593, 1.354] (4) | 1.593 |

### all:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 91.279 | 91.599 | 104.75 | 111.49 | -10.36 [-56.31, 4.088] (4) (out floor) | 13.02 [-39.07, 15.99] (4) (out floor) | 20.21 [11.9, 23.58] (4) (out floor) | 0.3207 [-1.463, 1.519] (4) | 1.519 |

### all:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 59655 | 59700 | 59863 | 59554 | 181.4 [-859.9, 1864] (8) (in floor) | 11.85 [-826.7, 3057] (8) (in floor) | -47.03 [-482.1, 1193] (8) (in floor) | -110.5 [-1319, 751.5] (8) | 1319 |

### all:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 94589 | 94603 | 95297 | 95662 | -370.7 [-600.9, -342.9] (8) (out floor) | 699.3 [418.4, 828.5] (8) (out floor) | 1070 [1013, 1204] (8) (out floor) | 16.2 [-24.63, 148.4] (8) | 148.4 |
| miss1 | 4/4/4/4 | 94776 | 94757 | 95451 | 95836 | -366.1 [-408.4, -302.8] (4) (out floor) | 671 [659.5, 782.2] (4) (out floor) | 1056 [1029, 1085] (4) (out floor) | -13.74 [-62.15, 14.73] (4) | 62.15 |
| rs | 8/8/8/8 | 94245 | 94263 | 94964 | 95306 | -309.7 [-399.8, 361.8] (8) (in floor) | 732.9 [-7636, 1623] (8) (in floor) | 1012 [-7236, 1261] (8) (in floor) | 16.2 [-8267, 215.5] (8) | 8267 |

### all:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.36831 | 0.36848 | 0.36957 | 0.36805 | 0.0007231 [-0.002122, 0.005237] (8) (in floor) | 0.00047 [-0.002301, 0.008341] (8) (in floor) | -0.0003656 [-0.003652, 0.003104] (8) (in floor) | -0.001015 [-0.003508, 0.003177] (8) | 0.003508 |

### all:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1625.4 | 1624.7 | 1699.8 | 1696.5 | 2.028 [-0.3872, 5.086] (4) (in floor) | 74.07 [70.98, 80.54] (4) (out floor) | 72.64 [70.17, 75.46] (4) (out floor) | -0.7656 [-2.002, 5.004] (4) | 5.004 |

### all:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 281.27 | 279.59 | 331.46 | 333.26 | -2.057 [-10.99, 3.191] (4) (in floor) | 50.19 [43.69, 51.74] (4) (out floor) | 52.25 [48.55, 54.68] (4) (out floor) | -1.676 [-3.476, 1.638] (4) | 3.476 |

### all:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.5048 | 1.5066 | 1.4351 | 1.4378 | -0.001245 [-0.05412, 0.009891] (8) (in floor) | -0.06874 [-0.1304, 0.02627] (8) (in floor) | -0.06898 [-0.07625, 0.02783] (8) (in floor) | 0.007057 [-0.01481, 0.1059] (8) | 0.1059 |
| miss1 | 4/4/4/4 | 1.4952 | 1.4918 | 1.4223 | 1.4216 | 0.001824 [-0.01068, 0.01325] (4) (in floor) | -0.07447 [-0.07959, -0.06736] (4) (out floor) | -0.0782 [-0.08061, -0.06509] (4) (out floor) | -0.005162 [-0.01093, 0.002497] (4) | 0.01093 |
| rs | 8/8/8/8 | 1.4819 | 1.4812 | 1.4049 | 1.4068 | -0.007615 [-0.0153, 0.01514] (8) (in floor) | -0.07139 [-0.09911, 0.1329] (8) (in floor) | -0.07344 [-0.09231, 0.1449] (8) (in floor) | -0.004042 [-0.01651, 0.2034] (8) | 0.2034 |


## CPU per op (cpu_ns_per_op, ns), rounds kept

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| none | 4/4/4/4 | 52846 | 52567 | 54058 | 53742 | 251.5 [143.6, 614.8] (4) (in floor) | 1345 [519.2, 1654] (4) (out floor) | 896 [299.4, 1510] (4) (out floor) | -219.8 [-568.2, 158.1] (4) | 568.2 |
| hwc | 8/8/8/8 | 52182 | 52106 | 53571 | 53694 | -74.17 [-561.9, 778.4] (8) (in floor) | 1166 [-39.77, 2014] (8) (in floor) | 1500 [-156.8, 1800] (8) (in floor) | -43.23 [-1714, 1031] (8) | 1714 |
| rs | 7/7/7/7 | 54441 | 54365 | 55799 | 55905 | -106 [-555.8, 960.3] (7) (in floor) | 994.7 [513.4, 2755] (7) (in floor) | 1516 [-188.2, 2861] (7) (out floor) | -13.11 [-1489, 1337] (7) | 1489 |
| miss1 | 4/4/4/4 | 52402 | 52754 | 53895 | 53997 | -34.27 [-773.7, 187.3] (4) (in floor) | 1303 [1052, 2148] (4) (out floor) | 1596 [1309, 1961] (4) (out floor) | 161.3 [48.9, 1150] (4) | 1150 |


## Counters (perf stat), per op, rounds kept

### act:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.2438e+05 | 1.2474e+05 | 1.2494e+05 | 1.2395e+05 | 27.33 [-1740, 2597] (8) (in floor) | -140.5 [-2286, 2192] (8) (in floor) | -857.2 [-1536, 754.6] (8) (in floor) | 233.6 [-2314, 2831] (8) | 2831 |
| rs | 7/7/7/7 | 1.2649e+05 | 1.2535e+05 | 1.2543e+05 | 1.2515e+05 | -116.3 [-2383, 2079] (7) (in floor) | -1066 [-3023, 447.3] (7) (in floor) | -1448 [-2907, 853.4] (7) (in floor) | -1305 [-4406, 349.9] (7) | 4406 |

### act:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 62855 | 62793 | 66395 | 66532 | -198 [-719.1, 2201] (8) (in floor) | 3464 [-741.6, 6273] (8) (in floor) | 3723 [-560.9, 4073] (8) (in floor) | -293.6 [-4717, 607.6] (8) | 4717 |
| miss1 | 4/4/4/4 | 63373 | 63515 | 67133 | 67401 | -365 [-872.8, 292.1] (4) (in floor) | 3857 [3456, 3972] (4) (out floor) | 4236 [3651, 4329] (4) (out floor) | 202 [-128.6, 471] (4) | 471 |
| rs | 7/7/7/7 | 63494 | 63560 | 67630 | 67750 | 101 [-968.3, 726.3] (7) (in floor) | 3877 [3326, 4945] (7) (out floor) | 4230 [2905, 4845] (7) (out floor) | 338.8 [-1833, 694.2] (7) | 1833 |

### act:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 119 | 118.08 | 128.9 | 128.96 | 0.1183 [-1.929, 1.198] (4) (in floor) | 9.848 [8.028, 11.75] (4) (out floor) | 9.868 [9.448, 10.78] (4) (out floor) | -0.7505 [-1.593, 1.354] (4) | 1.593 |

### act:dram_refill_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1.2556 | 1.2462 | 1.3497 | 1.3457 | 0.00641 [-0.01445, 0.01679] (4) (in floor) | 0.09352 [0.07542, 0.1144] (4) (out floor) | 0.08923 [0.08437, 0.09886] (4) (out floor) | -0.007298 [-0.017, 0.01423] (4) | 0.017 |

### act:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 91.268 | 91.588 | 104.74 | 111.48 | -10.36 [-56.31, 4.088] (4) (out floor) | 13.02 [-39.07, 15.99] (4) (out floor) | 20.21 [11.9, 23.58] (4) (out floor) | 0.3208 [-1.463, 1.521] (4) | 1.521 |

### act:dtlb_l1_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 0.96306 | 0.96679 | 1.0968 | 1.1633 | -0.1042 [-0.5857, 0.04737] (4) (out floor) | 0.129 [-0.4162, 0.161] (4) (out floor) | 0.2002 [0.1136, 0.2355] (4) (out floor) | 0.003526 [-0.01558, 0.01667] (4) | 0.01667 |

### act:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 41948 | 41892 | 42287 | 41582 | 89.83 [-1473, 2169] (8) (in floor) | -30.7 [-1531, 1728] (8) (in floor) | -191.7 [-884.1, 774.9] (8) (in floor) | 168.2 [-1523, 1904] (8) | 1904 |

### act:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 94587 | 94602 | 95295 | 95660 | -370.6 [-601, -342.9] (8) (out floor) | 699.3 [418.4, 872] (8) (out floor) | 1070 [1013, 1247] (8) (out floor) | 16.18 [-24.5, 191.9] (8) | 191.9 |
| miss1 | 4/4/4/4 | 94775 | 94755 | 95450 | 95834 | -366.1 [-408.4, -302.8] (4) (out floor) | 671 [659.6, 782.1] (4) (out floor) | 1056 [1029, 1085] (4) (out floor) | -13.73 [-61.99, 14.74] (4) | 61.99 |
| rs | 7/7/7/7 | 94070 | 94090 | 94790 | 95118 | -314.8 [-352.2, 483.1] (7) (out floor) | 720.2 [646.6, 1725] (7) (out floor) | 1032 [983.5, 1241] (7) (out floor) | 19.78 [-112.4, 215.5] (7) | 215.5 |

### act:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.33743 | 0.33603 | 0.33832 | 0.33623 | 0.001012 [-0.007136, 0.01043] (8) (in floor) | 9.186e-05 [-0.006123, 0.007752] (8) (in floor) | -0.00102 [-0.003785, 0.00413] (8) (in floor) | -0.0001102 [-0.005884, 0.007496] (8) | 0.007496 |

### act:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1625.4 | 1624.6 | 1699.8 | 1696.5 | 2.028 [-0.3863, 5.086] (4) (in floor) | 74.07 [70.98, 80.54] (4) (out floor) | 72.63 [70.17, 75.46] (4) (out floor) | -0.7654 [-1.999, 5.004] (4) | 5.004 |

### act:l1d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 17.151 | 17.146 | 17.8 | 17.705 | 0.08719 [0.06651, 0.1185] (4) (out floor) | 0.6461 [0.6243, 0.7225] (4) (out floor) | 0.5673 [0.5409, 0.6039] (4) (out floor) | -0.00446 [-0.01214, 0.05013] (4) | 0.05013 |

### act:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 281.23 | 279.56 | 331.42 | 333.22 | -2.056 [-10.99, 3.192] (4) (in floor) | 50.19 [43.69, 51.74] (4) (out floor) | 52.24 [48.55, 54.68] (4) (out floor) | -1.676 [-3.472, 1.638] (4) | 3.472 |

### act:l2d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 2.9676 | 2.9503 | 3.4707 | 3.4774 | -0.009094 [-0.1023, 0.04822] (4) (in floor) | 0.5031 [0.4368, 0.5215] (4) (out floor) | 0.5122 [0.4733, 0.539] (4) (out floor) | -0.01726 [-0.0347, 0.01682] (4) | 0.0347 |

### act:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.5051 | 1.5069 | 1.4353 | 1.438 | -0.001257 [-0.05413, 0.009876] (8) (in floor) | -0.06875 [-0.1304, 0.02628] (8) (in floor) | -0.069 [-0.07628, 0.02784] (8) (in floor) | 0.007059 [-0.01482, 0.1059] (8) | 0.1059 |
| miss1 | 4/4/4/4 | 1.4954 | 1.492 | 1.4225 | 1.4218 | 0.001824 [-0.01068, 0.01325] (4) (in floor) | -0.07448 [-0.07964, -0.06738] (4) (out floor) | -0.07824 [-0.08064, -0.06509] (4) (out floor) | -0.005178 [-0.01093, 0.002498] (4) | 0.01093 |
| rs | 7/7/7/7 | 1.482 | 1.4804 | 1.4016 | 1.4042 | -0.006644 [-0.01615, 0.01494] (7) (in floor) | -0.07352 [-0.09907, -0.05155] (7) (out floor) | -0.07778 [-0.09243, -0.04372] (7) (out floor) | -0.007328 [-0.01622, 0.0455] (7) | 0.0455 |

### all:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.6185e+05 | 1.6202e+05 | 1.6247e+05 | 1.6223e+05 | 173.8 [-1972, 2675] (8) (in floor) | -527.9 [-1209, 4537] (8) (in floor) | 232.1 [-1185, 1862] (8) (in floor) | -120.4 [-2007, 640] (8) | 2007 |
| rs | 7/7/7/7 | 1.657e+05 | 1.6465e+05 | 1.6559e+05 | 1.6513e+05 | 487.1 [-448.1, 1767] (7) (in floor) | -19.26 [-2567, 1930] (7) (in floor) | -565.5 [-3633, 1676] (7) (in floor) | -1013 [-6107, 989.1] (7) | 6107 |

### all:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 62868 | 62805 | 66408 | 66545 | -198.5 [-720.1, 2201] (8) (in floor) | 3465 [-741.7, 6274] (8) (in floor) | 3724 [-561.1, 4073] (8) (in floor) | -293.6 [-4717, 607] (8) | 4717 |
| miss1 | 4/4/4/4 | 63384 | 63527 | 67145 | 67413 | -365.1 [-872.7, 292.3] (4) (in floor) | 3858 [3456, 3971] (4) (out floor) | 4236 [3652, 4329] (4) (out floor) | 201.3 [-128.7, 471.3] (4) | 471.3 |
| rs | 7/7/7/7 | 63584 | 63656 | 67750 | 67843 | 129.8 [-1014, 669.2] (7) (in floor) | 3873 [3325, 4975] (7) (out floor) | 4226 [2917, 4887] (7) (out floor) | 342.3 [-1833, 666.9] (7) | 1833 |

### all:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 119.01 | 118.09 | 128.91 | 128.97 | 0.1184 [-1.929, 1.198] (4) (in floor) | 9.848 [8.027, 11.75] (4) (out floor) | 9.868 [9.449, 10.78] (4) (out floor) | -0.7509 [-1.593, 1.354] (4) | 1.593 |

### all:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 91.279 | 91.599 | 104.75 | 111.49 | -10.36 [-56.31, 4.088] (4) (out floor) | 13.02 [-39.07, 15.99] (4) (out floor) | 20.21 [11.9, 23.58] (4) (out floor) | 0.3207 [-1.463, 1.519] (4) | 1.519 |

### all:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 59655 | 59700 | 59863 | 59554 | 181.4 [-859.9, 1864] (8) (in floor) | 11.85 [-826.7, 3057] (8) (in floor) | -47.03 [-482.1, 1193] (8) (in floor) | -110.5 [-1319, 751.5] (8) | 1319 |

### all:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 94589 | 94603 | 95297 | 95662 | -370.7 [-600.9, -342.9] (8) (out floor) | 699.3 [418.4, 828.5] (8) (out floor) | 1070 [1013, 1204] (8) (out floor) | 16.2 [-24.63, 148.4] (8) | 148.4 |
| miss1 | 4/4/4/4 | 94776 | 94757 | 95451 | 95836 | -366.1 [-408.4, -302.8] (4) (out floor) | 671 [659.5, 782.2] (4) (out floor) | 1056 [1029, 1085] (4) (out floor) | -13.74 [-62.15, 14.73] (4) | 62.15 |
| rs | 7/7/7/7 | 94244 | 94261 | 94966 | 95305 | -277.9 [-391.4, 361.8] (7) (out floor) | 747.4 [650.9, 1623] (7) (out floor) | 1031 [846.5, 1261] (7) (out floor) | 18.22 [-130.8, 215.5] (7) | 215.5 |

### all:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.36831 | 0.36848 | 0.36957 | 0.36805 | 0.0007231 [-0.002122, 0.005237] (8) (in floor) | 0.00047 [-0.002301, 0.008341] (8) (in floor) | -0.0003656 [-0.003652, 0.003104] (8) (in floor) | -0.001015 [-0.003508, 0.003177] (8) | 0.003508 |

### all:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1625.4 | 1624.7 | 1699.8 | 1696.5 | 2.028 [-0.3872, 5.086] (4) (in floor) | 74.07 [70.98, 80.54] (4) (out floor) | 72.64 [70.17, 75.46] (4) (out floor) | -0.7656 [-2.002, 5.004] (4) | 5.004 |

### all:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 281.27 | 279.59 | 331.46 | 333.26 | -2.057 [-10.99, 3.191] (4) (in floor) | 50.19 [43.69, 51.74] (4) (out floor) | 52.25 [48.55, 54.68] (4) (out floor) | -1.676 [-3.476, 1.638] (4) | 3.476 |

### all:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.5048 | 1.5066 | 1.4351 | 1.4378 | -0.001245 [-0.05412, 0.009891] (8) (in floor) | -0.06874 [-0.1304, 0.02627] (8) (in floor) | -0.06898 [-0.07625, 0.02783] (8) (in floor) | 0.007057 [-0.01481, 0.1059] (8) | 0.1059 |
| miss1 | 4/4/4/4 | 1.4952 | 1.4918 | 1.4223 | 1.4216 | 0.001824 [-0.01068, 0.01325] (4) (in floor) | -0.07447 [-0.07959, -0.06736] (4) (out floor) | -0.0782 [-0.08061, -0.06509] (4) (out floor) | -0.005162 [-0.01093, 0.002497] (4) | 0.01093 |
| rs | 7/7/7/7 | 1.4825 | 1.481 | 1.4021 | 1.4048 | -0.0068 [-0.0153, 0.01514] (7) (in floor) | -0.07354 [-0.09911, -0.05207] (7) (out floor) | -0.07772 [-0.09231, -0.04364] (7) (out floor) | -0.007301 [-0.01651, 0.04544] (7) | 0.04544 |


## Sampled against counted, rs runs (user [.] rows, all vCPUs, per op)

| run | arm | slot | event | sampled | counted | ratio |
|---|---|---|---|---|---|---|
| 5 | uring2 | 2 | cycles:u | 61443 | 63131 | 0.973 |
| 5 | uring2 | 2 | instructions:u | 93077 | 94264 | 0.987 |
| 6 | portable | 2 | cycles:u | 59728 | 68550 | 0.871 |
| 6 | portable | 2 | instructions:u | 85248 | 95671 | 0.891 |
| 7 | portable-base | 2 | cycles:u | 66376 | 67881 | 0.978 |
| 7 | portable-base | 2 | instructions:u | 94214 | 95310 | 0.989 |
| 8 | uring | 2 | cycles:u | 64060 | 64964 | 0.986 |
| 8 | uring | 2 | instructions:u | 93056 | 94049 | 0.989 |
| 13 | portable-base | 4 | cycles:u | 67000 | 68116 | 0.984 |
| 13 | portable-base | 4 | instructions:u | 94240 | 95305 | 0.989 |
| 14 | uring | 4 | cycles:u | 62369 | 63564 | 0.981 |
| 14 | uring | 4 | instructions:u | 93257 | 94244 | 0.990 |
| 15 | uring2 | 4 | cycles:u | 61768 | 64153 | 0.963 |
| 15 | uring2 | 4 | instructions:u | 92984 | 94314 | 0.986 |
| 16 | portable | 4 | cycles:u | 65954 | 67186 | 0.982 |
| 16 | portable | 4 | instructions:u | 93805 | 94962 | 0.988 |
| 29 | portable | 8 | cycles:u | 66124 | 67457 | 0.980 |
| 29 | portable | 8 | instructions:u | 93823 | 94961 | 0.988 |
| 30 | uring2 | 8 | cycles:u | 62751 | 63926 | 0.982 |
| 30 | uring2 | 8 | instructions:u | 93113 | 94225 | 0.988 |
| 31 | uring | 8 | cycles:u | 62879 | 63584 | 0.989 |
| 31 | uring | 8 | instructions:u | 92948 | 94185 | 0.987 |
| 32 | portable-base | 8 | cycles:u | 65872 | 68471 | 0.962 |
| 32 | portable-base | 8 | instructions:u | 94160 | 95352 | 0.988 |
| 37 | uring2 | 10 | cycles:u | 62101 | 63656 | 0.976 |
| 37 | uring2 | 10 | instructions:u | 93003 | 94277 | 0.986 |
| 38 | portable | 10 | cycles:u | 66340 | 67889 | 0.977 |
| 38 | portable | 10 | instructions:u | 93825 | 94940 | 0.988 |
| 39 | portable-base | 10 | cycles:u | 65827 | 67272 | 0.979 |
| 39 | portable-base | 10 | instructions:u | 94074 | 95105 | 0.989 |
| 40 | uring | 10 | cycles:u | 62479 | 63992 | 0.976 |
| 40 | uring | 10 | instructions:u | 93077 | 94259 | 0.987 |
| 53 | uring | 14 | cycles:u | 76021 | 80248 | 0.947 |
| 53 | uring | 14 | instructions:u | 99887 | 102545 | 0.974 |
| 54 | portable-base | 14 | cycles:u | 66441 | 66991 | 0.992 |
| 54 | portable-base | 14 | instructions:u | 94146 | 95308 | 0.988 |
| 55 | portable | 14 | cycles:u | 65090 | 67275 | 0.968 |
| 55 | portable | 14 | instructions:u | 94034 | 94908 | 0.991 |
| 56 | uring2 | 14 | cycles:u | 63089 | 63646 | 0.991 |
| 56 | uring2 | 14 | instructions:u | 93003 | 94277 | 0.986 |
| 61 | portable | 16 | cycles:u | 64788 | 66631 | 0.972 |
| 61 | portable | 16 | instructions:u | 93912 | 94994 | 0.989 |
| 62 | uring2 | 16 | cycles:u | 62598 | 63686 | 0.983 |
| 62 | uring2 | 16 | instructions:u | 93037 | 94261 | 0.987 |
| 63 | uring | 16 | cycles:u | 61565 | 63305 | 0.973 |
| 63 | uring | 16 | instructions:u | 92933 | 94247 | 0.986 |
| 64 | portable-base | 16 | cycles:u | 65895 | 67080 | 0.982 |
| 64 | portable-base | 16 | instructions:u | 94130 | 95227 | 0.988 |
| 77 | portable-base | 20 | cycles:u | 65580 | 67843 | 0.967 |
| 77 | portable-base | 20 | instructions:u | 94267 | 95307 | 0.989 |
| 78 | uring | 20 | cycles:u | 62906 | 63617 | 0.989 |
| 78 | uring | 20 | instructions:u | 93180 | 94315 | 0.988 |
| 79 | uring2 | 20 | cycles:u | 62321 | 63562 | 0.980 |
| 79 | uring2 | 20 | instructions:u | 93193 | 94184 | 0.989 |
| 80 | portable | 20 | cycles:u | 67730 | 68257 | 0.992 |
| 80 | portable | 20 | instructions:u | 93746 | 94966 | 0.987 |
| 85 | uring | 22 | cycles:u | 61992 | 62775 | 0.988 |
| 85 | uring | 22 | instructions:u | 93257 | 94236 | 0.990 |
| 86 | portable-base | 22 | cycles:u | 66220 | 67621 | 0.979 |
| 86 | portable-base | 22 | instructions:u | 94187 | 95268 | 0.989 |
| 87 | portable | 22 | cycles:u | 65046 | 67750 | 0.960 |
| 87 | portable | 22 | instructions:u | 93865 | 94990 | 0.988 |
| 88 | uring2 | 22 | cycles:u | 61500 | 63442 | 0.969 |
| 88 | uring2 | 22 | instructions:u | 93196 | 94190 | 0.989 |

**WARNING: sampled and counted totals differ by more than 10% (run 6 portable slot 2 cycles:u 0.871; run 6 portable slot 2 instructions:u 0.891). A role figure from these runs is not a sampled count of the counted total; claims rest on instructions.**


## User instructions:u per op by role, rs rounds kept: 7 (slots 2,4,8,10,16,20,22)

counted instructions:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round 362, -343, -391, -165, -233, -341, -278; portable - uring per round 1623, 719, 776, 681, 747, 651, 753; portable-base - uring per round 1261, 1062, 1167, 847, 980, 992, 1031; uring2 - uring per round 216, 71, 40, 18, 14, -131, -46

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 479 | 497 | 0 | 399 | -465, -418, -399, -399, -427, -323, -380 (-399) * | -609, -479, -497, -516, -450, -460, -441 (-479) * | -144, -61, -98, -118, -23, -138, -62 (-98) | -120, 66, -65, -19, 103, -94, 84 | 120 |
| app: bench-server | 498 | 497 | 388 | 380 | -87, -1, 84, 27, 75, -20, -20 (-1) | -156, -82, -15, -166, -62, -195, -110 (-110) | -69, -80, -98, -193, -137, -175, -89 (-98) | 30, 19, 38, -94, 38, -123, 37 | 123 |
| driver: clock | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| driver: completion | 713 | 732 | 1447 | 1424 | -184, -89, 4, 90, 157, 165, 61 (61) | 604, 489, 753, 706, 820, 893, 791 (753) * | 788, 578, 750, 615, 663, 729, 730 (729) * | -26, -94, 48, -47, 9, 27, 37 | 94 |
| driver: loop | 413 | 404 | 369 | 398 | -54, -11, -2, -1, 37, -2, -20 (-2) | -124, -100, -6, -63, 69, -16, -25 (-25) | -70, -90, -4, -62, 33, -15, -5 (-15) | -64, -56, -37, -56, 28, 56, -38 | 64 |
| driver: other ringline | 1456 | 1511 | 1126 | 1234 | -400, -42, -194, -60, 25, -71, 15 (-60) | -663, -207, -384, -376, -290, -236, -273 (-290) * | -263, -165, -190, -315, -314, -165, -288 (-263) * | -61, 131, 105, -9, 10, 45, -57 | 131 |
| driver: send | 1182 | 1155 | 1996 | 1822 | -320, 174, 192, 231, 107, 267, -129 (174) | 494, 738, 880, 814, 890, 896, 671 (814) * | 814, 564, 689, 583, 782, 629, 800 (689) * | -81, -104, 49, -28, -19, 17, -19 | 104 |
| other | 2609 | 2760 | 3027 | 2981 | -219, 104, 45, -143, -331, -107, 85 (-107) | 15, 249, 280, 597, 145, 404, 305 (280) | 234, 145, 235, 740, 476, 511, 221 (235) | 101, -217, 13, 310, -9, 250, 64 | 310 |
| other dso: [vdso] | 0 | 0 | 19 | 9 | 16, 9, -10, -0, 28, -9, 9 (9) | 26, 19, 10, 19, 28, 0, 19 (19) | 9, 9, 19, 19, 0, 9, 9 (9) * | 0, 0, -9, 0, -9, 9, 0 | 9 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| payload: cipher | 83128 | 83006 | 83003 | 83051 | -7203, -240, -1, -92, -14, -486, -57 (-92) | -6980, 259, 28, -307, -125, -661, -339 (-307) | 223, 500, 29, -215, -111, -175, -282 (-111) | 191, 209, 28, -217, -141, -198, -168 | 217 |
| payload: tls record | 2568 | 2571 | 2432 | 2429 | -52, 78, -57, 96, 125, 66, 115 (78) | -415, -338, -175, 39, -46, -59, 11 (-59) | -364, -416, -118, -57, -171, -125, -104 (-125) | 54, -226, -6, 85, 94, 25, -2 | 226 |
| driver: completion + loop | 1118 | 1108 | 1844 | 1814 | -238, -100, 2, 89, 193, 163, 41 (41) | 480, 388, 748, 643, 889, 877, 766 (748) * | 718, 488, 745, 554, 696, 714, 724 (714) * | -91, -151, 11, -103, 38, 83, -1 | 151 |
| allocator (strict) | 450 | 460 | 0 | 370 | -446, -370, -361, -389, -380, -285, -351 (-370) * | -552, -451, -450, -469, -432, -413, -432 (-450) * | -106, -81, -89, -80, -52, -129, -81 (-81) | -92, 47, -56, -47, 75, -66, 56 | 92 |
| driver: send + allocator | 1653 | 1652 | 1996 | 2240 | -785, -244, -207, -168, -320, -56, -509 (-244) * | -115, 259, 384, 298, 439, 436, 230 (298) | 670, 503, 591, 465, 759, 492, 739 (591) * | -202, -38, -16, -47, 85, -77, 65 | 202 |
| driver: send + allocator (strict) | 1606 | 1577 | 1996 | 2193 | -766, -196, -169, -158, -272, -18, -481 (-196) * | -59, 288, 430, 345, 458, 483, 239 (345) | 707, 484, 600, 503, 730, 501, 720 (600) * | -174, -57, -7, -75, 56, -49, 37 | 174 |
| changed TLS-send functions | 75 | 75 | 208 | 152 | -56, 75, 9, 56, 123, 56, 47 (56) | 97, 133, 142, 133, 162, 161, 124 (133) * | 153, 58, 133, 77, 39, 105, 77 (77) * | 19, 9, 38, -28, 9, 19, -28 | 38 |
| send + changed TLS-send functions + allocator (strict) | 1689 | 1633 | 2204 | 2336 | -821, -121, -160, -102, -150, 38, -434 (-150) | 39, 421, 573, 478, 620, 644, 363 (478) * | 860, 541, 733, 579, 769, 606, 797 (733) * | -155, -47, 31, -103, 66, -30, 8 | 155 |
| total sampled user | 93077 | 93077 | 93823 | 94187 | -8966, -435, -337, -250, -219, -521, -322 (-337) * | -7807, 548, 874, 748, 978, 566, 608 (608) | 1159, 983, 1212, 997, 1197, 1086, 929 (1086) * | 21, -273, 164, -74, 104, 13, -62 | 273 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, kept rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 0 | 0 |

Rows in the allocator group or allocator (strict), kept rounds (median per op per arm; S = strict):

| class | dso | symbol | S | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|---|
| other | libc.so.6 | `malloc_usable_size` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::raw_vec::RawVec<libc::unix::linux_like::sock_filter>>::grow_one` |  | 19 | 19 | 0 | 28 |
| worker | bench-server | `<alloc::raw_vec::RawVecInner>::finish_grow` |  | 19 | 19 | 0 | 9 |
| worker | bench-server | `<alloc::vec::Vec<alloc::boxed::Box<dyn core::ops::function::FnOnce<(), Output = ()> + core::marker::Send>> as core::ops:` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(ringline::fs::FileKind, u16, alloc::sync::Arc<std::os::fd::owned::OwnedFd>)> as core::` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(u64, u64, alloc::boxed::Box<dyn core::any::Any>)> as core::ops::drop::Drop>::drop` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<alloc::boxed::Box<dyn core::any::Any + core::marker::Send>> as core::ops::drop::Drop>::` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<ringline::backend::portable::driver::HeldFsync> as core::ops::drop::Drop>::drop` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<ringline::task_panic::GUARD_DROP_PANICS::{K#0}::{closure#0} as core::ops::function::FnOnce<(core::option::Option<&mut c` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `__rustc::__rdl_alloc` | S | 9 | 9 | 0 | 19 |
| worker | bench-server | `__rustc::__rdl_dealloc` | S | 0 | 0 | 0 | 0 |
| worker | bench-server | `__rustc::__rust_alloc` | S | 0 | 0 | 0 | 9 |
| worker | bench-server | `__rustc::__rust_dealloc` | S | 28 | 19 | 0 | 9 |
| worker | bench-server | `__rustc::__rust_no_alloc_shim_is_unstable_v2` | S | 19 | 19 | 0 | 19 |
| worker | libc.so.6 | `cfree` | S | 178 | 169 | 0 | 104 |
| worker | libc.so.6 | `malloc` | S | 225 | 206 | 0 | 190 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | libc.so.6 | `malloc` | allocator | 225 | 206 | 0 | 190 | -304, -190, -209, -171, -218, -161, -190 (-190) | 121 |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 38 | 38 | 43 | 152 | -71, -124, -114, -133, -133, -95, -86 (-114) | 19 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 207 | 197 | 464 | 351 | -96, 112, 159, 160, 103, 140, 65 (112) | 46 |
| worker | libc.so.6 | `cfree` | allocator | 178 | 169 | 0 | 104 | -114, -123, -104, -171, -76, -104, -66 (-104) | 84 |
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 79491 | 79458 | 79409 | 79514 | -6690, -258, -82, 109, 26, -283, -101 (-101) | 320 |
| worker | libc.so.6 | `0x0000000000162965` | other | 0 | 0 | 0 | 76 | -76, -66, -76, -76, -66, -66, -76 (-76) | 0 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::handle_completion` | driver: completion | 0 | 0 | 548 | 455 | 1, 65, 121, 131, 46, 45, 112 (65) | 0 |
| worker | libc.so.6 | `0x0000000000162a05` | other | 826 | 779 | 814 | 798 | 111, 149, 63, -155, -88, 63, -202 (63) | 188 |
| worker | bench-server | `aws_lc_0_47_0_aes_hw_ctr32_encrypt_blocks` | payload: cipher | 488 | 507 | 454 | 513 | -0, -125, 74, -30, -49, -106, -173 (-49) | 178 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 151 | 190 | -33, -95, -39, -19, -38, 18, -38 (-38) | 0 |
| worker | bench-server | `<ringline_tls::server::tls13::ExpectTraffic as ringline_tls::common_state::State<ringline_tls::server::server_` | payload: tls record | 47 | 47 | 47 | 9 | 34, 47, 38, 57, 38, 38, 19 (38) | 19 |
| worker | bench-server | `ringline::tls::backend_portable_uring::encrypt_to_chunks` | payload: tls record | 0 | 0 | 104 | 76 | -27, 38, 9, 47, 38, 28, 38 (38) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 321 | 323 | -51, -29, -11, -39, 103, -30, 37 (-29) | 0 |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 0 | 0 | 170 | 199 | -44, 47, -39, -29, 47, -58, -10 (-29) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::CompletionBackend>` | driver: completion | 0 | 0 | 123 | 142 | -41, -38, -29, 47, -10, 66, -29 (-29) | 0 |
| worker | bench-server | `<alloc::raw_vec::RawVec<libc::unix::linux_like::sock_filter>>::grow_one` | allocator | 19 | 19 | 0 | 28 | -19, -28, -28, 0, -28, -28, -19 (-28) | 28 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_dirty_sends` | driver: send | 0 | 0 | 19 | 28 | -28, 9, -38, -28, -29, 9, 9 (-28) | 0 |
| worker | bench-server | `<ringline_tls::conn::UnbufferedConnectionCommon<ringline_tls::server::server_conn::ServerConnectionData>>::pro` | payload: tls record | 526 | 544 | 501 | 503 | -25, -40, -2, 27, 46, 27, 27 (27) | 75 |
| worker | bench-server | `aws_lc_0_47_0_aes_hw_encrypt` | payload: cipher | 450 | 460 | 464 | 465 | -26, 27, 55, -39, -39, 27, -30 (-26) | 74 |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 244 | 253 | 172 | 161 | 20, 28, -29, 37, 9, 75, -10 (20) | 38 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 180 | 209 | -57, 28, -20, -39, 28, -39, -10 (-20) | 0 |
| worker | bench-server | `_aesni_ctr32_6x` | payload: cipher | 197 | 206 | 215 | 228 | -50, -10, -29, -57, 9, 18, -20 (-20) | 84 |
| worker | bench-server | `<alloc::collections::vec_deque::VecDeque<ringline::backend::portable::driver::PendingSend>>::push_back_mut` | driver: send | 0 | 0 | 189 | 209 | -30, 66, -86, -20, 9, 18, -86 (-20) | 0 |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::append` | driver: other ringline | 122 | 131 | 151 | 171 | -42, -10, -29, 66, -38, 47, -19 (-19) | 47 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 151 | 161 | -30, -19, -1, -10, -19, -39, 9 (-19) | 0 |
| worker | bench-server | `aws_lc_0_47_0_CRYPTO_gcm128_encrypt_ctr32` | payload: cipher | 112 | 150 | 85 | 104 | -54, -29, -0, -19, -0, -29, 9 (-19) | 57 |
| worker | libc.so.6 | `0x0000000000162a7c` | other | 94 | 84 | 66 | 85 | 2, -19, -38, -19, 47, -19, 113 (-19) | 112 |
| worker | bench-server | `core::ptr::drop_glue::<ringline_tls::error::Error>` | payload: tls record | 9 | 9 | 9 | 19 | -47, -0, -19, -0, -19, -10, -19 (-19) | 28 |
| worker | bench-server | `__rustc::__rust_no_alloc_shim_is_unstable_v2` | allocator | 19 | 19 | 0 | 19 | -9, -19, -19, -19, -19, -9, -28 (-19) | 28 |
| worker | bench-server | `__rustc::__rdl_alloc` | allocator | 9 | 9 | 0 | 19 | -19, -28, -9, -9, -19, 0, -19 (-19) | 19 |

## User instructions:u per op by role, rs rounds all: 8 (slots 2,4,8,10,14,16,20,22)

counted instructions:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round 362, -343, -391, -165, -400, -233, -341, -278; portable - uring per round 1623, 719, 776, 681, -7636, 747, 651, 753; portable-base - uring per round 1261, 1062, 1167, 847, -7236, 980, 992, 1031; uring2 - uring per round 216, 71, 40, 18, -8267, 14, -131, -46

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 488 | 493 | 0 | 399 | -465, -418, -399, -399, -389, -427, -323, -380 (-399) * | -609, -479, -497, -516, -501, -450, -460, -441 (-488) * | -144, -61, -98, -118, -112, -23, -138, -62 (-105) | -120, 66, -65, -19, -41, 103, -94, 84 | 120 |
| app: bench-server | 493 | 493 | 388 | 384 | -87, -1, 84, 27, -1, 75, -20, -20 (-1) | -156, -82, -15, -166, -21, -62, -195, -110 (-96) | -69, -80, -98, -193, -20, -137, -175, -89 (-94) | 30, 19, 38, -94, 14, 38, -123, 37 | 123 |
| driver: clock | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 9, 0, 0, 0 | 9 |
| driver: completion | 718 | 723 | 1433 | 1409 | -184, -89, 4, 90, -61, 157, 165, 61 (33) | 604, 489, 753, 706, 556, 820, 893, 791 (730) * | 788, 578, 750, 615, 617, 663, 729, 730 (696) * | -26, -94, 48, -47, -138, 9, 27, 37 | 138 |
| driver: loop | 408 | 399 | 369 | 399 | -54, -11, -2, -1, -77, 37, -2, -20 (-6) | -124, -100, -6, -63, -30, 69, -16, -25 (-28) | -70, -90, -4, -62, 47, 33, -15, -5 (-10) | -64, -56, -37, -56, -4, 28, 56, -38 | 64 |
| driver: other ringline | 1469 | 1506 | 1150 | 1229 | -400, -42, -194, -60, -4, 25, -71, 15 (-51) | -663, -207, -384, -376, -283, -290, -236, -273 (-286) * | -263, -165, -190, -315, -279, -314, -165, -288 (-271) * | -61, 131, 105, -9, -66, 10, 45, -57 | 131 |
| driver: send | 1173 | 1154 | 1996 | 1831 | -320, 174, 192, 231, 89, 107, 267, -129 (141) | 494, 738, 880, 814, 784, 890, 896, 671 (799) * | 814, 564, 689, 583, 695, 782, 629, 800 (692) * | -81, -104, 49, -28, -28, -19, 17, -19 | 104 |
| other | 2675 | 2783 | 3037 | 3027 | -219, 104, 45, -143, 141, -331, -107, 85 (-31) | 15, 249, 280, 597, -496, 145, 404, 305 (265) | 234, 145, 235, 740, -637, 476, 511, 221 (235) | 101, -217, 13, 310, -809, -9, 250, 64 | 809 |
| other dso: [vdso] | 0 | 0 | 19 | 9 | 16, 9, -10, -0, 19, 28, -9, 9 (9) | 26, 19, 10, 19, 38, 28, 0, 19 (19) | 9, 9, 19, 19, 19, 0, 9, 9 (9) * | 0, 0, -9, 0, 0, -9, 9, 0 | 9 |
| other dso: dpkg | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: dpkg-query | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1482, 0, 0, 0 (0) | 0, 0, 0, 0, -1482, 0, 0, 0 (0) | 0, 0, 0, 0, -1482, 0, 0, 0 | 1482 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -31, 0, 0, 0 (0) | 0, 0, 0, 0, -31, 0, 0, 0 (0) | 0, 0, 0, 0, -31, 0, 0, 0 | 31 |
| other dso: libapt-pkg.so.7.0.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1666, 0, 0, 0 (0) | 0, 0, 0, 0, -1666, 0, 0, 0 (0) | 0, 0, 0, 0, -1666, 0, 0, 0 | 1666 |
| other dso: libssl.so.3 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libstdc++.so.6.0.33 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libxxhash.so.0.8.3 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -153, 0, 0, 0 (0) | 0, 0, 0, 0, -153, 0, 0, 0 (0) | 0, 0, 0, 0, -153, 0, 0, 0 | 153 |
| other dso: libz.so.1.3.1 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -317, 0, 0, 0 (0) | 0, 0, 0, 0, -317, 0, 0, 0 (0) | 0, 0, 0, 0, -317, 0, 0, 0 | 317 |
| other dso: python3.13 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1932, 0, 0, 0 (0) | 0, 0, 0, 0, -1932, 0, 0, 0 (0) | 0, 0, 0, 0, -1932, 0, 0, 0 | 1932 |
| payload: cipher | 83162 | 83028 | 83027 | 83034 | -7203, -240, -1, -92, 161, -14, -486, -57 (-74) | -6980, 259, 28, -307, -150, -125, -661, -339 (-228) | 223, 500, 29, -215, -311, -111, -175, -282 (-143) | 191, 209, 28, -217, -90, -141, -198, -168 | 217 |
| payload: tls record | 2575 | 2567 | 2440 | 2429 | -52, 78, -57, 96, 11, 125, 66, 115 (72) | -415, -338, -175, 39, -168, -46, -59, 11 (-114) | -364, -416, -118, -57, -179, -171, -125, -104 (-148) | 54, -226, -6, 85, -148, 94, 25, -2 | 226 |
| driver: completion + loop | 1127 | 1108 | 1811 | 1823 | -238, -100, 2, 89, -138, 193, 163, 41 (22) | 480, 388, 748, 643, 526, 889, 877, 766 (695) * | 718, 488, 745, 554, 665, 696, 714, 724 (705) * | -91, -151, 11, -103, -143, 38, 83, -1 | 151 |
| allocator (strict) | 450 | 446 | 0 | 370 | -446, -370, -361, -389, -370, -380, -285, -351 (-370) * | -552, -451, -450, -469, -491, -432, -413, -432 (-450) * | -106, -81, -89, -80, -121, -52, -129, -81 (-85) | -92, 47, -56, -47, -59, 75, -66, 56 | 92 |
| driver: send + allocator | 1650 | 1624 | 1996 | 2235 | -785, -244, -207, -168, -300, -320, -56, -509 (-272) * | -115, 259, 384, 298, 283, 439, 436, 230 (290) | 670, 503, 591, 465, 583, 759, 492, 739 (587) * | -202, -38, -16, -47, -68, 85, -77, 65 | 202 |
| driver: send + allocator (strict) | 1621 | 1567 | 1996 | 2201 | -766, -196, -169, -158, -281, -272, -18, -481 (-234) * | -59, 288, 430, 345, 293, 458, 483, 239 (319) | 707, 484, 600, 503, 575, 730, 501, 720 (587) * | -174, -57, -7, -75, -86, 56, -49, 37 | 174 |
| changed TLS-send functions | 75 | 75 | 203 | 157 | -56, 75, 9, 56, 28, 123, 56, 47 (51) | 97, 133, 142, 133, 127, 162, 161, 124 (133) * | 153, 58, 133, 77, 99, 39, 105, 77 (88) * | 19, 9, 38, -28, -15, 9, 19, -28 | 38 |
| send + changed TLS-send functions + allocator (strict) | 1698 | 1633 | 2190 | 2358 | -821, -121, -160, -102, -253, -150, 38, -434 (-155) | 39, 421, 573, 478, 420, 620, 644, 363 (449) * | 860, 541, 733, 579, 674, 769, 606, 797 (703) * | -155, -47, 31, -103, -102, 66, -30, 8 | 155 |
| total sampled user | 93129 | 93057 | 93824 | 94173 | -8966, -435, -337, -250, -111, -219, -521, -322 (-329) | -7807, 548, 874, 748, -5852, 978, 566, 608 (587) | 1159, 983, 1212, 997, -5741, 1197, 1086, 929 (1042) | 21, -273, 164, -74, -6883, 104, 13, -62 | 6883 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, all rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 0 | 0 |

Rows in the allocator group or allocator (strict), all rounds (median per op per arm; S = strict):

| class | dso | symbol | S | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|---|
| other | libc.so.6 | `cfree` | S | 0 | 0 | 0 | 0 |
| other | libc.so.6 | `malloc` | S | 0 | 0 | 0 | 0 |
| other | libc.so.6 | `malloc@plt` |  | 0 | 0 | 0 | 0 |
| other | libc.so.6 | `malloc_usable_size` |  | 0 | 0 | 0 | 0 |
| other | libc.so.6 | `realloc` | S | 0 | 0 | 0 | 0 |
| other | libcrypto.so.3 | `OPENSSL_sk_free` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::raw_vec::RawVec<libc::unix::linux_like::sock_filter>>::grow_one` |  | 14 | 19 | 0 | 24 |
| worker | bench-server | `<alloc::raw_vec::RawVecInner>::finish_grow` |  | 14 | 19 | 0 | 9 |
| worker | bench-server | `<alloc::vec::Vec<alloc::boxed::Box<dyn core::ops::function::FnOnce<(), Output = ()> + core::marker::Send>> as core::ops:` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(ringline::fs::FileKind, u16, alloc::sync::Arc<std::os::fd::owned::OwnedFd>)> as core::` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(u64, u64, alloc::boxed::Box<dyn core::any::Any>)> as core::ops::drop::Drop>::drop` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<alloc::boxed::Box<dyn core::any::Any + core::marker::Send>> as core::ops::drop::Drop>::` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<ringline::backend::portable::driver::HeldFsync> as core::ops::drop::Drop>::drop` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<ringline::task_panic::GUARD_DROP_PANICS::{K#0}::{closure#0} as core::ops::function::FnOnce<(core::option::Option<&mut c` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `__rustc::__rdl_alloc` | S | 9 | 9 | 0 | 14 |
| worker | bench-server | `__rustc::__rdl_dealloc` | S | 0 | 0 | 0 | 0 |
| worker | bench-server | `__rustc::__rust_alloc` | S | 0 | 0 | 0 | 5 |
| worker | bench-server | `__rustc::__rust_dealloc` | S | 24 | 19 | 0 | 9 |
| worker | bench-server | `__rustc::__rust_no_alloc_shim_is_unstable_v2` | S | 19 | 19 | 0 | 19 |
| worker | libc.so.6 | `cfree` | S | 176 | 169 | 0 | 109 |
| worker | libc.so.6 | `malloc` | S | 220 | 207 | 0 | 190 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | libc.so.6 | `malloc` | allocator | 220 | 207 | 0 | 190 | -304, -190, -209, -171, -180, -218, -161, -190 (-190) | 121 |
| worker | libc.so.6 | `cfree` | allocator | 176 | 169 | 0 | 109 | -114, -123, -104, -171, -123, -76, -104, -66 (-109) | 84 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 197 | 197 | 459 | 356 | -96, 112, 159, 160, -30, 103, 140, 65 (108) | 46 |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 38 | 38 | 45 | 157 | -71, -124, -114, -133, -95, -133, -95, -86 (-105) | 19 |
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 79568 | 79470 | 79449 | 79530 | -6690, -258, -82, 109, 49, 26, -283, -101 (-92) | 320 |
| worker | libc.so.6 | `0x0000000000162965` | other | 0 | 0 | 0 | 76 | -76, -66, -76, -76, -85, -66, -66, -76 (-76) | 0 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::handle_completion` | driver: completion | 0 | 0 | 534 | 451 | 1, 65, 121, 131, 74, 46, 45, 112 (70) | 0 |
| worker | bench-server | `aws_lc_0_47_0_aes_hw_ctr32_encrypt_blocks` | payload: cipher | 510 | 516 | 460 | 494 | -0, -125, 74, -30, 27, -49, -106, -173 (-39) | 178 |
| worker | bench-server | `<ringline_tls::server::tls13::ExpectTraffic as ringline_tls::common_state::State<ringline_tls::server::server_` | payload: tls record | 47 | 42 | 43 | 5 | 34, 47, 38, 57, 38, 38, 38, 19 (38) | 19 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 151 | 185 | -33, -95, -39, -19, -1, -38, 18, -38 (-36) | 0 |
| worker | bench-server | `ringline::tls::backend_portable_uring::encrypt_to_chunks` | payload: tls record | 0 | 0 | 104 | 81 | -27, 38, 9, 47, 19, 38, 28, 38 (33) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 180 | 214 | -57, 28, -20, -39, -86, 28, -39, -10 (-29) | 0 |
| worker | bench-server | `aws_lc_0_47_0_aes_hw_encrypt` | payload: cipher | 450 | 465 | 459 | 475 | -26, 27, 55, -39, -58, -39, 27, -30 (-28) | 74 |
| worker | bench-server | `<ringline_tls::conn::UnbufferedConnectionCommon<ringline_tls::server::server_conn::ServerConnectionData>>::pro` | payload: tls record | 530 | 535 | 501 | 503 | -25, -40, -2, 27, 65, 46, 27, 27 (27) | 75 |
| worker | libc.so.6 | `0x00000000001629fb` | other | 647 | 634 | 719 | 678 | 131, 45, 140, -69, 64, -144, 7, -154 (26) | 188 |
| worker | bench-server | `<alloc::raw_vec::RawVec<libc::unix::linux_like::sock_filter>>::grow_one` | allocator | 14 | 19 | 0 | 24 | -19, -28, -28, 0, -9, -28, -28, -19 (-24) | 28 |
| worker | libc.so.6 | `0x000000000016291b` | other | 150 | 160 | 189 | 171 | -24, 28, 28, 18, 28, -76, -29, 28 (23) | 28 |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 284 | 266 | -25, 18, 56, 56, 46, 18, 8, 28 (23) | 0 |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 225 | 204 | 34, -10, -1, -48, 47, 9, 37, 37 (21) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 320 | 304 | -51, -29, -11, -39, -10, 103, -30, 37 (-20) | 0 |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 0 | 0 | 170 | 194 | -44, 47, -39, -29, -10, 47, -58, -10 (-20) | 0 |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 235 | 249 | 171 | 157 | 20, 28, -29, 37, 18, 9, 75, -10 (19) | 38 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::CompletionBackend>` | driver: completion | 0 | 0 | 123 | 138 | -41, -38, -29, 47, -10, -10, 66, -29 (-19) | 0 |
| worker | bench-server | `aws_lc_0_47_0_CRYPTO_gcm128_encrypt_ctr32` | payload: cipher | 113 | 145 | 85 | 104 | -54, -29, -0, -19, -19, -0, -29, 9 (-19) | 57 |
| worker | bench-server | `core::ptr::drop_glue::<ringline_tls::error::Error>` | payload: tls record | 14 | 9 | 5 | 19 | -47, -0, -19, -0, -47, -19, -10, -19 (-19) | 28 |
| worker | bench-server | `__rustc::__rust_no_alloc_shim_is_unstable_v2` | allocator | 19 | 19 | 0 | 19 | -9, -19, -19, -19, -19, -19, -9, -28 (-19) | 28 |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::copy_echo_loop::{closure#0}::{closure#0}> a` | driver: other ringline | 156 | 150 | 104 | 90 | -30, -29, 28, 28, 56, 9, 37, -29 (19) | 56 |
| worker | bench-server | `aead_aes_gcm_seal_scatter_impl` | payload: cipher | 188 | 178 | 185 | 157 | -47, 75, 9, -10, 18, 18, 56, 37 (18) | 28 |
| worker | libc.so.6 | `0x00000000001627c1` | other | 70 | 66 | 77 | 104 | -17, -0, -19, -38, -29, -0, -29, 19 (-18) | 28 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::free_index` | driver: send | 19 | 23 | 27 | 19 | 16, -10, 19, 19, 19, 19, -10, -19 (18) | 38 |

## User cycles:u per op by role, rs rounds kept: 7 (slots 2,4,8,10,16,20,22)

counted cycles:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round 669, -931, -1014, 618, -449, 414, 130; portable - uring per round 3587, 3622, 3873, 3898, 3325, 4640, 4975; portable-base - uring per round 2917, 4553, 4887, 3280, 3774, 4226, 4845; uring2 - uring per round -1833, 589, 342, -336, 381, -55, 667

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 380 | 367 | 13 | 362 | -328, -326, -362, -356, -294, -345, -377 (-345) * | -383, -379, -366, -375, -307, -354, -306 (-366) * | -55, -53, -5, -20, -13, -9, 71 (-13) | -80, -9, -55, -34, 97, -0, 73 | 97 |
| app: bench-server | 579 | 592 | 555 | 604 | -32, -48, -151, 146, 70, -30, -154 (-32) | 102, -21, -204, 97, -150, -50, -36 (-36) | 134, 28, -53, -49, -220, -19, 118 (-19) | 48, -78, -129, -79, -66, 158, -19 | 158 |
| driver: clock | 13 | 6 | 13 | 14 | 11, 13, -14, -13, -7, -7, 13 (-7) | 25, -6, -25, -6, -12, 7, 13 (-6) | 14, -19, -11, 7, -5, 14, 0 (0) | 0, -19, -25, -6, -13, 25, 6 | 25 |
| driver: completion | 842 | 786 | 1768 | 2040 | 28, -98, -374, 155, 14, -42, -510 (-42) | 1371, 826, 850, 1056, 749, 1231, 971 (971) * | 1342, 923, 1224, 901, 735, 1273, 1481 (1224) * | 13, -261, -45, -156, -185, 108, 40 | 261 |
| driver: loop | 608 | 567 | 699 | 858 | -90, -144, -249, -21, -112, -104, -377 (-112) | 332, 1, -41, 313, -87, 134, 91 (91) | 422, 145, 207, 334, 24, 238, 468 (238) * | 105, -180, -174, -34, -66, 108, -26 | 180 |
| driver: other ringline | 2121 | 2251 | 1781 | 2351 | -355, -309, -892, 352, -333, -68, -611 (-333) | 37, -410, -852, 390, -747, 162, -296 (-296) | 392, -101, 40, 37, -413, 230, 315 (40) | 170, -805, -334, 29, -113, 525, -60 | 805 |
| driver: send | 1608 | 1622 | 2429 | 2716 | -501, -108, -525, 308, -237, 70, -927 (-237) | 1022, 821, 447, 1188, 586, 1070, 622 (821) * | 1523, 929, 972, 880, 823, 1000, 1549 (972) * | 65, -459, -167, -83, 124, 202, -141 | 459 |
| other | 5622 | 5736 | 5046 | 6534 | -238, -523, -2194, 529, -672, -499, -2663 (-523) | 2189, -575, -2424, 1759, -1733, 381, -299 (-299) | 2427, -52, -230, 1231, -1061, 879, 2364 (879) | 1313, -2365, -1502, 365, -982, 1765, 270 | 2365 |
| other dso: [vdso] | 19 | 19 | 27 | 27 | 23, 6, -14, 34, 6, -13, -27 (6) | 24, 8, 2, 54, 14, 8, 7 (8) | 1, 1, 16, 20, 8, 22, 34 (16) | 12, -19, 7, 0, 0, 13, 13 | 19 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0 | 0 | 0, 0, -7, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 7, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libdbus-1.so.3.38.3 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libglib-2.0.so.0.8400.4 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libm.so.6 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libsudo_util.so.0.0.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 6, 0, 0, 0, 0, 0 | 6 |
| other dso: libunistring.so.5.2.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: perf | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: python3.13 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: rezolus | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: systemd-journald | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| payload: cipher | 47178 | 46713 | 49932 | 45958 | -4879, 732, 6218, -1118, 775, 3490, 5601 (775) | -9771, 3662, 7156, -1297, 6025, 2271, 2721 (2721) | -4892, 2929, 938, -179, 5251, -1219, -2880 (-179) | -4677, 4697, 3041, -439, 2497, -4306, -382 | 4697 |
| payload: tls record | 3741 | 3703 | 3400 | 4034 | -289, -243, -1185, 498, -316, -303, -1142 (-303) | 719, -342, -1297, 683, -1115, -36, -434 (-342) | 1008, -99, -112, 185, -798, 266, 707 (185) | 414, -1111, -743, 60, -261, 816, -265 | 1111 |
| driver: completion + loop | 1463 | 1339 | 2466 | 2973 | -62, -242, -623, 134, -98, -146, -887 (-146) | 1703, 827, 808, 1369, 661, 1365, 1062 (1062) * | 1765, 1068, 1431, 1235, 759, 1510, 1949 (1431) * | 118, -441, -219, -190, -250, 215, 14 | 441 |
| allocator (strict) | 337 | 314 | 0 | 307 | -311, -278, -307, -315, -274, -284, -317 (-307) * | -388, -355, -329, -337, -309, -342, -269 (-337) * | -77, -76, -22, -22, -35, -58, 48 (-35) | -73, -3, -43, -40, 78, -0, 41 | 78 |
| driver: send + allocator | 1979 | 1961 | 2443 | 3074 | -829, -433, -887, -48, -532, -274, -1305 (-532) * | 639, 442, 81, 813, 278, 717, 315 (442) | 1468, 876, 968, 861, 810, 991, 1620 (968) * | -15, -468, -222, -117, 221, 202, -69 | 468 |
| driver: send + allocator (strict) | 1954 | 1936 | 2429 | 3000 | -812, -386, -832, -7, -511, -214, -1244 (-511) * | 635, 467, 118, 851, 277, 729, 353 (467) * | 1447, 853, 950, 858, 788, 942, 1597 (942) * | -8, -462, -209, -123, 201, 202, -101 | 462 |
| changed TLS-send functions | 97 | 121 | 202 | 198 | -39, 44, 4, 69, 39, 15, -33 (15) | 100, 107, 81, 174, 92, 142, 95 (100) * | 140, 62, 78, 105, 53, 127, 128 (105) * | 35, -44, 1, -13, 45, 57, -12 | 57 |
| send + changed TLS-send functions + allocator (strict) | 2061 | 2068 | 2650 | 3209 | -851, -341, -828, 62, -473, -199, -1278 (-473) | 735, 574, 199, 1024, 369, 871, 448 (574) * | 1586, 915, 1028, 963, 841, 1069, 1725 (1028) * | 27, -506, -209, -136, 246, 259, -112 | 506 |
| total sampled user | 62479 | 62101 | 65954 | 65895 | -6649, -1046, 253, 513, -1107, 2150, -1174 (-1046) | -4332, 3585, 3245, 3861, 3223, 4824, 3054 (3245) | 2316, 4632, 2993, 3348, 4330, 2674, 4228 (3348) * | -2617, -601, -128, -378, 1034, -585, -492 | 2617 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, kept rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 0 | 0 |

Rows in the allocator group or allocator (strict), kept rounds (median per op per arm; S = strict):

| class | dso | symbol | S | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|---|
| other | libc.so.6 | `cfree` | S | 0 | 0 | 0 | 0 |
| other | libc.so.6 | `malloc` | S | 0 | 0 | 0 | 0 |
| other | libc.so.6 | `malloc_usable_size` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::raw_vec::RawVec<libc::unix::linux_like::sock_filter>>::grow_one` |  | 13 | 13 | 0 | 20 |
| worker | bench-server | `<alloc::raw_vec::RawVecInner>::finish_grow` |  | 13 | 13 | 0 | 13 |
| worker | bench-server | `<alloc::vec::Vec<alloc::boxed::Box<dyn core::ops::function::FnOnce<(), Output = ()> + core::marker::Send>> as core::ops:` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(ringline::fs::FileKind, u16, alloc::sync::Arc<std::os::fd::owned::OwnedFd>)> as core::` |  | 0 | 0 | 6 | 7 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(u64, u64, alloc::boxed::Box<dyn core::any::Any>)> as core::ops::drop::Drop>::drop` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<alloc::boxed::Box<dyn core::any::Any + core::marker::Send>> as core::ops::drop::Drop>::` |  | 0 | 6 | 0 | 7 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<ringline::backend::portable::driver::HeldFsync> as core::ops::drop::Drop>::drop` |  | 0 | 0 | 0 | 7 |
| worker | bench-server | `<ringline::task_panic::GUARD_DROP_PANICS::{K#0}::{closure#0} as core::ops::function::FnOnce<(core::option::Option<&mut c` |  | 0 | 0 | 7 | 0 |
| worker | bench-server | `__rustc::__rdl_alloc` | S | 0 | 13 | 0 | 7 |
| worker | bench-server | `__rustc::__rdl_dealloc` | S | 0 | 0 | 0 | 0 |
| worker | bench-server | `__rustc::__rust_alloc` | S | 0 | 6 | 0 | 7 |
| worker | bench-server | `__rustc::__rust_dealloc` | S | 25 | 13 | 0 | 20 |
| worker | bench-server | `__rustc::__rust_no_alloc_shim_is_unstable_v2` | S | 13 | 13 | 0 | 14 |
| worker | libc.so.6 | `cfree` | S | 140 | 133 | 0 | 101 |
| worker | libc.so.6 | `malloc` | S | 139 | 166 | 0 | 143 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 43126 | 42442 | 46173 | 41377 | -4606, 1109, 7221, -1351, 1116, 3817, 6553 (1116) | 5659 |
| worker | libc.so.6 | `0x00000000001629fb` | other | 1481 | 1321 | 1284 | 1534 | 171, -44, -251, 39, -330, -154, -1057 (-154) | 696 |
| worker | libc.so.6 | `malloc` | allocator | 139 | 166 | 0 | 143 | -149, -129, -143, -128, -147, -162, -135 (-143) | 51 |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 89 | 82 | 81 | 224 | -131, -150, -144, -107, -168, -101, -135 (-135) | 50 |
| worker | bench-server | `aws_lc_0_47_0_aes_hw_encrypt` | payload: cipher | 709 | 729 | 663 | 824 | 7, -2, -261, 86, -125, -171, -242 (-125) | 253 |
| worker | libc.so.6 | `0x0000000000162a05` | other | 1823 | 1492 | 1513 | 1818 | 36, 0, -437, -48, -192, -112, -1070 (-112) | 904 |
| worker | bench-server | `aead_aes_gcm_open_gather_impl` | payload: cipher | 430 | 459 | 391 | 559 | -98, -140, -237, 23, -110, -71, -168 (-110) | 215 |
| worker | libc.so.6 | `cfree` | allocator | 140 | 133 | 0 | 101 | -115, -95, -116, -141, -74, -95, -101 (-101) | 39 |
| worker | libc.so.6 | `0x00000000001629f3` | other | 244 | 279 | 215 | 284 | -21, -111, -98, 29, -95, 104, -195 (-95) | 222 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 196 | 276 | -63, -105, -71, 1, -81, -107, -94 (-81) | 0 |
| worker | bench-server | `<ringline_tls::crypto::aws_lc_rs::tls13::GcmMessageEncrypter as ringline_tls::crypto::cipher::MessageEncrypter` | payload: cipher | 439 | 431 | 401 | 473 | -17, -80, -115, 91, -23, -92, -121 (-80) | 130 |
| worker | bench-server | `<ringline_tls::conn::UnbufferedConnectionCommon<ringline_tls::server::server_conn::ServerConnectionData>>::pro` | payload: tls record | 700 | 673 | 649 | 730 | -60, -103, -268, 12, 9, -77, -141 (-77) | 202 |
| worker | bench-server | `aws_lc_0_47_0_EVP_AEAD_CTX_seal_scatter` | payload: tls record | 263 | 254 | 201 | 270 | 31, -37, -112, 22, -88, -73, -101 (-73) | 112 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 234 | 324 | -41, -64, -133, 49, -69, -86, -155 (-69) | 0 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 202 | 189 | 175 | 243 | -67, -70, -118, 15, -41, -12, -162 (-67) | 113 |
| worker | bench-server | `<ringline_tls::common_state::CommonState>::write_plaintext` | payload: tls record | 120 | 119 | 108 | 176 | -60, -29, -70, -13, -68, -67, -108 (-67) | 45 |
| worker | bench-server | `ringline::tls::unbuffered::encrypt_chunk` | payload: tls record | 411 | 350 | 402 | 482 | -61, -80, -128, 104, -43, 37, -141 (-61) | 156 |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::copy_echo_loop::{closure#0}::{closure#0}> a` | driver: other ringline | 213 | 195 | 196 | 263 | -6, -124, -85, 28, -61, 8, -101 (-61) | 62 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 142 | 134 | 364 | 320 | -89, 83, 36, 117, 77, 56, 41 (56) | 64 |
| worker | libc.so.6 | `0x0000000000162a81` | other | 57 | 107 | 169 | 207 | -217, -22, -153, 230, -55, -181, 47 (-55) | 324 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 376 | 419 | -113, 35, -53, 30, -23, -59, -101 (-53) | 0 |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::send` | driver: other ringline | 277 | 274 | 175 | 243 | -65, -16, -105, 22, -35, -53, -67 (-53) | 132 |
| worker | libc.so.6 | `0x00000000001629e4` | other | 200 | 272 | 199 | 243 | -57, -51, -186, 28, -35, 83, -54 (-51) | 202 |
| worker | libc.so.6 | `0x0000000000162a7c` | other | 225 | 153 | 166 | 189 | 110, -50, -77, -60, 106, -94, 135 (-50) | 304 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::handle_completion` | driver: completion | 0 | 0 | 574 | 552 | 40, 67, 59, 112, 50, -24, -20 (50) | 0 |
| worker | bench-server | `aead_aes_gcm_seal_scatter_impl` | payload: cipher | 437 | 442 | 422 | 534 | 20, -26, -149, 64, -49, -85, -289 (-49) | 225 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 243 | 311 | -19, -30, -106, -59, -49, -39, -148 (-49) | 0 |
| worker | libc.so.6 | `0x0000000000162965` | other | 0 | 0 | 0 | 47 | -20, -48, -48, -27, -40, -47, -54 (-47) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 457 | 527 | 17, -46, -143, 98, -137, 30, -296 (-46) | 0 |
| worker | bench-server | `aws_lc_0_47_0_aesni_gcm_encrypt` | payload: cipher | 203 | 211 | 224 | 202 | -46, 44, -10, -12, 52, 49, 54 (44) | 52 |

## User cycles:u per op by role, rs rounds all: 8 (slots 2,4,8,10,14,16,20,22)

counted cycles:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round 669, -931, -1014, 618, 284, -449, 414, 130; portable - uring per round 3587, 3622, 3873, 3898, -12973, 3325, 4640, 4975; portable-base - uring per round 2917, 4553, 4887, 3280, -13257, 3774, 4226, 4845; uring2 - uring per round -1833, 589, 342, -336, -16602, 381, -55, 667

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 381 | 373 | 13 | 360 | -328, -326, -362, -356, -327, -294, -345, -377 (-336) * | -383, -379, -366, -375, -507, -307, -354, -306 (-371) * | -55, -53, -5, -20, -180, -13, -9, 71 (-16) | -80, -9, -55, -34, -115, 97, -0, 73 | 115 |
| app: bench-server | 578 | 600 | 544 | 632 | -32, -48, -151, 146, -158, 70, -30, -154 (-40) | 102, -21, -204, 97, -73, -150, -50, -36 (-43) | 134, 28, -53, -49, 84, -220, -19, 118 (4) | 48, -78, -129, -79, 39, -66, 158, -19 | 158 |
| driver: clock | 10 | 6 | 10 | 17 | 11, 13, -14, -13, -13, -7, -7, 13 (-7) | 25, -6, -25, -6, -1, -12, 7, 13 (-3) | 14, -19, -11, 7, 12, -5, 14, 0 (4) | 0, -19, -25, -6, 11, -13, 25, 6 | 25 |
| driver: completion | 841 | 794 | 1751 | 2077 | 28, -98, -374, 155, -498, 14, -42, -510 (-70) | 1371, 826, 850, 1056, 869, 749, 1231, 971 (920) * | 1342, 923, 1224, 901, 1368, 735, 1273, 1481 (1248) * | 13, -261, -45, -156, 79, -185, 108, 40 | 261 |
| driver: loop | 614 | 598 | 673 | 902 | -90, -144, -249, -21, -397, -112, -104, -377 (-128) | 332, 1, -41, 313, -2, -87, 134, 91 (46) | 422, 145, 207, 334, 395, 24, 238, 468 (286) * | 105, -180, -174, -34, 52, -66, 108, -26 | 180 |
| driver: other ringline | 2156 | 2274 | 1822 | 2365 | -355, -309, -892, 352, -784, -333, -68, -611 (-344) | 37, -410, -852, 390, -561, -747, 162, -296 (-353) | 392, -101, 40, 37, 224, -413, 230, 315 (132) | 170, -805, -334, 29, 34, -113, 525, -60 | 805 |
| driver: send | 1626 | 1677 | 2387 | 2793 | -501, -108, -525, 308, -655, -237, 70, -927 (-369) | 1022, 821, 447, 1188, 600, 586, 1070, 622 (722) * | 1523, 929, 972, 880, 1256, 823, 1000, 1549 (986) * | 65, -459, -167, -83, 132, 124, 202, -141 | 459 |
| other | 5638 | 5766 | 5268 | 6722 | -238, -523, -2194, 529, -1507, -672, -499, -2663 (-598) | 2189, -575, -2424, 1759, -1182, -1733, 381, -299 (-437) | 2427, -52, -230, 1231, 325, -1061, 879, 2364 (602) | 1313, -2365, -1502, 365, -311, -982, 1765, 270 | 2365 |
| other dso: [vdso] | 16 | 19 | 30 | 30 | 23, 6, -14, 34, 0, 6, -13, -27 (3) | 24, 8, 2, 54, 34, 14, 8, 7 (11) | 1, 1, 16, 20, 33, 8, 22, 34 (18) | 12, -19, 7, 0, 19, 0, 13, 13 | 19 |
| other dso: _hashlib.cpython-313-x86_64-linux-gnu.so | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: apt_pkg.cpython-313-x86_64-linux-gnu.so | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: dpkg | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: dpkg-query | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1352, 0, 0, 0 (0) | 0, 0, 0, 0, -1352, 0, 0, 0 (0) | 0, 0, 0, 0, -1352, 0, 0, 0 | 1352 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0 | 0 | 0, 0, -7, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -104, 0, 0, 0 (0) | 0, 0, 7, 0, -104, 0, 0, 0 (0) | 0, 0, 0, 0, -104, 0, 0, 0 | 104 |
| other dso: libapt-pkg.so.7.0.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -6024, 0, 0, 0 (0) | 0, 0, 0, 0, -6024, 0, 0, 0 (0) | 0, 0, 0, 0, -6024, 0, 0, 0 | 6024 |
| other dso: libbabeltrace.so.1.0.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libdbus-1.so.3.38.3 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libglib-2.0.so.0.8400.4 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libm.so.6 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libmd.so.0.1.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libselinux.so.1 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libstdc++.so.6.0.33 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libsudo_util.so.0.0.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 6, 0, 0, 0, 0, 0, 0 | 6 |
| other dso: libunistring.so.5.2.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libxxhash.so.0.8.3 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -104, 0, 0, 0 (0) | 0, 0, 0, 0, -104, 0, 0, 0 (0) | 0, 0, 0, 0, -104, 0, 0, 0 | 104 |
| other dso: libz.so.1.3.1 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -248, 0, 0, 0 (0) | 0, 0, 0, 0, -248, 0, 0, 0 (0) | 0, 0, 0, 0, -248, 0, 0, 0 | 248 |
| other dso: perf | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: python3.13 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1744, 0, 0, 0 (0) | 0, 0, 0, 0, -1744, 0, 0, 0 (0) | 0, 0, 0, 0, -1744, 0, 0, 0 | 1744 |
| other dso: rezolus | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: systemd-journald | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| payload: cipher | 47245 | 46558 | 49690 | 45748 | -4879, 732, 6218, -1118, 3746, 775, 3490, 5601 (2132) | -9771, 3662, 7156, -1297, 201, 6025, 2271, 2721 (2496) | -4892, 2929, 938, -179, -3544, 5251, -1219, -2880 (-699) | -4677, 4697, 3041, -439, -3328, 2497, -4306, -382 | 4697 |
| payload: copy | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| payload: tls record | 3754 | 3704 | 3329 | 4024 | -289, -243, -1185, 498, -758, -316, -303, -1142 (-310) | 719, -342, -1297, 683, -734, -1115, -36, -434 (-388) | 1008, -99, -112, 185, 23, -798, 266, 707 (104) | 414, -1111, -743, 60, 31, -261, 816, -265 | 1111 |
| driver: completion + loop | 1466 | 1389 | 2424 | 2979 | -62, -242, -623, 134, -895, -98, -146, -887 (-194) | 1703, 827, 808, 1369, 867, 661, 1365, 1062 (965) * | 1765, 1068, 1431, 1235, 1763, 759, 1510, 1949 (1471) * | 118, -441, -219, -190, 131, -250, 215, 14 | 441 |
| allocator (strict) | 340 | 328 | 0 | 307 | -311, -278, -307, -315, -307, -274, -284, -317 (-307) * | -388, -355, -329, -337, -480, -309, -342, -269 (-340) * | -77, -76, -22, -22, -173, -35, -58, 48 (-46) | -73, -3, -43, -40, -119, 78, -0, 41 | 119 |
| driver: send + allocator | 1990 | 2009 | 2401 | 3160 | -829, -433, -887, -48, -982, -532, -274, -1305 (-680) * | 639, 442, 81, 813, 94, 278, 717, 315 (379) | 1468, 876, 968, 861, 1076, 810, 991, 1620 (979) * | -15, -468, -222, -117, 17, 221, 202, -69 | 468 |
| driver: send + allocator (strict) | 1958 | 1977 | 2387 | 3089 | -812, -386, -832, -7, -962, -511, -214, -1244 (-662) * | 635, 467, 118, 851, 121, 277, 729, 353 (410) | 1447, 853, 950, 858, 1083, 788, 942, 1597 (946) * | -8, -462, -209, -123, 13, 201, 202, -101 | 462 |
| changed TLS-send functions | 102 | 126 | 200 | 196 | -39, 44, 4, 69, 1, 39, 15, -33 (9) | 100, 107, 81, 174, 74, 92, 142, 95 (97) * | 140, 62, 78, 105, 73, 53, 127, 128 (91) * | 35, -44, 1, -13, 19, 45, 57, -12 | 57 |
| send + changed TLS-send functions + allocator (strict) | 2069 | 2104 | 2599 | 3292 | -851, -341, -828, 62, -961, -473, -199, -1278 (-650) | 735, 574, 199, 1024, 195, 369, 871, 448 (511) * | 1586, 915, 1028, 963, 1156, 841, 1069, 1725 (1048) * | 27, -506, -209, -136, 32, 246, 259, -112 | 506 |
| total sampled user | 62679 | 62211 | 65522 | 66057 | -6649, -1046, 253, 513, -1352, -1107, 2150, -1174 (-1077) | -4332, 3585, 3245, 3861, -10931, 3223, 4824, 3054 (3234) | 2316, 4632, 2993, 3348, -9579, 4330, 2674, 4228 (3170) | -2617, -601, -128, -378, -12932, 1034, -585, -492 | 12932 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, all rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 0 | 0 |

Rows in the allocator group or allocator (strict), all rounds (median per op per arm; S = strict):

| class | dso | symbol | S | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|---|
| other | libc.so.6 | `__libc_calloc` | S | 0 | 0 | 0 | 0 |
| other | libc.so.6 | `cfree` | S | 0 | 0 | 0 | 0 |
| other | libc.so.6 | `malloc` | S | 0 | 0 | 0 | 0 |
| other | libc.so.6 | `malloc@plt` |  | 0 | 0 | 0 | 0 |
| other | libc.so.6 | `malloc_usable_size` |  | 0 | 0 | 0 | 0 |
| other | libc.so.6 | `obstack_free` |  | 0 | 0 | 0 | 0 |
| other | libcrypto.so.3 | `CRYPTO_free` |  | 0 | 0 | 0 | 0 |
| other | libcrypto.so.3 | `CRYPTO_free@plt` |  | 0 | 0 | 0 | 0 |
| other | libcrypto.so.3 | `CRYPTO_malloc` |  | 0 | 0 | 0 | 0 |
| other | libcrypto.so.3 | `CRYPTO_zalloc` |  | 0 | 0 | 0 | 0 |
| other | libcrypto.so.3 | `OPENSSL_sk_free` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::raw_vec::RawVec<libc::unix::linux_like::sock_filter>>::grow_one` |  | 13 | 13 | 0 | 17 |
| worker | bench-server | `<alloc::raw_vec::RawVecInner>::finish_grow` |  | 13 | 13 | 0 | 10 |
| worker | bench-server | `<alloc::vec::Vec<alloc::boxed::Box<dyn core::ops::function::FnOnce<(), Output = ()> + core::marker::Send>> as core::ops:` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(ringline::fs::FileKind, u16, alloc::sync::Arc<std::os::fd::owned::OwnedFd>)> as core::` |  | 0 | 0 | 3 | 3 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(u64, u64, alloc::boxed::Box<dyn core::any::Any>)> as core::ops::drop::Drop>::drop` |  | 0 | 3 | 0 | 0 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<alloc::boxed::Box<dyn core::any::Any + core::marker::Send>> as core::ops::drop::Drop>::` |  | 0 | 3 | 0 | 7 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<ringline::backend::portable::driver::HeldFsync> as core::ops::drop::Drop>::drop` |  | 0 | 0 | 0 | 7 |
| worker | bench-server | `<ringline::task_panic::GUARD_DROP_PANICS::{K#0}::{closure#0} as core::ops::function::FnOnce<(core::option::Option<&mut c` |  | 0 | 0 | 3 | 0 |
| worker | bench-server | `__rustc::__rdl_alloc` | S | 0 | 13 | 0 | 7 |
| worker | bench-server | `__rustc::__rdl_dealloc` | S | 0 | 0 | 0 | 0 |
| worker | bench-server | `__rustc::__rust_alloc` | S | 0 | 6 | 0 | 7 |
| worker | bench-server | `__rustc::__rust_dealloc` | S | 22 | 16 | 0 | 24 |
| worker | bench-server | `__rustc::__rust_no_alloc_shim_is_unstable_v2` | S | 13 | 13 | 0 | 14 |
| worker | libc.so.6 | `cfree` | S | 144 | 130 | 0 | 107 |
| worker | libc.so.6 | `malloc` | S | 145 | 168 | 0 | 145 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 43142 | 42438 | 45748 | 41157 | -4606, 1109, 7221, -1351, 4526, 1116, 3817, 6553 (2466) | 5659 |
| worker | libc.so.6 | `0x00000000001629fb` | other | 1500 | 1362 | 1311 | 1566 | 171, -44, -251, 39, -440, -330, -154, -1057 (-203) | 696 |
| worker | libc.so.6 | `0x0000000000162a05` | other | 1760 | 1637 | 1561 | 1857 | 36, 0, -437, -48, -732, -192, -112, -1070 (-152) | 904 |
| worker | bench-server | `aws_lc_0_47_0_aes_hw_encrypt` | payload: cipher | 709 | 745 | 687 | 838 | 7, -2, -261, 86, -203, -125, -171, -242 (-148) | 253 |
| worker | libc.so.6 | `malloc` | allocator | 145 | 168 | 0 | 145 | -149, -129, -143, -128, -147, -147, -162, -135 (-145) | 51 |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 93 | 86 | 87 | 225 | -131, -150, -144, -107, -133, -168, -101, -135 (-134) | 50 |
| worker | bench-server | `aead_aes_gcm_open_gather_impl` | payload: cipher | 455 | 467 | 415 | 567 | -98, -140, -237, 23, -131, -110, -71, -168 (-120) | 215 |
| worker | libc.so.6 | `cfree` | allocator | 144 | 130 | 0 | 107 | -115, -95, -116, -141, -113, -74, -95, -101 (-107) | 57 |
| worker | bench-server | `<ringline_tls::conn::UnbufferedConnectionCommon<ringline_tls::server::server_conn::ServerConnectionData>>::pro` | payload: tls record | 704 | 696 | 651 | 762 | -60, -103, -268, 12, -110, 9, -77, -141 (-90) | 202 |
| worker | bench-server | `<ringline_tls::crypto::aws_lc_rs::tls13::GcmMessageEncrypter as ringline_tls::crypto::cipher::MessageEncrypter` | payload: cipher | 452 | 446 | 399 | 483 | -17, -80, -115, 91, -118, -23, -92, -121 (-86) | 130 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 202 | 275 | -63, -105, -71, 1, -66, -81, -107, -94 (-76) | 0 |
| worker | bench-server | `aws_lc_0_47_0_EVP_AEAD_CTX_seal_scatter` | payload: tls record | 283 | 262 | 211 | 280 | 31, -37, -112, 22, -79, -88, -73, -101 (-76) | 112 |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::copy_echo_loop::{closure#0}::{closure#0}> a` | driver: other ringline | 216 | 199 | 189 | 264 | -6, -124, -85, 28, -126, -61, 8, -101 (-73) | 62 |
| worker | bench-server | `ringline::tls::unbuffered::encrypt_chunk` | payload: tls record | 412 | 373 | 400 | 497 | -61, -80, -128, 104, -178, -43, 37, -141 (-71) | 156 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 205 | 190 | 164 | 257 | -67, -70, -118, 15, -166, -41, -12, -162 (-68) | 113 |
| worker | bench-server | `<ringline_tls::common_state::CommonState>::write_plaintext` | payload: tls record | 120 | 120 | 108 | 176 | -60, -29, -70, -13, -73, -68, -67, -108 (-67) | 48 |
| worker | bench-server | `aead_aes_gcm_seal_scatter_impl` | payload: cipher | 478 | 457 | 429 | 534 | 20, -26, -149, 64, -165, -49, -85, -289 (-67) | 225 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 255 | 319 | -41, -64, -133, 49, -39, -69, -86, -155 (-66) | 0 |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::send` | driver: other ringline | 279 | 283 | 175 | 241 | -65, -16, -105, 22, -73, -35, -53, -67 (-59) | 132 |
| worker | libc.so.6 | `0x00000000001629f3` | other | 255 | 279 | 219 | 269 | -21, -111, -98, 29, 35, -95, 104, -195 (-58) | 222 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 370 | 424 | -113, 35, -53, 30, -179, -23, -59, -101 (-56) | 0 |
| worker | bench-server | `ringline::tls::unbuffered::drive_records` | payload: tls record | 190 | 190 | 175 | 221 | -39, -23, -70, 42, -79, -81, -12, -94 (-55) | 79 |
| worker | libc.so.6 | `0x0000000000162a7c` | other | 233 | 178 | 157 | 207 | 110, -50, -77, -60, -99, 106, -94, 135 (-55) | 304 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 242 | 331 | -19, -30, -106, -59, -239, -49, -39, -148 (-54) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 477 | 540 | 17, -46, -143, 98, -58, -137, 30, -296 (-52) | 0 |
| worker | bench-server | `aws_lc_0_47_0_aesni_gcm_decrypt` | payload: cipher | 206 | 202 | 182 | 237 | -62, -2, -71, -39, -66, -21, -6, -87 (-50) | 81 |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 0 | 0 | 315 | 368 | -58, 43, -121, 70, -105, -42, -11, -87 (-50) | 0 |
| worker | bench-server | `<bench_server::run_ringline::EchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accept::{closur` | app: bench-server | 571 | 584 | 527 | 619 | -23, -55, -164, 119, -151, 70, -44, -175 (-49) | 146 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 141 | 140 | 361 | 322 | -89, 83, 36, 117, -39, 77, 56, 41 (49) | 64 |
| worker | libc.so.6 | `0x0000000000162965` | other | 0 | 0 | 0 | 47 | -20, -48, -48, -27, -47, -40, -47, -54 (-47) | 0 |

# region:64:57344

## Off-busy-vCPU user share per round (drop the round if any arm > 1%)

| mode | slot | event | uring % | uring2 % | portable % | portable-base % | dropped |
|---|---|---|---|---|---|---|---|
| hwc | 1 | instructions:u | 0.02 | 0.02 | 0.02 | 0.02 |  |
| hwc | 3 | instructions:u | 0.02 | 0.03 | 0.02 | 0.02 |  |
| hwc | 7 | instructions:u | 0.02 | 0.02 | 0.02 | 0.02 |  |
| hwc | 9 | instructions:u | 0.02 | 0.02 | 0.02 | 0.02 |  |
| hwc | 13 | instructions:u | 0.02 | 0.02 | 0.02 | 0.02 |  |
| hwc | 15 | instructions:u | 0.02 | 0.02 | 0.02 | 0.02 |  |
| hwc | 19 | instructions:u | 0.02 | 0.02 | 0.02 | 0.02 |  |
| hwc | 21 | instructions:u | 0.02 | 0.02 | 0.02 | 0.02 |  |
| miss1 | 5 | instructions:u | 0.01 | 0.02 | 0.02 | 0.02 |  |
| miss1 | 11 | instructions:u | 0.02 | 0.02 | 0.02 | 0.02 |  |
| miss1 | 17 | instructions:u | 0.02 | 0.02 | 0.02 | 0.02 |  |
| miss1 | 23 | instructions:u | 0.02 | 0.02 | 0.02 | 0.02 |  |
| rs | 2 | instructions:u | 2.64 | 2.44 | 1.81 | 1.98 | yes |
| rs | 4 | instructions:u | 2.32 | 2.37 | 1.93 | 2.03 | yes |
| rs | 8 | instructions:u | 2.32 | 2.35 | 1.48 | 2.02 | yes |
| rs | 10 | instructions:u | 2.36 | 2.36 | 2.02 | 1.43 | yes |
| rs | 14 | instructions:u | 2.39 | 2.26 | 2.02 | 1.93 | yes |
| rs | 16 | instructions:u | 2.29 | 2.43 | 1.99 | 1.99 | yes |
| rs | 20 | instructions:u | 2.43 | 2.46 | 2.02 | 2.04 | yes |
| rs | 22 | instructions:u | 2.25 | 2.38 | 2.06 | 2.16 | yes |

## CPU per op (cpu_ns_per_op, ns), all rounds

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| none | 4/4/4/4 | 84808 | 82406 | 84684 | 82787 | 1222 [-472.9, 4913] (4) (in floor) | -798.3 [-1440, 1687] (4) (in floor) | -2021 [-6354, 2160] (4) (in floor) | -3173 [-4870, -1150] (4) | 4870 |
| hwc | 8/8/8/8 | 94340 | 95718 | 91793 | 91359 | -3.688 [-2421, 3619] (8) (in floor) | -2086 [-7323, 1031] (8) (in floor) | -2271 [-7714, 2157] (8) (in floor) | 812.1 [-3827, 5644] (8) | 5644 |
| rs | 8/8/8/8 | 87074 | 85143 | 86089 | 86335 | -477.5 [-4045, 5449] (8) (in floor) | -398.2 [-5456, 3791] (8) (in floor) | -1557 [-4932, 1918] (8) (in floor) | -1686 [-6989, 791.8] (8) | 6989 |
| miss1 | 4/4/4/4 | 83153 | 84364 | 83892 | 84233 | -1332 [-5103, 7000] (4) (in floor) | -670 [-2659, 4367] (4) (in floor) | 102.6 [-2633, 3564] (4) (in floor) | 1464 [-3428, 3446] (4) | 3446 |


## Counters (perf stat), per op, all rounds

### act:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 2.4133e+05 | 2.4314e+05 | 2.439e+05 | 2.419e+05 | 923.3 [-1.201e+04, 1.031e+04] (8) (in floor) | -3239 [-1.159e+04, 1.132e+04] (8) (in floor) | 78 [-1.022e+04, 1.425e+04] (8) (in floor) | 488.9 [-1.368e+04, 9877] (8) | 1.368e+04 |
| rs | 8/8/8/8 | 2.7365e+05 | 2.6563e+05 | 2.6658e+05 | 2.6831e+05 | -720.7 [-1.235e+04, 1.558e+04] (8) (in floor) | -5384 [-2.814e+04, 1.269e+04] (8) (in floor) | -5510 [-1.729e+04, 8431] (8) (in floor) | -3439 [-2.9e+04, 1867] (8) | 2.9e+04 |

### act:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 23200 | 23168 | 27075 | 27237 | -82.36 [-1048, 355] (8) (in floor) | 3933 [3278, 4459] (8) (out floor) | 3925 [3379, 5507] (8) (out floor) | 68.99 [-613.5, 636.6] (8) | 636.6 |
| miss1 | 4/4/4/4 | 25983 | 25602 | 29386 | 30103 | -503.4 [-2268, -87.81] (4) (in floor) | 3263 [2489, 4112] (4) (out floor) | 4116 [3198, 5059] (4) (out floor) | -130.4 [-951.8, 207.2] (4) | 951.8 |
| rs | 8/8/8/8 | 24822 | 25325 | 28989 | 29073 | -102.6 [-1665, 1325] (8) (in floor) | 4193 [3109, 5750] (8) (out floor) | 4411 [2681, 5567] (8) (out floor) | 493.4 [-240.5, 2092] (8) | 2092 |

### act:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 2.624 | 2.8136 | 2.6375 | 2.6378 | 0.08938 [-0.6311, 0.3883] (4) (in floor) | 0.08933 [-0.08783, 0.3207] (4) (in floor) | 0.01381 [-0.3709, 0.8188] (4) (in floor) | 0.2751 [-0.1524, 0.3995] (4) | 0.3995 |

### act:dram_refill_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 0.13339 | 0.14127 | 0.11174 | 0.10909 | 0.005615 [-0.02418, 0.01941] (4) (in floor) | -0.01719 [-0.02599, -0.006811] (4) (in floor) | -0.02431 [-0.03994, 0.01492] (4) (out floor) | 0.01272 [-0.01143, 0.0225] (4) | 0.0225 |

### act:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 188.82 | 186.15 | 220.23 | 227.58 | -5.668 [-9.598, -0.1486] (4) (in floor) | 34.09 [25.43, 38.67] (4) (out floor) | 38.97 [31.65, 43.78] (4) (out floor) | 0.3809 [-6.712, 1.994] (4) | 6.712 |

### act:dtlb_l1_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 9.4648 | 9.3989 | 9.3545 | 9.422 | -0.1247 [-0.2581, 0.3464] (4) (in floor) | -0.08887 [-0.3227, -0.02458] (4) (in floor) | -0.1089 [-0.3709, 0.225] (4) (in floor) | -0.152 [-0.159, 0.01982] (4) | 0.159 |

### act:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.0323e+05 | 1.0332e+05 | 1.0496e+05 | 1.0331e+05 | 976.1 [-8221, 7388] (8) (in floor) | -1050 [-7398, 6892] (8) (in floor) | 463.6 [-8082, 7959] (8) (in floor) | 549.1 [-9458, 5585] (8) | 9458 |

### act:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 17870 | 17765 | 21672 | 21804 | -163.9 [-1016, 343.3] (8) (in floor) | 3850 [2797, 4199] (8) (out floor) | 3913 [3810, 4243] (8) (out floor) | -118.9 [-380.1, 443.7] (8) | 443.7 |
| miss1 | 4/4/4/4 | 19672 | 19915 | 23569 | 24052 | -531.6 [-882.4, 104] (4) (in floor) | 3756 [3485, 4178] (4) (out floor) | 4156 [3932, 4773] (4) (out floor) | 173.9 [-391.4, 549.1] (4) | 549.1 |
| rs | 8/8/8/8 | 19395 | 19346 | 23262 | 23335 | -263.8 [-896.4, 383.9] (8) (in floor) | 3734 [3328, 4209] (8) (out floor) | 3959 [3480, 4415] (8) (out floor) | -49.71 [-500.8, 246.3] (8) | 500.8 |

### act:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.42854 | 0.42617 | 0.43036 | 0.42794 | 0.002583 [-0.01314, 0.01434] (8) (in floor) | 0.0005434 [-0.01005, 0.008271] (8) (in floor) | 0.0009295 [-0.0151, 0.008622] (8) (in floor) | 0.001398 [-0.02014, 0.0101] (8) | 0.02014 |

### act:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 823.1 | 833.23 | 990.84 | 1036.4 | -43.09 [-61.65, -31.34] (4) (out floor) | 160.5 [147.7, 192] (4) (out floor) | 215.1 [179, 230.6] (4) (out floor) | 4.514 [-8.389, 20.58] (4) | 20.58 |

### act:l1d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 41.855 | 41.879 | 42.127 | 43.072 | -0.7109 [-2.795, -0.02134] (4) (out floor) | 0.1668 [-0.5111, 1.239] (4) (in floor) | 1.23 [0.5563, 2.283] (4) (out floor) | 0.06378 [-0.5183, 0.4092] (4) | 0.5183 |

### act:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 403.74 | 399.86 | 488.87 | 502.29 | -22.68 [-43.77, 14.82] (4) (in floor) | 81.48 [75.88, 97.86] (4) (out floor) | 109.5 [68.52, 123.4] (4) (out floor) | 1.591 [-40.46, 17.74] (4) | 40.46 |

### act:l2d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 20.339 | 20.281 | 20.785 | 21.109 | -0.577 [-1.341, 1.001] (4) (in floor) | 0.1929 [-0.3935, 1.15] (4) (in floor) | 0.9133 [-0.4661, 1.275] (4) (in floor) | 0.2228 [-2.507, 0.5559] (4) | 2.507 |

### act:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.767 | 0.766 | 0.79212 | 0.80094 | -0.007776 [-0.02953, 0.03272] (8) (in floor) | 0.02429 [-0.0003083, 0.06085] (8) (in floor) | 0.03529 [-0.02094, 0.06411] (8) (in floor) | -0.004965 [-0.02407, 0.03695] (8) | 0.03695 |
| miss1 | 4/4/4/4 | 0.76452 | 0.77156 | 0.80047 | 0.80235 | -0.007072 [-0.02133, 0.06666] (4) (in floor) | 0.04614 [0.01463, 0.07204] (4) (out floor) | 0.04187 [0.005377, 0.05865] (4) (out floor) | 0.01401 [-0.0009644, 0.0216] (4) | 0.0216 |
| rs | 8/8/8/8 | 0.78281 | 0.75816 | 0.80357 | 0.80154 | -0.002324 [-0.05358, 0.02671] (8) (in floor) | 0.0174 [-0.01201, 0.05696] (8) (in floor) | 0.01989 [-0.00698, 0.06204] (8) (in floor) | -0.01653 [-0.06268, 0.003844] (8) | 0.06268 |

### all:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 3.2928e+05 | 3.2823e+05 | 3.2714e+05 | 3.2792e+05 | -268.8 [-6414, 5814] (8) (in floor) | -1104 [-9899, 2965] (8) (in floor) | -1291 [-5789, 3472] (8) (in floor) | 14.41 [-4844, 4829] (8) | 4844 |
| rs | 8/8/8/8 | 3.623e+05 | 3.5925e+05 | 3.5869e+05 | 3.567e+05 | 2480 [-5477, 7524] (8) (in floor) | -3834 [-8166, 1202] (8) (in floor) | -7108 [-1.102e+04, 3169] (8) (in floor) | -3345 [-8191, 4447] (8) | 8191 |

### all:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 23221 | 23190 | 27096 | 27258 | -83.52 [-1047, 354.9] (8) (in floor) | 3933 [3278, 4461] (8) (out floor) | 3925 [3381, 5508] (8) (out floor) | 69.73 [-613.5, 636.4] (8) | 636.4 |
| miss1 | 4/4/4/4 | 26001 | 25623 | 29406 | 30124 | -504 [-2268, -87.47] (4) (in floor) | 3264 [2489, 4117] (4) (out floor) | 4119 [3199, 5060] (4) (out floor) | -128.1 [-951.6, 207.5] (4) | 951.6 |
| rs | 8/8/8/8 | 25056 | 25565 | 29223 | 29304 | -65.73 [-1709, 1274] (8) (in floor) | 4197 [3033, 5708] (8) (out floor) | 4414 [2683, 5572] (8) (out floor) | 497.2 [-290.5, 2097] (8) | 2097 |

### all:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 2.6444 | 2.8377 | 2.6606 | 2.6609 | 0.08914 [-0.6321, 0.3882] (4) (in floor) | 0.08918 [-0.08766, 0.326] (4) (in floor) | 0.01647 [-0.3706, 0.82] (4) (in floor) | 0.2772 [-0.1523, 0.3999] (4) | 0.3999 |

### all:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 188.84 | 186.18 | 220.26 | 227.61 | -5.669 [-9.597, -0.1495] (4) (in floor) | 34.1 [25.42, 38.67] (4) (out floor) | 38.97 [31.65, 43.78] (4) (out floor) | 0.3858 [-6.713, 1.995] (4) | 6.713 |

### all:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.528e+05 | 1.5311e+05 | 1.5202e+05 | 1.5211e+05 | -208.4 [-3001, 2001] (8) (in floor) | -765.5 [-4233, 796.2] (8) (in floor) | -952.8 [-3008, 669.6] (8) (in floor) | -619.7 [-2100, 1596] (8) | 2100 |

### all:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 17875 | 17769 | 21676 | 21809 | -164.4 [-1016, 343.1] (8) (in floor) | 3850 [2796, 4199] (8) (out floor) | 3914 [3810, 4243] (8) (out floor) | -118.3 [-379.9, 443.8] (8) | 443.8 |
| miss1 | 4/4/4/4 | 19675 | 19919 | 23573 | 24055 | -531.5 [-882.4, 103.9] (4) (in floor) | 3756 [3485, 4178] (4) (out floor) | 4156 [3932, 4773] (4) (out floor) | 174.4 [-391.5, 549] (4) | 549 |
| rs | 8/8/8/8 | 19849 | 19815 | 23728 | 23800 | -198.3 [-940, 260.4] (8) (in floor) | 3745 [3220, 4103] (8) (out floor) | 3961 [3488, 4494] (8) (out floor) | -34.42 [-554.7, 225.5] (8) | 554.7 |

### all:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.46494 | 0.46423 | 0.46465 | 0.4649 | 3.428e-05 [-0.002785, 0.003593] (8) (in floor) | -0.000863 [-0.004443, 0.003072] (8) (in floor) | -0.00108 [-0.00381, 0.002624] (8) (in floor) | -0.0009599 [-0.002425, 0.0009335] (8) | 0.002425 |

### all:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 823.18 | 833.32 | 990.92 | 1036.5 | -43.09 [-61.66, -31.35] (4) (out floor) | 160.5 [147.7, 192] (4) (out floor) | 215.1 [179, 230.6] (4) (out floor) | 4.524 [-8.389, 20.58] (4) | 20.58 |

### all:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 403.82 | 399.94 | 488.95 | 502.38 | -22.68 [-43.77, 14.82] (4) (in floor) | 81.47 [75.88, 97.87] (4) (out floor) | 109.6 [68.53, 123.4] (4) (out floor) | 1.596 [-40.44, 17.74] (4) | 40.44 |

### all:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.76646 | 0.76549 | 0.79166 | 0.80047 | -0.007762 [-0.02952, 0.03267] (8) (in floor) | 0.02436 [-0.0002414, 0.06087] (8) (in floor) | 0.03532 [-0.02084, 0.06408] (8) (in floor) | -0.004973 [-0.02404, 0.03691] (8) | 0.03691 |
| miss1 | 4/4/4/4 | 0.76407 | 0.77113 | 0.80005 | 0.80192 | -0.00706 [-0.02132, 0.06658] (4) (in floor) | 0.04616 [0.01457, 0.07202] (4) (out floor) | 0.04183 [0.005434, 0.05867] (4) (out floor) | 0.01398 [-0.001005, 0.02153] (4) | 0.02153 |
| rs | 8/8/8/8 | 0.79424 | 0.76989 | 0.8133 | 0.81142 | -0.002996 [-0.05333, 0.02683] (8) (in floor) | 0.01572 [-0.01507, 0.05565] (8) (in floor) | 0.01704 [-0.009013, 0.06118] (8) (in floor) | -0.01603 [-0.06295, 0.004414] (8) | 0.06295 |


## CPU per op (cpu_ns_per_op, ns), rounds kept

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| none | 4/4/4/4 | 84808 | 82406 | 84684 | 82787 | 1222 [-472.9, 4913] (4) (in floor) | -798.3 [-1440, 1687] (4) (in floor) | -2021 [-6354, 2160] (4) (in floor) | -3173 [-4870, -1150] (4) | 4870 |
| hwc | 8/8/8/8 | 94340 | 95718 | 91793 | 91359 | -3.688 [-2421, 3619] (8) (in floor) | -2086 [-7323, 1031] (8) (in floor) | -2271 [-7714, 2157] (8) (in floor) | 812.1 [-3827, 5644] (8) | 5644 |
| miss1 | 4/4/4/4 | 83153 | 84364 | 83892 | 84233 | -1332 [-5103, 7000] (4) (in floor) | -670 [-2659, 4367] (4) (in floor) | 102.6 [-2633, 3564] (4) (in floor) | 1464 [-3428, 3446] (4) | 3446 |


## Counters (perf stat), per op, rounds kept

### act:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 2.4133e+05 | 2.4314e+05 | 2.439e+05 | 2.419e+05 | 923.3 [-1.201e+04, 1.031e+04] (8) (in floor) | -3239 [-1.159e+04, 1.132e+04] (8) (in floor) | 78 [-1.022e+04, 1.425e+04] (8) (in floor) | 488.9 [-1.368e+04, 9877] (8) | 1.368e+04 |

### act:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 23200 | 23168 | 27075 | 27237 | -82.36 [-1048, 355] (8) (in floor) | 3933 [3278, 4459] (8) (out floor) | 3925 [3379, 5507] (8) (out floor) | 68.99 [-613.5, 636.6] (8) | 636.6 |
| miss1 | 4/4/4/4 | 25983 | 25602 | 29386 | 30103 | -503.4 [-2268, -87.81] (4) (in floor) | 3263 [2489, 4112] (4) (out floor) | 4116 [3198, 5059] (4) (out floor) | -130.4 [-951.8, 207.2] (4) | 951.8 |

### act:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 2.624 | 2.8136 | 2.6375 | 2.6378 | 0.08938 [-0.6311, 0.3883] (4) (in floor) | 0.08933 [-0.08783, 0.3207] (4) (in floor) | 0.01381 [-0.3709, 0.8188] (4) (in floor) | 0.2751 [-0.1524, 0.3995] (4) | 0.3995 |

### act:dram_refill_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 0.13339 | 0.14127 | 0.11174 | 0.10909 | 0.005615 [-0.02418, 0.01941] (4) (in floor) | -0.01719 [-0.02599, -0.006811] (4) (in floor) | -0.02431 [-0.03994, 0.01492] (4) (out floor) | 0.01272 [-0.01143, 0.0225] (4) | 0.0225 |

### act:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 188.82 | 186.15 | 220.23 | 227.58 | -5.668 [-9.598, -0.1486] (4) (in floor) | 34.09 [25.43, 38.67] (4) (out floor) | 38.97 [31.65, 43.78] (4) (out floor) | 0.3809 [-6.712, 1.994] (4) | 6.712 |

### act:dtlb_l1_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 9.4648 | 9.3989 | 9.3545 | 9.422 | -0.1247 [-0.2581, 0.3464] (4) (in floor) | -0.08887 [-0.3227, -0.02458] (4) (in floor) | -0.1089 [-0.3709, 0.225] (4) (in floor) | -0.152 [-0.159, 0.01982] (4) | 0.159 |

### act:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.0323e+05 | 1.0332e+05 | 1.0496e+05 | 1.0331e+05 | 976.1 [-8221, 7388] (8) (in floor) | -1050 [-7398, 6892] (8) (in floor) | 463.6 [-8082, 7959] (8) (in floor) | 549.1 [-9458, 5585] (8) | 9458 |

### act:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 17870 | 17765 | 21672 | 21804 | -163.9 [-1016, 343.3] (8) (in floor) | 3850 [2797, 4199] (8) (out floor) | 3913 [3810, 4243] (8) (out floor) | -118.9 [-380.1, 443.7] (8) | 443.7 |
| miss1 | 4/4/4/4 | 19672 | 19915 | 23569 | 24052 | -531.6 [-882.4, 104] (4) (in floor) | 3756 [3485, 4178] (4) (out floor) | 4156 [3932, 4773] (4) (out floor) | 173.9 [-391.4, 549.1] (4) | 549.1 |

### act:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.42854 | 0.42617 | 0.43036 | 0.42794 | 0.002583 [-0.01314, 0.01434] (8) (in floor) | 0.0005434 [-0.01005, 0.008271] (8) (in floor) | 0.0009295 [-0.0151, 0.008622] (8) (in floor) | 0.001398 [-0.02014, 0.0101] (8) | 0.02014 |

### act:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 823.1 | 833.23 | 990.84 | 1036.4 | -43.09 [-61.65, -31.34] (4) (out floor) | 160.5 [147.7, 192] (4) (out floor) | 215.1 [179, 230.6] (4) (out floor) | 4.514 [-8.389, 20.58] (4) | 20.58 |

### act:l1d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 41.855 | 41.879 | 42.127 | 43.072 | -0.7109 [-2.795, -0.02134] (4) (out floor) | 0.1668 [-0.5111, 1.239] (4) (in floor) | 1.23 [0.5563, 2.283] (4) (out floor) | 0.06378 [-0.5183, 0.4092] (4) | 0.5183 |

### act:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 403.74 | 399.86 | 488.87 | 502.29 | -22.68 [-43.77, 14.82] (4) (in floor) | 81.48 [75.88, 97.86] (4) (out floor) | 109.5 [68.52, 123.4] (4) (out floor) | 1.591 [-40.46, 17.74] (4) | 40.46 |

### act:l2d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 20.339 | 20.281 | 20.785 | 21.109 | -0.577 [-1.341, 1.001] (4) (in floor) | 0.1929 [-0.3935, 1.15] (4) (in floor) | 0.9133 [-0.4661, 1.275] (4) (in floor) | 0.2228 [-2.507, 0.5559] (4) | 2.507 |

### act:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.767 | 0.766 | 0.79212 | 0.80094 | -0.007776 [-0.02953, 0.03272] (8) (in floor) | 0.02429 [-0.0003083, 0.06085] (8) (in floor) | 0.03529 [-0.02094, 0.06411] (8) (in floor) | -0.004965 [-0.02407, 0.03695] (8) | 0.03695 |
| miss1 | 4/4/4/4 | 0.76452 | 0.77156 | 0.80047 | 0.80235 | -0.007072 [-0.02133, 0.06666] (4) (in floor) | 0.04614 [0.01463, 0.07204] (4) (out floor) | 0.04187 [0.005377, 0.05865] (4) (out floor) | 0.01401 [-0.0009644, 0.0216] (4) | 0.0216 |

### all:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 3.2928e+05 | 3.2823e+05 | 3.2714e+05 | 3.2792e+05 | -268.8 [-6414, 5814] (8) (in floor) | -1104 [-9899, 2965] (8) (in floor) | -1291 [-5789, 3472] (8) (in floor) | 14.41 [-4844, 4829] (8) | 4844 |

### all:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 23221 | 23190 | 27096 | 27258 | -83.52 [-1047, 354.9] (8) (in floor) | 3933 [3278, 4461] (8) (out floor) | 3925 [3381, 5508] (8) (out floor) | 69.73 [-613.5, 636.4] (8) | 636.4 |
| miss1 | 4/4/4/4 | 26001 | 25623 | 29406 | 30124 | -504 [-2268, -87.47] (4) (in floor) | 3264 [2489, 4117] (4) (out floor) | 4119 [3199, 5060] (4) (out floor) | -128.1 [-951.6, 207.5] (4) | 951.6 |

### all:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 2.6444 | 2.8377 | 2.6606 | 2.6609 | 0.08914 [-0.6321, 0.3882] (4) (in floor) | 0.08918 [-0.08766, 0.326] (4) (in floor) | 0.01647 [-0.3706, 0.82] (4) (in floor) | 0.2772 [-0.1523, 0.3999] (4) | 0.3999 |

### all:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 188.84 | 186.18 | 220.26 | 227.61 | -5.669 [-9.597, -0.1495] (4) (in floor) | 34.1 [25.42, 38.67] (4) (out floor) | 38.97 [31.65, 43.78] (4) (out floor) | 0.3858 [-6.713, 1.995] (4) | 6.713 |

### all:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.528e+05 | 1.5311e+05 | 1.5202e+05 | 1.5211e+05 | -208.4 [-3001, 2001] (8) (in floor) | -765.5 [-4233, 796.2] (8) (in floor) | -952.8 [-3008, 669.6] (8) (in floor) | -619.7 [-2100, 1596] (8) | 2100 |

### all:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 17875 | 17769 | 21676 | 21809 | -164.4 [-1016, 343.1] (8) (in floor) | 3850 [2796, 4199] (8) (out floor) | 3914 [3810, 4243] (8) (out floor) | -118.3 [-379.9, 443.8] (8) | 443.8 |
| miss1 | 4/4/4/4 | 19675 | 19919 | 23573 | 24055 | -531.5 [-882.4, 103.9] (4) (in floor) | 3756 [3485, 4178] (4) (out floor) | 4156 [3932, 4773] (4) (out floor) | 174.4 [-391.5, 549] (4) | 549 |

### all:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.46494 | 0.46423 | 0.46465 | 0.4649 | 3.428e-05 [-0.002785, 0.003593] (8) (in floor) | -0.000863 [-0.004443, 0.003072] (8) (in floor) | -0.00108 [-0.00381, 0.002624] (8) (in floor) | -0.0009599 [-0.002425, 0.0009335] (8) | 0.002425 |

### all:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 823.18 | 833.32 | 990.92 | 1036.5 | -43.09 [-61.66, -31.35] (4) (out floor) | 160.5 [147.7, 192] (4) (out floor) | 215.1 [179, 230.6] (4) (out floor) | 4.524 [-8.389, 20.58] (4) | 20.58 |

### all:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 403.82 | 399.94 | 488.95 | 502.38 | -22.68 [-43.77, 14.82] (4) (in floor) | 81.47 [75.88, 97.87] (4) (out floor) | 109.6 [68.53, 123.4] (4) (out floor) | 1.596 [-40.44, 17.74] (4) | 40.44 |

### all:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.76646 | 0.76549 | 0.79166 | 0.80047 | -0.007762 [-0.02952, 0.03267] (8) (in floor) | 0.02436 [-0.0002414, 0.06087] (8) (in floor) | 0.03532 [-0.02084, 0.06408] (8) (in floor) | -0.004973 [-0.02404, 0.03691] (8) | 0.03691 |
| miss1 | 4/4/4/4 | 0.76407 | 0.77113 | 0.80005 | 0.80192 | -0.00706 [-0.02132, 0.06658] (4) (in floor) | 0.04616 [0.01457, 0.07202] (4) (out floor) | 0.04183 [0.005434, 0.05867] (4) (out floor) | 0.01398 [-0.001005, 0.02153] (4) | 0.02153 |


## Sampled against counted, rs runs (user [.] rows, all vCPUs, per op)

| run | arm | slot | event | sampled | counted | ratio |
|---|---|---|---|---|---|---|
| 101 | uring2 | 2 | cycles:u | 20435 | 25049 | 0.816 |
| 101 | uring2 | 2 | instructions:u | 15165 | 19437 | 0.780 |
| 102 | portable | 2 | cycles:u | 20272 | 28372 | 0.715 |
| 102 | portable | 2 | instructions:u | 19996 | 23212 | 0.861 |
| 103 | portable-base | 2 | cycles:u | 22678 | 29008 | 0.782 |
| 103 | portable-base | 2 | instructions:u | 20781 | 23745 | 0.875 |
| 104 | uring | 2 | cycles:u | 20492 | 25339 | 0.809 |
| 104 | uring | 2 | instructions:u | 15581 | 19992 | 0.779 |
| 109 | portable-base | 4 | cycles:u | 17610 | 28940 | 0.609 |
| 109 | portable-base | 4 | instructions:u | 20430 | 23533 | 0.868 |
| 110 | uring | 4 | cycles:u | 15864 | 26257 | 0.604 |
| 110 | uring | 4 | instructions:u | 15610 | 19745 | 0.791 |
| 111 | uring2 | 4 | cycles:u | 18229 | 26754 | 0.681 |
| 111 | uring2 | 4 | instructions:u | 15750 | 19673 | 0.801 |
| 112 | portable | 4 | cycles:u | 20243 | 29421 | 0.688 |
| 112 | portable | 4 | instructions:u | 20702 | 23761 | 0.871 |
| 125 | portable | 8 | cycles:u | 21139 | 30540 | 0.692 |
| 125 | portable | 8 | instructions:u | 21251 | 23956 | 0.887 |
| 126 | uring2 | 8 | cycles:u | 15799 | 26929 | 0.587 |
| 126 | uring2 | 8 | instructions:u | 15945 | 19834 | 0.804 |
| 127 | uring | 8 | cycles:u | 20652 | 24832 | 0.832 |
| 127 | uring | 8 | instructions:u | 15770 | 19853 | 0.794 |
| 128 | portable-base | 8 | cycles:u | 24672 | 29266 | 0.843 |
| 128 | portable-base | 8 | instructions:u | 20742 | 23696 | 0.875 |
| 133 | uring2 | 10 | cycles:u | 18318 | 25206 | 0.727 |
| 133 | uring2 | 10 | instructions:u | 16076 | 20105 | 0.800 |
| 134 | portable | 10 | cycles:u | 19697 | 29631 | 0.665 |
| 134 | portable | 10 | instructions:u | 21038 | 23962 | 0.878 |
| 135 | portable-base | 10 | cycles:u | 24875 | 29389 | 0.846 |
| 135 | portable-base | 10 | instructions:u | 21683 | 24186 | 0.897 |
| 136 | uring | 10 | cycles:u | 18477 | 24883 | 0.743 |
| 136 | uring | 10 | instructions:u | 16113 | 20100 | 0.802 |
| 149 | uring | 14 | cycles:u | 18429 | 25164 | 0.732 |
| 149 | uring | 14 | instructions:u | 15773 | 19775 | 0.798 |
| 150 | portable-base | 14 | cycles:u | 23963 | 28902 | 0.829 |
| 150 | portable-base | 14 | instructions:u | 20770 | 23855 | 0.871 |
| 151 | portable | 14 | cycles:u | 21393 | 30112 | 0.710 |
| 151 | portable | 14 | instructions:u | 20287 | 23247 | 0.873 |
| 152 | uring2 | 14 | cycles:u | 20083 | 26930 | 0.746 |
| 152 | uring2 | 14 | instructions:u | 16002 | 20001 | 0.800 |
| 157 | portable | 16 | cycles:u | 22720 | 28969 | 0.784 |
| 157 | portable | 16 | instructions:u | 20435 | 23694 | 0.862 |
| 158 | uring2 | 16 | cycles:u | 18517 | 25445 | 0.728 |
| 158 | uring2 | 16 | instructions:u | 15960 | 20074 | 0.795 |
| 159 | uring | 16 | cycles:u | 20396 | 24949 | 0.818 |
| 159 | uring | 16 | instructions:u | 15860 | 20066 | 0.790 |
| 160 | portable-base | 16 | cycles:u | 22824 | 29343 | 0.778 |
| 160 | portable-base | 16 | instructions:u | 20782 | 23554 | 0.882 |
| 173 | portable-base | 20 | cycles:u | 21174 | 30223 | 0.701 |
| 173 | portable-base | 20 | instructions:u | 21042 | 23972 | 0.878 |
| 174 | uring | 20 | cycles:u | 18353 | 24651 | 0.744 |
| 174 | uring | 20 | instructions:u | 15482 | 19775 | 0.783 |
| 175 | uring2 | 20 | cycles:u | 19535 | 25684 | 0.761 |
| 175 | uring2 | 20 | instructions:u | 15779 | 19618 | 0.804 |
| 176 | portable | 20 | cycles:u | 16616 | 29025 | 0.572 |
| 176 | portable | 20 | instructions:u | 20907 | 23800 | 0.878 |
| 181 | uring | 22 | cycles:u | 15412 | 25171 | 0.612 |
| 181 | uring | 22 | instructions:u | 15563 | 19846 | 0.784 |
| 182 | portable-base | 22 | cycles:u | 22606 | 30149 | 0.750 |
| 182 | portable-base | 22 | instructions:u | 21629 | 24340 | 0.889 |
| 183 | portable | 22 | cycles:u | 21015 | 28440 | 0.739 |
| 183 | portable | 22 | instructions:u | 20243 | 23400 | 0.865 |
| 184 | uring2 | 22 | cycles:u | 16286 | 24968 | 0.652 |
| 184 | uring2 | 22 | instructions:u | 15774 | 19796 | 0.797 |

**WARNING: sampled and counted totals differ by more than 10% (run 101 uring2 slot 2 cycles:u 0.816; run 101 uring2 slot 2 instructions:u 0.780; run 102 portable slot 2 cycles:u 0.715; run 102 portable slot 2 instructions:u 0.861; run 103 portable-base slot 2 cycles:u 0.782; run 103 portable-base slot 2 instructions:u 0.875; run 104 uring slot 2 cycles:u 0.809; run 104 uring slot 2 instructions:u 0.779; run 109 portable-base slot 4 cycles:u 0.609; run 109 portable-base slot 4 instructions:u 0.868; run 110 uring slot 4 cycles:u 0.604; run 110 uring slot 4 instructions:u 0.791; run 111 uring2 slot 4 cycles:u 0.681; run 111 uring2 slot 4 instructions:u 0.801; run 112 portable slot 4 cycles:u 0.688; run 112 portable slot 4 instructions:u 0.871; run 125 portable slot 8 cycles:u 0.692; run 125 portable slot 8 instructions:u 0.887; run 126 uring2 slot 8 cycles:u 0.587; run 126 uring2 slot 8 instructions:u 0.804; run 127 uring slot 8 cycles:u 0.832; run 127 uring slot 8 instructions:u 0.794; run 128 portable-base slot 8 cycles:u 0.843; run 128 portable-base slot 8 instructions:u 0.875; run 133 uring2 slot 10 cycles:u 0.727; run 133 uring2 slot 10 instructions:u 0.800; run 134 portable slot 10 cycles:u 0.665; run 134 portable slot 10 instructions:u 0.878; run 135 portable-base slot 10 cycles:u 0.846; run 135 portable-base slot 10 instructions:u 0.897; run 136 uring slot 10 cycles:u 0.743; run 136 uring slot 10 instructions:u 0.802; run 149 uring slot 14 cycles:u 0.732; run 149 uring slot 14 instructions:u 0.798; run 150 portable-base slot 14 cycles:u 0.829; run 150 portable-base slot 14 instructions:u 0.871; run 151 portable slot 14 cycles:u 0.710; run 151 portable slot 14 instructions:u 0.873; run 152 uring2 slot 14 cycles:u 0.746; run 152 uring2 slot 14 instructions:u 0.800; run 157 portable slot 16 cycles:u 0.784; run 157 portable slot 16 instructions:u 0.862; run 158 uring2 slot 16 cycles:u 0.728; run 158 uring2 slot 16 instructions:u 0.795; run 159 uring slot 16 cycles:u 0.818; run 159 uring slot 16 instructions:u 0.790; run 160 portable-base slot 16 cycles:u 0.778; run 160 portable-base slot 16 instructions:u 0.882; run 173 portable-base slot 20 cycles:u 0.701; run 173 portable-base slot 20 instructions:u 0.878; run 174 uring slot 20 cycles:u 0.744; run 174 uring slot 20 instructions:u 0.783; run 175 uring2 slot 20 cycles:u 0.761; run 175 uring2 slot 20 instructions:u 0.804; run 176 portable slot 20 cycles:u 0.572; run 176 portable slot 20 instructions:u 0.878; run 181 uring slot 22 cycles:u 0.612; run 181 uring slot 22 instructions:u 0.784; run 182 portable-base slot 22 cycles:u 0.750; run 182 portable-base slot 22 instructions:u 0.889; run 183 portable slot 22 cycles:u 0.739; run 183 portable slot 22 instructions:u 0.865; run 184 uring2 slot 22 cycles:u 0.652; run 184 uring2 slot 22 instructions:u 0.797). A role figure from these runs is not a sampled count of the counted total; claims rest on instructions.**


## User instructions:u per op by role, rs rounds all: 8 (slots 2,4,8,10,14,16,20,22)

counted instructions:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round -533, 228, 260, -225, -608, 140, -172, -940; portable - uring per round 3220, 4016, 4103, 3862, 3472, 3628, 4025, 3554; portable-base - uring per round 3753, 3788, 3843, 4087, 4080, 3488, 4197, 4494; uring2 - uring per round -555, -72, -19, 6, 225, 8, -157, -50

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 602 | 646 | 965 | 988 | 179, -36, 353, -383, -89, -46, -7, 107 (-21) | 324, 476, 644, 166, 249, 364, 391, 510 (378) * | 145, 512, 291, 549, 338, 410, 398, 404 (401) * | -109, 110, -0, -117, -30, -48, 185, 237 | 237 |
| app: bench-server | 768 | 735 | 758 | 682 | 108, 118, 191, -31, 118, 133, 177, 55 (118) | 32, -239, 157, -13, 41, -88, 174, -61 (10) | -76, -357, -34, 19, -77, -220, -3, -116 (-76) | 136, -182, 2, -29, -208, 147, -7, -76 | 208 |
| driver: clock | 245 | 243 | 201 | 209 | -23, -62, 59, -94, -23, 24, 69, -59 (-23) | -89, -27, 48, -100, -58, -43, -2, -77 (-50) | -66, 35, -11, -6, -34, -67, -71, -18 (-26) | -55, 9, -52, -51, 26, -33, 40, -3 | 55 |
| driver: completion | 1240 | 1268 | 2340 | 2350 | -18, 235, 64, 99, -333, 76, 110, -287 (70) | 1114, 1224, 1138, 1217, 995, 1064, 1203, 1028 (1126) * | 1132, 989, 1074, 1118, 1328, 988, 1093, 1316 (1106) * | 48, 99, -292, 179, 158, 95, 52, 26 | 292 |
| driver: loop | 4511 | 4477 | 6386 | 6573 | -757, 183, -199, 229, -191, 136, -317, -85 (-138) | 1644, 2031, 1681, 2476, 1203, 1742, 1727, 2142 (1735) * | 2401, 1848, 1880, 2247, 1394, 1606, 2043, 2227 (1961) * | -372, 11, -352, 138, -196, -347, -94, 190 | 372 |
| driver: other ringline | 3162 | 3216 | 3939 | 4039 | -10, -152, 249, -97, 67, -244, 30, -381 (-54) | 720, 752, 997, 726, 1057, 559, 762, 744 (748) * | 730, 904, 748, 823, 990, 803, 732, 1125 (813) * | 236, 133, 713, -113, 67, -127, -167, 218 | 713 |
| driver: send | 2179 | 2295 | 3156 | 3587 | -572, -195, -303, -459, -503, -555, -507, -622 (-505) * | 1013, 1071, 994, 880, 1043, 1094, 1118, 916 (1028) * | 1585, 1266, 1297, 1339, 1546, 1650, 1626, 1538 (1542) * | 11, -103, 98, 206, 421, 37, 306, -25 | 421 |
| other | 2264 | 2153 | 2306 | 2119 | 300, 214, 89, 186, 404, -2, 273, -99 (200) | -1, 20, 120, 63, 208, 249, 240, -199 (92) | -301, -193, 31, -123, -196, 251, -34, -100 (-111) | -386, 18, 81, -154, -27, 475, -229, -394 | 475 |
| other dso: [vdso] | 810 | 863 | 535 | 513 | 9, -34, 6, -96, 69, 132, 38, -14 (7) | -342, -218, -297, -491, -224, -367, -187, -323 (-310) * | -350, -184, -303, -396, -293, -499, -225, -309 (-306) * | 74, 46, -22, -96, 17, -99, 212, 38 | 212 |
| driver: completion + loop | 5679 | 5645 | 8724 | 8907 | -775, 418, -135, 327, -524, 212, -207, -373 (-171) | 2759, 3256, 2819, 3693, 2197, 2806, 2929, 3170 (2874) * | 3533, 2837, 2954, 3366, 2722, 2594, 3136, 3543 (3045) * | -324, 110, -644, 317, -38, -252, -42, 216 | 644 |
| allocator (strict) | 364 | 331 | 387 | 341 | -20, -47, 182, -278, 126, 76, -30, 14 (-3) | -107, 52, 89, -159, 5, 68, -40, 121 (29) | -87, 99, -93, 120, -121, -8, -10, 107 (-9) | -153, 49, -50, -153, -110, -23, 72, 174 | 174 |
| driver: send + allocator | 2772 | 2942 | 4174 | 4663 | -393, -231, 50, -842, -592, -601, -514, -516 (-515) | 1336, 1547, 1637, 1046, 1292, 1459, 1510, 1426 (1442) * | 1730, 1778, 1588, 1887, 1885, 2060, 2024, 1942 (1886) * | -98, 7, 98, 89, 391, -12, 491, 212 | 491 |
| driver: send + allocator (strict) | 2505 | 2643 | 3529 | 4035 | -592, -242, -121, -737, -377, -479, -537, -609 (-508) * | 906, 1123, 1082, 721, 1048, 1163, 1078, 1037 (1063) * | 1498, 1365, 1203, 1458, 1425, 1642, 1616, 1645 (1478) * | -142, -54, 47, 53, 311, 14, 377, 150 | 377 |
| changed TLS-send functions | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| send + changed TLS-send functions + allocator (strict) | 2505 | 2643 | 3529 | 4035 | -592, -242, -121, -737, -377, -479, -537, -609 (-508) * | 906, 1123, 1082, 721, 1048, 1163, 1078, 1037 (1063) * | 1498, 1365, 1203, 1458, 1425, 1642, 1616, 1645 (1478) * | -142, -54, 47, 53, 311, 14, 377, 150 | 377 |
| total sampled user | 15690 | 15862 | 20568 | 20781 | -785, 271, 509, -645, -482, -346, -134, -1387 (-414) | 4416, 5091, 5481, 4925, 4514, 4575, 5426, 4680 (4802) * | 5201, 4820, 4972, 5570, 4997, 4922, 5560, 6066 (5099) * | -416, 140, 175, -38, 229, 100, 297, 211 | 416 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, all rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::maybe_free` | 0 | 0 | 14 | 9 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::try_close` | 0 | 0 | 23 | 26 |
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 0 | 0 |

Rows in the allocator group or allocator (strict), all rounds (median per op per arm; S = strict):

| class | dso | symbol | S | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|---|
| worker | bench-server | `<alloc::raw_vec::RawVecInner>::reserve_exact` |  | 0 | 0 | 0 | 23 |
| worker | bench-server | `<alloc::vec::Vec<alloc::boxed::Box<dyn core::ops::function::FnOnce<(), Output = ()> + core::marker::Send>> as core::ops:` |  | 15 | 22 | 67 | 75 |
| worker | bench-server | `<alloc::vec::Vec<ringline::handler::SendPart> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<ringline::handler` |  | 49 | 67 | 65 | 57 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(ringline::fs::FileKind, u16, alloc::sync::Arc<std::os::fd::owned::OwnedFd>)> as core::` |  | 0 | 0 | 74 | 51 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(u64, u64, alloc::boxed::Box<dyn core::any::Any>)> as core::ops::drop::Drop>::drop` |  | 99 | 150 | 130 | 151 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<alloc::boxed::Box<dyn core::any::Any + core::marker::Send>> as core::ops::drop::Drop>::` |  | 34 | 22 | 97 | 68 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<ringline::backend::portable::driver::HeldFsync> as core::ops::drop::Drop>::drop` |  | 0 | 0 | 82 | 73 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<ringline::handler::SendPart> as core::ops::drop::Drop>::drop` |  | 23 | 23 | 18 | 37 |
| worker | bench-server | `<ringline::task_panic::GUARD_DROP_PANICS::{K#0}::{closure#0} as core::ops::function::FnOnce<(core::option::Option<&mut c` |  | 24 | 18 | 93 | 78 |
| worker | bench-server | `__rustc::__rdl_alloc` | S | 23 | 21 | 28 | 28 |
| worker | bench-server | `__rustc::__rdl_dealloc` | S | 0 | 4 | 14 | 5 |
| worker | bench-server | `__rustc::__rust_alloc` | S | 4 | 4 | 5 | 5 |
| worker | bench-server | `__rustc::__rust_dealloc` | S | 4 | 4 | 0 | 2 |
| worker | bench-server | `__rustc::__rust_no_alloc_shim_is_unstable_v2` | S | 2 | 6 | 5 | 19 |
| worker | libc.so.6 | `cfree` | S | 108 | 101 | 117 | 120 |
| worker | libc.so.6 | `malloc` | S | 228 | 197 | 203 | 174 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 245 | 427 | -349, -264, -178, -142, -140, -387, -185, -304 (-224) | 0 |
| worker | bench-server | `<bench_server::region_echo::RegionEchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accept::{c` | app: bench-server | 760 | 731 | 752 | 680 | 103, 118, 200, -31, 113, 123, 177, 50 (115) | 212 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::run` | driver: loop | 0 | 0 | 1456 | 1538 | -230, -113, 2, -114, -187, 77, -78, -107 (-110) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::keep_send_vecs` | driver: send | 0 | 0 | 0 | 75 | -93, -74, -70, -76, -98, -60, -42, -86 (-75) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::next_close_drain_deadline` | driver: loop | 0 | 0 | 136 | 86 | 69, 80, 24, 82, 71, 15, 69, 28 (69) | 0 |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::detach_for_recv` | driver: other ringline | 198 | 210 | 256 | 199 | 61, 7, -86, 101, 79, 75, 26, 78 (68) | 133 |
| worker | bench-server | `<alloc::vec::Vec<ringline::backend::portable::driver::PendingSend>>::push_mut` | driver: send | 0 | 0 | 0 | 65 | -84, -41, -65, -67, -65, -37, -38, -100 (-65) | 0 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::drain_send_completions` | driver: send | 0 | 0 | 140 | 198 | -73, -91, 22, -83, -55, -8, -48, -92 (-64) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entry` | driver: send | 0 | 0 | 0 | 63 | -60, -41, -84, -38, -33, -115, -70, -67 (-63) | 0 |
| worker | bench-server | `<std::thread::local::LocalKey<core::cell::RefCell<alloc::collections::vec_deque::VecDeque<u32>>>>::with::<ring` | driver: loop | 315 | 289 | 415 | 369 | 9, 62, -56, 99, 17, 118, 100, 62 (62) | 110 |
| worker | bench-server | `ringline::runtime::release_orphans` | driver: other ringline | 195 | 192 | 364 | 293 | 83, 64, 18, 59, -21, -44, 119, 104 (61) | 86 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::CompletionBackend>` | driver: completion | 0 | 0 | 396 | 341 | 45, 161, -18, 65, -8, 71, 54, 71 (59) | 0 |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::region_echo::echo_loop::{closure#0}::{closure#0}> as core` | driver: other ringline | 322 | 318 | 285 | 325 | 50, -138, 36, -104, -22, -91, 16, -131 (-57) | 135 |
| worker | bench-server | `<core::slice::iter::Iter<libc::unix::iovec> as core::iter::traits::iterator::Iterator>::all::<<ringline::backe` | driver: completion | 0 | 0 | 88 | 28 | 63, 5, 33, 46, 13, 84, 65, 81 (55) | 0 |
| worker | bench-server | `<io_uring::submit::Submitter>::submit_with_args` | other | 70 | 52 | 113 | 66 | 17, 61, 24, -34, 94, 47, 102, 62 (54) | 95 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sync_sealed` | driver: other ringline | 0 | 0 | 171 | 141 | 72, 66, 11, 21, 80, 24, 111, 32 (49) | 0 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::head_and_need` | driver: send | 38 | 46 | 115 | 84 | 46, 47, 57, -2, -16, 79, -85, 47 (46) | 35 |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::compact_at_message_start` | driver: other ringline | 127 | 139 | 125 | 176 | 38, -156, -31, -2, 24, -78, -57, -66 (-44) | 148 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 85 | 49 | 26, 117, 38, 79, -2, 61, 28, 44 (41) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::CompletionBackend>` | driver: loop | 0 | 0 | 208 | 162 | -62, 48, -11, 49, 102, 33, 143, -43 (41) | 0 |
| worker | bench-server | `<std::sync::mpmc::array::Channel<ringline::acceptor::AcceptedConn>>::try_recv` | other | 0 | 0 | 145 | 104 | -16, 48, 81, 31, -12, 56, 74, -15 (39) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::submit_send` | driver: send | 0 | 0 | 92 | 69 | -11, 52, 52, 32, -44, -9, 69, 43 (37) | 0 |
| worker | bench-server | `<ringline::runtime::waker::READY_QUEUE::{K#0}::{closure#0} as core::ops::function::FnOnce<(core::option::Optio` | driver: loop | 130 | 116 | 175 | 219 | -82, -72, -95, -22, -1, -50, 8, -24 (-37) | 74 |
| worker | bench-server | `ringline::fs::release_orphans` | driver: other ringline | 330 | 332 | 466 | 526 | -6, -113, 43, -188, -27, -44, 196, -144 (-36) | 93 |
| worker | libc.so.6 | `malloc` | allocator | 228 | 197 | 203 | 174 | -7, -63, 180, -176, 43, 38, 32, 64 (35) | 118 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::handle_completion` | driver: completion | 0 | 0 | 629 | 666 | 24, -130, -53, 46, -16, -85, 80, -165 (-35) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::start_recv` | driver: loop | 0 | 0 | 106 | 136 | -39, 11, -31, -21, -72, -37, -43, 5 (-34) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::next_udp_retry` | driver: loop | 0 | 0 | 72 | 123 | -15, -31, -36, -68, -7, -55, -29, -78 (-34) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 739 | 782 | -113, 11, -110, 25, -72, 20, -109, 93 (-31) | 0 |
| worker | bench-server | `<ringline::handler::ConnSendState>::write_shutdown_refusal` | driver: other ringline | 0 | 0 | 44 | 70 | -43, 5, -37, -1, -28, -32, -57, -12 (-30) | 0 |

## User cycles:u per op by role, rs rounds all: 8 (slots 2,4,8,10,14,16,20,22)

counted cycles:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round -635, 481, 1274, 243, 1210, -374, -1199, -1709; portable - uring per round 3033, 3164, 5708, 4748, 4948, 4020, 4373, 3269; portable-base - uring per round 3669, 2683, 4434, 4506, 3739, 4394, 5572, 4978; uring2 - uring per round -290, 498, 2097, 323, 1766, 497, 1033, -203

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 637 | 656 | 959 | 1041 | -13, 181, -124, -311, -91, 43, -223, 101 (-52) | 2, 442, 126, 170, 244, 441, 166, 540 (207) | 15, 261, 250, 480, 335, 398, 389, 439 (362) * | -124, 176, -264, 55, -149, -125, 102, 72 | 264 |
| app: bench-server | 778 | 675 | 735 | 686 | 38, 93, 64, -210, -9, 147, 30, 137 (51) | -212, -148, 11, -296, 65, -216, -108, 198 (-128) | -250, -241, -53, -86, 75, -363, -138, 61 (-112) | -136, -226, -210, -118, 36, -34, -192, 17 | 226 |
| driver: clock | 370 | 336 | 303 | 324 | -136, 112, 126, -86, -90, -50, -44, 32 (-47) | -99, 44, 62, -185, -108, -79, -129, -23 (-89) | 37, -67, -64, -99, -18, -29, -85, -54 (-59) | -71, 40, -95, -188, 49, 12, 29, -3 | 188 |
| driver: completion | 1505 | 1547 | 2611 | 2873 | -384, 419, -389, -435, -284, -78, -428, -482 (-386) | 817, 1132, 1143, 1141, 1356, 914, 454, 1316 (1137) * | 1201, 713, 1532, 1576, 1640, 992, 883, 1798 (1366) * | 147, 307, -649, 250, 184, -176, -53, 48 | 649 |
| driver: loop | 4930 | 4821 | 5652 | 6666 | -1351, 573, -1398, -1334, -741, -150, -1246, 109 (-993) | 81, 1718, 304, 802, 846, 947, -144, 2135 (824) | 1431, 1145, 1702, 2136, 1587, 1097, 1102, 2027 (1509) * | -263, 695, -1125, -61, 326, -608, 474, 291 | 1125 |
| driver: other ringline | 3721 | 3596 | 3697 | 3915 | 188, 370, -522, -665, -37, 34, -399, -514 (-218) | 190, 713, -487, -217, 190, 111, -233, 472 (151) | 2, 344, 35, 448, 227, 77, 166, 986 (196) | 573, 786, -769, -414, 58, -639, 920, 353 | 920 |
| driver: send | 2837 | 2907 | 3454 | 4237 | -521, 377, -674, -1519, -1121, -220, -1369, -807 (-740) | 293, 801, 340, 632, 637, 793, -398, 1096 (635) | 814, 423, 1014, 2151, 1758, 1013, 971, 1903 (1013) * | -248, 211, -915, 287, 751, -410, -60, 2 | 915 |
| other | 2666 | 2666 | 2462 | 2671 | -184, 449, -333, -412, -79, -30, -686, -74 (-132) | -643, 46, -368, -320, 203, -60, -647, 175 (-190) | -459, -403, -35, 93, 283, -30, 39, 249 (5) | 105, 258, -622, -84, 236, 197, -178, -20 | 622 |
| other dso: [vdso] | 1128 | 1214 | 605 | 698 | -53, 70, -278, -201, -106, 202, -198, -86 (-96) | -650, -361, -631, -506, -466, -528, -700, -308 (-517) * | -598, -431, -352, -305, -360, -730, -502, -222 (-395) * | -36, 128, -200, 114, 161, -97, 150, 116 | 200 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | -5, 0, 0, 0, 0, 0, 0, 0 (0) | -5, 0, 0, 0, 0, 0, 0, 0 (0) | -5, 0, 0, 5, 0, 0, 0, 0 | 5 |
| other dso: libgnutls.so.30.40.3 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, -5, 0 (0) | 0, 0, 0, 0, 0, 0, -5, 0 (0) | 0, 0, 0, 0, 0, 0, -5, 0 | 5 |
| other dso: libpam.so.0.85.1 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 6, 0, 0 (0) | 0, 0, 0, 0, 0, 6, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libpcre2-8.so.0.14.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 6, 0 (0) | 0, 0, 0, 0, 0, 0, 6, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libsystemd-shared-257.so | 5 | 5 | 6 | 6 | -0, -6, 6, 0, -6, -0, 6, -6 (-0) | -4, 1, -9, -4, 0, 1, 6, -5 (-2) | -4, 6, -15, -4, 6, 1, 0, 1 (0) | -0, -5, -4, -5, 5, 0, 0, -0 | 5 |
| other dso: perf | 0 | 0 | 0 | 0 | 6, 0, 0, 0, 0, 0, 0, -12 (0) | 6, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 12 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: rezolus | 5 | 5 | 6 | 6 | -0, -6, -12, -6, 0, -6, -6, 11 (-6) | 1, -5, 0, 1, 1, -5, -4, 6 (0) | 1, 1, 12, 7, 1, 1, 2, -5 (1) | -0, 0, 5, 0, 0, 0, -5, -0 | 5 |
| other dso: systemd-journald | 0 | 0 | 0 | 0 | 6, 0, 0, 0, -6, 0, 0, 0 (0) | 6, -5, -5, 0, -5, 0, 0, 0 (0) | 0, -5, -5, 0, 1, 0, 0, 0 (0) | 0, -5, -5, 0, -5, 0, 0, 0 | 5 |
| driver: completion + loop | 6372 | 6423 | 8369 | 9508 | -1734, 992, -1786, -1769, -1025, -228, -1674, -373 (-1349) | 898, 2850, 1447, 1943, 2202, 1862, 310, 3451 (1902) * | 2632, 1858, 3234, 3713, 3227, 2089, 1984, 3824 (2929) * | -116, 1002, -1774, 189, 510, -784, 421, 338 | 1774 |
| allocator (strict) | 318 | 358 | 361 | 333 | 24, 36, 25, -223, -35, 119, -92, 126 (24) | -239, 7, -41, -55, -17, 114, -83, 195 (-29) | -263, -29, -66, 168, 19, -5, 10, 69 (2) | -209, 24, -198, 64, -53, -16, 106, 81 | 209 |
| driver: send + allocator | 3512 | 3569 | 4419 | 5290 | -534, 559, -798, -1829, -1212, -177, -1593, -706 (-752) | 295, 1243, 466, 802, 880, 1234, -232, 1637 (841) | 829, 684, 1264, 2631, 2093, 1411, 1360, 2343 (1386) * | -371, 386, -1179, 342, 602, -535, 42, 74 | 1179 |
| driver: send + allocator (strict) | 3154 | 3242 | 3791 | 4587 | -497, 413, -649, -1742, -1156, -101, -1462, -680 (-665) | 54, 808, 299, 577, 620, 907, -481, 1292 (599) | 550, 395, 948, 2319, 1777, 1008, 981, 1972 (994) | -457, 234, -1113, 351, 698, -426, 46, 84 | 1113 |
| changed TLS-send functions | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| send + changed TLS-send functions + allocator (strict) | 3154 | 3242 | 3791 | 4587 | -497, 413, -649, -1742, -1156, -101, -1462, -680 (-665) | 54, 808, 299, 577, 620, 907, -481, 1292 (599) | 550, 395, 948, 2319, 1777, 1008, 981, 1972 (994) | -457, 234, -1113, 351, 698, -426, 46, 84 | 1113 |
| total sampled user | 18453 | 18417 | 20644 | 22751 | -2405, 2633, -3532, -5179, -2570, -104, -4558, -1591 (-2488) | -220, 4378, 487, 1219, 2964, 2324, -1737, 5603 (1772) | 2186, 1746, 4020, 6398, 5534, 2428, 2821, 7194 (3420) | -57, 2364, -4853, -159, 1653, -1879, 1182, 874 | 4853 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, all rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::maybe_free` | 0 | 0 | 17 | 17 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::try_close` | 0 | 0 | 37 | 36 |
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 0 | 0 |

Rows in the allocator group or allocator (strict), all rounds (median per op per arm; S = strict):

| class | dso | symbol | S | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|---|
| other | libc.so.6 | `cfree` | S | 0 | 0 | 0 | 0 |
| other | libc.so.6 | `malloc` | S | 0 | 0 | 0 | 0 |
| other | libc.so.6 | `malloc_usable_size` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::raw_vec::RawVecInner>::reserve_exact` |  | 0 | 0 | 0 | 26 |
| worker | bench-server | `<alloc::vec::Vec<alloc::boxed::Box<dyn core::ops::function::FnOnce<(), Output = ()> + core::marker::Send>> as core::ops:` |  | 25 | 30 | 72 | 55 |
| worker | bench-server | `<alloc::vec::Vec<ringline::handler::SendPart> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<ringline::handler` |  | 42 | 42 | 42 | 52 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(ringline::fs::FileKind, u16, alloc::sync::Arc<std::os::fd::owned::OwnedFd>)> as core::` |  | 0 | 0 | 87 | 77 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(u64, u64, alloc::boxed::Box<dyn core::any::Any>)> as core::ops::drop::Drop>::drop` |  | 143 | 128 | 128 | 142 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<alloc::boxed::Box<dyn core::any::Any + core::marker::Send>> as core::ops::drop::Drop>::` |  | 49 | 41 | 64 | 79 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<ringline::backend::portable::driver::HeldFsync> as core::ops::drop::Drop>::drop` |  | 0 | 0 | 98 | 87 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<ringline::handler::SendPart> as core::ops::drop::Drop>::drop` |  | 27 | 28 | 34 | 46 |
| worker | bench-server | `<ringline::task_panic::GUARD_DROP_PANICS::{K#0}::{closure#0} as core::ops::function::FnOnce<(core::option::Option<&mut c` |  | 27 | 27 | 78 | 72 |
| worker | bench-server | `__rustc::__rdl_alloc` | S | 31 | 20 | 40 | 36 |
| worker | bench-server | `__rustc::__rdl_dealloc` | S | 10 | 8 | 7 | 16 |
| worker | bench-server | `__rustc::__rust_alloc` | S | 5 | 5 | 6 | 6 |
| worker | bench-server | `__rustc::__rust_dealloc` | S | 2 | 13 | 0 | 6 |
| worker | bench-server | `__rustc::__rust_no_alloc_shim_is_unstable_v2` | S | 5 | 3 | 3 | 17 |
| worker | libc.so.6 | `cfree` | S | 108 | 117 | 114 | 102 |
| worker | libc.so.6 | `malloc` | S | 178 | 164 | 166 | 137 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::run` | driver: loop | 0 | 0 | 1212 | 1522 | -374, -75, -421, -630, -305, -31, -388, -244 (-339) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 224 | 451 | -231, -211, -280, -162, -203, -329, -211, -144 (-211) | 0 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::handle_completion` | driver: completion | 0 | 0 | 732 | 887 | -172, 90, -369, -314, -136, -77, -148, -306 (-160) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::keep_send_vecs` | driver: send | 0 | 0 | 0 | 108 | -132, -112, -99, -128, -135, -102, -105, -84 (-108) | 0 |
| worker | [vdso] | `__vdso_clock_gettime` | other dso: [vdso] | 1128 | 1214 | 605 | 698 | -53, 70, -278, -201, -106, 202, -198, -91 (-99) | 200 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entry` | driver: send | 0 | 0 | 0 | 88 | -86, -89, -99, -76, -54, -49, -108, -95 (-88) | 0 |
| worker | bench-server | `<std::thread::local::LocalKey<core::cell::RefCell<alloc::collections::vec_deque::VecDeque<u32>>>>::with::<ring` | driver: loop | 315 | 274 | 329 | 403 | -51, 110, -91, -226, -170, 12, -96, -43 (-71) | 116 |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::region_echo::echo_loop::{closure#0}::{closure#0}> as core` | driver: other ringline | 345 | 347 | 236 | 301 | 70, -51, -182, -98, 37, -73, -37, -131 (-62) | 235 |
| worker | bench-server | `<alloc::vec::Vec<ringline::backend::portable::driver::PendingSend>>::push_mut` | driver: send | 0 | 0 | 0 | 60 | -52, -49, -64, -76, -80, -55, -39, -69 (-60) | 0 |
| worker | bench-server | `<ringline::backend::uring::sqe::Sqe>::encode` | driver: completion | 247 | 234 | 234 | 279 | -126, 30, -51, 110, -148, -96, -4, -53 (-52) | 100 |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 0 | 0 | 149 | 192 | 2, 78, -83, -2, -98, -46, -57, -94 (-51) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::submit_send` | driver: send | 0 | 0 | 91 | 135 | -51, 19, -57, -90, -51, -22, 11, -66 (-51) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit` | driver: send | 0 | 0 | 145 | 180 | -52, 78, -68, -46, -39, 32, -64, -83 (-49) | 0 |
| worker | bench-server | `<bytes::bytes_mut::BytesMut>::reserve_inner` | other | 157 | 140 | 100 | 142 | -43, -15, -55, -67, -69, -25, -52, 57 (-47) | 109 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 103 | 63 | 4, 152, 29, 47, 47, 70, 20, 53 (47) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::finish_zc_slab` | driver: send | 0 | 0 | 52 | 98 | 2, -51, 12, -43, -17, -59, -56, -65 (-47) | 0 |
| worker | bench-server | `<bench_server::region_echo::RegionEchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accept::{c` | app: bench-server | 766 | 663 | 730 | 676 | 32, 81, 60, -221, -21, 141, 30, 152 (46) | 219 |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::push` | driver: completion | 276 | 273 | 228 | 270 | -105, 67, -60, -115, -65, 11, -32, -17 (-46) | 200 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 122 | 162 | 129 | 180 | -79, -0, -28, -78, -49, -40, -40, -107 (-45) | 85 |
| worker | bench-server | `<ringline::runtime::waker::READY_QUEUE::{K#0}::{closure#0} as core::ops::function::FnOnce<(core::option::Optio` | driver: loop | 170 | 142 | 196 | 217 | -50, -20, -39, -78, -64, -55, 10, 43 (-44) | 73 |
| worker | bench-server | `<ringline::buffer::send_slab::InFlightSendSlab>::release` | driver: send | 275 | 284 | 207 | 193 | 56, 46, 33, -63, 42, 103, -83, 50 (44) | 101 |
| worker | bench-server | `<ringline::runtime::waker::WorkerWakes>::drain_into` | driver: loop | 254 | 251 | 250 | 282 | -166, 59, -47, -1, -39, -79, -84, 45 (-43) | 59 |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::data` | driver: other ringline | 87 | 100 | 79 | 126 | -4, -50, -47, -87, -8, -65, -40, 33 (-43) | 99 |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::compact_at_message_start` | driver: other ringline | 126 | 150 | 103 | 148 | -27, -105, -53, -37, 85, -91, -8, -46 (-42) | 101 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::send_released_fsyncs` | driver: loop | 0 | 0 | 104 | 149 | -40, -83, -23, -64, 1, -43, -78, 50 (-41) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 149 | 196 | -69, -32, 10, -52, -83, -17, -50, -24 (-41) | 0 |
| worker | bench-server | `<ringline::runtime::TimerSlotPool>::next_deadline` | driver: loop | 54 | 63 | 45 | 87 | -50, -19, -1, -119, -41, -41, -15, -56 (-41) | 42 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sync_sealed` | driver: other ringline | 0 | 0 | 132 | 104 | 97, 42, -33, -43, 34, 32, 48, 55 (38) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::flush_overflow` | driver: completion | 0 | 0 | 32 | 67 | -36, 15, -92, -35, 17, -35, -13, -76 (-35) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit_with_guards` | driver: send | 0 | 0 | 582 | 586 | 27, 105, -68, -313, -248, 0, -229, 55 (-34) | 0 |

# fwd:64:16384

## Off-busy-vCPU user share per round (drop the round if any arm > 1%)

| mode | slot | event | uring % | uring2 % | portable % | portable-base % | dropped |
|---|---|---|---|---|---|---|---|
| hwc | 1 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| hwc | 3 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| hwc | 7 | instructions:u | 0.02 | 0.01 | 0.01 | 0.01 |  |
| hwc | 9 | instructions:u | 0.02 | 0.01 | 0.01 | 0.01 |  |
| hwc | 13 | instructions:u | 0.02 | 0.01 | 0.01 | 0.01 |  |
| hwc | 15 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| hwc | 19 | instructions:u | 0.01 | 0.02 | 0.01 | 0.01 |  |
| hwc | 21 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| miss1 | 5 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| miss1 | 11 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| miss1 | 17 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| miss1 | 23 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| rs | 2 | instructions:u | 1.20 | 1.44 | 1.03 | 1.04 | yes |
| rs | 4 | instructions:u | 1.44 | 0.79 | 1.00 | 1.04 | yes |
| rs | 8 | instructions:u | 1.23 | 1.30 | 1.10 | 0.86 | yes |
| rs | 10 | instructions:u | 1.25 | 1.28 | 0.84 | 0.96 | yes |
| rs | 14 | instructions:u | 1.28 | 1.15 | 1.12 | 1.04 | yes |
| rs | 16 | instructions:u | 1.01 | 1.24 | 1.04 | 1.11 | yes |
| rs | 20 | instructions:u | 1.39 | 1.25 | 1.06 | 0.74 | yes |
| rs | 22 | instructions:u | 1.12 | 1.25 | 1.01 | 1.02 | yes |

## CPU per op (cpu_ns_per_op, ns), all rounds

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| none | 4/4/4/4 | 38995 | 37831 | 39021 | 38542 | 552 [-1132, 2412] (4) (in floor) | 5.803 [-1373, 1747] (4) (in floor) | -499.1 [-759.5, -241.7] (4) (in floor) | -1124 [-2169, 979.7] (4) | 2169 |
| hwc | 8/8/8/8 | 42937 | 43605 | 41133 | 42040 | -703.6 [-2311, 2292] (8) (in floor) | -1122 [-4558, 1758] (8) (in floor) | -594.1 [-3933, 1073] (8) (in floor) | 915.6 [-1902, 2628] (8) | 2628 |
| rs | 8/8/8/8 | 40426 | 38718 | 38749 | 40816 | -1390 [-4023, 1402] (8) (in floor) | -1591 [-3262, 772.3] (8) (in floor) | 254.6 [-830.1, 760.8] (8) (in floor) | -2043 [-2763, 943.4] (8) | 2763 |
| miss1 | 4/4/4/4 | 38040 | 38123 | 38400 | 40099 | -2227 [-3735, 1197] (4) (out floor) | 238.7 [-1669, 1100] (4) (in floor) | 1942 [-340.1, 3356] (4) (out floor) | 239.4 [-1526, 1397] (4) | 1526 |


## Counters (perf stat), per op, all rounds

### act:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.1557e+05 | 1.1435e+05 | 1.1526e+05 | 1.1705e+05 | -1604 [-2221, 3139] (8) (in floor) | 49.61 [-3433, 4632] (8) (in floor) | 1030 [-1396, 6042] (8) (in floor) | -2240 [-3614, 4261] (8) | 4261 |
| rs | 8/8/8/8 | 1.24e+05 | 1.2309e+05 | 1.2394e+05 | 1.2597e+05 | -2780 [-7971, 8843] (8) (in floor) | -493.8 [-1.471e+04, 8688] (8) (in floor) | 1328 [-9998, 4420] (8) (in floor) | -527.3 [-4824, 3645] (8) | 4824 |

### act:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 13637 | 13504 | 16168 | 16755 | -591.3 [-810.1, -162.7] (8) (in floor) | 2557 [2340, 3568] (8) (out floor) | 3173 [2760, 3837] (8) (out floor) | -70.6 [-301.9, 1262] (8) | 1262 |
| miss1 | 4/4/4/4 | 15158 | 14946 | 17742 | 18229 | -576.5 [-1284, 363.4] (4) (in floor) | 2584 [2047, 3312] (4) (out floor) | 2944 [2779, 3933] (4) (out floor) | 22.71 [-823.9, 310.4] (4) | 823.9 |
| rs | 8/8/8/8 | 14675 | 14608 | 17551 | 18083 | -580.6 [-740.6, 247.7] (8) (in floor) | 2901 [2110, 3481] (8) (out floor) | 3461 [2291, 3971] (8) (out floor) | -104.8 [-656.3, 375.6] (8) | 656.3 |

### act:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 0.91573 | 0.908 | 1.0605 | 1.6662 | -0.5224 [-0.7932, -0.1994] (4) (out floor) | 0.12 [-0.1155, 0.5165] (4) (in floor) | 0.7505 [0.3698, 0.8076] (4) (out floor) | -0.0007419 [-0.06864, 0.2962] (4) | 0.2962 |

### act:dram_refill_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 0.073122 | 0.072979 | 0.068459 | 0.10474 | -0.02982 [-0.04793, -0.01096] (4) (out floor) | -0.00639 [-0.01965, 0.01948] (4) (in floor) | 0.03162 [0.007565, 0.03478] (4) (out floor) | -0.000275 [-0.004558, 0.02281] (4) | 0.02281 |

### act:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 112.8 | 114.6 | 134.49 | 141.04 | -5.316 [-7.728, -3.78] (4) (out floor) | 21.84 [13.76, 28.64] (4) (out floor) | 28.4 [19, 32.42] (4) (out floor) | -0.6854 [-1.936, 4.132] (4) | 4.132 |

### act:dtlb_l1_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 9.0468 | 9.1207 | 8.6821 | 8.821 | -0.1335 [-0.1912, 0.3971] (4) (in floor) | -0.2851 [-0.8578, 0.4174] (4) (out floor) | -0.1462 [-0.6774, 0.02027] (4) (in floor) | -0.01254 [-0.1936, 0.2385] (4) | 0.2385 |

### act:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 50548 | 50575 | 51050 | 51780 | -718.1 [-1956, 2990] (8) (in floor) | 625.7 [-1927, 3589] (8) (in floor) | 1133 [-411, 2809] (8) (in floor) | -768.4 [-1910, 2141] (8) | 2141 |

### act:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 11194 | 11243 | 14102 | 14570 | -462.4 [-732.2, -222.9] (8) (in floor) | 2901 [2605, 3340] (8) (out floor) | 3373 [3099, 3816] (8) (out floor) | 23.4 [-370.2, 578.3] (8) | 578.3 |
| miss1 | 4/4/4/4 | 12523 | 12550 | 15479 | 15888 | -499 [-1057, -284.3] (4) (out floor) | 2856 [2466, 3046] (4) (out floor) | 3397 [3187, 3584] (4) (out floor) | 41.31 [-149.8, 125.8] (4) | 149.8 |
| rs | 8/8/8/8 | 12135 | 11954 | 15089 | 15546 | -493.7 [-1203, 237.7] (8) (out floor) | 3061 [2372, 3599] (8) (out floor) | 3452 [2974, 3911] (8) (out floor) | -174.5 [-425.4, 54.95] (8) | 425.4 |

### act:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.43882 | 0.44078 | 0.4427 | 0.44307 | -0.003411 [-0.008309, 0.01352] (8) (in floor) | 0.003715 [-0.007316, 0.01393] (8) (in floor) | 0.003559 [-0.002504, 0.01058] (8) (in floor) | 0.0008177 [-0.00635, 0.005077] (8) | 0.00635 |

### act:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 578.19 | 579.01 | 695.57 | 729.53 | -37.07 [-41.57, -21.23] (4) (out floor) | 119.2 [109.8, 124.4] (4) (out floor) | 154.2 [135.8, 165.4] (4) (out floor) | 2.79 [-4.827, 5.394] (4) | 5.394 |

### act:l1d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 46.068 | 46.232 | 45.002 | 45.899 | -0.7199 [-1.084, 0.6508] (4) (out floor) | -1.164 [-1.295, 0.7498] (4) (out floor) | -0.1687 [-0.7615, 0.09901] (4) (in floor) | 0.06801 [-0.09398, 0.2389] (4) | 0.2389 |

### act:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 262.55 | 251.51 | 321.86 | 333.42 | -10.34 [-17.38, -4.24] (4) (in floor) | 57.59 [42.03, 75.3] (4) (out floor) | 68.4 [52.04, 85.97] (4) (out floor) | -13.32 [-20.7, 1.903] (4) | 20.7 |

### act:l2d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 20.903 | 20.217 | 20.769 | 21.091 | 0.02766 [-0.3786, 0.809] (4) (in floor) | -0.2358 [-1.391, 1.665] (4) (in floor) | -0.2067 [-1.126, 0.8562] (4) (in floor) | -0.9649 [-1.857, 0.07025] (4) | 1.857 |

### act:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.8215 | 0.83219 | 0.8729 | 0.87092 | 0.001441 [-0.03061, 0.02882] (8) (in floor) | 0.04813 [-0.01894, 0.07534] (8) (in floor) | 0.05054 [-0.008736, 0.0725] (8) (in floor) | 0.001507 [-0.05579, 0.04431] (8) | 0.05579 |
| miss1 | 4/4/4/4 | 0.82612 | 0.83498 | 0.87345 | 0.86957 | 0.007306 [-0.07688, 0.03047] (4) (in floor) | 0.04733 [-0.0174, 0.06504] (4) (out floor) | 0.04821 [0.01821, 0.05948] (4) (out floor) | 0.004244 [-0.01401, 0.03528] (4) | 0.03528 |
| rs | 8/8/8/8 | 0.82459 | 0.81825 | 0.86439 | 0.86118 | -0.002338 [-0.04627, 0.03658] (8) (in floor) | 0.04152 [0.0071, 0.05169] (8) (out floor) | 0.03976 [0.002384, 0.08584] (8) (out floor) | -0.005949 [-0.03764, 0.02119] (8) | 0.03764 |

### all:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.5071e+05 | 1.5056e+05 | 1.4968e+05 | 1.5103e+05 | -2174 [-3832, 406.8] (8) (in floor) | -785.1 [-4490, 3801] (8) (in floor) | -347.4 [-1788, 6066] (8) (in floor) | -445.4 [-2500, 6216] (8) | 6216 |
| rs | 8/8/8/8 | 1.6349e+05 | 1.6104e+05 | 1.6117e+05 | 1.6355e+05 | -2751 [-7574, 3658] (8) (in floor) | -1599 [-1.094e+04, 3232] (8) (in floor) | 257.2 [-6301, 4016] (8) (in floor) | -2112 [-4747, -343.9] (8) | 4747 |

### all:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 13645 | 13512 | 16175 | 16763 | -591.2 [-809.8, -162.4] (8) (in floor) | 2557 [2340, 3568] (8) (out floor) | 3173 [2760, 3837] (8) (out floor) | -70.36 [-302.6, 1262] (8) | 1262 |
| miss1 | 4/4/4/4 | 15166 | 14954 | 17750 | 18237 | -576.5 [-1285, 363.5] (4) (in floor) | 2583 [2047, 3311] (4) (out floor) | 2943 [2779, 3933] (4) (out floor) | 22.33 [-823.8, 310.3] (4) | 823.8 |
| rs | 8/8/8/8 | 14746 | 14683 | 17635 | 18156 | -589.6 [-721.8, 241.8] (8) (in floor) | 2916 [2097, 3492] (8) (out floor) | 3474 [2281, 3975] (8) (out floor) | -118.6 [-656.5, 388.1] (8) | 656.5 |

### all:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 0.9248 | 0.91645 | 1.069 | 1.675 | -0.5228 [-0.793, -0.1997] (4) (out floor) | 0.1199 [-0.1163, 0.5155] (4) (in floor) | 0.7502 [0.3693, 0.8076] (4) (out floor) | -0.001145 [-0.06863, 0.296] (4) | 0.296 |

### all:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 112.81 | 114.61 | 134.5 | 141.05 | -5.316 [-7.728, -3.78] (4) (out floor) | 21.84 [13.75, 28.64] (4) (out floor) | 28.4 [19, 32.42] (4) (out floor) | -0.6856 [-1.937, 4.132] (4) | 4.132 |

### all:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 69353 | 69385 | 68871 | 69484 | -632.8 [-1601, 182.1] (8) (in floor) | -512.2 [-1949, 1635] (8) (in floor) | -0.9775 [-740.2, 2185] (8) (in floor) | -72.78 [-1517, 2631] (8) | 2631 |

### all:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 11195 | 11245 | 14104 | 14571 | -462.2 [-732.3, -222.8] (8) (in floor) | 2901 [2605, 3340] (8) (out floor) | 3373 [3099, 3816] (8) (out floor) | 23.43 [-370.3, 578.1] (8) | 578.1 |
| miss1 | 4/4/4/4 | 12524 | 12552 | 15481 | 15890 | -498.9 [-1057, -284.4] (4) (out floor) | 2856 [2466, 3046] (4) (out floor) | 3396 [3187, 3584] (4) (out floor) | 41.23 [-149.8, 125.7] (4) | 149.8 |
| rs | 8/8/8/8 | 12271 | 12101 | 15246 | 15710 | -503.3 [-1232, 253] (8) (out floor) | 3065 [2339, 3621] (8) (out floor) | 3452 [2954, 3861] (8) (out floor) | -166 [-415.3, 40.17] (8) | 415.3 |

### all:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.46041 | 0.46086 | 0.46086 | 0.46005 | 0.0006823 [-0.001934, 0.003986] (8) (in floor) | 0.0004045 [-0.002477, 0.00457] (8) (in floor) | 0.0001282 [-0.004059, 0.002221] (8) (in floor) | 0.0006944 [-0.002419, 0.004006] (8) | 0.004006 |

### all:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 578.23 | 579.04 | 695.6 | 729.56 | -37.07 [-41.57, -21.23] (4) (out floor) | 119.2 [109.8, 124.4] (4) (out floor) | 154.2 [135.8, 165.4] (4) (out floor) | 2.789 [-4.826, 5.393] (4) | 5.393 |

### all:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 262.59 | 251.54 | 321.89 | 333.45 | -10.34 [-17.39, -4.238] (4) (in floor) | 57.59 [42.03, 75.3] (4) (out floor) | 68.4 [52.04, 85.96] (4) (out floor) | -13.32 [-20.7, 1.902] (4) | 20.7 |

### all:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.82113 | 0.83179 | 0.87257 | 0.87058 | 0.001442 [-0.03061, 0.02878] (8) (in floor) | 0.04818 [-0.01884, 0.07537] (8) (in floor) | 0.05059 [-0.008629, 0.07253] (8) (in floor) | 0.001496 [-0.05572, 0.04431] (8) | 0.05572 |
| miss1 | 4/4/4/4 | 0.82578 | 0.83465 | 0.87316 | 0.86929 | 0.007295 [-0.07685, 0.03046] (4) (in floor) | 0.04738 [-0.01731, 0.06504] (4) (out floor) | 0.04825 [0.01826, 0.05953] (4) (out floor) | 0.004255 [-0.014, 0.03524] (4) | 0.03524 |
| rs | 8/8/8/8 | 0.83041 | 0.82274 | 0.86946 | 0.86618 | -0.001569 [-0.0466, 0.03707] (8) (in floor) | 0.04055 [0.0063, 0.05126] (8) (out floor) | 0.03868 [0.001185, 0.08451] (8) (out floor) | -0.007021 [-0.03654, 0.02139] (8) | 0.03654 |


## CPU per op (cpu_ns_per_op, ns), rounds kept

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| none | 4/4/4/4 | 38995 | 37831 | 39021 | 38542 | 552 [-1132, 2412] (4) (in floor) | 5.803 [-1373, 1747] (4) (in floor) | -499.1 [-759.5, -241.7] (4) (in floor) | -1124 [-2169, 979.7] (4) | 2169 |
| hwc | 8/8/8/8 | 42937 | 43605 | 41133 | 42040 | -703.6 [-2311, 2292] (8) (in floor) | -1122 [-4558, 1758] (8) (in floor) | -594.1 [-3933, 1073] (8) (in floor) | 915.6 [-1902, 2628] (8) | 2628 |
| miss1 | 4/4/4/4 | 38040 | 38123 | 38400 | 40099 | -2227 [-3735, 1197] (4) (out floor) | 238.7 [-1669, 1100] (4) (in floor) | 1942 [-340.1, 3356] (4) (out floor) | 239.4 [-1526, 1397] (4) | 1526 |


## Counters (perf stat), per op, rounds kept

### act:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.1557e+05 | 1.1435e+05 | 1.1526e+05 | 1.1705e+05 | -1604 [-2221, 3139] (8) (in floor) | 49.61 [-3433, 4632] (8) (in floor) | 1030 [-1396, 6042] (8) (in floor) | -2240 [-3614, 4261] (8) | 4261 |

### act:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 13637 | 13504 | 16168 | 16755 | -591.3 [-810.1, -162.7] (8) (in floor) | 2557 [2340, 3568] (8) (out floor) | 3173 [2760, 3837] (8) (out floor) | -70.6 [-301.9, 1262] (8) | 1262 |
| miss1 | 4/4/4/4 | 15158 | 14946 | 17742 | 18229 | -576.5 [-1284, 363.4] (4) (in floor) | 2584 [2047, 3312] (4) (out floor) | 2944 [2779, 3933] (4) (out floor) | 22.71 [-823.9, 310.4] (4) | 823.9 |

### act:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 0.91573 | 0.908 | 1.0605 | 1.6662 | -0.5224 [-0.7932, -0.1994] (4) (out floor) | 0.12 [-0.1155, 0.5165] (4) (in floor) | 0.7505 [0.3698, 0.8076] (4) (out floor) | -0.0007419 [-0.06864, 0.2962] (4) | 0.2962 |

### act:dram_refill_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 0.073122 | 0.072979 | 0.068459 | 0.10474 | -0.02982 [-0.04793, -0.01096] (4) (out floor) | -0.00639 [-0.01965, 0.01948] (4) (in floor) | 0.03162 [0.007565, 0.03478] (4) (out floor) | -0.000275 [-0.004558, 0.02281] (4) | 0.02281 |

### act:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 112.8 | 114.6 | 134.49 | 141.04 | -5.316 [-7.728, -3.78] (4) (out floor) | 21.84 [13.76, 28.64] (4) (out floor) | 28.4 [19, 32.42] (4) (out floor) | -0.6854 [-1.936, 4.132] (4) | 4.132 |

### act:dtlb_l1_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 9.0468 | 9.1207 | 8.6821 | 8.821 | -0.1335 [-0.1912, 0.3971] (4) (in floor) | -0.2851 [-0.8578, 0.4174] (4) (out floor) | -0.1462 [-0.6774, 0.02027] (4) (in floor) | -0.01254 [-0.1936, 0.2385] (4) | 0.2385 |

### act:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 50548 | 50575 | 51050 | 51780 | -718.1 [-1956, 2990] (8) (in floor) | 625.7 [-1927, 3589] (8) (in floor) | 1133 [-411, 2809] (8) (in floor) | -768.4 [-1910, 2141] (8) | 2141 |

### act:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 11194 | 11243 | 14102 | 14570 | -462.4 [-732.2, -222.9] (8) (in floor) | 2901 [2605, 3340] (8) (out floor) | 3373 [3099, 3816] (8) (out floor) | 23.4 [-370.2, 578.3] (8) | 578.3 |
| miss1 | 4/4/4/4 | 12523 | 12550 | 15479 | 15888 | -499 [-1057, -284.3] (4) (out floor) | 2856 [2466, 3046] (4) (out floor) | 3397 [3187, 3584] (4) (out floor) | 41.31 [-149.8, 125.8] (4) | 149.8 |

### act:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.43882 | 0.44078 | 0.4427 | 0.44307 | -0.003411 [-0.008309, 0.01352] (8) (in floor) | 0.003715 [-0.007316, 0.01393] (8) (in floor) | 0.003559 [-0.002504, 0.01058] (8) (in floor) | 0.0008177 [-0.00635, 0.005077] (8) | 0.00635 |

### act:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 578.19 | 579.01 | 695.57 | 729.53 | -37.07 [-41.57, -21.23] (4) (out floor) | 119.2 [109.8, 124.4] (4) (out floor) | 154.2 [135.8, 165.4] (4) (out floor) | 2.79 [-4.827, 5.394] (4) | 5.394 |

### act:l1d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 46.068 | 46.232 | 45.002 | 45.899 | -0.7199 [-1.084, 0.6508] (4) (out floor) | -1.164 [-1.295, 0.7498] (4) (out floor) | -0.1687 [-0.7615, 0.09901] (4) (in floor) | 0.06801 [-0.09398, 0.2389] (4) | 0.2389 |

### act:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 262.55 | 251.51 | 321.86 | 333.42 | -10.34 [-17.38, -4.24] (4) (in floor) | 57.59 [42.03, 75.3] (4) (out floor) | 68.4 [52.04, 85.97] (4) (out floor) | -13.32 [-20.7, 1.903] (4) | 20.7 |

### act:l2d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 20.903 | 20.217 | 20.769 | 21.091 | 0.02766 [-0.3786, 0.809] (4) (in floor) | -0.2358 [-1.391, 1.665] (4) (in floor) | -0.2067 [-1.126, 0.8562] (4) (in floor) | -0.9649 [-1.857, 0.07025] (4) | 1.857 |

### act:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.8215 | 0.83219 | 0.8729 | 0.87092 | 0.001441 [-0.03061, 0.02882] (8) (in floor) | 0.04813 [-0.01894, 0.07534] (8) (in floor) | 0.05054 [-0.008736, 0.0725] (8) (in floor) | 0.001507 [-0.05579, 0.04431] (8) | 0.05579 |
| miss1 | 4/4/4/4 | 0.82612 | 0.83498 | 0.87345 | 0.86957 | 0.007306 [-0.07688, 0.03047] (4) (in floor) | 0.04733 [-0.0174, 0.06504] (4) (out floor) | 0.04821 [0.01821, 0.05948] (4) (out floor) | 0.004244 [-0.01401, 0.03528] (4) | 0.03528 |

### all:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.5071e+05 | 1.5056e+05 | 1.4968e+05 | 1.5103e+05 | -2174 [-3832, 406.8] (8) (in floor) | -785.1 [-4490, 3801] (8) (in floor) | -347.4 [-1788, 6066] (8) (in floor) | -445.4 [-2500, 6216] (8) | 6216 |

### all:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 13645 | 13512 | 16175 | 16763 | -591.2 [-809.8, -162.4] (8) (in floor) | 2557 [2340, 3568] (8) (out floor) | 3173 [2760, 3837] (8) (out floor) | -70.36 [-302.6, 1262] (8) | 1262 |
| miss1 | 4/4/4/4 | 15166 | 14954 | 17750 | 18237 | -576.5 [-1285, 363.5] (4) (in floor) | 2583 [2047, 3311] (4) (out floor) | 2943 [2779, 3933] (4) (out floor) | 22.33 [-823.8, 310.3] (4) | 823.8 |

### all:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 0.9248 | 0.91645 | 1.069 | 1.675 | -0.5228 [-0.793, -0.1997] (4) (out floor) | 0.1199 [-0.1163, 0.5155] (4) (in floor) | 0.7502 [0.3693, 0.8076] (4) (out floor) | -0.001145 [-0.06863, 0.296] (4) | 0.296 |

### all:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 112.81 | 114.61 | 134.5 | 141.05 | -5.316 [-7.728, -3.78] (4) (out floor) | 21.84 [13.75, 28.64] (4) (out floor) | 28.4 [19, 32.42] (4) (out floor) | -0.6856 [-1.937, 4.132] (4) | 4.132 |

### all:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 69353 | 69385 | 68871 | 69484 | -632.8 [-1601, 182.1] (8) (in floor) | -512.2 [-1949, 1635] (8) (in floor) | -0.9775 [-740.2, 2185] (8) (in floor) | -72.78 [-1517, 2631] (8) | 2631 |

### all:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 11195 | 11245 | 14104 | 14571 | -462.2 [-732.3, -222.8] (8) (in floor) | 2901 [2605, 3340] (8) (out floor) | 3373 [3099, 3816] (8) (out floor) | 23.43 [-370.3, 578.1] (8) | 578.1 |
| miss1 | 4/4/4/4 | 12524 | 12552 | 15481 | 15890 | -498.9 [-1057, -284.4] (4) (out floor) | 2856 [2466, 3046] (4) (out floor) | 3396 [3187, 3584] (4) (out floor) | 41.23 [-149.8, 125.7] (4) | 149.8 |

### all:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.46041 | 0.46086 | 0.46086 | 0.46005 | 0.0006823 [-0.001934, 0.003986] (8) (in floor) | 0.0004045 [-0.002477, 0.00457] (8) (in floor) | 0.0001282 [-0.004059, 0.002221] (8) (in floor) | 0.0006944 [-0.002419, 0.004006] (8) | 0.004006 |

### all:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 578.23 | 579.04 | 695.6 | 729.56 | -37.07 [-41.57, -21.23] (4) (out floor) | 119.2 [109.8, 124.4] (4) (out floor) | 154.2 [135.8, 165.4] (4) (out floor) | 2.789 [-4.826, 5.393] (4) | 5.393 |

### all:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 262.59 | 251.54 | 321.89 | 333.45 | -10.34 [-17.39, -4.238] (4) (in floor) | 57.59 [42.03, 75.3] (4) (out floor) | 68.4 [52.04, 85.96] (4) (out floor) | -13.32 [-20.7, 1.902] (4) | 20.7 |

### all:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring | floor max abs |
|---|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.82113 | 0.83179 | 0.87257 | 0.87058 | 0.001442 [-0.03061, 0.02878] (8) (in floor) | 0.04818 [-0.01884, 0.07537] (8) (in floor) | 0.05059 [-0.008629, 0.07253] (8) (in floor) | 0.001496 [-0.05572, 0.04431] (8) | 0.05572 |
| miss1 | 4/4/4/4 | 0.82578 | 0.83465 | 0.87316 | 0.86929 | 0.007295 [-0.07685, 0.03046] (4) (in floor) | 0.04738 [-0.01731, 0.06504] (4) (out floor) | 0.04825 [0.01826, 0.05953] (4) (out floor) | 0.004255 [-0.014, 0.03524] (4) | 0.03524 |


## Sampled against counted, rs runs (user [.] rows, all vCPUs, per op)

| run | arm | slot | event | sampled | counted | ratio |
|---|---|---|---|---|---|---|
| 197 | uring2 | 2 | cycles:u | 12183 | 14969 | 0.814 |
| 197 | uring2 | 2 | instructions:u | 10609 | 12069 | 0.879 |
| 198 | portable | 2 | cycles:u | 14274 | 17544 | 0.814 |
| 198 | portable | 2 | instructions:u | 13355 | 14896 | 0.897 |
| 199 | portable-base | 2 | cycles:u | 13314 | 18153 | 0.733 |
| 199 | portable-base | 2 | instructions:u | 13987 | 15736 | 0.889 |
| 200 | uring | 2 | cycles:u | 7706 | 14581 | 0.529 |
| 200 | uring | 2 | instructions:u | 10564 | 12288 | 0.860 |
| 205 | portable-base | 4 | cycles:u | 10009 | 17585 | 0.569 |
| 205 | portable-base | 4 | instructions:u | 13991 | 15656 | 0.894 |
| 206 | uring | 4 | cycles:u | 13198 | 15304 | 0.862 |
| 206 | uring | 4 | instructions:u | 10815 | 12701 | 0.851 |
| 207 | uring2 | 4 | cycles:u | 7384 | 15104 | 0.489 |
| 207 | uring2 | 4 | instructions:u | 10738 | 12407 | 0.866 |
| 208 | portable | 4 | cycles:u | 12443 | 17827 | 0.698 |
| 208 | portable | 4 | instructions:u | 13335 | 15040 | 0.887 |
| 221 | portable | 8 | cycles:u | 12652 | 17655 | 0.717 |
| 221 | portable | 8 | instructions:u | 13836 | 15477 | 0.894 |
| 222 | uring2 | 8 | cycles:u | 11989 | 14362 | 0.835 |
| 222 | uring2 | 8 | instructions:u | 10496 | 12131 | 0.865 |
| 223 | uring | 8 | cycles:u | 10042 | 14745 | 0.681 |
| 223 | uring | 8 | instructions:u | 10634 | 12197 | 0.872 |
| 224 | portable-base | 8 | cycles:u | 12378 | 18119 | 0.683 |
| 224 | portable-base | 8 | instructions:u | 14122 | 15653 | 0.902 |
| 229 | uring2 | 10 | cycles:u | 9909 | 14567 | 0.680 |
| 229 | uring2 | 10 | instructions:u | 10470 | 12118 | 0.864 |
| 230 | portable | 10 | cycles:u | 6680 | 17320 | 0.386 |
| 230 | portable | 10 | instructions:u | 13141 | 14779 | 0.889 |
| 231 | portable-base | 10 | cycles:u | 12480 | 17890 | 0.698 |
| 231 | portable-base | 10 | instructions:u | 14326 | 16011 | 0.895 |
| 232 | uring | 10 | cycles:u | 8741 | 15223 | 0.574 |
| 232 | uring | 10 | instructions:u | 10541 | 12338 | 0.854 |
| 245 | uring | 14 | cycles:u | 9136 | 14308 | 0.638 |
| 245 | uring | 14 | instructions:u | 10454 | 12044 | 0.868 |
| 246 | portable-base | 14 | cycles:u | 14157 | 18283 | 0.774 |
| 246 | portable-base | 14 | instructions:u | 13950 | 15412 | 0.905 |
| 247 | portable | 14 | cycles:u | 12905 | 17800 | 0.725 |
| 247 | portable | 14 | instructions:u | 13891 | 15665 | 0.887 |
| 248 | uring2 | 14 | cycles:u | 9484 | 14664 | 0.647 |
| 248 | uring2 | 14 | instructions:u | 10479 | 12084 | 0.867 |
| 253 | portable | 16 | cycles:u | 13141 | 17669 | 0.744 |
| 253 | portable | 16 | instructions:u | 13754 | 15465 | 0.889 |
| 254 | uring2 | 16 | cycles:u | 10503 | 14710 | 0.714 |
| 254 | uring2 | 16 | instructions:u | 10507 | 12141 | 0.865 |
| 255 | uring | 16 | cycles:u | 9882 | 14748 | 0.670 |
| 255 | uring | 16 | instructions:u | 10791 | 12253 | 0.881 |
| 256 | portable-base | 16 | cycles:u | 12470 | 18314 | 0.681 |
| 256 | portable-base | 16 | instructions:u | 14111 | 15685 | 0.900 |
| 269 | portable-base | 20 | cycles:u | 10963 | 18159 | 0.604 |
| 269 | portable-base | 20 | instructions:u | 14328 | 15933 | 0.899 |
| 270 | uring | 20 | cycles:u | 12590 | 14459 | 0.871 |
| 270 | uring | 20 | instructions:u | 10416 | 12072 | 0.863 |
| 271 | uring2 | 20 | cycles:u | 9249 | 14702 | 0.629 |
| 271 | uring2 | 20 | instructions:u | 10484 | 12061 | 0.869 |
| 272 | portable | 20 | cycles:u | 10798 | 17437 | 0.619 |
| 272 | portable | 20 | instructions:u | 13403 | 15060 | 0.890 |
| 277 | uring | 22 | cycles:u | 7886 | 14900 | 0.529 |
| 277 | uring | 22 | instructions:u | 10526 | 12290 | 0.856 |
| 278 | portable-base | 22 | cycles:u | 10831 | 18283 | 0.592 |
| 278 | portable-base | 22 | instructions:u | 14094 | 15823 | 0.891 |
| 279 | portable | 22 | cycles:u | 11080 | 17615 | 0.629 |
| 279 | portable | 22 | instructions:u | 13699 | 15432 | 0.888 |
| 280 | uring2 | 22 | cycles:u | 10010 | 14470 | 0.692 |
| 280 | uring2 | 22 | instructions:u | 10424 | 11875 | 0.878 |

**WARNING: sampled and counted totals differ by more than 10% (run 197 uring2 slot 2 cycles:u 0.814; run 197 uring2 slot 2 instructions:u 0.879; run 198 portable slot 2 cycles:u 0.814; run 198 portable slot 2 instructions:u 0.897; run 199 portable-base slot 2 cycles:u 0.733; run 199 portable-base slot 2 instructions:u 0.889; run 200 uring slot 2 cycles:u 0.529; run 200 uring slot 2 instructions:u 0.860; run 205 portable-base slot 4 cycles:u 0.569; run 205 portable-base slot 4 instructions:u 0.894; run 206 uring slot 4 cycles:u 0.862; run 206 uring slot 4 instructions:u 0.851; run 207 uring2 slot 4 cycles:u 0.489; run 207 uring2 slot 4 instructions:u 0.866; run 208 portable slot 4 cycles:u 0.698; run 208 portable slot 4 instructions:u 0.887; run 221 portable slot 8 cycles:u 0.717; run 221 portable slot 8 instructions:u 0.894; run 222 uring2 slot 8 cycles:u 0.835; run 222 uring2 slot 8 instructions:u 0.865; run 223 uring slot 8 cycles:u 0.681; run 223 uring slot 8 instructions:u 0.872; run 224 portable-base slot 8 cycles:u 0.683; run 229 uring2 slot 10 cycles:u 0.680; run 229 uring2 slot 10 instructions:u 0.864; run 230 portable slot 10 cycles:u 0.386; run 230 portable slot 10 instructions:u 0.889; run 231 portable-base slot 10 cycles:u 0.698; run 231 portable-base slot 10 instructions:u 0.895; run 232 uring slot 10 cycles:u 0.574; run 232 uring slot 10 instructions:u 0.854; run 245 uring slot 14 cycles:u 0.638; run 245 uring slot 14 instructions:u 0.868; run 246 portable-base slot 14 cycles:u 0.774; run 247 portable slot 14 cycles:u 0.725; run 247 portable slot 14 instructions:u 0.887; run 248 uring2 slot 14 cycles:u 0.647; run 248 uring2 slot 14 instructions:u 0.867; run 253 portable slot 16 cycles:u 0.744; run 253 portable slot 16 instructions:u 0.889; run 254 uring2 slot 16 cycles:u 0.714; run 254 uring2 slot 16 instructions:u 0.865; run 255 uring slot 16 cycles:u 0.670; run 255 uring slot 16 instructions:u 0.881; run 256 portable-base slot 16 cycles:u 0.681; run 256 portable-base slot 16 instructions:u 0.900; run 269 portable-base slot 20 cycles:u 0.604; run 269 portable-base slot 20 instructions:u 0.899; run 270 uring slot 20 cycles:u 0.871; run 270 uring slot 20 instructions:u 0.863; run 271 uring2 slot 20 cycles:u 0.629; run 271 uring2 slot 20 instructions:u 0.869; run 272 portable slot 20 cycles:u 0.619; run 272 portable slot 20 instructions:u 0.890; run 277 uring slot 22 cycles:u 0.529; run 277 uring slot 22 instructions:u 0.856; run 278 portable-base slot 22 cycles:u 0.592; run 278 portable-base slot 22 instructions:u 0.891; run 279 portable slot 22 cycles:u 0.629; run 279 portable slot 22 instructions:u 0.888; run 280 uring2 slot 22 cycles:u 0.692; run 280 uring2 slot 22 instructions:u 0.878). A role figure from these runs is not a sampled count of the counted total; claims rest on instructions.**


## User instructions:u per op by role, rs rounds all: 8 (slots 2,4,8,10,14,16,20,22)

counted instructions:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round -840, -615, -177, -1232, 253, -220, -873, -391; portable - uring per round 2608, 2339, 3279, 2441, 3621, 3212, 2988, 3142; portable-base - uring per round 3448, 2954, 3456, 3673, 3368, 3431, 3861, 3534; uring2 - uring per round -220, -295, -66, -220, 40, -112, -10, -415

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 490 | 434 | 603 | 597 | 80, 8, 35, -16, 132, 22, -0, -83 (15) | 85, 145, 87, 66, 208, 127, 156, 138 (133) * | 4, 138, 52, 82, 76, 105, 156, 221 (93) | -32, -26, -104, -42, -123, -40, -82, 59 | 123 |
| app: bench-server | 268 | 310 | 277 | 269 | 93, 28, 1, 28, -13, -59, 42, 35 (28) | 66, 51, -1, -46, -1, -7, 54, -26 (-1) | -26, 22, -2, -73, 12, 52, 12, -61 (5) | -27, 60, 45, -13, 12, 47, 13, 13 | 60 |
| driver: clock | 152 | 141 | 157 | 169 | -32, -38, -27, -18, 12, 17, -43, 1 (-22) | 2, -8, 29, 4, 25, 3, 3, -36 (3) | 34, 30, 56, 21, 14, -13, 45, -37 (26) | 13, -1, -15, -11, -8, 6, -10, -72 | 72 |
| driver: completion | 760 | 734 | 1657 | 1688 | -89, 64, -26, -61, 21, 157, -373, -90 (-44) | 833, 726, 913, 832, 973, 934, 668, 986 (873) * | 922, 662, 939, 893, 951, 777, 1041, 1076 (931) * | -12, -70, -48, -36, 31, -151, 46, 16 | 151 |
| driver: loop | 2142 | 2195 | 3114 | 3206 | -178, 2, 135, -428, -210, -17, 83, -141 (-79) | 741, 1034, 1107, 925, 931, 1104, 1140, 788 (983) * | 919, 1032, 972, 1353, 1141, 1122, 1057, 929 (1044) * | 120, 83, -90, -7, 134, -81, 160, -98 | 160 |
| driver: other ringline | 1866 | 1813 | 1958 | 1968 | 44, -96, 51, 119, 48, -309, -56, 1 (22) | 207, -112, 136, 153, 69, -68, 282, 173 (145) | 164, -16, 85, 35, 21, 241, 338, 173 (124) | 147, -128, -103, 39, -94, 123, 90, -61 | 147 |
| driver: send | 2329 | 2369 | 3256 | 3628 | -722, -417, -387, -564, -241, -107, -465, -84 (-402) * | 822, 870, 1099, 805, 1145, 1104, 809, 1063 (966) * | 1544, 1287, 1486, 1368, 1386, 1211, 1275, 1147 (1328) * | 42, 67, 243, -22, 191, 14, -65, 24 | 243 |
| other | 2135 | 2048 | 2204 | 2214 | 173, -212, -38, -139, 207, -71, -49, -52 (-51) | 264, -14, 11, 17, 269, -98, 89, 191 (53) | 90, 198, 49, 156, 61, -27, 138, 243 (114) | -162, -99, -99, 54, -96, -222, -87, -11 | 222 |
| other dso: [vdso] | 476 | 480 | 302 | 324 | -1, 5, -29, -107, -15, 12, -63, 18 (-8) | -230, -173, -179, -156, -182, -135, -214, -105 (-176) * | -229, -177, -150, -49, -167, -147, -151, -122 (-150) * | -43, 36, 33, -33, -23, 24, 2, 27 | 43 |
| other dso: perf | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, -1, 0, 0 (0) | 0, 0, 0, 0, 0, -1, 0, 0 (0) | 0, 0, 0, 0, 0, -1, 0, 0 | 1 |
| driver: completion + loop | 2977 | 2931 | 4724 | 4915 | -267, 66, 108, -489, -189, 139, -290, -230 (-210) | 1574, 1760, 2020, 1757, 1903, 2038, 1807, 1774 (1791) * | 1842, 1694, 1912, 2246, 2092, 1899, 2097, 2005 (1958) * | 108, 13, -138, -43, 166, -232, 206, -82 | 232 |
| allocator (strict) | 373 | 323 | 327 | 314 | 53, 13, 17, -8, 35, 42, -12, -37 (15) | -73, 6, -96, -82, -43, -3, -51, -7 (-47) | -126, -7, -113, -74, -79, -45, -39, 30 (-59) | 1, -14, -142, -64, -83, -13, -50, 76 | 142 |
| driver: send + allocator | 2796 | 2834 | 3852 | 4241 | -642, -409, -352, -579, -109, -85, -465, -167 (-381) * | 907, 1016, 1186, 870, 1353, 1231, 966, 1201 (1101) * | 1548, 1425, 1538, 1450, 1462, 1316, 1431, 1368 (1440) * | 11, 41, 139, -64, 68, -27, -147, 83 | 147 |
| driver: send + allocator (strict) | 2666 | 2725 | 3588 | 3950 | -669, -404, -370, -572, -206, -65, -477, -121 (-387) * | 749, 877, 1003, 723, 1102, 1101, 759, 1056 (940) * | 1418, 1280, 1373, 1294, 1308, 1166, 1235, 1177 (1287) * | 43, 53, 101, -86, 108, 1, -115, 100 | 115 |
| changed TLS-send functions | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| send + changed TLS-send functions + allocator (strict) | 2666 | 2725 | 3588 | 3950 | -669, -404, -370, -572, -206, -65, -477, -121 (-387) * | 749, 877, 1003, 723, 1102, 1101, 759, 1056 (940) * | 1418, 1280, 1373, 1294, 1308, 1166, 1235, 1177 (1287) * | 43, 53, 101, -86, 108, 1, -115, 100 | 115 |
| total sampled user | 10552 | 10490 | 13551 | 14102 | -632, -656, -286, -1186, -59, -357, -925, -395 (-513) * | 2791, 2520, 3202, 2600, 3437, 2963, 2987, 3173 (2975) * | 3423, 3176, 3488, 3785, 3496, 3320, 3912, 3567 (3492) * | 45, -77, -138, -71, 25, -284, 68, -102 | 284 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, all rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::maybe_free` | 0 | 0 | 14 | 6 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::try_close` | 0 | 0 | 18 | 16 |
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 2 | 0 |

Rows in the allocator group or allocator (strict), all rounds (median per op per arm; S = strict):

| class | dso | symbol | S | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|---|
| other | libc.so.6 | `cfree` | S | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::raw_vec::RawVecInner>::reserve_exact` |  | 0 | 0 | 0 | 15 |
| worker | bench-server | `<alloc::vec::Vec<alloc::boxed::Box<dyn core::ops::function::FnOnce<(), Output = ()> + core::marker::Send>> as core::ops:` |  | 18 | 13 | 41 | 35 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(ringline::fs::FileKind, u16, alloc::sync::Arc<std::os::fd::owned::OwnedFd>)> as core::` |  | 0 | 0 | 30 | 33 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(u64, u64, alloc::boxed::Box<dyn core::any::Any>)> as core::ops::drop::Drop>::drop` |  | 61 | 60 | 71 | 91 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<alloc::boxed::Box<dyn core::any::Any + core::marker::Send>> as core::ops::drop::Drop>::` |  | 24 | 18 | 31 | 34 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<ringline::backend::portable::driver::HeldFsync> as core::ops::drop::Drop>::drop` |  | 0 | 0 | 36 | 29 |
| worker | bench-server | `<ringline::task_panic::GUARD_DROP_PANICS::{K#0}::{closure#0} as core::ops::function::FnOnce<(core::option::Option<&mut c` |  | 18 | 12 | 57 | 35 |
| worker | bench-server | `__rustc::__rdl_alloc` | S | 19 | 27 | 23 | 14 |
| worker | bench-server | `__rustc::__rdl_dealloc` | S | 8 | 8 | 4 | 5 |
| worker | bench-server | `__rustc::__rust_alloc` | S | 5 | 6 | 8 | 8 |
| worker | bench-server | `__rustc::__rust_dealloc` | S | 2 | 1 | 3 | 2 |
| worker | bench-server | `__rustc::__rust_no_alloc_shim_is_unstable_v2` | S | 25 | 23 | 17 | 19 |
| worker | libc.so.6 | `cfree` | S | 130 | 113 | 91 | 105 |
| worker | libc.so.6 | `malloc` | S | 171 | 153 | 174 | 167 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 282 | 449 | -223, -155, -249, -171, -105, -184, -142, -195 (-178) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::keep_send_vecs` | driver: send | 0 | 0 | 0 | 61 | -53, -59, -67, -73, -49, -63, -54, -69 (-61) | 0 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::run` | driver: loop | 0 | 0 | 760 | 798 | -73, -50, 82, -89, -96, 45, -49, -22 (-50) | 0 |
| worker | bench-server | `<alloc::vec::Vec<ringline::backend::portable::driver::PendingSend>>::push_mut` | driver: send | 0 | 0 | 0 | 41 | -53, -48, -40, -41, -38, -39, -52, -36 (-41) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 239 | 274 | -45, -32, -33, -79, 30, -43, 21, -42 (-37) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit` | driver: send | 0 | 0 | 128 | 165 | -40, -31, -18, -60, -31, -42, -55, 26 (-36) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entry` | driver: send | 0 | 0 | 0 | 35 | -56, -31, -23, -44, -40, -45, -28, -28 (-35) | 0 |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 78 | 74 | 142 | 114 | 26, 34, 60, -1, 33, -11, 34, 46 (33) | 22 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sync_sealed` | driver: other ringline | 0 | 0 | 99 | 64 | 2, 11, 27, 57, 56, 38, 21, 37 (32) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::guard` | driver: send | 0 | 0 | 111 | 78 | 34, -1, 54, 23, 35, 28, -1, 75 (31) | 0 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::finalize_closes` | driver: loop | 0 | 0 | 97 | 70 | 36, 31, 46, 20, 30, 39, 6, 24 (30) | 0 |
| worker | bench-server | `ringline::runtime::release_orphans` | driver: other ringline | 107 | 88 | 166 | 141 | 31, 31, 72, 56, 19, -14, 26, -0 (29) | 28 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::wait_for_io` | driver: loop | 0 | 0 | 240 | 265 | 21, -31, -20, -32, -78, -40, 8, -23 (-27) | 0 |
| worker | bench-server | `ringline::fs::release_orphans` | driver: other ringline | 157 | 176 | 254 | 228 | 2, -15, 11, 31, 95, 77, 49, 22 (26) | 45 |
| worker | bench-server | `<ringline::runtime::io::ReaderCallback>::enter` | driver: other ringline | 55 | 56 | 22 | 48 | -25, 6, -39, -26, -21, -27, -23, -49 (-26) | 38 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::poll_ready_tasks` | driver: loop | 0 | 0 | 260 | 221 | 17, 74, 19, -19, 31, -11, 46, 53 (25) | 0 |
| worker | bench-server | `ringline::runtime::io::park_recv` | driver: other ringline | 60 | 57 | 34 | 62 | -27, -21, -16, -24, -85, -25, -30, -14 (-25) | 23 |
| worker | bench-server | `<crossbeam_channel::flavors::list::Channel<ringline::region_registry::RegionControlMsg>>::try_recv` | other | 39 | 46 | 67 | 41 | 36, 2, 2, -18, 81, 44, 11, 51 (24) | 45 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit_small_gather` | driver: send | 0 | 0 | 75 | 97 | -30, -24, -23, -52, -6, -12, -37, -18 (-24) | 0 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::complete` | driver: send | 62 | 73 | 88 | 114 | -32, 24, -26, -53, -46, -21, -12, -9 (-23) | 32 |
| worker | bench-server | `<alloc::vec::Vec<libc::unix::iovec>>::extend_desugared::<core::iter::adapters::filter::Filter<core::iter::adap` | driver: completion | 0 | 0 | 84 | 62 | 45, 45, 22, 35, 7, -3, 11, 24 (23) | 0 |
| worker | bench-server | `core::ptr::drop_glue::<core::result::Result<ringline::runtime::io::SendCompletion, core::io::error::Error>>` | other | 37 | 37 | 20 | 35 | -28, -31, -27, -18, 7, 4, -5, -33 (-23) | 49 |
| worker | bench-server | `<ringline::task_panic::GUARD_DROP_PANICS::{K#0}::{closure#0} as core::ops::function::FnOnce<(core::option::Opt` | allocator | 18 | 12 | 57 | 35 | 16, 33, 7, 40, 85, 29, 16, -13 (22) | 16 |
| worker | bench-server | `<ringline::connection::ConnectionTable>::get_mut` | driver: other ringline | 28 | 32 | 66 | 50 | 5, -13, 39, 22, 21, -1, 26, 49 (21) | 13 |
| worker | libc.so.6 | `clock_gettime` | driver: clock | 75 | 67 | 94 | 115 | -31, -33, -55, -23, -1, 5, 11, -19 (-21) | 32 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_dirty_sends` | driver: send | 0 | 0 | 94 | 69 | -7, -2, 51, 13, 52, 28, 31, 11 (21) | 0 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(u64, u64, alloc::boxed::Box<dyn core::any::Any>)> as core::ops::drop::Drop>:` | allocator | 61 | 60 | 71 | 91 | 16, -53, 14, -26, -26, -15, 10, -23 (-19) | 25 |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::forward_echo_loop::{closure#0}::{closure#0}` | driver: other ringline | 148 | 142 | 149 | 168 | 19, -18, -59, 1, 13, -103, -44, -20 (-19) | 33 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 253 | 272 | -0, -25, 8, -20, -31, -17, -69, 26 (-19) | 0 |
| worker | bench-server | `<ringline::buffer::send_slab::InFlightSendSlab>::release` | driver: send | 132 | 128 | 133 | 123 | -15, 22, 21, -9, 29, 15, 22, -1 (18) | 50 |

## User cycles:u per op by role, rs rounds all: 8 (slots 2,4,8,10,14,16,20,22)

counted cycles:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round -609, 242, -464, -570, -483, -645, -722, -667; portable - uring per round 2963, 2523, 2910, 2097, 3492, 2921, 2979, 2715; portable-base - uring per round 3572, 2281, 3374, 2667, 3975, 3566, 3700, 3383; uring2 - uring per round 388, -200, -383, -656, 356, -38, 243, -430

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 430 | 421 | 588 | 546 | 91, 184, 4, -258, 86, 46, 22, 65 (55) | 339, 141, 112, -178, 271, 261, -53, 202 (171) | 249, -43, 107, 80, 185, 216, -75, 137 (122) | 218, -185, 54, -20, -98, 106, -232, 108 | 232 |
| app: bench-server | 208 | 262 | 248 | 216 | 80, 51, 27, -84, -57, 2, 64, 87 (39) | 88, -80, 66, -62, 39, 33, 6, -0 (20) | 7, -130, 39, 22, 96, 30, -57, -87 (14) | 69, -80, 116, 107, 9, 48, -58, 24 | 116 |
| driver: clock | 149 | 173 | 152 | 154 | 48, -11, 4, -81, -28, 28, -8, 56 (-2) | 47, -64, 33, -63, 0, 14, -42, -6 (-3) | -1, -52, 29, 17, 28, -14, -34, -62 (-8) | 94, -97, 40, 36, 8, 6, -7, 17 | 97 |
| driver: completion | 677 | 736 | 1602 | 1500 | 323, 302, 69, -562, 8, 290, -53, -48 (38) | 1270, 572, 951, 326, 1128, 898, 298, 790 (844) * | 947, 270, 882, 888, 1120, 608, 351, 838 (860) * | 375, -454, 187, 116, 16, -149, -301, 266 | 454 |
| driver: loop | 1946 | 2018 | 2863 | 2763 | 76, 824, 212, -1405, -211, -3, 128, -25 (36) | 1426, 104, 737, -258, 934, 1055, -99, 770 (753) | 1350, -720, 525, 1147, 1145, 1058, -227, 794 (926) | 1014, -1379, 287, 278, 121, 158, -602, 158 | 1379 |
| driver: other ringline | 1636 | 1717 | 1710 | 1656 | 193, 431, 100, -630, -49, 42, -59, 109 (71) | 753, -617, 77, -561, 274, 75, -619, 248 (76) | 560, -1048, -23, 69, 323, 33, -559, 140 (51) | 754, -1007, 388, 184, 41, 136, -585, 347 | 1007 |
| driver: send | 2141 | 2286 | 2870 | 3101 | -248, 125, -205, -1674, -683, -1, -233, -107 (-219) | 1547, -51, 665, -420, 851, 864, -257, 818 (742) | 1795, -176, 870, 1253, 1535, 865, -23, 926 (898) | 1041, -1136, 402, 164, 126, 194, -710, 657 | 1136 |
| other | 1793 | 1882 | 2062 | 1966 | 352, 481, 46, -965, -276, 251, -96, 72 (59) | 1151, -361, 110, -569, 395, 283, -695, 522 (197) | 799, -842, 64, 395, 671, 33, -599, 450 (230) | 723, -1200, 291, 238, 69, 92, -731, 489 | 1200 |
| other dso: [vdso] | 443 | 509 | 297 | 282 | 40, 48, 19, -140, -38, 11, 73, 41 (30) | -53, -401, -142, -272, -121, -227, -331, -147 (-187) | -94, -448, -161, -132, -84, -238, -404, -189 (-175) | 189, -279, 180, 68, 57, 31, -113, 57 | 279 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0 | 0 | 0, 0, -2, -2, 0, 2, 0, 0 (0) | 0, 0, 0, 0, -1, 2, 0, 0 (0) | 0, 0, 2, 2, -1, 0, 0, 0 (0) | 0, 2, 0, 0, -1, 0, 0, 0 | 2 |
| other dso: libldap.so.2.0.200 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, -2, 0, 0, 0, 0 (0) | 0, 0, 0, -2, 0, 0, 0, 0 (0) | 0, 0, 0, -2, 0, 0, 0, 0 | 2 |
| other dso: libselinux.so.1 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 1, 0, 0 | 1 |
| other dso: libsystemd-shared-257.so | 1 | 3 | 2 | 2 | 2, -2, -2, 2, -0, 5, 2, -2 (1) | 0, -2, 2, 0, 0, 1, -1, -1 (0) | -1, 0, 4, -1, 0, -4, -3, 0 (-1) | 2, 1, 3, -0, 1, -3, -1, -0 | 3 |
| other dso: perf | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | -3, 0, 0, -2, 0, 0, 0, 0 (0) | -3, 0, 0, -2, 0, 0, 0, 0 (0) | -3, 0, 0, -2, 0, 0, 0, 0 | 3 |
| other dso: rezolus | 1 | 1 | 2 | 3 | 2, 2, 2, -2, -4, -2, -2, -0 (-1) | 2, 4, 0, 0, -1, 0, 0, -1 (0) | 0, 2, -1, 2, 2, 2, 2, -1 (2) | 0, 0, -0, -0, -1, -0, 0, -2 | 2 |
| other dso: systemd-journald | 0 | 0 | 0 | 0 | 2, 0, 0, 0, 0, 0, -2, 0 (0) | 2, -2, 0, 0, 0, 0, 0, 0 (0) | 0, -2, 0, 0, 0, 0, 2, 0 (0) | 0, -2, 0, 0, 0, 0, 1, 1 | 2 |
| driver: completion + loop | 2705 | 2743 | 4508 | 4291 | 399, 1127, 281, -1967, -203, 286, 75, -73 (178) | 2696, 677, 1688, 69, 2062, 1953, 199, 1559 (1624) | 2297, -450, 1407, 2035, 2265, 1666, 124, 1632 (1649) | 1389, -1832, 474, 394, 137, 9, -903, 424 | 1832 |
| allocator (strict) | 335 | 310 | 332 | 286 | 82, 123, 2, -108, 26, 74, 65, 92 (69) | 152, 10, -64, -196, 42, 97, -126, 94 (26) | 70, -112, -67, -88, 16, 24, -191, 2 (-32) | 158, -140, -12, -42, -68, 65, -147, 92 | 158 |
| driver: send + allocator | 2525 | 2665 | 3462 | 3664 | -158, 309, -201, -1931, -598, 45, -212, -42 (-179) | 1886, 90, 776, -598, 1122, 1125, -310, 1020 (898) | 2044, -219, 977, 1333, 1720, 1080, -98, 1062 (1071) | 1259, -1321, 456, 144, 28, 300, -942, 764 | 1321 |
| driver: send + allocator (strict) | 2439 | 2558 | 3205 | 3405 | -167, 247, -203, -1782, -657, 73, -169, -15 (-168) | 1698, -41, 600, -617, 893, 961, -383, 913 (747) | 1865, -288, 803, 1165, 1550, 888, -214, 928 (908) | 1199, -1276, 390, 123, 58, 259, -857, 748 | 1276 |
| changed TLS-send functions | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| send + changed TLS-send functions + allocator (strict) | 2439 | 2558 | 3205 | 3405 | -167, 247, -203, -1782, -657, 73, -169, -15 (-168) | 1698, -41, 600, -617, 893, 961, -383, 913 (747) | 1865, -288, 803, 1165, 1550, 888, -214, 928 (908) | 1199, -1276, 390, 123, 58, 259, -857, 748 | 1276 |
| total sampled user | 9509 | 9959 | 12548 | 12424 | 960, 2434, 274, -5800, -1252, 671, -165, 248 (261) | 6568, -755, 2610, -2060, 3769, 3259, -1792, 3193 (2902) | 5608, -3189, 2336, 3739, 5021, 2588, -1627, 2945 (2766) | 4476, -5814, 1947, 1168, 348, 621, -3341, 2123 | 5814 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, all rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::maybe_free` | 0 | 0 | 18 | 9 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::try_close` | 0 | 0 | 27 | 25 |
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 2 | 3 |

Rows in the allocator group or allocator (strict), all rounds (median per op per arm; S = strict):

| class | dso | symbol | S | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|---|
| other | libc.so.6 | `cfree` | S | 0 | 0 | 0 | 0 |
| other | libc.so.6 | `malloc` | S | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::raw_vec::RawVecInner>::finish_grow` |  | 0 | 0 | 0 | 0 |
| worker | bench-server | `<alloc::raw_vec::RawVecInner>::reserve_exact` |  | 0 | 0 | 0 | 12 |
| worker | bench-server | `<alloc::vec::Vec<alloc::boxed::Box<dyn core::ops::function::FnOnce<(), Output = ()> + core::marker::Send>> as core::ops:` |  | 13 | 11 | 36 | 33 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(ringline::fs::FileKind, u16, alloc::sync::Arc<std::os::fd::owned::OwnedFd>)> as core::` |  | 0 | 0 | 42 | 31 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(u64, u64, alloc::boxed::Box<dyn core::any::Any>)> as core::ops::drop::Drop>::drop` |  | 53 | 62 | 62 | 70 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<alloc::boxed::Box<dyn core::any::Any + core::marker::Send>> as core::ops::drop::Drop>::` |  | 18 | 17 | 30 | 31 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<ringline::backend::portable::driver::HeldFsync> as core::ops::drop::Drop>::drop` |  | 0 | 0 | 43 | 36 |
| worker | bench-server | `<ringline::task_panic::GUARD_DROP_PANICS::{K#0}::{closure#0} as core::ops::function::FnOnce<(core::option::Option<&mut c` |  | 14 | 15 | 34 | 32 |
| worker | bench-server | `__rustc::__rdl_alloc` | S | 15 | 16 | 21 | 15 |
| worker | bench-server | `__rustc::__rdl_dealloc` | S | 7 | 9 | 4 | 4 |
| worker | bench-server | `__rustc::__rust_alloc` | S | 4 | 4 | 7 | 5 |
| worker | bench-server | `__rustc::__rust_dealloc` | S | 2 | 0 | 2 | 5 |
| worker | bench-server | `__rustc::__rust_no_alloc_shim_is_unstable_v2` | S | 12 | 16 | 19 | 13 |
| worker | libc.so.6 | `cfree` | S | 116 | 121 | 113 | 95 |
| worker | libc.so.6 | `malloc` | S | 144 | 140 | 155 | 125 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 254 | 373 | -44, -65, -119, -239, -169, -140, -122, -52 (-120) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::keep_send_vecs` | driver: send | 0 | 0 | 0 | 65 | -78, -61, -56, -78, -76, -58, -69, -47 (-65) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entry` | driver: send | 0 | 0 | 0 | 46 | -54, -24, -49, -64, -58, -44, -31, -33 (-46) | 0 |
| worker | bench-server | `ringline::backend::portable::conn_io::forward_recv_buf_zero_copy` | driver: send | 0 | 0 | 276 | 245 | -57, -25, -68, -135, -59, 36, 24, 39 (-41) | 0 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::poll_ready_tasks` | driver: loop | 0 | 0 | 241 | 196 | 23, 167, 17, -66, 6, 55, 72, 69 (39) | 0 |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 56 | 66 | 139 | 98 | 45, 65, 35, -36, 30, 77, 26, 31 (33) | 55 |
| worker | [vdso] | `__vdso_clock_gettime` | other dso: [vdso] | 443 | 509 | 297 | 282 | 40, 48, 19, -140, -38, 11, 73, 41 (30) | 277 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_dirty_sends` | driver: send | 0 | 0 | 87 | 58 | 29, 29, 65, -35, 41, 39, 17, -0 (29) | 0 |
| worker | bench-server | `ringline::fs::release_orphans` | driver: other ringline | 130 | 164 | 201 | 164 | 43, 52, 76, -54, 16, 49, -17, 8 (29) | 89 |
| worker | libc.so.6 | `malloc` | allocator | 144 | 140 | 155 | 125 | 22, 66, 7, -63, 19, 112, 30, 40 (26) | 65 |
| worker | bench-server | `<bytes::bytes_mut::BytesMut>::split_to` | other | 46 | 58 | 44 | 66 | 40, -43, -28, -24, -61, -47, -16, 2 (-26) | 30 |
| worker | bench-server | `<std::thread::local::LocalKey<core::cell::RefCell<alloc::collections::vec_deque::VecDeque<u32>>>>::with::<ring` | driver: loop | 123 | 127 | 192 | 174 | 45, 66, 63, -86, 11, 41, -14, -5 (26) | 122 |
| worker | bench-server | `<alloc::vec::Vec<ringline::backend::portable::driver::PendingSend>>::push_mut` | driver: send | 0 | 0 | 0 | 25 | -38, -16, -27, -25, -25, -27, -25, -20 (-25) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sync_sealed` | driver: other ringline | 0 | 0 | 67 | 48 | 40, 20, 7, 24, 14, 43, -12, 59 (22) | 0 |
| worker | bench-server | `<ringline::runtime::waker::WorkerWakes>::drain_into` | driver: loop | 122 | 118 | 116 | 132 | -37, -15, -1, -87, -28, 31, -14, -34 (-22) | 69 |
| worker | bench-server | `<crossbeam_channel::flavors::list::Channel<ringline::region_registry::RegionControlMsg>>::try_recv` | other | 48 | 52 | 73 | 49 | 12, 40, 30, -24, 41, 30, -2, 7 (21) | 66 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 202 | 243 | 7, 1, 1, -147, -9, -33, -42, -99 (-21) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::next_close_drain_deadline` | driver: loop | 0 | 0 | 50 | 30 | 34, 36, 22, 3, 6, 20, 6, 22 (21) | 0 |
| worker | bench-server | `<ringline::runtime::io::ReaderCallback>::enter` | driver: other ringline | 39 | 46 | 21 | 42 | -40, 9, -24, -27, -17, -7, -29, -9 (-20) | 40 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::drain_region_control` | driver: loop | 0 | 0 | 65 | 47 | -7, 46, -28, 20, 41, 12, 23, 21 (20) | 0 |
| worker | bench-server | `core::ptr::drop_glue::<[core::option::Option<ringline::guard::GuardBox>; 8: usize]>` | driver: send | 149 | 144 | 79 | 99 | -19, -0, -24, -21, -59, -63, -13, -1 (-20) | 102 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::wait_for_io` | driver: loop | 0 | 0 | 242 | 229 | 85, 48, 24, -112, -87, -51, 11, -54 (-20) | 0 |
| worker | bench-server | `ringline::runtime::release_orphans` | driver: other ringline | 80 | 93 | 127 | 111 | -2, 58, 30, -38, 50, 26, 10, 12 (19) | 55 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::finish` | driver: completion | 0 | 0 | 72 | 53 | -15, 22, 29, -14, 8, 26, 16, 36 (19) | 0 |
| worker | bench-server | `<alloc::vec::into_iter::IntoIter<(u64, u64, alloc::boxed::Box<dyn core::any::Any>)> as core::ops::drop::Drop>:` | allocator | 53 | 62 | 62 | 70 | 15, 5, -14, -35, -22, -25, -6, -23 (-18) | 44 |
| worker | bench-server | `<bytes::bytes_mut::BytesMut as core::ops::drop::Drop>::drop` | other | 48 | 46 | 36 | 54 | 23, 8, 1, -36, -20, -29, -16, -26 (-18) | 78 |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 98 | 107 | 126 | 102 | 35, 21, 14, -17, 42, 23, -4, -11 (18) | 81 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::wake_writable` | driver: loop | 0 | 0 | 29 | 14 | -12, 20, 14, 1, 21, 21, 20, 3 (17) | 0 |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::attach_received` | driver: other ringline | 70 | 69 | 71 | 59 | 24, 8, 37, -19, 30, -9, 14, 19 (16) | 50 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 107 | 81 | 24, 67, 10, -6, 15, 38, 5, 18 (16) | 0 |
