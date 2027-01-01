# RINGLINE-206 analysis

Command: ringline-206-analyze.py r206/runs.jsonl r206/logs --json r206/out.json

Arms: uring, uring2, portable, portable-base. Comparisons: portable - portable-base, portable - uring, portable-base - uring; floor uring2 - uring.

Runs: 288, dropped 0.


# fwd:2048:1024

## Off-busy-vCPU user share per round (drop the round if any arm > 1%)

| mode | slot | event | uring % | uring2 % | portable % | portable-base % | dropped |
|---|---|---|---|---|---|---|---|
| hwc | 1 | instructions:u | 0.21 | 0.01 | 0.01 | 0.01 |  |
| hwc | 3 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| hwc | 7 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| hwc | 9 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| hwc | 13 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| hwc | 15 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| hwc | 19 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| hwc | 21 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| miss1 | 5 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| miss1 | 11 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| miss1 | 17 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| miss1 | 23 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| rs | 2 | instructions:u | 0.14 | 0.01 | 0.04 | 0.16 |  |
| rs | 4 | instructions:u | 0.01 | 0.24 | 0.01 | 0.01 |  |
| rs | 8 | instructions:u | 0.01 | 0.01 | 0.33 | 0.07 |  |
| rs | 10 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| rs | 14 | instructions:u | 28.50 | 0.15 | 0.01 | 0.01 | yes |
| rs | 16 | instructions:u | 0.01 | 0.10 | 0.01 | 0.18 |  |
| rs | 20 | instructions:u | 0.01 | 0.01 | 0.20 | 0.23 |  |
| rs | 22 | instructions:u | 0.01 | 0.74 | 0.01 | 0.01 |  |

## CPU per op (cpu_ns_per_op, ns), all rounds

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| none | 4/4/4/4 | 10135 | 10137 | 10562 | 10626 | -48.53 [-592.2, -5.951] (4) (in floor) | 385.5 [96.62, 479.3] (4) (out floor) | 487.9 [377.5, 688.9] (4) (out floor) | 48.66 [-122.8, 222] (4) |
| hwc | 8/8/8/8 | 9914.3 | 9940.1 | 10152 | 10048 | 88.12 [-325.6, 239.9] (8) (in floor) | 192.3 [-26.73, 449.5] (8) (out floor) | 158 [-266.6, 415.9] (8) (in floor) | -28.29 [-301.7, 166.8] (8) |
| rs | 8/8/8/8 | 10301 | 10240 | 10546 | 10650 | -45.87 [-339.1, 385.6] (8) (in floor) | 208.9 [-133.8, 492.3] (8) (out floor) | 281.2 [-412.1, 656] (8) (out floor) | -84.45 [-726.6, 184.7] (8) |
| miss1 | 4/4/4/4 | 10173 | 10057 | 10554 | 10543 | -95.35 [-171.9, 448.5] (4) (in floor) | 381.1 [67.62, 648.9] (4) (out floor) | 338.1 [200.4, 516.3] (4) (out floor) | -138.6 [-203.2, 124.3] (4) |


## Counters (perf stat), per op, all rounds

### act:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 34715 | 34606 | 33942 | 34017 | -54.48 [-165.4, 181.6] (8) (in floor) | -659.5 [-1008, -471.9] (8) (out floor) | -701.7 [-847, -510.2] (8) (out floor) | -85.77 [-338.8, 147.6] (8) |
| rs | 8/8/8/8 | 35199 | 35240 | 34320 | 34507 | -163.4 [-521.8, 314.2] (8) (in floor) | -818.5 [-2373, -382.1] (8) (in floor) | -829.9 [-2248, -326.2] (8) (in floor) | 25.95 [-1246, 484.3] (8) |

### act:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 4487.2 | 4465.4 | 5624.8 | 5725.7 | -92.07 [-175.8, -4.959] (8) (in floor) | 1136 [982.6, 1208] (8) (out floor) | 1236 [1089, 1288] (8) (out floor) | -84.13 [-104, 52.57] (8) |
| miss1 | 4/4/4/4 | 4434.2 | 4515.3 | 5590.3 | 5748.4 | -177.1 [-282.3, 22.53] (4) (out floor) | 1155 [1058, 1255] (4) (out floor) | 1338 [1213, 1349] (4) (out floor) | 81.61 [8.797, 155.4] (4) |
| rs | 8/8/8/8 | 4529 | 4524.9 | 5591.1 | 5669.1 | -68.73 [-279.7, 16.01] (8) (in floor) | 1064 [920, 1127] (8) (out floor) | 1138 [967.2, 1277] (8) (out floor) | 1.288 [-410.5, 95.73] (8) |

### act:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 9.6849 | 9.9426 | 13.401 | 14.145 | -0.795 [-1.258, -0.08344] (4) (out floor) | 3.741 [3.261, 4.172] (4) (out floor) | 4.512 [3.647, 5.177] (4) (out floor) | 0.3288 [-0.3596, 1.867] (4) |

### act:dram_refill_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 2.1192 | 2.1735 | 2.37 | 2.443 | -0.08104 [-0.1661, 0.04339] (4) (out floor) | 0.2633 [0.1441, 0.3574] (4) (in floor) | 0.3318 [0.1482, 0.5011] (4) (in floor) | 0.06911 [-0.08102, 0.4295] (4) |

### act:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 23.678 | 21.259 | 39.479 | 42.19 | -2.6 [-3.664, 7.719] (4) (in floor) | 16.6 [14.27, 18.27] (4) (out floor) | 18.34 [10.55, 19.65] (4) (out floor) | -2.588 [-6.127, 3.035] (4) |

### act:dtlb_l1_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 5.2025 | 4.6538 | 6.9869 | 7.2842 | -0.2831 [-0.4674, 1.489] (4) (in floor) | 1.922 [1.535, 2.412] (4) (out floor) | 2.067 [0.9229, 2.278] (4) (out floor) | -0.563 [-1.349, 0.689] (4) |

### act:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 15358 | 15327 | 15296 | 15224 | 11.1 [-85.83, 171.3] (8) (in floor) | -43.1 [-196.1, 18.07] (8) (in floor) | -117.2 [-208.1, 35.17] (8) (in floor) | -14.27 [-136.3, 104.2] (8) |

### act:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 4541.1 | 4541.9 | 5631 | 5737.5 | -100.1 [-145.8, -81.81] (8) (out floor) | 1086 [1051, 1125] (8) (out floor) | 1201 [1145, 1248] (8) (out floor) | -1.284 [-42.06, 30.45] (8) |
| miss1 | 4/4/4/4 | 4572.6 | 4571.2 | 5652 | 5786.6 | -132.8 [-146.2, -128.5] (4) (out floor) | 1075 [1034, 1111] (4) (out floor) | 1216 [1164, 1239] (4) (out floor) | -12.23 [-42.78, 35.75] (4) |
| rs | 8/8/8/8 | 4469.5 | 4479.2 | 5537.9 | 5646.4 | -105.7 [-194.9, -45.28] (8) (out floor) | 1083 [967.4, 1141] (8) (out floor) | 1160 [1103, 1303] (8) (out floor) | 0.487 [-36.39, 75.33] (8) |

### act:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.4425 | 0.44269 | 0.44888 | 0.44751 | 0.0008841 [-0.00164, 0.005993] (8) (in floor) | 0.007224 [0.005172, 0.009529] (8) (out floor) | 0.00592 [0.003535, 0.008234] (8) (out floor) | 0.0004642 [-0.0007413, 0.002838] (8) |

### act:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 149.89 | 147.92 | 231.85 | 230.31 | 0.3966 [-2.313, 5.369] (4) (in floor) | 81.75 [77.96, 84.86] (4) (out floor) | 81.11 [75.77, 84.48] (4) (out floor) | -2.866 [-5.836, 2.298] (4) |

### act:l1d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 32.78 | 32.335 | 41.012 | 39.764 | 1.019 [0.5954, 1.855] (4) (out floor) | 8.279 [7.654, 8.628] (4) (out floor) | 7.122 [6.452, 7.656] (4) (out floor) | -0.5383 [-0.9738, 0.2483] (4) |

### act:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 76.058 | 75.375 | 113.78 | 113.08 | -0.2112 [-1.146, 3.718] (4) (in floor) | 38.32 [35.69, 40.63] (4) (out floor) | 37.53 [36.22, 39.54] (4) (out floor) | -0.7405 [-1.064, 1.422] (4) |

### act:l2d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 16.59 | 16.503 | 20.146 | 19.523 | 0.4236 [0.3036, 1.104] (4) (in floor) | 3.642 [3.004, 4.194] (4) (out floor) | 3.045 [2.656, 3.483] (4) (out floor) | -0.1188 [-0.3633, 0.4637] (4) |

### act:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.0132 | 1.0156 | 1.0004 | 1.0019 | -0.001238 [-0.02472, 0.01434] (8) (in floor) | -0.01005 [-0.02145, 0.0229] (8) (in floor) | -0.007782 [-0.0299, 0.02124] (8) (in floor) | 0.01821 [-0.02116, 0.02724] (8) |
| miss1 | 4/4/4/4 | 1.032 | 1.0115 | 1.0116 | 1.0066 | 0.008943 [-0.02801, 0.02428] (4) (out floor) | -0.0232 [-0.03413, -0.004761] (4) (in floor) | -0.02859 [-0.03961, -0.002665] (4) (in floor) | -0.0195 [-0.04161, -0.00107] (4) |
| rs | 8/8/8/8 | 0.98657 | 0.98854 | 0.99165 | 0.99473 | -0.003245 [-0.02009, 0.01586] (8) (in floor) | 0.006685 [-0.01298, 0.05248] (8) (in floor) | 0.007931 [-0.00942, 0.07258] (8) (in floor) | -0.0004328 [-0.02728, 0.1013] (8) |

### all:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 43940 | 43898 | 43189 | 43205 | 40.01 [-322.1, 226.5] (8) (in floor) | -814.2 [-1045, -479.6] (8) (out floor) | -735.4 [-1132, -669.1] (8) (out floor) | -131.5 [-350.2, 253.2] (8) |
| rs | 8/8/8/8 | 44738 | 44722 | 43719 | 43841 | 36.51 [-457.8, 352.1] (8) (in floor) | -1062 [-3227, -616.5] (8) (in floor) | -966.4 [-3211, -709.5] (8) (in floor) | -37.44 [-2123, 307.7] (8) |

### all:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 4495.9 | 4467.3 | 5626.7 | 5727.6 | -92.03 [-176, -4.855] (8) (in floor) | 1136 [982.6, 1208] (8) (out floor) | 1236 [1089, 1288] (8) (out floor) | -84.17 [-117.7, 52.67] (8) |
| miss1 | 4/4/4/4 | 4436 | 4517.2 | 5592.3 | 5750.3 | -177 [-282.3, 22.55] (4) (out floor) | 1155 [1058, 1255] (4) (out floor) | 1338 [1213, 1349] (4) (out floor) | 81.72 [8.827, 155.5] (4) |
| rs | 8/8/8/8 | 4532.7 | 4528.1 | 5593.9 | 5673.3 | -68.69 [-280, 15.12] (8) (in floor) | 1066 [-1099, 1127] (8) (out floor) | 1140 [-1051, 1277] (8) (out floor) | 1.322 [-2426, 111.6] (8) |

### all:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 9.6869 | 9.9446 | 13.404 | 14.147 | -0.795 [-1.258, -0.08341] (4) (out floor) | 3.741 [3.261, 4.172] (4) (out floor) | 4.512 [3.647, 5.177] (4) (out floor) | 0.3288 [-0.3596, 1.867] (4) |

### all:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 23.681 | 21.263 | 39.483 | 42.193 | -2.6 [-3.664, 7.719] (4) (in floor) | 16.6 [14.27, 18.27] (4) (out floor) | 18.34 [10.55, 19.65] (4) (out floor) | -2.587 [-6.127, 3.035] (4) |

### all:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 19181 | 19149 | 19120 | 19072 | 47.86 [-62.73, 149] (8) (in floor) | -64.31 [-119.2, 18.71] (8) (in floor) | -72.95 [-175.6, -8.426] (8) (in floor) | -42.25 [-118.9, 89.33] (8) |

### all:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 4541.4 | 4542.2 | 5631.4 | 5737.8 | -100.1 [-145.7, -81.84] (8) (out floor) | 1086 [1050, 1125] (8) (out floor) | 1201 [1140, 1248] (8) (out floor) | -1.286 [-42.06, 30.46] (8) |
| miss1 | 4/4/4/4 | 4572.9 | 4571.5 | 5652.3 | 5786.9 | -132.8 [-146.2, -128.5] (4) (out floor) | 1075 [1034, 1111] (4) (out floor) | 1216 [1164, 1239] (4) (out floor) | -12.22 [-42.78, 35.76] (4) |
| rs | 8/8/8/8 | 4490 | 4487.3 | 5538.3 | 5653.1 | -98.62 [-204.8, -46.95] (8) (in floor) | 1065 [-619.1, 1129] (8) (out floor) | 1154 [-456.7, 1241] (8) (out floor) | -14.14 [-1678, 93.62] (8) |

### all:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.4362 | 0.43654 | 0.44285 | 0.44146 | 0.000812 [-0.0009496, 0.004355] (8) (in floor) | 0.007225 [0.005253, 0.008539] (8) (out floor) | 0.005521 [0.00412, 0.00829] (8) (out floor) | 0.0006516 [-0.0008623, 0.001635] (8) |

### all:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 149.9 | 147.93 | 231.86 | 230.32 | 0.3966 [-2.313, 5.369] (4) (in floor) | 81.75 [77.96, 84.86] (4) (out floor) | 81.11 [75.77, 84.48] (4) (out floor) | -2.865 [-5.836, 2.298] (4) |

### all:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 76.065 | 75.382 | 113.79 | 113.08 | -0.2111 [-1.146, 3.718] (4) (in floor) | 38.32 [35.69, 40.64] (4) (out floor) | 37.53 [36.22, 39.54] (4) (out floor) | -0.7404 [-1.064, 1.422] (4) |

### all:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.0129 | 1.0152 | 1.0001 | 1.0016 | -0.001239 [-0.02472, 0.01435] (8) (in floor) | -0.009978 [-0.02138, 0.02296] (8) (in floor) | -0.007702 [-0.02984, 0.02132] (8) (in floor) | 0.01819 [-0.02117, 0.02722] (8) |
| miss1 | 4/4/4/4 | 1.0317 | 1.0112 | 1.0113 | 1.0064 | 0.008928 [-0.028, 0.02426] (4) (out floor) | -0.02314 [-0.03406, -0.004699] (4) (in floor) | -0.02852 [-0.03953, -0.002594] (4) (in floor) | -0.01951 [-0.0416, -0.001072] (4) |
| rs | 8/8/8/8 | 0.98619 | 0.9886 | 0.99202 | 0.99459 | -0.003121 [-0.02007, 0.01586] (8) (in floor) | 0.007224 [-0.01117, 0.06396] (8) (in floor) | 0.00853 [-0.009637, 0.08402] (8) (in floor) | 0.0001601 [-0.02726, 0.1134] (8) |


## CPU per op (cpu_ns_per_op, ns), rounds kept

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| none | 4/4/4/4 | 10135 | 10137 | 10562 | 10626 | -48.53 [-592.2, -5.951] (4) (in floor) | 385.5 [96.62, 479.3] (4) (out floor) | 487.9 [377.5, 688.9] (4) (out floor) | 48.66 [-122.8, 222] (4) |
| hwc | 8/8/8/8 | 9914.3 | 9940.1 | 10152 | 10048 | 88.12 [-325.6, 239.9] (8) (in floor) | 192.3 [-26.73, 449.5] (8) (out floor) | 158 [-266.6, 415.9] (8) (in floor) | -28.29 [-301.7, 166.8] (8) |
| rs | 7/7/7/7 | 10295 | 10256 | 10540 | 10653 | -113 [-339.1, 385.6] (7) (in floor) | 220.6 [61.63, 492.3] (7) (out floor) | 363.2 [-32.11, 656] (7) (out floor) | -71.02 [-245.8, 184.7] (7) |
| miss1 | 4/4/4/4 | 10173 | 10057 | 10554 | 10543 | -95.35 [-171.9, 448.5] (4) (in floor) | 381.1 [67.62, 648.9] (4) (out floor) | 338.1 [200.4, 516.3] (4) (out floor) | -138.6 [-203.2, 124.3] (4) |


## Counters (perf stat), per op, rounds kept

### act:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 34715 | 34606 | 33942 | 34017 | -54.48 [-165.4, 181.6] (8) (in floor) | -659.5 [-1008, -471.9] (8) (out floor) | -701.7 [-847, -510.2] (8) (out floor) | -85.77 [-338.8, 147.6] (8) |
| rs | 7/7/7/7 | 35155 | 35200 | 34338 | 34539 | -201.5 [-521.8, 314.2] (7) (in floor) | -789 [-1225, -382.1] (7) (out floor) | -817.5 [-901.1, -326.2] (7) (out floor) | 28.66 [-493, 484.3] (7) |

### act:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 4487.2 | 4465.4 | 5624.8 | 5725.7 | -92.07 [-175.8, -4.959] (8) (in floor) | 1136 [982.6, 1208] (8) (out floor) | 1236 [1089, 1288] (8) (out floor) | -84.13 [-104, 52.57] (8) |
| miss1 | 4/4/4/4 | 4434.2 | 4515.3 | 5590.3 | 5748.4 | -177.1 [-282.3, 22.53] (4) (out floor) | 1155 [1058, 1255] (4) (out floor) | 1338 [1213, 1349] (4) (out floor) | 81.61 [8.797, 155.4] (4) |
| rs | 7/7/7/7 | 4527.2 | 4527.2 | 5584.4 | 5655.6 | -79.69 [-279.7, 16.01] (7) (out floor) | 1067 [933.7, 1127] (7) (out floor) | 1141 [1045, 1277] (7) (out floor) | 7.196 [-58.16, 95.73] (7) |

### act:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 9.6849 | 9.9426 | 13.401 | 14.145 | -0.795 [-1.258, -0.08344] (4) (out floor) | 3.741 [3.261, 4.172] (4) (out floor) | 4.512 [3.647, 5.177] (4) (out floor) | 0.3288 [-0.3596, 1.867] (4) |

### act:dram_refill_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 2.1192 | 2.1735 | 2.37 | 2.443 | -0.08104 [-0.1661, 0.04339] (4) (out floor) | 0.2633 [0.1441, 0.3574] (4) (in floor) | 0.3318 [0.1482, 0.5011] (4) (in floor) | 0.06911 [-0.08102, 0.4295] (4) |

### act:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 23.678 | 21.259 | 39.479 | 42.19 | -2.6 [-3.664, 7.719] (4) (in floor) | 16.6 [14.27, 18.27] (4) (out floor) | 18.34 [10.55, 19.65] (4) (out floor) | -2.588 [-6.127, 3.035] (4) |

### act:dtlb_l1_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 5.2025 | 4.6538 | 6.9869 | 7.2842 | -0.2831 [-0.4674, 1.489] (4) (in floor) | 1.922 [1.535, 2.412] (4) (out floor) | 2.067 [0.9229, 2.278] (4) (out floor) | -0.563 [-1.349, 0.689] (4) |

### act:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 15358 | 15327 | 15296 | 15224 | 11.1 [-85.83, 171.3] (8) (in floor) | -43.1 [-196.1, 18.07] (8) (in floor) | -117.2 [-208.1, 35.17] (8) (in floor) | -14.27 [-136.3, 104.2] (8) |

### act:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 4541.1 | 4541.9 | 5631 | 5737.5 | -100.1 [-145.8, -81.81] (8) (out floor) | 1086 [1051, 1125] (8) (out floor) | 1201 [1145, 1248] (8) (out floor) | -1.284 [-42.06, 30.45] (8) |
| miss1 | 4/4/4/4 | 4572.6 | 4571.2 | 5652 | 5786.6 | -132.8 [-146.2, -128.5] (4) (out floor) | 1075 [1034, 1111] (4) (out floor) | 1216 [1164, 1239] (4) (out floor) | -12.23 [-42.78, 35.75] (4) |
| rs | 7/7/7/7 | 4473.1 | 4475.7 | 5536.4 | 5640.9 | -99.05 [-194.9, -45.28] (7) (out floor) | 1083 [967.4, 1129] (7) (out floor) | 1157 [1103, 1241] (7) (out floor) | -20.27 [-36.39, 60.53] (7) |

### act:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.4425 | 0.44269 | 0.44888 | 0.44751 | 0.0008841 [-0.00164, 0.005993] (8) (in floor) | 0.007224 [0.005172, 0.009529] (8) (out floor) | 0.00592 [0.003535, 0.008234] (8) (out floor) | 0.0004642 [-0.0007413, 0.002838] (8) |

### act:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 149.89 | 147.92 | 231.85 | 230.31 | 0.3966 [-2.313, 5.369] (4) (in floor) | 81.75 [77.96, 84.86] (4) (out floor) | 81.11 [75.77, 84.48] (4) (out floor) | -2.866 [-5.836, 2.298] (4) |

### act:l1d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 32.78 | 32.335 | 41.012 | 39.764 | 1.019 [0.5954, 1.855] (4) (out floor) | 8.279 [7.654, 8.628] (4) (out floor) | 7.122 [6.452, 7.656] (4) (out floor) | -0.5383 [-0.9738, 0.2483] (4) |

### act:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 76.058 | 75.375 | 113.78 | 113.08 | -0.2112 [-1.146, 3.718] (4) (in floor) | 38.32 [35.69, 40.63] (4) (out floor) | 37.53 [36.22, 39.54] (4) (out floor) | -0.7405 [-1.064, 1.422] (4) |

### act:l2d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 16.59 | 16.503 | 20.146 | 19.523 | 0.4236 [0.3036, 1.104] (4) (in floor) | 3.642 [3.004, 4.194] (4) (out floor) | 3.045 [2.656, 3.483] (4) (out floor) | -0.1188 [-0.3633, 0.4637] (4) |

### act:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.0132 | 1.0156 | 1.0004 | 1.0019 | -0.001238 [-0.02472, 0.01434] (8) (in floor) | -0.01005 [-0.02145, 0.0229] (8) (in floor) | -0.007782 [-0.0299, 0.02124] (8) (in floor) | 0.01821 [-0.02116, 0.02724] (8) |
| miss1 | 4/4/4/4 | 1.032 | 1.0115 | 1.0116 | 1.0066 | 0.008943 [-0.02801, 0.02428] (4) (out floor) | -0.0232 [-0.03413, -0.004761] (4) (in floor) | -0.02859 [-0.03961, -0.002665] (4) (in floor) | -0.0195 [-0.04161, -0.00107] (4) |
| rs | 7/7/7/7 | 0.98669 | 0.98692 | 0.99196 | 0.99489 | -0.002928 [-0.01084, 0.01586] (7) (in floor) | 0.006003 [-0.01298, 0.01232] (7) (in floor) | 0.007592 [-0.00942, 0.01821] (7) (in floor) | -0.004338 [-0.02728, 0.02045] (7) |

### all:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 43940 | 43898 | 43189 | 43205 | 40.01 [-322.1, 226.5] (8) (in floor) | -814.2 [-1045, -479.6] (8) (out floor) | -735.4 [-1132, -669.1] (8) (out floor) | -131.5 [-350.2, 253.2] (8) |
| rs | 7/7/7/7 | 44726 | 44698 | 43725 | 43920 | 89.39 [-457.8, 352.1] (7) (in floor) | -986.6 [-1358, -616.5] (7) (out floor) | -964.3 [-1258, -709.5] (7) (out floor) | 38.84 [-469.7, 307.7] (7) |

### all:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 4495.9 | 4467.3 | 5626.7 | 5727.6 | -92.03 [-176, -4.855] (8) (in floor) | 1136 [982.6, 1208] (8) (out floor) | 1236 [1089, 1288] (8) (out floor) | -84.17 [-117.7, 52.67] (8) |
| miss1 | 4/4/4/4 | 4436 | 4517.2 | 5592.3 | 5750.3 | -177 [-282.3, 22.55] (4) (out floor) | 1155 [1058, 1255] (4) (out floor) | 1338 [1213, 1349] (4) (out floor) | 81.72 [8.827, 155.5] (4) |
| rs | 7/7/7/7 | 4529.4 | 4531.4 | 5586.6 | 5661.9 | -76.77 [-280, 15.12] (7) (out floor) | 1066 [933.9, 1127] (7) (out floor) | 1141 [1051, 1277] (7) (out floor) | 7.228 [-61.02, 111.6] (7) |

### all:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 9.6869 | 9.9446 | 13.404 | 14.147 | -0.795 [-1.258, -0.08341] (4) (out floor) | 3.741 [3.261, 4.172] (4) (out floor) | 4.512 [3.647, 5.177] (4) (out floor) | 0.3288 [-0.3596, 1.867] (4) |

### all:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 23.681 | 21.263 | 39.483 | 42.193 | -2.6 [-3.664, 7.719] (4) (in floor) | 16.6 [14.27, 18.27] (4) (out floor) | 18.34 [10.55, 19.65] (4) (out floor) | -2.587 [-6.127, 3.035] (4) |

### all:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 19181 | 19149 | 19120 | 19072 | 47.86 [-62.73, 149] (8) (in floor) | -64.31 [-119.2, 18.71] (8) (in floor) | -72.95 [-175.6, -8.426] (8) (in floor) | -42.25 [-118.9, 89.33] (8) |

### all:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 4541.4 | 4542.2 | 5631.4 | 5737.8 | -100.1 [-145.7, -81.84] (8) (out floor) | 1086 [1050, 1125] (8) (out floor) | 1201 [1140, 1248] (8) (out floor) | -1.286 [-42.06, 30.46] (8) |
| miss1 | 4/4/4/4 | 4572.9 | 4571.5 | 5652.3 | 5786.9 | -132.8 [-146.2, -128.5] (4) (out floor) | 1075 [1034, 1111] (4) (out floor) | 1216 [1164, 1239] (4) (out floor) | -12.22 [-42.78, 35.76] (4) |
| rs | 7/7/7/7 | 4479.4 | 4487 | 5536.8 | 5652.2 | -84.87 [-204.8, -46.95] (7) (out floor) | 1079 [967.4, 1129] (7) (out floor) | 1160 [1107, 1241] (7) (out floor) | -10.11 [-36.39, 93.62] (7) |

### all:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.4362 | 0.43654 | 0.44285 | 0.44146 | 0.000812 [-0.0009496, 0.004355] (8) (in floor) | 0.007225 [0.005253, 0.008539] (8) (out floor) | 0.005521 [0.00412, 0.00829] (8) (out floor) | 0.0006516 [-0.0008623, 0.001635] (8) |

### all:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 149.9 | 147.93 | 231.86 | 230.32 | 0.3966 [-2.313, 5.369] (4) (in floor) | 81.75 [77.96, 84.86] (4) (out floor) | 81.11 [75.77, 84.48] (4) (out floor) | -2.865 [-5.836, 2.298] (4) |

### all:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 76.065 | 75.382 | 113.79 | 113.08 | -0.2111 [-1.146, 3.718] (4) (in floor) | 38.32 [35.69, 40.64] (4) (out floor) | 37.53 [36.22, 39.54] (4) (out floor) | -0.7404 [-1.064, 1.422] (4) |

### all:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.0129 | 1.0152 | 1.0001 | 1.0016 | -0.001239 [-0.02472, 0.01435] (8) (in floor) | -0.009978 [-0.02138, 0.02296] (8) (in floor) | -0.007702 [-0.02984, 0.02132] (8) (in floor) | 0.01819 [-0.02117, 0.02722] (8) |
| miss1 | 4/4/4/4 | 1.0317 | 1.0112 | 1.0113 | 1.0064 | 0.008928 [-0.028, 0.02426] (4) (out floor) | -0.02314 [-0.03406, -0.004699] (4) (in floor) | -0.02852 [-0.03953, -0.002594] (4) (in floor) | -0.01951 [-0.0416, -0.001072] (4) |
| rs | 7/7/7/7 | 0.98631 | 0.987 | 0.9924 | 0.99489 | -0.002645 [-0.01096, 0.01586] (7) (in floor) | 0.006028 [-0.01117, 0.0124] (7) (in floor) | 0.008479 [-0.009637, 0.01941] (7) (in floor) | -0.00357 [-0.02726, 0.01975] (7) |


## Sampled against counted, rs runs (user [.] rows, all vCPUs, per op)

| run | arm | slot | event | sampled | counted | ratio |
|---|---|---|---|---|---|---|
| 5 | uring2 | 2 | cycles:u | 2855 | 4475 | 0.638 |
| 5 | uring2 | 2 | instructions:u | 4406 | 4508 | 0.977 |
| 6 | portable | 2 | cycles:u | 4467 | 5601 | 0.798 |
| 6 | portable | 2 | instructions:u | 5422 | 5559 | 0.975 |
| 7 | portable-base | 2 | cycles:u | 3331 | 5662 | 0.588 |
| 7 | portable-base | 2 | instructions:u | 5565 | 5639 | 0.987 |
| 8 | uring | 2 | cycles:u | 2501 | 4536 | 0.551 |
| 8 | uring | 2 | instructions:u | 4415 | 4479 | 0.986 |
| 13 | portable-base | 4 | cycles:u | 4067 | 5616 | 0.724 |
| 13 | portable-base | 4 | instructions:u | 5447 | 5601 | 0.973 |
| 14 | uring | 4 | cycles:u | 3076 | 4475 | 0.687 |
| 14 | uring | 4 | instructions:u | 4351 | 4454 | 0.977 |
| 15 | uring2 | 4 | cycles:u | 2418 | 4502 | 0.537 |
| 15 | uring2 | 4 | instructions:u | 4315 | 4444 | 0.971 |
| 16 | portable | 4 | cycles:u | 4666 | 5602 | 0.833 |
| 16 | portable | 4 | instructions:u | 5397 | 5537 | 0.975 |
| 29 | portable | 8 | cycles:u | 3290 | 5563 | 0.591 |
| 29 | portable | 8 | instructions:u | 5382 | 5523 | 0.975 |
| 30 | uring2 | 8 | cycles:u | 2004 | 4579 | 0.438 |
| 30 | uring2 | 8 | instructions:u | 4410 | 4472 | 0.986 |
| 31 | uring | 8 | cycles:u | 3376 | 4483 | 0.753 |
| 31 | uring | 8 | instructions:u | 4366 | 4501 | 0.970 |
| 32 | portable-base | 8 | cycles:u | 4733 | 5640 | 0.839 |
| 32 | portable-base | 8 | instructions:u | 5468 | 5607 | 0.975 |
| 37 | uring2 | 10 | cycles:u | 2657 | 4525 | 0.587 |
| 37 | uring2 | 10 | instructions:u | 4422 | 4488 | 0.985 |
| 38 | portable | 10 | cycles:u | 3063 | 5526 | 0.554 |
| 38 | portable | 10 | instructions:u | 5401 | 5518 | 0.979 |
| 39 | portable-base | 10 | cycles:u | 2510 | 5806 | 0.432 |
| 39 | portable-base | 10 | instructions:u | 5651 | 5705 | 0.991 |
| 40 | uring | 10 | cycles:u | 2578 | 4529 | 0.569 |
| 40 | uring | 10 | instructions:u | 4344 | 4466 | 0.973 |
| 53 | uring | 14 | cycles:u | 4407 | 6867 | 0.642 |
| 53 | uring | 14 | instructions:u | 6196 | 6175 | 1.003 |
| 54 | portable-base | 14 | cycles:u | 4601 | 5816 | 0.791 |
| 54 | portable-base | 14 | instructions:u | 5600 | 5718 | 0.979 |
| 55 | portable | 14 | cycles:u | 4203 | 5768 | 0.729 |
| 55 | portable | 14 | instructions:u | 5501 | 5556 | 0.990 |
| 56 | uring2 | 14 | cycles:u | 2585 | 4441 | 0.582 |
| 56 | uring2 | 14 | instructions:u | 4372 | 4497 | 0.972 |
| 61 | portable | 16 | cycles:u | 3155 | 5502 | 0.573 |
| 61 | portable | 16 | instructions:u | 5392 | 5473 | 0.985 |
| 62 | uring2 | 16 | cycles:u | 2314 | 4531 | 0.511 |
| 62 | uring2 | 16 | instructions:u | 4378 | 4487 | 0.976 |
| 63 | uring | 16 | cycles:u | 2712 | 4568 | 0.594 |
| 63 | uring | 16 | instructions:u | 4393 | 4505 | 0.975 |
| 64 | portable-base | 16 | cycles:u | 4474 | 5707 | 0.784 |
| 64 | portable-base | 16 | instructions:u | 5518 | 5677 | 0.972 |
| 77 | portable-base | 20 | cycles:u | 3795 | 5648 | 0.672 |
| 77 | portable-base | 20 | instructions:u | 4742 | 5654 | 0.839 |
| 78 | uring | 20 | cycles:u | 3559 | 4597 | 0.774 |
| 78 | uring | 20 | instructions:u | 4414 | 4512 | 0.978 |
| 79 | uring2 | 20 | cycles:u | 3102 | 4604 | 0.674 |
| 79 | uring2 | 20 | instructions:u | 4374 | 4476 | 0.977 |
| 80 | portable | 20 | cycles:u | 3471 | 5663 | 0.613 |
| 80 | portable | 20 | instructions:u | 5491 | 5607 | 0.979 |
| 85 | uring | 22 | cycles:u | 2823 | 4475 | 0.631 |
| 85 | uring | 22 | instructions:u | 4318 | 4411 | 0.979 |
| 86 | portable-base | 22 | cycles:u | 4497 | 5685 | 0.791 |
| 86 | portable-base | 22 | instructions:u | 5481 | 5652 | 0.970 |
| 87 | portable | 22 | cycles:u | 4460 | 5587 | 0.798 |
| 87 | portable | 22 | instructions:u | 5372 | 5540 | 0.970 |
| 88 | uring2 | 22 | cycles:u | 3696 | 4587 | 0.806 |
| 88 | uring2 | 22 | instructions:u | 4398 | 4505 | 0.976 |

**WARNING: sampled and counted totals differ by more than 10% (run 5 uring2 slot 2 cycles:u 0.638; run 6 portable slot 2 cycles:u 0.798; run 7 portable-base slot 2 cycles:u 0.588; run 8 uring slot 2 cycles:u 0.551; run 13 portable-base slot 4 cycles:u 0.724; run 14 uring slot 4 cycles:u 0.687; run 15 uring2 slot 4 cycles:u 0.537; run 16 portable slot 4 cycles:u 0.833; run 29 portable slot 8 cycles:u 0.591; run 30 uring2 slot 8 cycles:u 0.438; run 31 uring slot 8 cycles:u 0.753; run 32 portable-base slot 8 cycles:u 0.839; run 37 uring2 slot 10 cycles:u 0.587; run 38 portable slot 10 cycles:u 0.554; run 39 portable-base slot 10 cycles:u 0.432; run 40 uring slot 10 cycles:u 0.569; run 53 uring slot 14 cycles:u 0.642; run 54 portable-base slot 14 cycles:u 0.791; run 55 portable slot 14 cycles:u 0.729; run 56 uring2 slot 14 cycles:u 0.582; run 61 portable slot 16 cycles:u 0.573; run 62 uring2 slot 16 cycles:u 0.511; run 63 uring slot 16 cycles:u 0.594; run 64 portable-base slot 16 cycles:u 0.784; run 77 portable-base slot 20 cycles:u 0.672; run 77 portable-base slot 20 instructions:u 0.839; run 78 uring slot 20 cycles:u 0.774; run 79 uring2 slot 20 cycles:u 0.674; run 80 portable slot 20 cycles:u 0.613; run 85 uring slot 22 cycles:u 0.631; run 86 portable-base slot 22 cycles:u 0.791; run 87 portable slot 22 cycles:u 0.798; run 88 uring2 slot 22 cycles:u 0.806). A role figure from these runs is not a sampled count of the counted total; claims rest on instructions.**


## User instructions:u per op by role, rs rounds kept: 7 (slots 2,4,8,10,16,20,22)

counted instructions:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round -81, -65, -85, -187, -205, -47, -112; portable - uring per round 1079, 1083, 1022, 1051, 967, 1095, 1129; portable-base - uring per round 1160, 1147, 1107, 1239, 1172, 1142, 1241; uring2 - uring per round 28, -10, -29, 21, -18, -36, 94

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 4 | 3 | 15 | 12 | 3, 11, 4, -6, -10, 3, -0 (3) | 8, 13, 8, 13, 5, 10, 19 (10) * | 5, 2, 4, 19, 14, 7, 19 (7) * | -3, -2, -1, 1, 1, -2, 2 | 3 |
| app: bench-server | 545 | 581 | 564 | 541 | -91, 42, 53, -50, 63, 55, 20 (42) | -95, 72, 165, -54, 111, -128, -26 (-26) | -4, 30, 113, -4, 47, -183, -46 (-4) | -97, 21, 151, 36, 177, -20, 5 | 177 |
| driver: clock | 13 | 14 | 13 | 12 | 3, -2, 2, -3, 2, 4, -7 (2) | -3, 0, -0, -6, -3, 2, -1 (-1) | -6, 2, -2, -3, -5, -2, 5 (-2) | -4, 4, -4, -1, -5, 2, 0 | 5 |
| driver: completion | 335 | 325 | 828 | 891 | -111, -90, -56, -78, -68, 48, -78 (-78) | 474, 498, 521, 507, 480, 473, 533 (498) * | 584, 588, 577, 585, 548, 424, 610 (584) * | 22, -33, 13, -9, -30, -61, 46 | 61 |
| driver: loop | 327 | 334 | 411 | 448 | -80, -10, -103, -120, -87, 117, -3 (-80) | 86, 88, 24, 73, -4, 128, 143 (86) | 166, 98, 127, 193, 82, 11, 146 (127) * | 5, 3, 13, 42, -46, -12, 60 | 60 |
| driver: other ringline | 728 | 730 | 652 | 664 | -22, 54, -19, -73, -22, 136, -1 (-19) | -74, -19, -114, -118, -135, -95, -40 (-95) * | -52, -73, -96, -45, -112, -231, -39 (-73) * | 31, -20, -36, 31, -28, -28, 27 | 36 |
| driver: send | 1245 | 1182 | 1482 | 1457 | 150, 29, 18, -11, -51, 258, 12 (18) | 306, 277, 199, 324, 201, 268, 412 (277) * | 156, 247, 181, 334, 252, 10, 400 (247) * | -12, -29, -101, 10, -171, -145, 173 | 173 |
| other | 1195 | 1207 | 1439 | 1416 | 8, -87, 23, 98, 61, 127, -53 (23) | 307, 114, 218, 317, 364, 428, 6 (307) * | 299, 200, 195, 219, 303, 301, 59 (219) | 47, 25, 9, -40, 98, 225, -246 | 246 |
| other dso: [vdso] | 29 | 32 | 27 | 29 | -2, 2, -5, -7, -15, -1, 1 (-2) | -3, 3, -5, 1, -19, -11, 9 (-3) | -0, 1, 0, 8, -3, -9, 8 (0) | 3, -6, 1, 9, -10, -0, 13 | 13 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0 | 0 | 0, 0, -3, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 3, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 0 | 0 | 0 | 0, 0, -1, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 1, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| driver: completion + loop | 653 | 676 | 1230 | 1339 | -191, -100, -159, -198, -155, 166, -81 (-155) | 560, 586, 545, 580, 476, 601, 675 (580) * | 751, 686, 704, 778, 631, 435, 756 (704) * | 26, -30, 26, 34, -76, -72, 106 | 106 |
| total sampled user | 4366 | 4398 | 5397 | 5481 | -143, -51, -86, -250, -126, 749, -109 (-109) | 1007, 1045, 1016, 1058, 1000, 1076, 1054 (1045) * | 1150, 1096, 1102, 1308, 1126, 327, 1163 (1126) * | -9, -37, 44, 78, -15, -41, 80 | 80 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, kept rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 1 | 2 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 0 | 302 | -318, -312, -305, -300, -300, -264, -302 (-302) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 240 | 20 | 202, 218, 217, 236, 225, 224, 209 (218) | 0 |
| worker | bench-server | `<ringline::connection::ConnectionTable>::get_mut` | driver: other ringline | 12 | 10 | 104 | 5 | 105, 110, 91, 96, 98, 107, 99 (99) | 5 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | 83 | -82, -81, -83, -86, -99, -78, -94 (-83) | 0 |
| worker | libc.so.6 | `0x00000000001629fb` | other | 89 | 100 | 360 | 418 | -147, -58, -101, 19, 15, -35, -52 (-52) | 140 |
| worker | bench-server | `<bench_server::run_ringline::ForwardEchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accept::` | app: bench-server | 536 | 571 | 553 | 526 | -87, 43, 49, -45, 69, 51, 20 (43) | 177 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit_small_gather` | driver: send | 0 | 0 | 102 | 81 | 40, 29, 27, 2, 4, 30, 12 (27) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::guard` | driver: send | 0 | 0 | 55 | 31 | 24, 19, 16, 27, 29, 19, 24 (24) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 122 | 151 | -63, -30, -92, -15, -22, -10, -16 (-22) | 0 |
| worker | libc.so.6 | `0x00000000001629f3` | other | 31 | 28 | 56 | 36 | 3, 11, 11, 21, 26, 31, 27 (21) | 9 |
| worker | libc.so.6 | `0x0000000000162a22` | other | 149 | 133 | 48 | 30 | 26, 17, 46, 16, 12, 18, 5 (17) | 96 |
| worker | bench-server | `<ringline::runtime::task::TaskSlab>::take_ready` | driver: loop | 36 | 33 | 31 | 49 | -23, -21, -12, -24, -13, 6, -14 (-14) | 10 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::poll_ready_tasks` | driver: loop | 0 | 0 | 62 | 75 | -25, -14, -10, -44, -12, 21, -6 (-12) | 0 |
| worker | libc.so.6 | `0x0000000000162a05` | other | 216 | 235 | 119 | 131 | -12, 2, 12, -12, -24, 24, -15 (-12) | 207 |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::forward_recv_buf` | driver: send | 284 | 265 | 145 | 156 | 16, -11, -10, -22, -40, 24, -26 (-11) | 85 |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::attach_received` | driver: other ringline | 209 | 211 | 170 | 175 | -14, 8, -9, -28, -21, 23, 1 (-9) | 22 |
| worker | bench-server | `<ringline::buffer::send_copy::SendCopyPool>::take_for` | driver: send | 10 | 10 | 24 | 18 | 9, 16, 7, -1, -1, 9, 10 (9) | 8 |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::add` | driver: other ringline | 30 | 29 | 17 | 27 | -11, -9, -12, -11, -8, -6, -9 (-9) | 17 |
| worker | libc.so.6 | `0x00000000001629e4` | other | 28 | 26 | 38 | 28 | 13, 1, 5, 8, 12, 8, 17 (8) | 12 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 107 | 100 | -15, 2, 10, -4, 11, 23, 8 (8) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 72 | 66 | 6, 10, 2, -6, 17, 17, 8 (8) | 0 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 68 | 67 | 65 | 74 | 15, -19, 12, -18, -10, -1, -7 (-7) | 28 |
| worker | bench-server | `<ringline::backend::uring::sqe::Sqe>::encode` | driver: completion | 41 | 39 | 53 | 47 | 11, 3, 7, 7, -3, 12, 5 (7) | 21 |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::forward_echo_loop::{closure#0}::{closure#0}` | driver: other ringline | 76 | 74 | 96 | 102 | -18, -7, -32, -19, 13, 4, 9 (-7) | 13 |
| worker | libc.so.6 | `0x00000000001629e9` | other | 31 | 33 | 36 | 32 | 9, -10, 1, -1, 7, 7, 25 (7) | 14 |
| worker | bench-server | `ringline::backend::portable::conn_io::forward_recv_buf_zero_copy` | driver: send | 0 | 0 | 189 | 183 | 43, 8, -0, 6, -11, 35, 3 (6) | 0 |
| worker | libc.so.6 | `0x0000000000162a18` | other | 49 | 48 | 46 | 55 | -20, -1, -14, -6, -7, -4, -4 (-6) | 21 |
| worker | bench-server | `<bytes::bytes_mut::BytesMut>::split_to` | other | 107 | 100 | 177 | 172 | 40, -44, 22, 36, 6, -14, -37 (6) | 24 |
| worker | bench-server | `<ringline::runtime::io::SendHalf>::forward_recv_buf` | driver: send | 39 | 43 | 47 | 39 | 1, 5, 8, 6, -4, 6, 13 (6) | 16 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::run` | driver: loop | 0 | 0 | 43 | 35 | 6, 12, 10, -5, -6, 23, 4 (6) | 0 |

## User instructions:u per op by role, rs rounds all: 8 (slots 2,4,8,10,14,16,20,22)

counted instructions:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round -81, -65, -85, -187, -162, -205, -47, -112; portable - uring per round 1079, 1083, 1022, 1051, -619, 967, 1095, 1129; portable-base - uring per round 1160, 1147, 1107, 1239, -457, 1172, 1142, 1241; uring2 - uring per round 28, -10, -29, 21, -1678, -18, -36, 94

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 4 | 3 | 16 | 14 | 3, 11, 4, -6, 5, -10, 3, -0 (3) | 8, 13, 8, 13, -11, 5, 10, 19 (9) | 5, 2, 4, 19, -16, 14, 7, 19 (6) | -3, -2, -1, 1, -30, 1, -2, 2 | 30 |
| app: bench-server | 543 | 567 | 539 | 530 | -91, 42, 53, -50, 54, 63, 55, 20 (47) | -95, 72, 165, -54, -27, 111, -128, -26 (-27) | -4, 30, 113, -4, -81, 47, -183, -46 (-4) | -97, 21, 151, 36, -17, 177, -20, 5 | 177 |
| driver: clock | 13 | 14 | 13 | 13 | 3, -2, 2, -3, -3, 2, 4, -7 (0) | -3, 0, -0, -6, -3, -3, 2, -1 (-2) | -6, 2, -2, -3, 0, -5, -2, 5 (-2) | -4, 4, -4, -1, 1, -5, 2, 0 | 5 |
| driver: completion | 333 | 325 | 828 | 905 | -111, -90, -56, -78, -117, -68, 48, -78 (-78) | 474, 498, 521, 507, 526, 480, 473, 533 (502) * | 584, 588, 577, 585, 643, 548, 424, 610 (585) * | 22, -33, 13, -9, 6, -30, -61, 46 | 61 |
| driver: loop | 325 | 341 | 412 | 455 | -80, -10, -103, -120, -98, -87, 117, -3 (-83) | 86, 88, 24, 73, 105, -4, 128, 143 (87) | 166, 98, 127, 193, 203, 82, 11, 146 (136) * | 5, 3, 13, 42, 31, -46, -12, 60 | 60 |
| driver: other ringline | 727 | 734 | 658 | 660 | -22, 54, -19, -73, 58, -22, 136, -1 (-10) | -74, -19, -114, -118, 23, -135, -95, -40 (-84) | -52, -73, -96, -45, -35, -112, -231, -39 (-62) * | 31, -20, -36, 31, 47, -28, -28, 27 | 47 |
| driver: send | 1216 | 1187 | 1494 | 1461 | 150, 29, 18, -11, 25, -51, 258, 12 (22) | 306, 277, 199, 324, 376, 201, 268, 412 (291) * | 156, 247, 181, 334, 351, 252, 10, 400 (250) * | -12, -29, -101, 10, 149, -171, -145, 173 | 173 |
| other | 1208 | 1194 | 1425 | 1418 | 8, -87, 23, 98, -17, 61, 127, -53 (15) | 307, 114, 218, 317, -281, 364, 428, 6 (263) | 299, 200, 195, 219, -263, 303, 301, 59 (210) | 47, 25, 9, -40, -612, 98, 225, -246 | 612 |
| other dso: [vdso] | 29 | 32 | 27 | 29 | -2, 2, -5, -7, -7, -15, -1, 1 (-4) | -3, 3, -5, 1, 9, -19, -11, 9 (-1) | -0, 1, 0, 8, 15, -3, -9, 8 (1) | 3, -6, 1, 9, 14, -10, -0, 13 | 14 |
| other dso: _hashlib.cpython-313-x86_64-linux-gnu.so | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| other dso: dash | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| other dso: dbus-daemon | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| other dso: dpkg | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| other dso: dpkg-query | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -407, 0, 0, 0 (0) | 0, 0, 0, 0, -407, 0, 0, 0 (0) | 0, 0, 0, 0, -407, 0, 0, 0 | 407 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0 | 0 | 0, 0, -3, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -57, 0, 0, 0 (0) | 0, 0, 3, 0, -57, 0, 0, 0 (0) | 0, 0, 0, 0, -57, 0, 0, 0 | 57 |
| other dso: libapt-pkg.so.7.0.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -177, 0, 0, 0 (0) | 0, 0, 0, 0, -177, 0, 0, 0 (0) | 0, 0, 0, 0, -177, 0, 0, 0 | 177 |
| other dso: libblkid.so.1.1.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| other dso: libdbus-1.so.3.38.3 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -10, 0, 0, 0 (0) | 0, 0, 0, 0, -10, 0, 0, 0 (0) | 0, 0, 0, 0, -10, 0, 0, 0 | 10 |
| other dso: libseccomp.so.2.6.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| other dso: libstdc++.so.6.0.33 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -2, 0, 0, 0 (0) | 0, 0, 0, 0, -2, 0, 0, 0 (0) | 0, 0, 0, 0, -2, 0, 0, 0 | 2 |
| other dso: libsystemd-core-257.so | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -3, 0, 0, 0 (0) | 0, 0, 0, 0, -3, 0, 0, 0 (0) | 0, 0, 0, 0, -3, 0, 0, 0 | 3 |
| other dso: libsystemd-shared-257.so | 0 | 0 | 0 | 0 | 0, 0, -1, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -38, 0, 0, 0 (0) | 0, 0, 1, 0, -38, 0, 0, 0 (0) | 0, 0, 0, 0, -38, 0, 0, 0 | 38 |
| other dso: libxxhash.so.0.8.3 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -17, 0, 0, 0 (0) | 0, 0, 0, 0, -17, 0, 0, 0 (0) | 0, 0, 0, 0, -17, 0, 0, 0 | 17 |
| other dso: libyaml-0.so.2.0.9 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| other dso: libz.so.1.3.1 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -82, 0, 0, 0 (0) | 0, 0, 0, 0, -82, 0, 0, 0 (0) | 0, 0, 0, 0, -82, 0, 0, 0 | 82 |
| other dso: perf | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| other dso: python3.13 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -606, 0, 0, 0 (0) | 0, 0, 0, 0, -606, 0, 0, 0 (0) | 0, 0, 0, 0, -606, 0, 0, 0 | 606 |
| payload: copy | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| payload: tls record | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -5, 0, 0, 0 (0) | 0, 0, 0, 0, -5, 0, 0, 0 (0) | 0, 0, 0, 0, -5, 0, 0, 0 | 5 |
| driver: completion + loop | 652 | 679 | 1235 | 1346 | -191, -100, -159, -198, -215, -155, 166, -81 (-157) | 560, 586, 545, 580, 631, 476, 601, 675 (583) * | 751, 686, 704, 778, 846, 631, 435, 756 (727) * | 26, -30, 26, 34, 37, -76, -72, 106 | 106 |
| total sampled user | 4379 | 4388 | 5399 | 5500 | -143, -51, -86, -250, -100, -126, 749, -109 (-104) | 1007, 1045, 1016, 1058, -695, 1000, 1076, 1054 (1031) | 1150, 1096, 1102, 1308, -595, 1126, 327, 1163 (1114) | -9, -37, 44, 78, -1824, -15, -41, 80 | 1824 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, all rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 1 | 2 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 0 | 303 | -318, -312, -305, -300, -333, -300, -264, -302 (-303) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 241 | 19 | 202, 218, 217, 236, 235, 225, 224, 209 (221) | 0 |
| worker | bench-server | `<ringline::connection::ConnectionTable>::get_mut` | driver: other ringline | 12 | 10 | 106 | 6 | 105, 110, 91, 96, 100, 98, 107, 99 (99) | 5 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | 85 | -82, -81, -83, -86, -87, -99, -78, -94 (-85) | 0 |
| worker | bench-server | `<bench_server::run_ringline::ForwardEchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accept::` | app: bench-server | 534 | 558 | 526 | 517 | -87, 43, 49, -45, 50, 69, 51, 20 (46) | 177 |
| worker | libc.so.6 | `0x00000000001629fb` | other | 92 | 84 | 370 | 405 | -147, -58, -101, 19, -6, 15, -35, -52 (-44) | 140 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 120 | 157 | -63, -30, -92, -15, -70, -22, -10, -16 (-26) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::guard` | driver: send | 0 | 0 | 54 | 31 | 24, 19, 16, 27, 19, 29, 19, 24 (22) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit_small_gather` | driver: send | 0 | 0 | 101 | 83 | 40, 29, 27, 2, -9, 4, 30, 12 (20) | 0 |
| worker | libc.so.6 | `0x0000000000162a22` | other | 142 | 136 | 46 | 31 | 26, 17, 46, 16, -3, 12, 18, 5 (17) | 96 |
| worker | libc.so.6 | `0x00000000001629f3` | other | 32 | 30 | 52 | 36 | 3, 11, 11, 21, 5, 26, 31, 27 (16) | 9 |
| worker | bench-server | `<ringline::runtime::task::TaskSlab>::take_ready` | driver: loop | 33 | 33 | 32 | 50 | -23, -21, -12, -24, -11, -13, 6, -14 (-14) | 10 |
| worker | libc.so.6 | `0x0000000000162a05` | other | 220 | 207 | 119 | 130 | -12, 2, 12, -12, -16, -24, 24, -15 (-12) | 207 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::poll_ready_tasks` | driver: loop | 0 | 0 | 64 | 78 | -25, -14, -10, -44, -7, -12, 21, -6 (-11) | 0 |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::forward_recv_buf` | driver: send | 289 | 269 | 148 | 157 | 16, -11, -10, -22, 8, -40, 24, -26 (-10) | 85 |
| worker | bench-server | `<ringline::buffer::send_copy::SendCopyPool>::take_for` | driver: send | 11 | 11 | 26 | 17 | 9, 16, 7, -1, 26, -1, 9, 10 (9) | 8 |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::add` | driver: other ringline | 30 | 28 | 17 | 27 | -11, -9, -12, -11, -9, -8, -6, -9 (-9) | 17 |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::attach_received` | driver: other ringline | 209 | 214 | 168 | 174 | -14, 8, -9, -28, -7, -21, 23, 1 (-8) | 22 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 69 | 67 | 68 | 77 | 15, -19, 12, -18, -9, -10, -1, -7 (-8) | 28 |
| worker | libc.so.6 | `0x00000000001629e4` | other | 28 | 26 | 36 | 29 | 13, 1, 5, 8, -2, 12, 8, 17 (8) | 12 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 107 | 102 | -15, 2, 10, -4, 6, 11, 23, 8 (7) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::push_op` | driver: completion | 0 | 0 | 72 | 67 | 6, 10, 2, -6, 4, 17, 17, 8 (7) | 0 |
| worker | libc.so.6 | `0x00000000001629e9` | other | 31 | 33 | 37 | 32 | 9, -10, 1, -1, 7, 7, 7, 25 (7) | 14 |
| worker | libc.so.6 | `0x0000000000162a18` | other | 49 | 45 | 46 | 56 | -20, -1, -14, -6, -17, -7, -4, -4 (-6) | 24 |
| worker | bench-server | `<ringline::backend::uring::sqe::Sqe>::encode` | driver: completion | 39 | 39 | 52 | 49 | 11, 3, 7, 7, -11, -3, 12, 5 (6) | 21 |
| worker | bench-server | `<ringline::runtime::io::SendHalf>::forward_recv_buf` | driver: send | 40 | 43 | 47 | 39 | 1, 5, 8, 6, 15, -4, 6, 13 (6) | 16 |
| worker | bench-server | `<ringline::guard::GuardBox as core::ops::drop::Drop>::drop` | driver: send | 0 | 0 | 0 | 5 | -6, -4, -3, -6, -7, -8, -3, -4 (-5) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 130 | 134 | -18, -6, -4, -6, -15, 10, 10, 10 (-5) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 247 | 251 | 4, -5, -14, -3, -5, -15, 32, -23 (-5) | 0 |
| worker | bench-server | `ringline::runtime::send_completion::index_remove` | driver: send | 149 | 154 | 65 | 70 | -4, -6, -13, 5, -1, -14, -6, -1 (-5) | 23 |

## User cycles:u per op by role, rs rounds kept: 7 (slots 2,4,8,10,16,20,22)

counted cycles:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round -61, -14, -77, -280, -205, 15, -98; portable - uring per round 1065, 1127, 1080, 997, 934, 1066, 1111; portable-base - uring per round 1126, 1141, 1157, 1277, 1139, 1051, 1209; uring2 - uring per round -61, 27, 96, -5, -36, 7, 112

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 5 | 3 | 11 | 6 | 8, 5, 2, 1, 1, 6, -1 (2) | 8, 2, 1, 6, 2, 9, 12 (6) * | 1, -3, -1, 6, 1, 3, 14 (1) | -1, -6, -4, -1, -1, 2, 2 | 6 |
| app: bench-server | 239 | 233 | 213 | 248 | 23, 43, -92, 38, -80, -30, -9 (-9) | 21, 57, -33, -31, -13, -102, 26 (-13) | -2, 15, 59, -69, 67, -71, 35 (15) | -17, -26, -73, 14, 25, -36, 95 | 95 |
| driver: clock | 11 | 9 | 8 | 6 | 3, 5, -3, 3, -3, 2, -3 (2) | -4, -2, -4, -3, -4, -4, 2 (-4) | -6, -7, -1, -5, -1, -5, 4 (-5) | 1, -5, -2, -1, -5, -1, 6 | 6 |
| driver: completion | 218 | 208 | 530 | 696 | 149, 37, -252, 82, -230, -107, -66 (-66) | 490, 483, 236, 254, 298, 231, 462 (298) * | 341, 446, 488, 172, 528, 339, 528 (446) * | 35, -72, -137, -9, -39, -47, 48 | 137 |
| driver: loop | 211 | 196 | 270 | 274 | 55, 40, -115, 1, -137, 40, 16 (16) | 139, 89, -13, 15, -18, -1, 150 (15) | 84, 49, 102, 14, 120, -41, 134 (84) | 60, -60, -80, 12, -41, -57, 113 | 113 |
| driver: other ringline | 650 | 608 | 585 | 645 | 202, 172, -235, 72, -182, -32, -20 (-20) | 195, 119, -250, -97, -87, -219, 113 (-87) | -7, -53, -15, -169, 96, -187, 133 (-15) | 106, -177, -336, 24, -103, -88, 169 | 336 |
| driver: send | 737 | 701 | 1026 | 1185 | 411, 200, -407, 184, -388, -91, 35 (35) | 649, 583, 75, 228, 185, 42, 620 (228) | 238, 382, 482, 44, 573, 133, 585 (382) | 96, -157, -387, 22, -165, -199, 333 | 387 |
| other | 818 | 677 | 814 | 996 | 275, 82, -333, 174, -288, -116, 10 (10) | 463, 255, -86, 123, 96, -36, 244 (123) | 188, 173, 246, -52, 384, 81, 234 (188) | 67, -146, -339, 16, -59, -22, 88 | 339 |
| other dso: [vdso] | 23 | 20 | 19 | 12 | 9, 14, -2, -3, -11, 7, 2 (2) | 3, 3, -12, -11, -16, -9, 7 (-9) | -6, -11, -10, -9, -5, -16, 5 (-9) | 7, -11, -13, 1, -9, -8, 17 | 17 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0 | 0 | 0, 0, -3, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 3, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libdbus-1.so.3.38.3 | 0 | 0 | 0 | 0 | 0, 0, -1, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 1, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libselinux.so.1 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, -0, 0, 0 (0) | 0, 0, 0, 0, 1, 0, 0 (0) | 0, 0, 0, 0, 1, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libsystemd-core-257.so | 0 | 0 | 0 | 0 | 0, 0, -1, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 1, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 1 | 1 | 1 | 1, 0, -1, 1, 1, -0, 1 (1) | 0, 0, 1, 1, 0, -0, 2 (0) | -0, 0, 2, -0, -0, 0, 1 (0) | -1, 1, -0, 0, -0, -0, 1 | 1 |
| other dso: perf | 0 | 0 | 0 | 0 | 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -0, 0, -0 (0) | 0, 0, 0, 1, -0, 0, -0 (0) | 0, 0, 0, 0, -0, 0, -0 | 0 |
| other dso: rezolus | 0 | 0 | 1 | 1 | -0, 1, -1, -0, -1, 0, -1 (-0) | 1, 1, -0, -0, -0, 0, -0 (-0) | 1, 0, 0, -0, 0, 0, 0 (0) | 0, -0, -0, 0, 0, -0, -0 | 0 |
| other dso: sleep | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, -0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: systemd-journald | 0 | 0 | 0 | 0 | 0, 1, 0, 0, -1, 0, 0 (0) | 0, 1, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 1, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0 | 0 |
| driver: completion + loop | 419 | 404 | 800 | 970 | 205, 77, -367, 83, -368, -67, -51 (-51) | 630, 572, 223, 269, 280, 231, 612 (280) * | 425, 495, 591, 186, 648, 298, 663 (495) * | 95, -132, -217, 3, -80, -104, 161 | 217 |
| total sampled user | 2823 | 2657 | 3471 | 4067 | 1136, 599, -1443, 552, -1320, -324, -37 (-37) | 1966, 1590, -86, 485, 442, -88, 1636 (485) | 830, 991, 1357, -68, 1762, 236, 1673 (991) | 354, -658, -1372, 78, -398, -457, 872 | 1372 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, kept rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 1 | 1 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 0 | 259 | -197, -263, -274, -132, -259, -237, -278 (-259) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 180 | 9 | 218, 252, 172, 137, 151, 171, 213 (172) | 0 |
| worker | bench-server | `<ringline::connection::ConnectionTable>::get_mut` | driver: other ringline | 10 | 8 | 104 | 8 | 104, 142, 73, 71, 76, 95, 109 (95) | 7 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | 90 | -66, -78, -92, -57, -95, -90, -110 (-90) | 0 |
| worker | libc.so.6 | `0x00000000001629fb` | other | 44 | 53 | 183 | 243 | 8, -13, -118, 39, -67, -39, -26 (-26) | 64 |
| worker | bench-server | `<bytes::bytes_mut::BytesMut>::split_to` | other | 79 | 74 | 104 | 127 | 36, 0, -54, 23, -51, -20, -26 (-20) | 42 |
| worker | bench-server | `<ringline::guard::GuardBox as core::ops::drop::Drop>::drop` | driver: send | 0 | 0 | 0 | 19 | -16, -20, -19, -5, -23, -14, -21 (-19) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit_small_gather` | driver: send | 0 | 0 | 97 | 111 | 46, 30, -27, 27, -14, -11, 16 (16) | 0 |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::forward_recv_buf` | driver: send | 205 | 187 | 173 | 226 | 79, 4, -109, 35, -93, -27, -16 (-16) | 106 |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::attach_received` | driver: other ringline | 183 | 177 | 168 | 195 | 49, 19, -90, 29, -45, -12, 14 (14) | 86 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::handle_completion` | driver: completion | 0 | 0 | 111 | 143 | 53, 21, -56, 33, -50, -22, 14 (14) | 0 |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::add` | driver: other ringline | 25 | 23 | 17 | 27 | -0, -3, -19, -9, -18, -14, -12 (-12) | 7 |
| worker | libc.so.6 | `0x00000000001629f3` | other | 19 | 15 | 40 | 27 | 12, 10, 3, 20, 19, 11, 19 (12) | 11 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::guard` | driver: send | 0 | 0 | 50 | 38 | 30, 26, -4, 19, 11, 10, 9 (11) | 0 |
| worker | bench-server | `<bench_server::run_ringline::ForwardEchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accept::` | app: bench-server | 225 | 221 | 204 | 237 | 20, 38, -82, 38, -70, -30, -9 (-9) | 84 |
| worker | libc.so.6 | `0x00000000001629e4` | other | 17 | 13 | 27 | 21 | 14, 9, 1, 10, -0, -3, 7 (7) | 15 |
| worker | libc.so.6 | `0x0000000000162a22` | other | 69 | 63 | 21 | 18 | 22, 15, 6, 7, -3, -3, 0 (6) | 48 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 52 | 47 | 16, 6, -9, 11, -19, 5, 13 (6) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 104 | 109 | 24, 28, -42, 16, -41, -5, -8 (-5) | 0 |
| worker | bench-server | `ringline::backend::portable::conn_io::forward_recv_buf_zero_copy` | driver: send | 0 | 0 | 146 | 170 | 47, 38, -97, 26, -73, -22, -5 (-5) | 0 |
| worker | bench-server | `core::ptr::drop_glue::<[core::option::Option<ringline::guard::GuardBox>; 8: usize]>` | driver: send | 7 | 6 | 26 | 22 | 16, 9, -6, 13, -1, 3, 5 (5) | 7 |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::forward_echo_loop::{closure#0}::{closure#0}` | driver: other ringline | 65 | 57 | 65 | 74 | 12, 16, -23, 5, -26, -5, 11 (5) | 30 |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::detach_for_recv` | driver: other ringline | 34 | 32 | 38 | 45 | 23, 11, -14, 6, -7, -6, -5 (-5) | 20 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 76 | 108 | 1, -2, -59, 8, -49, -26, -5 (-5) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 57 | 67 | 15, 8, -18, 4, -16, -5, -5 (-5) | 0 |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 26 | 22 | 23 | 18 | 9, 9, 4, 4, 1, 3, 6 (4) | 21 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::run` | driver: loop | 0 | 0 | 31 | 29 | 18, 9, -6, -2, -16, 7, 4 (4) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::record_arrival` | driver: other ringline | 0 | 0 | 16 | 22 | 6, -1, -23, -1, -9, -4, -11 (-4) | 0 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::wait_for_io` | driver: loop | 0 | 0 | 13 | 10 | 6, 6, -2, -1, -10, 7, 4 (4) | 0 |
| worker | bench-server | `<ringline::backend::uring::sqe::Sqe>::encode` | driver: completion | 33 | 32 | 30 | 33 | 16, 6, -11, 5, -11, -5, -4 (-4) | 23 |

## User cycles:u per op by role, rs rounds all: 8 (slots 2,4,8,10,14,16,20,22)

counted cycles:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round -61, -14, -77, -280, -47, -205, 15, -98; portable - uring per round 1065, 1127, 1080, 997, -1099, 934, 1066, 1111; portable-base - uring per round 1126, 1141, 1157, 1277, -1051, 1139, 1051, 1209; uring2 - uring per round -61, 27, 96, -5, -2426, -36, 7, 112

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 5 | 3 | 10 | 6 | 8, 5, 2, 1, -7, 1, 6, -1 (1) | 8, 2, 1, 6, -30, 2, 9, 12 (4) | 1, -3, -1, 6, -23, 1, 3, 14 (1) | -1, -6, -4, -1, -34, -1, 2, 2 | 34 |
| app: bench-server | 236 | 227 | 237 | 254 | 23, 43, -92, 38, 33, -80, -30, -9 (7) | 21, 57, -33, -31, 94, -13, -102, 26 (4) | -2, 15, 59, -69, 62, 67, -71, 35 (25) | -17, -26, -73, 14, 17, 25, -36, 95 | 95 |
| driver: clock | 11 | 10 | 8 | 7 | 3, 5, -3, 3, -7, -3, 2, -3 (-1) | -4, -2, -4, -3, -2, -4, -4, 2 (-3) | -6, -7, -1, -5, 6, -1, -5, 4 (-3) | 1, -5, -2, -1, 2, -5, -1, 6 | 6 |
| driver: completion | 218 | 212 | 578 | 716 | 149, 37, -252, 82, -131, -230, -107, -66 (-87) | 490, 483, 236, 254, 450, 298, 231, 462 (374) * | 341, 446, 488, 172, 581, 528, 339, 528 (467) * | 35, -72, -137, -9, 38, -39, -47, 48 | 137 |
| driver: loop | 198 | 195 | 279 | 291 | 55, 40, -115, 1, -95, -137, 40, 16 (8) | 139, 89, -13, 15, 148, -18, -1, 150 (52) | 84, 49, 102, 14, 243, 120, -41, 134 (93) | 60, -60, -80, 12, 54, -41, -57, 113 | 113 |
| driver: other ringline | 631 | 593 | 657 | 676 | 202, 172, -235, 72, -64, -182, -32, -20 (-26) | 195, 119, -250, -97, 246, -87, -219, 113 (13) | -7, -53, -15, -169, 310, 96, -187, 133 (-11) | 106, -177, -336, 24, 96, -103, -88, 169 | 336 |
| driver: send | 716 | 723 | 1140 | 1233 | 411, 200, -407, 184, -58, -388, -91, 35 (-12) | 649, 583, 75, 228, 671, 185, 42, 620 (405) * | 238, 382, 482, 44, 730, 573, 133, 585 (432) * | 96, -157, -387, 22, 162, -165, -199, 333 | 387 |
| other | 821 | 675 | 897 | 1021 | 275, 82, -333, 174, -64, -288, -116, 10 (-27) | 463, 255, -86, 123, -47, 96, -36, 244 (109) | 188, 173, 246, -52, 17, 384, 81, 234 (180) | 67, -146, -339, 16, -422, -59, -22, 88 | 422 |
| other dso: [vdso] | 21 | 19 | 18 | 15 | 9, 14, -2, -3, -5, -11, 7, 2 (0) | 3, 3, -12, -11, 4, -16, -9, 7 (-3) | -6, -11, -10, -9, 9, -5, -16, 5 (-7) | 7, -11, -13, 1, 5, -9, -8, 17 | 17 |
| other dso: _hashlib.cpython-313-x86_64-linux-gnu.so | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| other dso: dash | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -2, 0, 0, 0 (0) | 0, 0, 0, 0, -2, 0, 0, 0 (0) | 0, 0, 0, 0, -2, 0, 0, 0 | 2 |
| other dso: dbus-daemon | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| other dso: dpkg | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| other dso: dpkg-query | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -425, 0, 0, 0 (0) | 0, 0, 0, 0, -425, 0, 0, 0 (0) | 0, 0, 0, 0, -425, 0, 0, 0 | 425 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0 | 0 | 0, 0, -3, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -103, 0, 0, 0 (0) | 0, 0, 3, 0, -103, 0, 0, 0 (0) | 0, 0, 0, 0, -103, 0, 0, 0 | 103 |
| other dso: libapt-pkg.so.7.0.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -461, 0, 0, 0 (0) | 0, 0, 0, 0, -461, 0, 0, 0 (0) | 0, 0, 0, 0, -461, 0, 0, 0 | 461 |
| other dso: libblkid.so.1.1.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| other dso: libdbus-1.so.3.38.3 | 0 | 0 | 0 | 0 | 0, 0, -1, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -9, 0, 0, 0 (0) | 0, 0, 1, 0, -9, 0, 0, 0 (0) | 0, 0, 0, 0, -9, 0, 0, 0 | 9 |
| other dso: libmd.so.0.1.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| other dso: libselinux.so.1 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, -0, 0, 0 (0) | 0, 0, 0, 0, 0, 1, 0, 0 (0) | 0, 0, 0, 0, 0, 1, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libssl.so.3 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| other dso: libstdc++.so.6.0.33 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -2, 0, 0, 0 (0) | 0, 0, 0, 0, -2, 0, 0, 0 (0) | 0, 0, 0, 0, -2, 0, 0, 0 | 2 |
| other dso: libsystemd-core-257.so | 0 | 0 | 0 | 0 | 0, 0, -1, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -7, 0, 0, 0 (0) | 0, 0, 1, 0, -7, 0, 0, 0 (0) | 0, 0, 0, 0, -7, 0, 0, 0 | 7 |
| other dso: libsystemd-shared-257.so | 0 | 1 | 1 | 1 | 1, 0, -1, 1, 1, 1, -0, 1 (1) | 0, 0, 1, 1, -49, 0, -0, 2 (0) | -0, 0, 2, -0, -49, -0, 0, 1 (-0) | -1, 1, -0, 0, -50, -0, -0, 1 | 50 |
| other dso: libxxhash.so.0.8.3 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -8, 0, 0, 0 (0) | 0, 0, 0, 0, -8, 0, 0, 0 (0) | 0, 0, 0, 0, -8, 0, 0, 0 | 8 |
| other dso: libz.so.1.3.1 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -71, 0, 0, 0 (0) | 0, 0, 0, 0, -71, 0, 0, 0 (0) | 0, 0, 0, 0, -71, 0, 0, 0 | 71 |
| other dso: perf | 0 | 0 | 0 | 0 | 0, 0, 0, -1, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, -0, 0, -0 (0) | 0, 0, 0, 1, 0, -0, 0, -0 (0) | 0, 0, 0, 0, 0, -0, 0, -0 | 0 |
| other dso: python3.13 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -587, 0, 0, 0 (0) | 0, 0, 0, 0, -587, 0, 0, 0 (0) | 0, 0, 0, 0, -587, 0, 0, 0 | 587 |
| other dso: rezolus | 0 | 0 | 1 | 1 | -0, 1, -1, -0, 1, -1, 0, -1 (-0) | 1, 1, -0, -0, -1, -0, 0, -0 (-0) | 1, 0, 0, -0, -1, 0, 0, 0 (0) | 0, -0, -0, 0, -1, 0, -0, -0 | 1 |
| other dso: sleep | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, -0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: systemd-journald | 0 | 0 | 0 | 0 | 0, 1, 0, 0, 0, -1, 0, 0 (0) | 0, 1, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 1, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| payload: copy | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 (0) | 0, 0, 0, 0, -1, 0, 0, 0 | 1 |
| payload: tls record | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -9, 0, 0, 0 (0) | 0, 0, 0, 0, -9, 0, 0, 0 (0) | 0, 0, 0, 0, -9, 0, 0, 0 | 9 |
| driver: completion + loop | 410 | 406 | 857 | 1012 | 205, 77, -367, 83, -226, -368, -67, -51 (-59) | 630, 572, 223, 269, 598, 280, 231, 612 (426) * | 425, 495, 591, 186, 824, 648, 298, 663 (543) * | 95, -132, -217, 3, 92, -80, -104, 161 | 217 |
| total sampled user | 2950 | 2621 | 3837 | 4271 | 1136, 599, -1443, 552, -398, -1320, -324, -37 (-180) | 1966, 1590, -86, 485, -204, 442, -88, 1636 (463) | 830, 991, 1357, -68, 194, 1762, 236, 1673 (911) | 354, -658, -1372, 78, -1821, -398, -457, 872 | 1821 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, all rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 1 | 1 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 0 | 257 | -197, -263, -274, -132, -254, -259, -237, -278 (-257) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 189 | 10 | 218, 252, 172, 137, 185, 151, 171, 213 (179) | 0 |
| worker | bench-server | `<ringline::connection::ConnectionTable>::get_mut` | driver: other ringline | 9 | 8 | 108 | 8 | 104, 142, 73, 71, 106, 76, 95, 109 (100) | 7 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | 91 | -66, -78, -92, -57, -115, -95, -90, -110 (-91) | 0 |
| worker | bench-server | `<bytes::bytes_mut::BytesMut>::split_to` | other | 76 | 74 | 107 | 132 | 36, 0, -54, 23, -31, -51, -20, -26 (-23) | 42 |
| worker | bench-server | `<ringline::runtime::io::ConnCtx>::forward_recv_buf` | driver: send | 202 | 185 | 174 | 223 | 79, 4, -109, 35, -45, -93, -27, -16 (-21) | 106 |
| worker | libc.so.6 | `0x00000000001629fb` | other | 45 | 43 | 200 | 235 | 8, -13, -118, 39, 23, -67, -39, -26 (-20) | 64 |
| worker | bench-server | `<ringline::guard::GuardBox as core::ops::drop::Drop>::drop` | driver: send | 0 | 0 | 0 | 19 | -16, -20, -19, -5, -22, -23, -14, -21 (-19) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 81 | 113 | 1, -2, -59, 8, -45, -49, -26, -5 (-15) | 0 |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::add` | driver: other ringline | 24 | 23 | 18 | 29 | -0, -3, -19, -9, -14, -18, -14, -12 (-13) | 7 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::guard` | driver: send | 0 | 0 | 51 | 38 | 30, 26, -4, 19, 14, 11, 10, 9 (12) | 0 |
| worker | libc.so.6 | `0x00000000001629f3` | other | 18 | 15 | 36 | 27 | 12, 10, 3, 20, 4, 19, 11, 19 (11) | 11 |
| worker | bench-server | `<ringline::runtime::io::SendHalf>::forward_recv_buf` | driver: send | 26 | 22 | 29 | 27 | 13, 19, -4, 3, 14, -3, -4, 24 (8) | 23 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 55 | 51 | 16, 6, -9, 11, 8, -19, 5, 13 (7) | 0 |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::forward_echo_loop::{closure#0}::{closure#0}` | driver: other ringline | 64 | 57 | 70 | 73 | 12, 16, -23, 5, 8, -26, -5, 11 (7) | 30 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::record_arrival` | driver: other ringline | 0 | 0 | 16 | 23 | 6, -1, -23, -1, -9, -9, -4, -11 (-6) | 0 |
| worker | bench-server | `ringline::backend::portable::conn_io::forward_recv_buf_zero_copy` | driver: send | 0 | 0 | 167 | 182 | 47, 38, -97, 26, -7, -73, -22, -5 (-6) | 0 |
| worker | bench-server | `<ringline::accumulator::AccumulatorTable>::detach_for_recv` | driver: other ringline | 34 | 34 | 42 | 46 | 23, 11, -14, 6, -13, -7, -6, -5 (-6) | 20 |
| worker | bench-server | `<bench_server::run_ringline::ForwardEchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accept::` | app: bench-server | 222 | 214 | 225 | 239 | 20, 38, -82, 38, 40, -70, -30, -9 (5) | 84 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 63 | 64 | 64 | 83 | 32, 3, -31, 2, -12, -32, -28, 5 (-5) | 36 |
| worker | bench-server | `core::ptr::drop_glue::<[core::option::Option<ringline::guard::GuardBox>; 8: usize]>` | driver: send | 8 | 7 | 26 | 21 | 16, 9, -6, 13, 5, -1, 3, 5 (5) | 7 |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 27 | 25 | 38 | 38 | 21, 9, -6, 10, 8, -19, -5, 1 (5) | 14 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::new_op` | driver: completion | 0 | 0 | 60 | 67 | 15, 8, -18, 4, -13, -16, -5, -5 (-5) | 0 |
| worker | libc.so.6 | `0x00000000001632c4` | other | 18 | 17 | 17 | 22 | 3, -3, -6, -2, -16, -15, -1, -7 (-5) | 13 |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 26 | 22 | 21 | 18 | 9, 9, 4, 4, -10, 1, 3, 6 (4) | 21 |
| worker | libc.so.6 | `0x0000000000162a22` | other | 68 | 59 | 21 | 19 | 22, 15, 6, 7, 2, -3, -3, 0 (4) | 48 |
| worker | bench-server | `<ringline::backend::uring::sqe::Sqe>::encode` | driver: completion | 30 | 32 | 33 | 35 | 16, 6, -11, 5, -20, -11, -5, -4 (-4) | 23 |
| worker | libc.so.6 | `0x00000000001629e4` | other | 18 | 14 | 27 | 23 | 14, 9, 1, 10, -6, -0, -3, 7 (4) | 15 |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::push` | driver: completion | 57 | 62 | 69 | 71 | 15, 6, -30, 18, -6, -11, -5, -3 (-4) | 43 |
| worker | bench-server | `<ringline::recv::arrival::ArrivalLog>::settle_read` | driver: other ringline | 28 | 29 | 25 | 28 | 4, 10, -13, 8, -20, -10, -2, -5 (-3) | 15 |

# fwd:64:16384

## Off-busy-vCPU user share per round (drop the round if any arm > 1%)

| mode | slot | event | uring % | uring2 % | portable % | portable-base % | dropped |
|---|---|---|---|---|---|---|---|
| hwc | 1 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| hwc | 3 | instructions:u | 0.70 | 0.01 | 0.01 | 0.01 |  |
| hwc | 7 | instructions:u | 0.01 | 0.02 | 0.01 | 0.01 |  |
| hwc | 9 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| hwc | 13 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| hwc | 15 | instructions:u | 0.02 | 0.01 | 0.01 | 0.01 |  |
| hwc | 19 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| hwc | 21 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| miss1 | 5 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| miss1 | 11 | instructions:u | 0.05 | 0.01 | 0.01 | 0.01 |  |
| miss1 | 17 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| miss1 | 23 | instructions:u | 0.01 | 0.01 | 0.01 | 0.01 |  |
| rs | 2 | instructions:u | 1.29 | 1.40 | 1.04 | 0.68 | yes |
| rs | 4 | instructions:u | 1.30 | 1.30 | 1.02 | 1.02 | yes |
| rs | 8 | instructions:u | 1.10 | 1.19 | 0.88 | 0.89 | yes |
| rs | 10 | instructions:u | 1.16 | 1.13 | 0.98 | 0.96 | yes |
| rs | 14 | instructions:u | 1.30 | 1.27 | 0.92 | 0.93 | yes |
| rs | 16 | instructions:u | 1.41 | 1.30 | 0.93 | 0.89 | yes |
| rs | 20 | instructions:u | 1.22 | 1.19 | 0.87 | 0.99 | yes |
| rs | 22 | instructions:u | 1.24 | 1.27 | 1.01 | 1.09 | yes |

## CPU per op (cpu_ns_per_op, ns), all rounds

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| none | 4/4/4/4 | 39680 | 38862 | 39644 | 40712 | -1076 [-2041, 2083] (4) (in floor) | -71.44 [-1142, 4047] (4) (in floor) | 1399 [110, 1964] (4) (in floor) | -1156 [-2490, 4046] (4) |
| hwc | 8/8/8/8 | 42786 | 42273 | 42472 | 42204 | -133.7 [-2221, 5345] (8) (in floor) | -568.9 [-4591, 2420] (8) (in floor) | -647.7 [-3332, 523.3] (8) (in floor) | -262 [-4929, 1020] (8) |
| rs | 8/8/8/8 | 40155 | 39560 | 39642 | 39818 | 1196 [-2289, 3028] (8) (in floor) | -371.6 [-2598, 3085] (8) (in floor) | -256 [-3350, 1910] (8) (in floor) | -1078 [-1860, 2548] (8) |
| miss1 | 4/4/4/4 | 38547 | 38686 | 38363 | 38255 | -769.7 [-2027, 2963] (4) (in floor) | 459.3 [-2636, 2100] (4) (in floor) | 129.7 [-1732, 2459] (4) (in floor) | 368.3 [-1516, 1992] (4) |


## Counters (perf stat), per op, all rounds

### act:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.1485e+05 | 1.1486e+05 | 1.1547e+05 | 1.1611e+05 | -1272 [-4422, 5339] (8) (in floor) | 415.5 [-3052, 5049] (8) (in floor) | 1191 [-2616, 2978] (8) (in floor) | 52.61 [-4302, 5547] (8) |
| rs | 8/8/8/8 | 1.2265e+05 | 1.2418e+05 | 1.2526e+05 | 1.2377e+05 | 2478 [-3299, 5418] (8) (in floor) | 1745 [-3950, 7395] (8) (in floor) | -54.36 [-1875, 3505] (8) (in floor) | 917 [-4543, 6240] (8) |

### act:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 13860 | 13704 | 16695 | 16975 | -279.4 [-865, 308.4] (8) (in floor) | 2899 [2683, 3874] (8) (out floor) | 3265 [2862, 3616] (8) (out floor) | -122.4 [-989.7, 603.3] (8) |
| miss1 | 4/4/4/4 | 15116 | 14893 | 17942 | 18487 | -445 [-1071, -190.8] (4) (in floor) | 2649 [2540, 3062] (4) (out floor) | 3190 [2893, 3779] (4) (out floor) | -244.5 [-715, 519.3] (4) |
| rs | 8/8/8/8 | 14878 | 14760 | 17939 | 18066 | -95.81 [-781.9, 810.6] (8) (in floor) | 3018 [2701, 3717] (8) (out floor) | 2993 [2338, 3504] (8) (out floor) | -94.29 [-594.1, 510.6] (8) |

### act:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1.3657 | 1.4133 | 1.3191 | 1.2904 | -0.0003599 [-0.2675, 0.2959] (4) (in floor) | -0.1381 [-0.3208, 0.246] (4) (in floor) | -0.0754 [-0.3044, 0.07651] (4) (in floor) | 0.08371 [-0.2304, 0.277] (4) |

### act:dram_refill_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 0.11102 | 0.11704 | 0.082991 | 0.080454 | 0.0001876 [-0.01308, 0.01815] (4) (in floor) | -0.03439 [-0.04526, -0.007103] (4) (out floor) | -0.02913 [-0.04873, -0.0196] (4) (out floor) | 0.009368 [-0.01842, 0.02712] (4) |

### act:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 110.87 | 108.42 | 140.86 | 148.96 | -8.162 [-10.12, -1.857] (4) (out floor) | 30.3 [27.16, 32.8] (4) (out floor) | 38.14 [31.94, 40.63] (4) (out floor) | -2.549 [-6.348, 3.03] (4) |

### act:dtlb_l1_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 8.9574 | 8.9545 | 8.9431 | 9.2749 | -0.3684 [-0.443, -0.1513] (4) (out floor) | -0.01377 [-0.1163, 0.02871] (4) (in floor) | 0.301 [0.1801, 0.434] (4) (out floor) | -0.0311 [-0.1053, 0.272] (4) |

### act:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 50800 | 50879 | 50735 | 50817 | -35.15 [-3968, 3150] (8) (in floor) | -90.01 [-2138, 2918] (8) (in floor) | 221.3 [-1865, 1830] (8) (in floor) | -375.6 [-1656, 4428] (8) |

### act:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 11268 | 11211 | 14577 | 14700 | -181.7 [-397.9, 440.8] (8) (in floor) | 3269 [3042, 3646] (8) (out floor) | 3418 [2847, 3600] (8) (out floor) | -6.167 [-828.6, 201.5] (8) |
| miss1 | 4/4/4/4 | 12465 | 12170 | 15948 | 16040 | -127.6 [-844.2, 325.7] (4) (in floor) | 3343 [3261, 3704] (4) (out floor) | 3610 [3043, 4161] (4) (out floor) | -255.9 [-561.6, -11.95] (4) |
| rs | 8/8/8/8 | 12081 | 12043 | 15658 | 15574 | 89.52 [-253, 438] (8) (in floor) | 3566 [3266, 4014] (8) (out floor) | 3553 [3026, 3704] (8) (out floor) | -7.306 [-496.8, 310.4] (8) |

### act:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.44275 | 0.44148 | 0.44034 | 0.43783 | 0.00198 [-0.0175, 0.0103] (8) (in floor) | -0.00305 [-0.01319, 0.01476] (8) (in floor) | -0.003635 [-0.01029, 0.008067] (8) (in floor) | 0.0003388 [-0.008534, 0.01704] (8) |

### act:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 574.06 | 561.99 | 727.16 | 726.77 | 0.2199 [-28.31, 18.78] (4) (in floor) | 152.3 [134.9, 169.3] (4) (out floor) | 151.9 [136.4, 177.8] (4) (out floor) | -7.786 [-26.84, 6.476] (4) |

### act:l1d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 46.08 | 46.311 | 45.841 | 45.368 | 0.449 [0.05353, 0.6981] (4) (in floor) | -0.153 [-1.039, 0.05059] (4) (in floor) | -0.8294 [-1.092, -0.1926] (4) (out floor) | 0.4534 [-0.3847, 0.6398] (4) |

### act:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 260.89 | 252.66 | 331.51 | 341.12 | -5.228 [-22.05, 9.784] (4) (in floor) | 76.16 [65.51, 89.45] (4) (out floor) | 79.04 [78.36, 93.57] (4) (out floor) | -4.139 [-22.43, 5.466] (4) |

### act:l2d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 20.56 | 20.663 | 21.216 | 21.366 | 0.1179 [-0.9453, 0.3287] (4) (in floor) | 0.3051 [-0.4863, 1.275] (4) (in floor) | 0.6954 [-0.815, 1.204] (4) (in floor) | 0.2875 [-1.852, 1.003] (4) |

### act:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.82169 | 0.81871 | 0.86887 | 0.85671 | 0.008757 [-0.03407, 0.05351] (8) (in floor) | 0.05145 [0.01151, 0.08303] (8) (out floor) | 0.0389 [0.006365, 0.07548] (8) (out floor) | -0.002759 [-0.03243, 0.02314] (8) |
| miss1 | 4/4/4/4 | 0.82169 | 0.80975 | 0.8862 | 0.87377 | 0.009183 [-0.00073, 0.04365] (4) (out floor) | 0.06594 [0.06376, 0.06791] (4) (out floor) | 0.05533 [0.02426, 0.06736] (4) (out floor) | -0.005602 [-0.0302, 0.006628] (4) |
| rs | 8/8/8/8 | 0.81227 | 0.80729 | 0.87376 | 0.86526 | 0.01347 [-0.04515, 0.04311] (8) (in floor) | 0.05899 [0.03105, 0.09049] (8) (out floor) | 0.05459 [0.03307, 0.1009] (8) (out floor) | -0.009798 [-0.02645, 0.03298] (8) |

### all:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.5034e+05 | 1.5057e+05 | 1.5121e+05 | 1.5178e+05 | -673.5 [-2774, 5039] (8) (in floor) | 318.3 [-2785, 3106] (8) (in floor) | 557.1 [-5306, 3180] (8) (in floor) | -104.7 [-8864, 2166] (8) |
| rs | 8/8/8/8 | 1.625e+05 | 1.6296e+05 | 1.6343e+05 | 1.6158e+05 | 1810 [-111.3, 5924] (8) (in floor) | 203.9 [-2175, 5084] (8) (in floor) | -879.1 [-5176, 1085] (8) (in floor) | 59.28 [-4024, 3434] (8) |

### all:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 13869 | 13713 | 16704 | 16983 | -279.1 [-864.9, 308.8] (8) (in floor) | 2861 [2683, 3875] (8) (out floor) | 3264 [2862, 3616] (8) (out floor) | -122.6 [-990, 603.9] (8) |
| miss1 | 4/4/4/4 | 15124 | 14900 | 17950 | 18495 | -445.3 [-1072, -191] (4) (in floor) | 2643 [2541, 3062] (4) (out floor) | 3190 [2894, 3769] (4) (out floor) | -249.8 [-715.4, 519.6] (4) |
| rs | 8/8/8/8 | 14956 | 14838 | 18013 | 18150 | -98.09 [-782, 836.4] (8) (in floor) | 3017 [2698, 3721] (8) (out floor) | 2994 [2325, 3497] (8) (out floor) | -94.85 [-595.3, 509] (8) |

### all:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1.3766 | 1.422 | 1.3277 | 1.2991 | -0.0006437 [-0.2678, 0.2956] (4) (in floor) | -0.1383 [-0.326, 0.2463] (4) (in floor) | -0.07803 [-0.3038, 0.07716] (4) (in floor) | 0.08112 [-0.2303, 0.2766] (4) |

### all:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 110.89 | 108.44 | 140.87 | 148.97 | -8.163 [-10.12, -1.856] (4) (out floor) | 30.26 [27.16, 32.8] (4) (out floor) | 38.15 [31.94, 40.55] (4) (out floor) | -2.589 [-6.349, 3.032] (4) |

### all:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 69497 | 69489 | 69726 | 69676 | 23.73 [-1109, 1917] (8) (in floor) | -155.8 [-1236, 984.1] (8) (in floor) | -80.83 [-2202, 785.7] (8) (in floor) | -226 [-3119, 1018] (8) |

### all:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 11269 | 11213 | 14579 | 14702 | -181.7 [-397.9, 440.8] (8) (in floor) | 3268 [3042, 3570] (8) (out floor) | 3417 [2847, 3600] (8) (out floor) | -20.06 [-828.7, 201.6] (8) |
| miss1 | 4/4/4/4 | 12466 | 12172 | 15949 | 16041 | -127.6 [-844.2, 325.7] (4) (in floor) | 3340 [3261, 3704] (4) (out floor) | 3610 [3043, 4157] (4) (out floor) | -256 [-561.7, -16.73] (4) |
| rs | 8/8/8/8 | 12226 | 12188 | 15810 | 15738 | 91.17 [-257.3, 449.4] (8) (in floor) | 3563 [3271, 3995] (8) (out floor) | 3540 [3023, 3699] (8) (out floor) | -6.905 [-503.5, 309.9] (8) |

### all:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.46148 | 0.46173 | 0.45954 | 0.4599 | 0.001046 [-0.002696, 0.003187] (8) (in floor) | -0.001987 [-0.005005, 0.0008385] (8) (in floor) | -0.00266 [-0.004502, 0.001654] (8) (in floor) | -0.0005195 [-0.003704, 0.007352] (8) |

### all:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 574.09 | 562.02 | 727.2 | 726.8 | 0.2188 [-28.31, 18.78] (4) (in floor) | 152.2 [134.9, 169.3] (4) (out floor) | 151.9 [136.4, 177.6] (4) (out floor) | -7.789 [-26.84, 6.274] (4) |

### all:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 260.93 | 252.69 | 331.54 | 341.15 | -5.229 [-22.05, 9.784] (4) (in floor) | 76.16 [65.37, 89.45] (4) (out floor) | 79.04 [78.22, 93.57] (4) (out floor) | -4.142 [-22.57, 5.468] (4) |

### all:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.82129 | 0.81833 | 0.86853 | 0.8564 | 0.008738 [-0.03406, 0.05348] (8) (in floor) | 0.0515 [0.01155, 0.08193] (8) (out floor) | 0.03898 [0.006424, 0.07551] (8) (out floor) | -0.002753 [-0.03242, 0.0231] (8) |
| miss1 | 4/4/4/4 | 0.82124 | 0.80943 | 0.8859 | 0.87347 | 0.009181 [-0.0007254, 0.04364] (4) (out floor) | 0.06595 [0.06404, 0.06796] (4) (out floor) | 0.05547 [0.02432, 0.06736] (4) (out floor) | -0.005477 [-0.03019, 0.006625] (4) |
| rs | 8/8/8/8 | 0.81806 | 0.8134 | 0.87825 | 0.87 | 0.01313 [-0.04333, 0.04311] (8) (in floor) | 0.05815 [0.02987, 0.08827] (8) (out floor) | 0.05372 [0.03132, 0.09846] (8) (out floor) | -0.009577 [-0.02651, 0.03287] (8) |


## CPU per op (cpu_ns_per_op, ns), rounds kept

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| none | 4/4/4/4 | 39680 | 38862 | 39644 | 40712 | -1076 [-2041, 2083] (4) (in floor) | -71.44 [-1142, 4047] (4) (in floor) | 1399 [110, 1964] (4) (in floor) | -1156 [-2490, 4046] (4) |
| hwc | 8/8/8/8 | 42786 | 42273 | 42472 | 42204 | -133.7 [-2221, 5345] (8) (in floor) | -568.9 [-4591, 2420] (8) (in floor) | -647.7 [-3332, 523.3] (8) (in floor) | -262 [-4929, 1020] (8) |
| miss1 | 4/4/4/4 | 38547 | 38686 | 38363 | 38255 | -769.7 [-2027, 2963] (4) (in floor) | 459.3 [-2636, 2100] (4) (in floor) | 129.7 [-1732, 2459] (4) (in floor) | 368.3 [-1516, 1992] (4) |


## Counters (perf stat), per op, rounds kept

### act:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.1485e+05 | 1.1486e+05 | 1.1547e+05 | 1.1611e+05 | -1272 [-4422, 5339] (8) (in floor) | 415.5 [-3052, 5049] (8) (in floor) | 1191 [-2616, 2978] (8) (in floor) | 52.61 [-4302, 5547] (8) |

### act:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 13860 | 13704 | 16695 | 16975 | -279.4 [-865, 308.4] (8) (in floor) | 2899 [2683, 3874] (8) (out floor) | 3265 [2862, 3616] (8) (out floor) | -122.4 [-989.7, 603.3] (8) |
| miss1 | 4/4/4/4 | 15116 | 14893 | 17942 | 18487 | -445 [-1071, -190.8] (4) (in floor) | 2649 [2540, 3062] (4) (out floor) | 3190 [2893, 3779] (4) (out floor) | -244.5 [-715, 519.3] (4) |

### act:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1.3657 | 1.4133 | 1.3191 | 1.2904 | -0.0003599 [-0.2675, 0.2959] (4) (in floor) | -0.1381 [-0.3208, 0.246] (4) (in floor) | -0.0754 [-0.3044, 0.07651] (4) (in floor) | 0.08371 [-0.2304, 0.277] (4) |

### act:dram_refill_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 0.11102 | 0.11704 | 0.082991 | 0.080454 | 0.0001876 [-0.01308, 0.01815] (4) (in floor) | -0.03439 [-0.04526, -0.007103] (4) (out floor) | -0.02913 [-0.04873, -0.0196] (4) (out floor) | 0.009368 [-0.01842, 0.02712] (4) |

### act:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 110.87 | 108.42 | 140.86 | 148.96 | -8.162 [-10.12, -1.857] (4) (out floor) | 30.3 [27.16, 32.8] (4) (out floor) | 38.14 [31.94, 40.63] (4) (out floor) | -2.549 [-6.348, 3.03] (4) |

### act:dtlb_l1_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 8.9574 | 8.9545 | 8.9431 | 9.2749 | -0.3684 [-0.443, -0.1513] (4) (out floor) | -0.01377 [-0.1163, 0.02871] (4) (in floor) | 0.301 [0.1801, 0.434] (4) (out floor) | -0.0311 [-0.1053, 0.272] (4) |

### act:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 50800 | 50879 | 50735 | 50817 | -35.15 [-3968, 3150] (8) (in floor) | -90.01 [-2138, 2918] (8) (in floor) | 221.3 [-1865, 1830] (8) (in floor) | -375.6 [-1656, 4428] (8) |

### act:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 11268 | 11211 | 14577 | 14700 | -181.7 [-397.9, 440.8] (8) (in floor) | 3269 [3042, 3646] (8) (out floor) | 3418 [2847, 3600] (8) (out floor) | -6.167 [-828.6, 201.5] (8) |
| miss1 | 4/4/4/4 | 12465 | 12170 | 15948 | 16040 | -127.6 [-844.2, 325.7] (4) (in floor) | 3343 [3261, 3704] (4) (out floor) | 3610 [3043, 4161] (4) (out floor) | -255.9 [-561.6, -11.95] (4) |

### act:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.44275 | 0.44148 | 0.44034 | 0.43783 | 0.00198 [-0.0175, 0.0103] (8) (in floor) | -0.00305 [-0.01319, 0.01476] (8) (in floor) | -0.003635 [-0.01029, 0.008067] (8) (in floor) | 0.0003388 [-0.008534, 0.01704] (8) |

### act:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 574.06 | 561.99 | 727.16 | 726.77 | 0.2199 [-28.31, 18.78] (4) (in floor) | 152.3 [134.9, 169.3] (4) (out floor) | 151.9 [136.4, 177.8] (4) (out floor) | -7.786 [-26.84, 6.476] (4) |

### act:l1d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 46.08 | 46.311 | 45.841 | 45.368 | 0.449 [0.05353, 0.6981] (4) (in floor) | -0.153 [-1.039, 0.05059] (4) (in floor) | -0.8294 [-1.092, -0.1926] (4) (out floor) | 0.4534 [-0.3847, 0.6398] (4) |

### act:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 260.89 | 252.66 | 331.51 | 341.12 | -5.228 [-22.05, 9.784] (4) (in floor) | 76.16 [65.51, 89.45] (4) (out floor) | 79.04 [78.36, 93.57] (4) (out floor) | -4.139 [-22.43, 5.466] (4) |

### act:l2d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 20.56 | 20.663 | 21.216 | 21.366 | 0.1179 [-0.9453, 0.3287] (4) (in floor) | 0.3051 [-0.4863, 1.275] (4) (in floor) | 0.6954 [-0.815, 1.204] (4) (in floor) | 0.2875 [-1.852, 1.003] (4) |

### act:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.82169 | 0.81871 | 0.86887 | 0.85671 | 0.008757 [-0.03407, 0.05351] (8) (in floor) | 0.05145 [0.01151, 0.08303] (8) (out floor) | 0.0389 [0.006365, 0.07548] (8) (out floor) | -0.002759 [-0.03243, 0.02314] (8) |
| miss1 | 4/4/4/4 | 0.82169 | 0.80975 | 0.8862 | 0.87377 | 0.009183 [-0.00073, 0.04365] (4) (out floor) | 0.06594 [0.06376, 0.06791] (4) (out floor) | 0.05533 [0.02426, 0.06736] (4) (out floor) | -0.005602 [-0.0302, 0.006628] (4) |

### all:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.5034e+05 | 1.5057e+05 | 1.5121e+05 | 1.5178e+05 | -673.5 [-2774, 5039] (8) (in floor) | 318.3 [-2785, 3106] (8) (in floor) | 557.1 [-5306, 3180] (8) (in floor) | -104.7 [-8864, 2166] (8) |

### all:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 13869 | 13713 | 16704 | 16983 | -279.1 [-864.9, 308.8] (8) (in floor) | 2861 [2683, 3875] (8) (out floor) | 3264 [2862, 3616] (8) (out floor) | -122.6 [-990, 603.9] (8) |
| miss1 | 4/4/4/4 | 15124 | 14900 | 17950 | 18495 | -445.3 [-1072, -191] (4) (in floor) | 2643 [2541, 3062] (4) (out floor) | 3190 [2894, 3769] (4) (out floor) | -249.8 [-715.4, 519.6] (4) |

### all:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1.3766 | 1.422 | 1.3277 | 1.2991 | -0.0006437 [-0.2678, 0.2956] (4) (in floor) | -0.1383 [-0.326, 0.2463] (4) (in floor) | -0.07803 [-0.3038, 0.07716] (4) (in floor) | 0.08112 [-0.2303, 0.2766] (4) |

### all:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 110.89 | 108.44 | 140.87 | 148.97 | -8.163 [-10.12, -1.856] (4) (out floor) | 30.26 [27.16, 32.8] (4) (out floor) | 38.15 [31.94, 40.55] (4) (out floor) | -2.589 [-6.349, 3.032] (4) |

### all:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 69497 | 69489 | 69726 | 69676 | 23.73 [-1109, 1917] (8) (in floor) | -155.8 [-1236, 984.1] (8) (in floor) | -80.83 [-2202, 785.7] (8) (in floor) | -226 [-3119, 1018] (8) |

### all:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 11269 | 11213 | 14579 | 14702 | -181.7 [-397.9, 440.8] (8) (in floor) | 3268 [3042, 3570] (8) (out floor) | 3417 [2847, 3600] (8) (out floor) | -20.06 [-828.7, 201.6] (8) |
| miss1 | 4/4/4/4 | 12466 | 12172 | 15949 | 16041 | -127.6 [-844.2, 325.7] (4) (in floor) | 3340 [3261, 3704] (4) (out floor) | 3610 [3043, 4157] (4) (out floor) | -256 [-561.7, -16.73] (4) |

### all:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.46148 | 0.46173 | 0.45954 | 0.4599 | 0.001046 [-0.002696, 0.003187] (8) (in floor) | -0.001987 [-0.005005, 0.0008385] (8) (in floor) | -0.00266 [-0.004502, 0.001654] (8) (in floor) | -0.0005195 [-0.003704, 0.007352] (8) |

### all:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 574.09 | 562.02 | 727.2 | 726.8 | 0.2188 [-28.31, 18.78] (4) (in floor) | 152.2 [134.9, 169.3] (4) (out floor) | 151.9 [136.4, 177.6] (4) (out floor) | -7.789 [-26.84, 6.274] (4) |

### all:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 260.93 | 252.69 | 331.54 | 341.15 | -5.229 [-22.05, 9.784] (4) (in floor) | 76.16 [65.37, 89.45] (4) (out floor) | 79.04 [78.22, 93.57] (4) (out floor) | -4.142 [-22.57, 5.468] (4) |

### all:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.82129 | 0.81833 | 0.86853 | 0.8564 | 0.008738 [-0.03406, 0.05348] (8) (in floor) | 0.0515 [0.01155, 0.08193] (8) (out floor) | 0.03898 [0.006424, 0.07551] (8) (out floor) | -0.002753 [-0.03242, 0.0231] (8) |
| miss1 | 4/4/4/4 | 0.82124 | 0.80943 | 0.8859 | 0.87347 | 0.009181 [-0.0007254, 0.04364] (4) (out floor) | 0.06595 [0.06404, 0.06796] (4) (out floor) | 0.05547 [0.02432, 0.06736] (4) (out floor) | -0.005477 [-0.03019, 0.006625] (4) |


## Sampled against counted, rs runs (user [.] rows, all vCPUs, per op)

| run | arm | slot | event | sampled | counted | ratio |
|---|---|---|---|---|---|---|
| 101 | uring2 | 2 | cycles:u | 10768 | 15058 | 0.715 |
| 101 | uring2 | 2 | instructions:u | 10454 | 12104 | 0.864 |
| 102 | portable | 2 | cycles:u | 11577 | 18620 | 0.622 |
| 102 | portable | 2 | instructions:u | 14038 | 15751 | 0.891 |
| 103 | portable-base | 2 | cycles:u | 16195 | 17784 | 0.911 |
| 103 | portable-base | 2 | instructions:u | 14076 | 15814 | 0.890 |
| 104 | uring | 2 | cycles:u | 12137 | 14899 | 0.815 |
| 104 | uring | 2 | instructions:u | 10466 | 12158 | 0.861 |
| 109 | portable-base | 4 | cycles:u | 10789 | 17880 | 0.603 |
| 109 | portable-base | 4 | instructions:u | 13674 | 15296 | 0.894 |
| 110 | uring | 4 | cycles:u | 6642 | 14910 | 0.445 |
| 110 | uring | 4 | instructions:u | 10521 | 12273 | 0.857 |
| 111 | uring2 | 4 | cycles:u | 8169 | 14774 | 0.553 |
| 111 | uring2 | 4 | instructions:u | 10272 | 11770 | 0.873 |
| 112 | portable | 4 | cycles:u | 14124 | 17904 | 0.789 |
| 112 | portable | 4 | instructions:u | 13989 | 15705 | 0.891 |
| 125 | portable | 8 | cycles:u | 15612 | 17932 | 0.871 |
| 125 | portable | 8 | instructions:u | 14299 | 15868 | 0.901 |
| 126 | uring2 | 8 | cycles:u | 7767 | 14835 | 0.524 |
| 126 | uring2 | 8 | instructions:u | 10445 | 12163 | 0.859 |
| 127 | uring | 8 | cycles:u | 11294 | 14888 | 0.759 |
| 127 | uring | 8 | instructions:u | 10648 | 12427 | 0.857 |
| 128 | portable-base | 8 | cycles:u | 7763 | 18349 | 0.423 |
| 128 | portable-base | 8 | instructions:u | 14403 | 16125 | 0.893 |
| 133 | uring2 | 10 | cycles:u | 8846 | 14641 | 0.604 |
| 133 | uring2 | 10 | instructions:u | 10535 | 12261 | 0.859 |
| 134 | portable | 10 | cycles:u | 15293 | 18225 | 0.839 |
| 134 | portable | 10 | instructions:u | 14310 | 15950 | 0.897 |
| 135 | portable-base | 10 | cycles:u | 9224 | 18022 | 0.512 |
| 135 | portable-base | 10 | instructions:u | 14207 | 15860 | 0.896 |
| 136 | uring | 10 | cycles:u | 12766 | 15003 | 0.851 |
| 136 | uring | 10 | instructions:u | 10644 | 12254 | 0.869 |
| 149 | uring | 14 | cycles:u | 12021 | 14861 | 0.809 |
| 149 | uring | 14 | instructions:u | 10690 | 12176 | 0.878 |
| 150 | portable-base | 14 | cycles:u | 12162 | 18357 | 0.663 |
| 150 | portable-base | 14 | instructions:u | 13963 | 15616 | 0.894 |
| 151 | portable | 14 | cycles:u | 12129 | 17575 | 0.690 |
| 151 | portable | 14 | instructions:u | 14092 | 15708 | 0.897 |
| 152 | uring2 | 14 | cycles:u | 11010 | 15370 | 0.716 |
| 152 | uring2 | 14 | instructions:u | 10804 | 12486 | 0.865 |
| 157 | portable | 16 | cycles:u | 13295 | 18117 | 0.734 |
| 157 | portable | 16 | instructions:u | 14107 | 15877 | 0.888 |
| 158 | uring2 | 16 | cycles:u | 8651 | 14840 | 0.583 |
| 158 | uring2 | 16 | instructions:u | 10503 | 12087 | 0.869 |
| 159 | uring | 16 | cycles:u | 12033 | 15077 | 0.798 |
| 159 | uring | 16 | instructions:u | 10303 | 11882 | 0.867 |
| 160 | portable-base | 16 | cycles:u | 10757 | 17402 | 0.618 |
| 160 | portable-base | 16 | instructions:u | 13748 | 15428 | 0.891 |
| 173 | portable-base | 20 | cycles:u | 9972 | 18314 | 0.544 |
| 173 | portable-base | 20 | instructions:u | 14074 | 15734 | 0.895 |
| 174 | uring | 20 | cycles:u | 10338 | 15395 | 0.672 |
| 174 | uring | 20 | instructions:u | 10542 | 12199 | 0.864 |
| 175 | uring2 | 20 | cycles:u | 8638 | 14800 | 0.584 |
| 175 | uring2 | 20 | instructions:u | 10556 | 12214 | 0.864 |
| 176 | portable | 20 | cycles:u | 13129 | 18094 | 0.726 |
| 176 | portable | 20 | instructions:u | 14153 | 15910 | 0.890 |
| 181 | uring | 22 | cycles:u | 10345 | 15038 | 0.688 |
| 181 | uring | 22 | instructions:u | 10741 | 12453 | 0.862 |
| 182 | portable-base | 22 | cycles:u | 9013 | 18279 | 0.493 |
| 182 | portable-base | 22 | instructions:u | 14056 | 15741 | 0.893 |
| 183 | portable | 22 | cycles:u | 10725 | 17746 | 0.604 |
| 183 | portable | 22 | instructions:u | 13868 | 15724 | 0.882 |
| 184 | uring2 | 22 | cycles:u | 11132 | 15319 | 0.727 |
| 184 | uring2 | 22 | instructions:u | 10816 | 12432 | 0.870 |

**WARNING: sampled and counted totals differ by more than 10% (run 101 uring2 slot 2 cycles:u 0.715; run 101 uring2 slot 2 instructions:u 0.864; run 102 portable slot 2 cycles:u 0.622; run 102 portable slot 2 instructions:u 0.891; run 103 portable-base slot 2 instructions:u 0.890; run 104 uring slot 2 cycles:u 0.815; run 104 uring slot 2 instructions:u 0.861; run 109 portable-base slot 4 cycles:u 0.603; run 109 portable-base slot 4 instructions:u 0.894; run 110 uring slot 4 cycles:u 0.445; run 110 uring slot 4 instructions:u 0.857; run 111 uring2 slot 4 cycles:u 0.553; run 111 uring2 slot 4 instructions:u 0.873; run 112 portable slot 4 cycles:u 0.789; run 112 portable slot 4 instructions:u 0.891; run 125 portable slot 8 cycles:u 0.871; run 126 uring2 slot 8 cycles:u 0.524; run 126 uring2 slot 8 instructions:u 0.859; run 127 uring slot 8 cycles:u 0.759; run 127 uring slot 8 instructions:u 0.857; run 128 portable-base slot 8 cycles:u 0.423; run 128 portable-base slot 8 instructions:u 0.893; run 133 uring2 slot 10 cycles:u 0.604; run 133 uring2 slot 10 instructions:u 0.859; run 134 portable slot 10 cycles:u 0.839; run 134 portable slot 10 instructions:u 0.897; run 135 portable-base slot 10 cycles:u 0.512; run 135 portable-base slot 10 instructions:u 0.896; run 136 uring slot 10 cycles:u 0.851; run 136 uring slot 10 instructions:u 0.869; run 149 uring slot 14 cycles:u 0.809; run 149 uring slot 14 instructions:u 0.878; run 150 portable-base slot 14 cycles:u 0.663; run 150 portable-base slot 14 instructions:u 0.894; run 151 portable slot 14 cycles:u 0.690; run 151 portable slot 14 instructions:u 0.897; run 152 uring2 slot 14 cycles:u 0.716; run 152 uring2 slot 14 instructions:u 0.865; run 157 portable slot 16 cycles:u 0.734; run 157 portable slot 16 instructions:u 0.888; run 158 uring2 slot 16 cycles:u 0.583; run 158 uring2 slot 16 instructions:u 0.869; run 159 uring slot 16 cycles:u 0.798; run 159 uring slot 16 instructions:u 0.867; run 160 portable-base slot 16 cycles:u 0.618; run 160 portable-base slot 16 instructions:u 0.891; run 173 portable-base slot 20 cycles:u 0.544; run 173 portable-base slot 20 instructions:u 0.895; run 174 uring slot 20 cycles:u 0.672; run 174 uring slot 20 instructions:u 0.864; run 175 uring2 slot 20 cycles:u 0.584; run 175 uring2 slot 20 instructions:u 0.864; run 176 portable slot 20 cycles:u 0.726; run 176 portable slot 20 instructions:u 0.890; run 181 uring slot 22 cycles:u 0.688; run 181 uring slot 22 instructions:u 0.862; run 182 portable-base slot 22 cycles:u 0.493; run 182 portable-base slot 22 instructions:u 0.893; run 183 portable slot 22 cycles:u 0.604; run 183 portable slot 22 instructions:u 0.882; run 184 uring2 slot 22 cycles:u 0.727; run 184 uring2 slot 22 instructions:u 0.870). A role figure from these runs is not a sampled count of the counted total; claims rest on instructions.**


## User instructions:u per op by role, rs rounds all: 8 (slots 2,4,8,10,14,16,20,22)

counted instructions:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round -63, 409, -257, 90, 92, 449, 176, -17; portable - uring per round 3593, 3432, 3441, 3696, 3532, 3995, 3710, 3271; portable-base - uring per round 3656, 3023, 3699, 3607, 3440, 3546, 3535, 3288; uring2 - uring per round -54, -503, -264, 8, 310, 205, 15, -21

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 441 | 462 | 593 | 631 | 14, 5, 17, -80, -33, -135, 38, -49 (-14) | 177, 90, 147, 117, 121, 163, 233, 163 (155) * | 163, 85, 130, 196, 154, 298, 195, 212 (179) * | -34, -38, 11, -23, 20, 33, 129, 41 | 129 |
| app: bench-server | 239 | 271 | 268 | 280 | 1, 26, 19, -25, 127, -37, -44, -89 (-12) | 39, 32, 48, 36, 104, 17, -13, -23 (34) | 38, 7, 29, 61, -23, 54, 31, 67 (34) | 42, 16, 34, 3, 45, 38, -18, 7 | 45 |
| driver: clock | 143 | 130 | 141 | 160 | -26, -29, -23, 3, -132, 29, 24, -16 (-19) | -26, -28, 7, 45, -71, 7, 49, 9 (7) | -0, 1, 29, 43, 61, -21, 25, 26 (25) | -49, 19, 16, 46, -35, -21, -2, -4 | 49 |
| driver: completion | 769 | 765 | 1611 | 1615 | -69, 77, -0, -76, -30, 92, -10, 17 (-5) | 989, 782, 845, 778, 689, 918, 872, 806 (826) * | 1058, 704, 846, 854, 719, 826, 882, 788 (836) * | -53, -48, 5, -20, -146, 22, 56, 3 | 146 |
| driver: loop | 2241 | 2232 | 3274 | 3186 | 99, -59, 10, 120, 47, 127, 69, 115 (84) | 1002, 1098, 1206, 1029, 846, 1192, 1091, 989 (1060) * | 902, 1157, 1197, 910, 799, 1065, 1022, 874 (966) * | -18, 75, -155, 25, -78, 179, -39, 10 | 179 |
| driver: other ringline | 1856 | 1736 | 1966 | 1958 | -62, 14, 20, 477, 48, -25, 67, -143 (17) | 125, 150, 2, 357, 279, 175, 85, -25 (137) | 187, 136, -17, -120, 231, 200, 17, 118 (127) | -72, -164, -144, -172, 173, -37, -148, -197 | 197 |
| driver: send | 2401 | 2350 | 3557 | 3619 | -119, 128, -39, -158, -50, 95, 41, -35 (-37) | 1168, 1033, 1349, 1219, 1326, 990, 1391, 1091 (1193) * | 1286, 905, 1388, 1377, 1376, 896, 1351, 1126 (1318) * | 62, -230, -128, 65, 82, -108, 14, 71 | 230 |
| other | 2082 | 2131 | 2332 | 2238 | 133, 137, -126, -96, 193, 218, -60, 1 (67) | 228, 414, 138, 250, 289, 452, 69, 224 (239) * | 95, 276, 265, 346, 96, 234, 128, 223 (228) * | 100, 111, 161, -9, 95, 77, 17, 94 | 161 |
| other dso: [vdso] | 438 | 444 | 313 | 326 | -9, 16, 18, -61, -40, -5, -46, 10 (-7) | -126, -102, -93, -166, -180, -111, -166, -108 (-119) * | -118, -118, -111, -105, -140, -106, -120, -118 (-118) * | 12, 11, -2, -24, -41, 18, 4, 51 | 51 |
| driver: completion + loop | 2990 | 3030 | 4924 | 4808 | 30, 18, 10, 44, 17, 219, 59, 133 (37) | 1990, 1880, 2052, 1807, 1536, 2110, 1964, 1795 (1922) * | 1960, 1862, 2042, 1763, 1518, 1891, 1905, 1662 (1876) * | -71, 27, -151, 5, -224, 201, 17, 12 | 224 |
| total sampled user | 10593 | 10519 | 14099 | 14065 | -38, 316, -104, 104, 129, 359, 79, -189 (91) | 3573, 3469, 3650, 3666, 3403, 3804, 3611, 3127 (3592) * | 3611, 3153, 3755, 3562, 3273, 3445, 3532, 3316 (3488) * | -11, -248, -203, -109, 115, 200, 14, 76 | 248 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, all rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::maybe_free` | 0 | 0 | 15 | 11 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::try_close` | 0 | 0 | 20 | 17 |
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 3 | 2 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 64 | 149 | -95, -77, -81, -108, -85, -91, -94, -62 (-88) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit_with_guards` | driver: send | 0 | 0 | 474 | 543 | -76, 47, -79, -57, -81, -56, -106, -130 (-78) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 106 | 36 | 60, 37, 48, 112, 58, 75, 95, 85 (68) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::guard` | driver: send | 0 | 0 | 119 | 69 | 51, 21, 73, 56, 42, 55, 43, 79 (53) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::CompletionBackend>` | driver: loop | 0 | 0 | 108 | 154 | -40, -47, -59, -75, -37, -49, -95, -30 (-48) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | 42 | -63, -59, -43, -33, -71, -41, -42, -36 (-42) | 0 |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 124 | 113 | 125 | 87 | 38, 41, -22, 45, 67, -2, 56, -55 (40) | 91 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::poll_ready_tasks` | driver: loop | 0 | 0 | 259 | 210 | -20, 65, 34, 28, 40, 87, 28, 84 (37) | 0 |
| worker | bench-server | `<ringline::connection::ConnectionTable>::get_mut` | driver: other ringline | 40 | 33 | 57 | 25 | 29, 33, 3, 69, 48, 31, 24, 32 (32) | 36 |
| worker | bench-server | `<ringline::guard::GuardBox as core::ops::drop::Drop>::drop` | driver: send | 0 | 0 | 0 | 30 | -52, -30, -27, -34, -19, -9, -39, -30 (-30) | 0 |
| worker | bench-server | `<ringline::task_panic::GUARD_DROP_PANICS::{K#0}::{closure#0} as core::ops::function::FnOnce<(core::option::Opt` | allocator | 19 | 17 | 26 | 51 | -27, -10, -29, -42, -57, -32, -4, -22 (-28) | 20 |
| worker | libc.so.6 | `0x00000000001629fb` | other | 69 | 55 | 64 | 38 | 34, 30, 10, 21, 14, 40, 51, -20 (25) | 25 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 269 | 243 | -32, 36, 4, 86, 14, 49, -52, 70 (25) | 0 |
| worker | bench-server | `<crossbeam_channel::channel::Receiver<ringline::region_registry::RegionControlMsg>>::try_recv` | other | 55 | 48 | 61 | 47 | 15, 7, 27, 46, -12, 20, 30, 39 (24) | 36 |
| worker | bench-server | `<ringline::runtime::waker::WorkerWakes>::drain_into` | driver: loop | 104 | 102 | 152 | 133 | 26, -27, 26, 21, -12, -17, 53, 29 (23) | 27 |
| worker | bench-server | `<ringline::runtime::Executor>::take_drop_panics` | driver: loop | 65 | 64 | 177 | 153 | -33, 70, 65, 84, -26, 9, 36, -36 (23) | 29 |
| worker | bench-server | `ringline::runtime::release_orphans` | driver: other ringline | 91 | 85 | 142 | 131 | -20, 25, 42, 29, -26, -18, 20, 46 (23) | 39 |
| worker | bench-server | `ringline::fs::release_orphans` | driver: other ringline | 175 | 164 | 277 | 256 | 71, 19, 1, 68, -8, 32, 25, -21 (22) | 60 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::drain_region_control` | driver: loop | 0 | 0 | 57 | 33 | 20, 24, -17, 7, 11, 25, 52, 26 (22) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_dirty_sends` | driver: send | 0 | 0 | 82 | 65 | 21, -3, 8, 22, 28, -12, 24, 23 (22) | 0 |
| worker | libc.so.6 | `0x00000000001629ee` | other | 39 | 43 | 65 | 43 | 14, 41, 39, 7, 30, 6, -1, 43 (22) | 20 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::wait_for_io` | driver: loop | 0 | 0 | 272 | 255 | 15, 39, 24, -35, 18, 25, 48, -12 (21) | 0 |
| worker | bench-server | `ringline::backend::portable::conn_io::forward_recv_buf_zero_copy` | driver: send | 0 | 0 | 279 | 283 | -19, 7, -25, -56, 9, -26, -22, -1 (-21) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::sync_sealed` | driver: other ringline | 0 | 0 | 90 | 66 | 18, 22, 37, 32, 17, 41, -7, -22 (20) | 0 |
| worker | libc.so.6 | `0x00000000001629e9` | other | 49 | 51 | 31 | 46 | -22, 3, -20, -20, 3, -10, -29, -22 (-20) | 28 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::start_send` | driver: send | 0 | 0 | 88 | 103 | -29, -22, 17, -21, -18, 27, 40, -50 (-20) | 0 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 86 | 80 | 97 | 78 | 23, -24, -1, 29, 13, 24, 59, 17 (20) | 38 |
| worker | bench-server | `<metriken::sharded::ShardedCounterGroup>::add` | other | 83 | 66 | 132 | 164 | -4, -51, -18, -48, -10, -21, -58, 6 (-20) | 42 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 76 | 58 | 35, 14, -1, 2, -1, 36, 24, 26 (19) | 0 |
| worker | bench-server | `<ringline::runtime::Executor>::complete_send` | driver: send | 16 | 17 | 21 | 41 | -5, -19, -18, -61, -15, -1, -21, -25 (-19) | 11 |

## User cycles:u per op by role, rs rounds all: 8 (slots 2,4,8,10,14,16,20,22)

counted cycles:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round 836, 24, -417, 203, -782, 715, -220, -532; portable - uring per round 3721, 2994, 3044, 3222, 2715, 3040, 2698, 2709; portable-base - uring per round 2885, 2970, 3461, 3019, 3497, 2325, 2918, 3241; uring2 - uring per round 159, -136, -54, -362, 509, -237, -595, 281

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 498 | 379 | 614 | 505 | -185, 84, 431, 207, -8, 97, 182, 52 (91) | 109, 332, 243, 122, 23, 95, 172, 31 (116) | 295, 248, -188, -85, 31, -2, -11, -21 (-6) | -34, 39, -165, -178, -62, -223, -41, 33 | 223 |
| app: bench-server | 256 | 203 | 260 | 197 | -98, 62, 234, 96, 70, 29, 91, -27 (66) | -52, 133, 177, -32, -24, -16, 11, -53 (-20) | 46, 71, -57, -128, -94, -45, -80, -26 (-51) | 5, 49, -13, -86, 17, -65, -74, 25 | 86 |
| driver: clock | 191 | 158 | 152 | 119 | -47, 18, 61, 90, -31, 18, 51, 37 (28) | -65, 31, -37, -11, -57, -52, 20, -21 (-29) | -19, 13, -98, -101, -26, -70, -31, -58 (-44) | -57, 22, -63, -60, -26, -42, -20, 38 | 63 |
| driver: completion | 906 | 686 | 1649 | 1358 | -491, 298, 856, 583, -115, 396, 284, 178 (291) | 566, 1111, 1047, 850, 388, 848, 878, 576 (849) * | 1056, 814, 191, 268, 503, 452, 594, 397 (478) * | -266, 105, -227, -262, -284, -252, -61, 93 | 284 |
| driver: loop | 2443 | 1905 | 2925 | 2193 | -1146, 730, 1894, 1322, 82, 579, 886, 342 (655) | -142, 1783, 1188, 508, -93, 359, 715, 34 (434) | 1005, 1052, -706, -814, -174, -220, -170, -308 (-197) | -185, 321, -710, -1018, -373, -673, -292, 175 | 1018 |
| driver: other ringline | 1978 | 1514 | 1871 | 1489 | -824, 485, 1071, 1153, 72, 385, 379, 335 (382) | -499, 925, 62, 171, -155, -116, -19, -161 (-67) | 325, 441, -1009, -982, -227, -500, -399, -497 (-448) | -303, 277, -692, -632, -87, -552, -420, 120 | 692 |
| driver: send | 2492 | 1923 | 3183 | 2467 | -1030, 830, 1863, 1435, -120, 673, 759, 481 (716) | 174, 1947, 1422, 878, 416, 488, 963, 452 (683) | 1204, 1117, -440, -558, 536, -184, 204, -29 (88) | -313, 343, -780, -898, -143, -736, -332, 338 | 898 |
| other | 2117 | 1652 | 2143 | 1754 | -710, 691, 1232, 1061, 19, 339, 380, 234 (360) | -282, 1211, 401, 340, -155, -61, 126, -217 (33) | 428, 520, -831, -722, -174, -400, -254, -451 (-327) | -63, 264, -719, -571, -21, -653, -410, -93 | 719 |
| other dso: [vdso] | 565 | 435 | 331 | 235 | -85, 141, 204, 120, -6, 21, 146, 84 (102) | -369, 9, -189, -300, -240, -282, -77, -257 (-248) | -284, -132, -393, -420, -234, -302, -224, -340 (-293) * | -149, 108, -156, -218, -34, -183, -52, 59 | 218 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 1, 0 | 1 |
| other dso: libselinux.so.1 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 2, 0, 0, 0 | 2 |
| other dso: libsystemd-shared-257.so | 4 | 2 | 2 | 2 | -3, -2, 5, 0, -0, 0, -2, -2 (-1) | -4, 1, 3, 0, -1, -3, 2, -6 (-0) | -1, 2, -3, 0, -1, -3, 4, -4 (-1) | -4, -1, -4, 3, -1, -4, 1, -3 | 4 |
| other dso: perf | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, -2, -2 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 2, 2 (0) | 0, 0, 0, 0, 2, 0, 0, 0 | 2 |
| other dso: python3.13 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 2 | 2 |
| other dso: rezolus | 1 | 1 | 2 | 2 | 0, -2, 0, 0, 2, 0, 2, -0 (0) | 2, -1, 0, 0, 3, 0, 0, 2 (0) | 2, 0, 0, 0, 2, 0, -2, 2 (0) | 1, -0, 1, -0, 0, -0, -0, 0 | 1 |
| other dso: systemd-journald | 0 | 0 | 0 | 0 | 2, 0, -2, 0, 2, 2, 0, 0 (0) | 2, 0, 0, 0, 2, 2, 0, 0 (0) | 0, 0, 2, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| driver: completion + loop | 3350 | 2592 | 4631 | 3558 | -1637, 1028, 2750, 1905, -33, 975, 1170, 520 (1001) | 424, 2894, 2235, 1359, 296, 1206, 1594, 609 (1282) * | 2061, 1866, -515, -546, 329, 232, 424, 89 (280) | -452, 426, -937, -1280, -657, -925, -353, 267 | 1280 |
| total sampled user | 11658 | 8748 | 13212 | 10364 | -4618, 3335, 7849, 6069, -33, 2538, 3157, 1712 (2848) | -560, 7482, 4318, 2527, 108, 1262, 2791, 380 (1895) | 4058, 4147, -3531, -3542, 141, -1276, -366, -1332 (-821) | -1369, 1527, -3527, -3920, -1011, -3382, -1700, 787 | 3920 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, all rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::maybe_free` | 0 | 0 | 16 | 14 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::try_close` | 0 | 0 | 25 | 26 |
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 4 | 4 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::run` | driver: loop | 0 | 0 | 663 | 538 | -326, 160, 465, 310, -74, 65, 164, 97 (129) | 0 |
| worker | [vdso] | `__vdso_clock_gettime` | other dso: [vdso] | 565 | 435 | 331 | 235 | -85, 141, 204, 120, -6, 21, 146, 84 (102) | 218 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 86 | 188 | -186, -94, -64, -56, -153, -52, -103, -108 (-99) | 0 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::poll_ready_tasks` | driver: loop | 0 | 0 | 238 | 145 | -47, 93, 140, 119, 68, 100, 94, 33 (93) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 147 | 64 | 60, 69, 93, 97, 56, 123, 132, 91 (92) | 0 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::wait_for_io` | driver: loop | 0 | 0 | 278 | 203 | -149, 135, 232, 111, 50, 71, 106, 24 (88) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::submit_sends` | driver: send | 0 | 0 | 344 | 268 | -131, 98, 198, 213, -15, 39, 96, 79 (87) | 0 |
| worker | bench-server | `<ringline::runtime::Executor>::take_drop_panics` | driver: loop | 57 | 47 | 144 | 78 | -79, 82, 90, 86, 88, 47, 107, -3 (84) | 28 |
| worker | bench-server | `ringline::fs::release_orphans` | driver: other ringline | 167 | 126 | 224 | 166 | -115, 78, 199, 141, 3, 73, 39, 79 (76) | 80 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::submit_with_guards` | driver: send | 0 | 0 | 360 | 286 | -199, 112, 248, 146, 6, 46, 85, 5 (65) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::CompletionBackend>` | driver: completion | 0 | 0 | 191 | 132 | 61, 77, 191, 69, 21, 20, 65, 51 (63) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 231 | 164 | -29, 62, 161, 147, 8, 80, 63, 61 (63) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::SendBuilder>::guard` | driver: send | 0 | 0 | 112 | 51 | 0, 43, 104, 75, 34, 63, 79, 60 (62) | 0 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::handle_completion` | driver: completion | 0 | 0 | 433 | 366 | -184, 62, 145, 176, -42, 122, 33, 51 (57) | 0 |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 122 | 105 | 159 | 102 | -11, 94, 86, 122, 51, 61, 22, 10 (56) | 86 |
| worker | bench-server | `<std::thread::local::LocalKey<core::cell::RefCell<alloc::collections::vec_deque::VecDeque<u32>>>>::with::<ring` | driver: loop | 127 | 123 | 178 | 122 | -46, 11, 110, 90, 13, 60, 76, 40 (50) | 60 |
| worker | bench-server | `ringline::backend::portable::conn_io::forward_recv_buf_zero_copy` | driver: send | 0 | 0 | 250 | 211 | -94, 77, 197, 96, -43, 67, 14, 34 (50) | 0 |
| worker | bench-server | `<ringline::backend::uring::engine::uring::UringEngine as ringline::backend::uring::engine::Engine>::push` | driver: completion | 163 | 147 | 138 | 103 | -75, 45, 60, 45, -14, 47, 53, 3 (45) | 65 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 261 | 196 | -6, 91, 141, 141, -5, 49, 31, 37 (43) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | 41 | -85, -59, -18, -30, -49, -48, -35, -31 (-41) | 0 |
| worker | bench-server | `<crossbeam_channel::channel::Receiver<ringline::region_registry::RegionControlMsg>>::try_recv` | other | 53 | 35 | 75 | 35 | 22, 12, 49, 73, -19, 34, 50, 62 (41) | 60 |
| worker | bench-server | `<ringline::runtime::waker::WorkerWakes>::drain_into` | driver: loop | 132 | 89 | 149 | 104 | -17, 39, 98, 52, 27, 42, 73, 1 (41) | 68 |
| worker | bench-server | `<ringline::runtime::io::WithDataFuture<bench_server::run_ringline::forward_echo_loop::{closure#0}::{closure#0}` | driver: other ringline | 158 | 127 | 157 | 108 | -45, 32, 91, 34, 49, 44, 53, -5 (39) | 80 |
| worker | bench-server | `<bench_server::run_ringline::ForwardEchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accept::` | app: bench-server | 137 | 118 | 134 | 90 | -39, 39, 107, 59, 36, 23, 65, -16 (38) | 92 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend as ringline::backend::completion_backend::CompletionBackend>` | driver: loop | 0 | 0 | 86 | 123 | -93, -41, -13, -6, -114, -50, -34, -17 (-37) | 0 |
| worker | bench-server | `<crossbeam_channel::flavors::list::Channel<ringline::region_registry::RegionControlMsg>>::try_recv` | other | 44 | 33 | 73 | 44 | -4, 62, 42, 33, 61, 27, 37, 23 (35) | 93 |
| worker | bench-server | `<ringline::buffer::send_slab::InFlightSendSlab>::release` | driver: send | 143 | 129 | 115 | 84 | -47, 43, 97, 59, -37, 25, 31, 34 (33) | 67 |
| worker | libc.so.6 | `0x00000000001629fb` | other | 61 | 52 | 60 | 27 | 4, 43, 32, 42, 10, 48, 34, 20 (33) | 29 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::complete` | driver: send | 74 | 70 | 98 | 68 | -38, 48, 32, 71, 56, 31, -12, -4 (32) | 59 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::insert` | driver: send | 102 | 79 | 91 | 69 | -12, -9, 75, 39, -12, 20, 41, 41 (29) | 57 |

# tls:512:16384

## Off-busy-vCPU user share per round (drop the round if any arm > 1%)

| mode | slot | event | uring % | uring2 % | portable % | portable-base % | dropped |
|---|---|---|---|---|---|---|---|
| hwc | 1 | instructions:u | 0.00 | 0.00 | 0.00 | 0.00 |  |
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
| rs | 2 | instructions:u | 0.18 | 0.19 | 0.18 | 0.19 |  |
| rs | 4 | instructions:u | 0.18 | 0.18 | 0.21 | 0.18 |  |
| rs | 8 | instructions:u | 0.19 | 0.19 | 0.19 | 0.19 |  |
| rs | 10 | instructions:u | 0.02 | 0.17 | 0.15 | 0.19 |  |
| rs | 14 | instructions:u | 0.18 | 0.16 | 0.19 | 0.21 |  |
| rs | 16 | instructions:u | 0.18 | 0.19 | 0.21 | 0.18 |  |
| rs | 20 | instructions:u | 0.16 | 0.19 | 0.00 | 0.18 |  |
| rs | 22 | instructions:u | 0.18 | 0.20 | 0.19 | 0.19 |  |

## CPU per op (cpu_ns_per_op, ns), all rounds

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| none | 4/4/4/4 | 52591 | 52353 | 53867 | 53960 | 26.4 [-426, 688.8] (4) (in floor) | 1276 [847, 1845] (4) (out floor) | 1420 [372.5, 1716] (4) (out floor) | 27.44 [-585.6, 55.46] (4) |
| hwc | 8/8/8/8 | 52143 | 52287 | 53452 | 53721 | -237.4 [-1044, 823.8] (8) (in floor) | 1380 [-4154, 2019] (8) (out floor) | 1560 [-3317, 2083] (8) (out floor) | 45.01 [-5053, 1191] (8) |
| rs | 8/8/8/8 | 54619 | 54478 | 55767 | 55690 | 5.152 [-259, 450.1] (8) (in floor) | 1204 [794.5, 1862] (8) (out floor) | 982.5 [753.1, 2121] (8) (out floor) | -203 [-1039, 781.4] (8) |
| miss1 | 4/4/4/4 | 52674 | 52932 | 54057 | 53842 | 339.5 [-192.7, 543.4] (4) (in floor) | 1245 [950.7, 2053] (4) (out floor) | 1168 [440.8, 1687] (4) (out floor) | 297.6 [-269.2, 605.2] (4) |


## Counters (perf stat), per op, all rounds

### act:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.2497e+05 | 1.2447e+05 | 1.2442e+05 | 1.2411e+05 | 633 [-2779, 1019] (8) (in floor) | -378.1 [-3102, 2347] (8) (in floor) | -653.7 [-1309, 1739] (8) (in floor) | -118.7 [-3118, 2336] (8) |
| rs | 8/8/8/8 | 1.2591e+05 | 1.2651e+05 | 1.2532e+05 | 1.2537e+05 | -364 [-725.2, 2370] (8) (in floor) | -290.2 [-1335, 779.8] (8) (in floor) | -360.2 [-2588, 1102] (8) (in floor) | 655.7 [-970.4, 1207] (8) |

### act:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 63336 | 63437 | 66723 | 67115 | -347.1 [-984.7, 144.9] (8) (in floor) | 3334 [-1.228e+04, 3961] (8) (out floor) | 3778 [-1.164e+04, 4191] (8) (out floor) | -49.84 [-1.548e+04, 1077] (8) |
| miss1 | 4/4/4/4 | 63937 | 64286 | 67886 | 67689 | 347.8 [-419, 407.4] (4) (in floor) | 3796 [3611, 4321] (4) (out floor) | 3802 [3208, 4030] (4) (out floor) | 438.5 [-488.9, 616.5] (4) |
| rs | 8/8/8/8 | 64060 | 63761 | 67698 | 67999 | -300.9 [-1095, 741.2] (8) (in floor) | 3677 [3127, 3996] (8) (out floor) | 3896 [2661, 4848] (8) (out floor) | -215.4 [-1003, 246.7] (8) |

### act:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 120.23 | 120.59 | 130.1 | 130.48 | -0.4172 [-1.142, 0.9225] (4) (in floor) | 9.825 [9.204, 10.2] (4) (out floor) | 10.24 [8.281, 11.34] (4) (out floor) | 0.3855 [-1.153, 0.9558] (4) |

### act:dram_refill_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1.2677 | 1.2724 | 1.3566 | 1.3585 | -0.002497 [-0.009298, 0.01141] (4) (in floor) | 0.08829 [0.08156, 0.09178] (4) (out floor) | 0.09079 [0.07015, 0.1011] (4) (out floor) | 0.003883 [-0.01109, 0.01191] (4) |

### act:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 92.718 | 93.813 | 112.46 | 118.76 | -6.299 [-13.25, -3.559] (4) (out floor) | 19.61 [13.82, 21.39] (4) (out floor) | 25.91 [24.95, 27.07] (4) (out floor) | 0.9664 [-0.02903, 1.734] (4) |

### act:dtlb_l1_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 0.97804 | 0.98985 | 1.1725 | 1.2365 | -0.06401 [-0.1358, -0.03545] (4) (out floor) | 0.1932 [0.1328, 0.2129] (4) (out floor) | 0.2572 [0.2483, 0.2686] (4) (out floor) | 0.01053 [0.001092, 0.01817] (4) |

### act:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 42153 | 41794 | 41967 | 41625 | 449.8 [-1984, 1055] (8) (out floor) | -72.01 [-2121, 806.7] (8) (in floor) | -485.8 [-871.9, 466.9] (8) (in floor) | -196.6 [-2373, 365.3] (8) |

### act:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 94636 | 94640 | 95736 | 95929 | -175.5 [-233, -154.7] (8) (out floor) | 1089 [975.9, 1203] (8) (out floor) | 1274 [1209, 1371] (8) (out floor) | -5.589 [-96.53, 86.69] (8) |
| miss1 | 4/4/4/4 | 94807 | 94776 | 95906 | 96045 | -130.8 [-183.6, -126.8] (4) (in floor) | 1092 [1000, 1140] (4) (out floor) | 1238 [1131, 1291] (4) (out floor) | -33.84 [-136.2, 15.53] (4) |
| rs | 8/8/8/8 | 94123 | 94110 | 95240 | 95385 | -161.4 [-237.5, -79.29] (8) (out floor) | 1082 [1034, 1158] (8) (out floor) | 1239 [1154, 1351] (8) (out floor) | 4.142 [-72.06, 16.79] (8) |

### act:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.33769 | 0.33575 | 0.33708 | 0.33551 | 0.001708 [-0.008474, 0.005838] (8) (in floor) | -0.001893 [-0.008696, 0.004033] (8) (in floor) | -0.002758 [-0.006818, 0.003079] (8) (in floor) | -0.001941 [-0.01088, 0.00216] (8) |

### act:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1624.9 | 1622.4 | 1704.5 | 1699 | 3.975 [-0.1045, 11.53] (4) (in floor) | 78.76 [75.9, 86.37] (4) (out floor) | 73.84 [69.68, 83.06] (4) (out floor) | -3.127 [-5.017, 6.625] (4) |

### act:l1d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 17.128 | 17.117 | 17.773 | 17.69 | 0.07049 [0.02232, 0.1443] (4) (out floor) | 0.6357 [0.5873, 0.7034] (4) (out floor) | 0.5524 [0.5148, 0.635] (4) (out floor) | -0.01348 [-0.05573, 0.06773] (4) |

### act:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 279.18 | 279.3 | 332.29 | 335.7 | -4.223 [-11.45, -0.6329] (4) (out floor) | 52.71 [51.62, 53.67] (4) (out floor) | 56.93 [54.31, 63.07] (4) (out floor) | 0.2363 [-0.8993, 1.917] (4) |

### act:l2d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 2.9436 | 2.947 | 3.4649 | 3.4952 | -0.03933 [-0.1126, -0.001874] (4) (out floor) | 0.5156 [0.5041, 0.529] (4) (out floor) | 0.5549 [0.5309, 0.6167] (4) (out floor) | 0.004128 [-0.009392, 0.0227] (4) |

### act:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.4943 | 1.4919 | 1.4351 | 1.4293 | 0.004825 [-0.006549, 0.01867] (8) (in floor) | -0.05873 [-0.07292, 0.2386] (8) (out floor) | -0.06534 [-0.07449, 0.2275] (8) (out floor) | 0.001087 [-0.02516, 0.2936] (8) |
| miss1 | 4/4/4/4 | 1.4831 | 1.4744 | 1.4127 | 1.4189 | -0.009546 [-0.0104, 0.006856] (4) (in floor) | -0.06749 [-0.07748, -0.06265] (4) (out floor) | -0.06536 [-0.0695, -0.05224] (4) (out floor) | -0.01107 [-0.01395, 0.01005] (4) |
| rs | 8/8/8/8 | 1.4697 | 1.4766 | 1.4063 | 1.4027 | 0.003591 [-0.01805, 0.01905] (8) (in floor) | -0.06386 [-0.07175, -0.05235] (8) (out floor) | -0.06526 [-0.08457, -0.03973] (8) (out floor) | 0.004988 [-0.005558, 0.02343] (8) |

### all:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.6209e+05 | 1.6266e+05 | 1.6191e+05 | 1.6252e+05 | -252.3 [-1618, 700.3] (8) (in floor) | -92.2 [-1017, 1305] (8) (in floor) | 506.6 [-1174, 2685] (8) (in floor) | 643.7 [-723.2, 2389] (8) |
| rs | 8/8/8/8 | 1.6533e+05 | 1.6513e+05 | 1.6528e+05 | 1.6545e+05 | -288.5 [-581.2, 397.7] (8) (in floor) | 149.1 [-844.4, 726.1] (8) (in floor) | 74.76 [-622.1, 1212] (8) (in floor) | -36.31 [-1352, 2392] (8) |

### all:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 63349 | 63450 | 66737 | 67128 | -346.1 [-985.2, 144.2] (8) (in floor) | 3334 [-1.228e+04, 3963] (8) (out floor) | 3778 [-1.164e+04, 4191] (8) (out floor) | -49.88 [-1.548e+04, 1078] (8) |
| miss1 | 4/4/4/4 | 63950 | 64299 | 67899 | 67702 | 347.4 [-419.2, 407.9] (4) (in floor) | 3797 [3611, 4321] (4) (out floor) | 3802 [3209, 4031] (4) (out floor) | 439.1 [-488.4, 614.8] (4) |
| rs | 8/8/8/8 | 64152 | 63851 | 67787 | 68095 | -292.4 [-1109, 666.7] (8) (in floor) | 3708 [3130, 4002] (8) (out floor) | 3899 [2669, 4917] (8) (out floor) | -209.8 [-1002, 238.5] (8) |

### all:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 120.24 | 120.6 | 130.11 | 130.49 | -0.4175 [-1.142, 0.9231] (4) (in floor) | 9.825 [9.205, 10.2] (4) (out floor) | 10.24 [8.282, 11.34] (4) (out floor) | 0.3849 [-1.152, 0.9567] (4) |

### all:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 92.732 | 93.826 | 112.47 | 118.77 | -6.299 [-13.25, -3.56] (4) (out floor) | 19.61 [13.82, 21.39] (4) (out floor) | 25.91 [24.95, 27.07] (4) (out floor) | 0.9665 [-0.02763, 1.732] (4) |

### all:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 59467 | 59554 | 59356 | 59589 | -237.6 [-428.5, 253] (8) (in floor) | -18.95 [-734, 393.3] (8) (in floor) | 149.3 [-635.4, 561.8] (8) (in floor) | 161.9 [-497.5, 801.5] (8) |

### all:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 94638 | 94641 | 95738 | 95930 | -175.5 [-233.1, -154.7] (8) (out floor) | 1089 [976, 1203] (8) (out floor) | 1274 [1209, 1372] (8) (out floor) | -5.55 [-96.71, 86.61] (8) |
| miss1 | 4/4/4/4 | 94808 | 94778 | 95907 | 96047 | -130.8 [-183.7, -126.7] (4) (in floor) | 1092 [1000, 1140] (4) (out floor) | 1238 [1131, 1291] (4) (out floor) | -33.85 [-136.1, 15.53] (4) |
| rs | 8/8/8/8 | 94283 | 94292 | 95421 | 95562 | -163.7 [-336.4, -91.46] (8) (out floor) | 1102 [908.2, 1233] (8) (out floor) | 1246 [1177, 1506] (8) (out floor) | 10.91 [-65.28, 133.5] (8) |

### all:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.36738 | 0.36712 | 0.36705 | 0.36663 | 0.0006613 [-0.003481, 0.001106] (8) (in floor) | -0.0005318 [-0.003244, 0.00221] (8) (in floor) | -0.000327 [-0.00435, 0.001377] (8) (in floor) | 0.0003114 [-0.003318, 0.001771] (8) |

### all:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1624.9 | 1622.5 | 1704.5 | 1699 | 3.975 [-0.1026, 11.53] (4) (in floor) | 78.77 [75.9, 86.37] (4) (out floor) | 73.84 [69.68, 83.06] (4) (out floor) | -3.125 [-5.017, 6.622] (4) |

### all:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 279.22 | 279.33 | 332.32 | 335.73 | -4.223 [-11.45, -0.6338] (4) (out floor) | 52.71 [51.62, 53.67] (4) (out floor) | 56.93 [54.31, 63.07] (4) (out floor) | 0.2343 [-0.8969, 1.918] (4) |

### all:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.4941 | 1.4916 | 1.4348 | 1.4291 | 0.004803 [-0.006532, 0.01867] (8) (in floor) | -0.0587 [-0.0729, 0.2385] (8) (out floor) | -0.0653 [-0.07448, 0.2274] (8) (out floor) | 0.001088 [-0.02516, 0.2935] (8) |
| miss1 | 4/4/4/4 | 1.4828 | 1.4741 | 1.4125 | 1.4187 | -0.009536 [-0.01041, 0.006856] (4) (in floor) | -0.06748 [-0.07743, -0.06262] (4) (out floor) | -0.06534 [-0.06948, -0.05223] (4) (out floor) | -0.01108 [-0.0139, 0.01004] (4) |
| rs | 8/8/8/8 | 1.4702 | 1.4771 | 1.4068 | 1.4033 | 0.00352 [-0.01894, 0.0188] (8) (in floor) | -0.06395 [-0.07165, -0.05226] (8) (out floor) | -0.06519 [-0.08366, -0.03955] (8) (out floor) | 0.005321 [-0.005653, 0.02337] (8) |


## CPU per op (cpu_ns_per_op, ns), rounds kept

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| none | 4/4/4/4 | 52591 | 52353 | 53867 | 53960 | 26.4 [-426, 688.8] (4) (in floor) | 1276 [847, 1845] (4) (out floor) | 1420 [372.5, 1716] (4) (out floor) | 27.44 [-585.6, 55.46] (4) |
| hwc | 8/8/8/8 | 52143 | 52287 | 53452 | 53721 | -237.4 [-1044, 823.8] (8) (in floor) | 1380 [-4154, 2019] (8) (out floor) | 1560 [-3317, 2083] (8) (out floor) | 45.01 [-5053, 1191] (8) |
| rs | 8/8/8/8 | 54619 | 54478 | 55767 | 55690 | 5.152 [-259, 450.1] (8) (in floor) | 1204 [794.5, 1862] (8) (out floor) | 982.5 [753.1, 2121] (8) (out floor) | -203 [-1039, 781.4] (8) |
| miss1 | 4/4/4/4 | 52674 | 52932 | 54057 | 53842 | 339.5 [-192.7, 543.4] (4) (in floor) | 1245 [950.7, 2053] (4) (out floor) | 1168 [440.8, 1687] (4) (out floor) | 297.6 [-269.2, 605.2] (4) |


## Counters (perf stat), per op, rounds kept

### act:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.2497e+05 | 1.2447e+05 | 1.2442e+05 | 1.2411e+05 | 633 [-2779, 1019] (8) (in floor) | -378.1 [-3102, 2347] (8) (in floor) | -653.7 [-1309, 1739] (8) (in floor) | -118.7 [-3118, 2336] (8) |
| rs | 8/8/8/8 | 1.2591e+05 | 1.2651e+05 | 1.2532e+05 | 1.2537e+05 | -364 [-725.2, 2370] (8) (in floor) | -290.2 [-1335, 779.8] (8) (in floor) | -360.2 [-2588, 1102] (8) (in floor) | 655.7 [-970.4, 1207] (8) |

### act:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 63336 | 63437 | 66723 | 67115 | -347.1 [-984.7, 144.9] (8) (in floor) | 3334 [-1.228e+04, 3961] (8) (out floor) | 3778 [-1.164e+04, 4191] (8) (out floor) | -49.84 [-1.548e+04, 1077] (8) |
| miss1 | 4/4/4/4 | 63937 | 64286 | 67886 | 67689 | 347.8 [-419, 407.4] (4) (in floor) | 3796 [3611, 4321] (4) (out floor) | 3802 [3208, 4030] (4) (out floor) | 438.5 [-488.9, 616.5] (4) |
| rs | 8/8/8/8 | 64060 | 63761 | 67698 | 67999 | -300.9 [-1095, 741.2] (8) (in floor) | 3677 [3127, 3996] (8) (out floor) | 3896 [2661, 4848] (8) (out floor) | -215.4 [-1003, 246.7] (8) |

### act:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 120.23 | 120.59 | 130.1 | 130.48 | -0.4172 [-1.142, 0.9225] (4) (in floor) | 9.825 [9.204, 10.2] (4) (out floor) | 10.24 [8.281, 11.34] (4) (out floor) | 0.3855 [-1.153, 0.9558] (4) |

### act:dram_refill_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1.2677 | 1.2724 | 1.3566 | 1.3585 | -0.002497 [-0.009298, 0.01141] (4) (in floor) | 0.08829 [0.08156, 0.09178] (4) (out floor) | 0.09079 [0.07015, 0.1011] (4) (out floor) | 0.003883 [-0.01109, 0.01191] (4) |

### act:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 92.718 | 93.813 | 112.46 | 118.76 | -6.299 [-13.25, -3.559] (4) (out floor) | 19.61 [13.82, 21.39] (4) (out floor) | 25.91 [24.95, 27.07] (4) (out floor) | 0.9664 [-0.02903, 1.734] (4) |

### act:dtlb_l1_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 0.97804 | 0.98985 | 1.1725 | 1.2365 | -0.06401 [-0.1358, -0.03545] (4) (out floor) | 0.1932 [0.1328, 0.2129] (4) (out floor) | 0.2572 [0.2483, 0.2686] (4) (out floor) | 0.01053 [0.001092, 0.01817] (4) |

### act:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 42153 | 41794 | 41967 | 41625 | 449.8 [-1984, 1055] (8) (out floor) | -72.01 [-2121, 806.7] (8) (in floor) | -485.8 [-871.9, 466.9] (8) (in floor) | -196.6 [-2373, 365.3] (8) |

### act:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 94636 | 94640 | 95736 | 95929 | -175.5 [-233, -154.7] (8) (out floor) | 1089 [975.9, 1203] (8) (out floor) | 1274 [1209, 1371] (8) (out floor) | -5.589 [-96.53, 86.69] (8) |
| miss1 | 4/4/4/4 | 94807 | 94776 | 95906 | 96045 | -130.8 [-183.6, -126.8] (4) (in floor) | 1092 [1000, 1140] (4) (out floor) | 1238 [1131, 1291] (4) (out floor) | -33.84 [-136.2, 15.53] (4) |
| rs | 8/8/8/8 | 94123 | 94110 | 95240 | 95385 | -161.4 [-237.5, -79.29] (8) (out floor) | 1082 [1034, 1158] (8) (out floor) | 1239 [1154, 1351] (8) (out floor) | 4.142 [-72.06, 16.79] (8) |

### act:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.33769 | 0.33575 | 0.33708 | 0.33551 | 0.001708 [-0.008474, 0.005838] (8) (in floor) | -0.001893 [-0.008696, 0.004033] (8) (in floor) | -0.002758 [-0.006818, 0.003079] (8) (in floor) | -0.001941 [-0.01088, 0.00216] (8) |

### act:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1624.9 | 1622.4 | 1704.5 | 1699 | 3.975 [-0.1045, 11.53] (4) (in floor) | 78.76 [75.9, 86.37] (4) (out floor) | 73.84 [69.68, 83.06] (4) (out floor) | -3.127 [-5.017, 6.625] (4) |

### act:l1d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 17.128 | 17.117 | 17.773 | 17.69 | 0.07049 [0.02232, 0.1443] (4) (out floor) | 0.6357 [0.5873, 0.7034] (4) (out floor) | 0.5524 [0.5148, 0.635] (4) (out floor) | -0.01348 [-0.05573, 0.06773] (4) |

### act:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 279.18 | 279.3 | 332.29 | 335.7 | -4.223 [-11.45, -0.6329] (4) (out floor) | 52.71 [51.62, 53.67] (4) (out floor) | 56.93 [54.31, 63.07] (4) (out floor) | 0.2363 [-0.8993, 1.917] (4) |

### act:l2d_miss_pki

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 2.9436 | 2.947 | 3.4649 | 3.4952 | -0.03933 [-0.1126, -0.001874] (4) (out floor) | 0.5156 [0.5041, 0.529] (4) (out floor) | 0.5549 [0.5309, 0.6167] (4) (out floor) | 0.004128 [-0.009392, 0.0227] (4) |

### act:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.4943 | 1.4919 | 1.4351 | 1.4293 | 0.004825 [-0.006549, 0.01867] (8) (in floor) | -0.05873 [-0.07292, 0.2386] (8) (out floor) | -0.06534 [-0.07449, 0.2275] (8) (out floor) | 0.001087 [-0.02516, 0.2936] (8) |
| miss1 | 4/4/4/4 | 1.4831 | 1.4744 | 1.4127 | 1.4189 | -0.009546 [-0.0104, 0.006856] (4) (in floor) | -0.06749 [-0.07748, -0.06265] (4) (out floor) | -0.06536 [-0.0695, -0.05224] (4) (out floor) | -0.01107 [-0.01395, 0.01005] (4) |
| rs | 8/8/8/8 | 1.4697 | 1.4766 | 1.4063 | 1.4027 | 0.003591 [-0.01805, 0.01905] (8) (in floor) | -0.06386 [-0.07175, -0.05235] (8) (out floor) | -0.06526 [-0.08457, -0.03973] (8) (out floor) | 0.004988 [-0.005558, 0.02343] (8) |

### all:cycles:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.6209e+05 | 1.6266e+05 | 1.6191e+05 | 1.6252e+05 | -252.3 [-1618, 700.3] (8) (in floor) | -92.2 [-1017, 1305] (8) (in floor) | 506.6 [-1174, 2685] (8) (in floor) | 643.7 [-723.2, 2389] (8) |
| rs | 8/8/8/8 | 1.6533e+05 | 1.6513e+05 | 1.6528e+05 | 1.6545e+05 | -288.5 [-581.2, 397.7] (8) (in floor) | 149.1 [-844.4, 726.1] (8) (in floor) | 74.76 [-622.1, 1212] (8) (in floor) | -36.31 [-1352, 2392] (8) |

### all:cycles:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 63349 | 63450 | 66737 | 67128 | -346.1 [-985.2, 144.2] (8) (in floor) | 3334 [-1.228e+04, 3963] (8) (out floor) | 3778 [-1.164e+04, 4191] (8) (out floor) | -49.88 [-1.548e+04, 1078] (8) |
| miss1 | 4/4/4/4 | 63950 | 64299 | 67899 | 67702 | 347.4 [-419.2, 407.9] (4) (in floor) | 3797 [3611, 4321] (4) (out floor) | 3802 [3209, 4031] (4) (out floor) | 439.1 [-488.4, 614.8] (4) |
| rs | 8/8/8/8 | 64152 | 63851 | 67787 | 68095 | -292.4 [-1109, 666.7] (8) (in floor) | 3708 [3130, 4002] (8) (out floor) | 3899 [2669, 4917] (8) (out floor) | -209.8 [-1002, 238.5] (8) |

### all:dram_refill

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 120.24 | 120.6 | 130.11 | 130.49 | -0.4175 [-1.142, 0.9231] (4) (in floor) | 9.825 [9.205, 10.2] (4) (out floor) | 10.24 [8.282, 11.34] (4) (out floor) | 0.3849 [-1.152, 0.9567] (4) |

### all:dtlb_l1_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 92.732 | 93.826 | 112.47 | 118.77 | -6.299 [-13.25, -3.56] (4) (out floor) | 19.61 [13.82, 21.39] (4) (out floor) | 25.91 [24.95, 27.07] (4) (out floor) | 0.9665 [-0.02763, 1.732] (4) |

### all:instructions:k

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 59467 | 59554 | 59356 | 59589 | -237.6 [-428.5, 253] (8) (in floor) | -18.95 [-734, 393.3] (8) (in floor) | 149.3 [-635.4, 561.8] (8) (in floor) | 161.9 [-497.5, 801.5] (8) |

### all:instructions:u

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 94638 | 94641 | 95738 | 95930 | -175.5 [-233.1, -154.7] (8) (out floor) | 1089 [976, 1203] (8) (out floor) | 1274 [1209, 1372] (8) (out floor) | -5.55 [-96.71, 86.61] (8) |
| miss1 | 4/4/4/4 | 94808 | 94778 | 95907 | 96047 | -130.8 [-183.7, -126.7] (4) (in floor) | 1092 [1000, 1140] (4) (out floor) | 1238 [1131, 1291] (4) (out floor) | -33.85 [-136.1, 15.53] (4) |
| rs | 8/8/8/8 | 94283 | 94292 | 95421 | 95562 | -163.7 [-336.4, -91.46] (8) (out floor) | 1102 [908.2, 1233] (8) (out floor) | 1246 [1177, 1506] (8) (out floor) | 10.91 [-65.28, 133.5] (8) |

### all:k_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 0.36738 | 0.36712 | 0.36705 | 0.36663 | 0.0006613 [-0.003481, 0.001106] (8) (in floor) | -0.0005318 [-0.003244, 0.00221] (8) (in floor) | -0.000327 [-0.00435, 0.001377] (8) (in floor) | 0.0003114 [-0.003318, 0.001771] (8) |

### all:l1d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 1624.9 | 1622.5 | 1704.5 | 1699 | 3.975 [-0.1026, 11.53] (4) (in floor) | 78.77 [75.9, 86.37] (4) (out floor) | 73.84 [69.68, 83.06] (4) (out floor) | -3.125 [-5.017, 6.622] (4) |

### all:l2d_miss

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| miss1 | 4/4/4/4 | 279.22 | 279.33 | 332.32 | 335.73 | -4.223 [-11.45, -0.6338] (4) (out floor) | 52.71 [51.62, 53.67] (4) (out floor) | 56.93 [54.31, 63.07] (4) (out floor) | 0.2343 [-0.8969, 1.918] (4) |

### all:u_ipc

| mode | n per arm | uring | uring2 | portable | portable-base | portable - portable-base | portable - uring | portable-base - uring | floor uring2 - uring |
|---|---|---|---|---|---|---|---|---|---|
| hwc | 8/8/8/8 | 1.4941 | 1.4916 | 1.4348 | 1.4291 | 0.004803 [-0.006532, 0.01867] (8) (in floor) | -0.0587 [-0.0729, 0.2385] (8) (out floor) | -0.0653 [-0.07448, 0.2274] (8) (out floor) | 0.001088 [-0.02516, 0.2935] (8) |
| miss1 | 4/4/4/4 | 1.4828 | 1.4741 | 1.4125 | 1.4187 | -0.009536 [-0.01041, 0.006856] (4) (in floor) | -0.06748 [-0.07743, -0.06262] (4) (out floor) | -0.06534 [-0.06948, -0.05223] (4) (out floor) | -0.01108 [-0.0139, 0.01004] (4) |
| rs | 8/8/8/8 | 1.4702 | 1.4771 | 1.4068 | 1.4033 | 0.00352 [-0.01894, 0.0188] (8) (in floor) | -0.06395 [-0.07165, -0.05226] (8) (out floor) | -0.06519 [-0.08366, -0.03955] (8) (out floor) | 0.005321 [-0.005653, 0.02337] (8) |


## Sampled against counted, rs runs (user [.] rows, all vCPUs, per op)

| run | arm | slot | event | sampled | counted | ratio |
|---|---|---|---|---|---|---|
| 197 | uring2 | 2 | cycles:u | 62362 | 64064 | 0.973 |
| 197 | uring2 | 2 | instructions:u | 93186 | 94274 | 0.988 |
| 198 | portable | 2 | cycles:u | 65128 | 67315 | 0.968 |
| 198 | portable | 2 | instructions:u | 94318 | 95421 | 0.988 |
| 199 | portable-base | 2 | cycles:u | 65826 | 67863 | 0.970 |
| 199 | portable-base | 2 | instructions:u | 94628 | 95587 | 0.990 |
| 200 | uring | 2 | cycles:u | 63020 | 64186 | 0.982 |
| 200 | uring | 2 | instructions:u | 93130 | 94339 | 0.987 |
| 205 | portable-base | 4 | cycles:u | 68025 | 68412 | 0.994 |
| 205 | portable-base | 4 | instructions:u | 94415 | 95541 | 0.988 |
| 206 | uring | 4 | cycles:u | 63908 | 64438 | 0.992 |
| 206 | uring | 4 | instructions:u | 93412 | 94330 | 0.990 |
| 207 | uring2 | 4 | cycles:u | 62514 | 63437 | 0.985 |
| 207 | uring2 | 4 | instructions:u | 93350 | 94346 | 0.989 |
| 208 | portable | 4 | cycles:u | 62387 | 68228 | 0.914 |
| 208 | portable | 4 | instructions:u | 89107 | 95449 | 0.934 |
| 221 | portable | 8 | cycles:u | 66729 | 67862 | 0.983 |
| 221 | portable | 8 | instructions:u | 94476 | 95422 | 0.990 |
| 222 | uring2 | 8 | cycles:u | 62352 | 64256 | 0.970 |
| 222 | uring2 | 8 | instructions:u | 93297 | 94270 | 0.990 |
| 223 | uring | 8 | cycles:u | 63228 | 64274 | 0.984 |
| 223 | uring | 8 | instructions:u | 93009 | 94261 | 0.987 |
| 224 | portable-base | 8 | cycles:u | 65794 | 68103 | 0.966 |
| 224 | portable-base | 8 | instructions:u | 94461 | 95583 | 0.988 |
| 229 | uring2 | 10 | cycles:u | 62648 | 63725 | 0.983 |
| 229 | uring2 | 10 | instructions:u | 93127 | 94260 | 0.988 |
| 230 | portable | 10 | cycles:u | 66526 | 67600 | 0.984 |
| 230 | portable | 10 | instructions:u | 94155 | 95360 | 0.987 |
| 231 | portable-base | 10 | cycles:u | 67536 | 68709 | 0.983 |
| 231 | portable-base | 10 | instructions:u | 94573 | 95633 | 0.989 |
| 232 | uring | 10 | cycles:u | 61700 | 63793 | 0.967 |
| 232 | uring | 10 | instructions:u | 93201 | 94126 | 0.990 |
| 245 | uring | 14 | cycles:u | 62561 | 63643 | 0.983 |
| 245 | uring | 14 | instructions:u | 93213 | 94336 | 0.988 |
| 246 | portable-base | 14 | cycles:u | 67327 | 68149 | 0.988 |
| 246 | portable-base | 14 | instructions:u | 94460 | 95513 | 0.989 |
| 247 | portable | 14 | cycles:u | 66958 | 67645 | 0.990 |
| 247 | portable | 14 | instructions:u | 94408 | 95420 | 0.989 |
| 248 | uring2 | 14 | cycles:u | 62666 | 63882 | 0.981 |
| 248 | uring2 | 14 | instructions:u | 93219 | 94328 | 0.988 |
| 253 | portable | 16 | cycles:u | 66672 | 67744 | 0.984 |
| 253 | portable | 16 | instructions:u | 94209 | 95353 | 0.988 |
| 254 | uring2 | 16 | cycles:u | 63122 | 63821 | 0.989 |
| 254 | uring2 | 16 | instructions:u | 93227 | 94300 | 0.989 |
| 255 | uring | 16 | cycles:u | 62621 | 64119 | 0.977 |
| 255 | uring | 16 | instructions:u | 93126 | 94292 | 0.988 |
| 256 | portable-base | 16 | cycles:u | 65975 | 68087 | 0.969 |
| 256 | portable-base | 16 | instructions:u | 94466 | 95535 | 0.989 |
| 269 | portable-base | 20 | cycles:u | 66155 | 67164 | 0.985 |
| 269 | portable-base | 20 | instructions:u | 94391 | 95519 | 0.988 |
| 270 | uring | 20 | cycles:u | 63199 | 64495 | 0.980 |
| 270 | uring | 20 | instructions:u | 92980 | 94274 | 0.986 |
| 271 | uring2 | 20 | cycles:u | 62920 | 63958 | 0.984 |
| 271 | uring2 | 20 | instructions:u | 93364 | 94287 | 0.990 |
| 272 | portable | 20 | cycles:u | 66722 | 67830 | 0.984 |
| 272 | portable | 20 | instructions:u | 94154 | 95182 | 0.989 |
| 277 | uring | 22 | cycles:u | 62737 | 64079 | 0.979 |
| 277 | uring | 22 | instructions:u | 93056 | 94272 | 0.987 |
| 278 | portable-base | 22 | cycles:u | 66384 | 67630 | 0.982 |
| 278 | portable-base | 22 | instructions:u | 94535 | 95583 | 0.989 |
| 279 | portable | 22 | cycles:u | 65869 | 67904 | 0.970 |
| 279 | portable | 22 | instructions:u | 94266 | 95421 | 0.988 |
| 280 | uring2 | 22 | cycles:u | 62687 | 63768 | 0.983 |
| 280 | uring2 | 22 | instructions:u | 93278 | 94296 | 0.989 |

Every rs run's sampled user total is within 10% of its counted total.


## User instructions:u per op by role, rs rounds kept: 8 (slots 2,4,8,10,14,16,20,22)

counted instructions:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round -166, -91, -161, -273, -93, -182, -336, -162; portable - uring per round 1082, 1120, 1161, 1233, 1085, 1061, 908, 1149; portable-base - uring per round 1248, 1211, 1322, 1506, 1177, 1243, 1245, 1311; uring2 - uring per round -65, 16, 9, 133, -8, 8, 13, 24

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 498 | 484 | 380 | 366 | -29, -80, 85, -30, 38, -19, 47, 123 (9) | -136, -130, -22, -99, -174, -80, -80, -13 (-90) | -107, -50, -107, -69, -212, -61, -127, -136 (-107) | -57, -28, 179, 19, -37, 47, 66, -75 | 179 |
| app: bench-server | 465 | 451 | 390 | 357 | 37, 34, 85, 132, -19, -10, 28, 18 (31) | -117, -8, -22, -52, -108, -109, 33, -70 (-61) | -155, -42, -107, -184, -89, -99, 5, -89 (-94) | 19, 37, -18, 19, 38, -38, 113, -75 | 113 |
| driver: clock | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -9, 0, 0, 0 (0) | 0, 0, 0, 0, -9, 0, 0, 0 (0) | 0, 0, 0, 0, 9, 0, 9, 9 | 9 |
| driver: completion | 732 | 752 | 1269 | 1567 | -288, -331, -354, -253, -211, -410, -220, -164 (-270) * | 503, 525, 533, 596, 504, 531, 618, 655 (532) * | 792, 857, 887, 849, 714, 942, 838, 819 (843) * | -66, 66, 11, 19, 76, 141, 38, 10 | 141 |
| driver: loop | 455 | 484 | 399 | 466 | -153, -23, -58, -11, -67, -0, -76, -153 (-62) | -99, -74, -13, 5, -79, -118, -61, -80 (-77) | 55, -51, 44, 16, -12, -117, 16, 73 (16) | -10, 56, 132, 19, -37, -10, 19, 19 | 132 |
| driver: other ringline | 1446 | 1507 | 1374 | 1238 | 169, 181, 169, 14, 18, 103, 369, 179 (169) * | -162, -66, -37, -165, -49, -78, 113, -105 (-72) | -331, -247, -206, -180, -66, -181, -256, -284 (-226) * | -1, 28, -54, 84, 38, 9, 124, 77 | 124 |
| driver: send | 1212 | 1259 | 1835 | 1888 | -118, -129, 35, -92, 36, -163, 46, -203 (-105) | 566, 517, 635, 468, 700, 509, 728, 727 (601) * | 684, 646, 600, 560, 664, 672, 683, 930 (668) * | -85, 75, 40, 47, -46, -19, 86, 142 | 142 |
| other | 2849 | 2798 | 3091 | 3093 | -101, -250, 90, 122, -127, -69, -193, 166 (-85) | 432, -21, 306, 295, 274, 185, 19, 255 (264) | 533, 229, 216, 173, 400, 254, 212, 89 (222) * | 83, -38, -117, 75, -140, 55, -184, 182 | 184 |
| other dso: [vdso] | 0 | 0 | 10 | 0 | 10, 0, 0, 19, 29, 19, -10, 0 (5) | 10, 0, 0, 19, 29, 10, 10, 0 (10) | 0, 0, 0, 0, 0, -9, 19, 0 (0) | 0, 0, 0, 9, 0, -0, 0, 9 | 9 |
| other dso: libngtcp2_crypto_gnutls.so.8.2.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| payload: cipher | 83022 | 82977 | 82964 | 82987 | 208, -4560, -99, -346, 387, 190, -131, -212 (-115) | 97, -5083, 158, -91, 162, 137, -211, 15 (56) | -110, -523, 257, 255, -225, -54, -80, 227 (-67) | 88, -407, 167, -204, 321, -102, 156, 97 | 407 |
| payload: tls record | 2525 | 2456 | 2509 | 2509 | -43, -149, 62, 28, -136, 102, -98, -23 (-33) | 95, 36, -69, -21, -53, 96, 4, -175 (-8) | 137, 185, -131, -49, 83, -7, 102, -152 (38) | 84, 150, -52, -160, -215, 18, -44, -175 | 215 |
| driver: completion + loop | 1183 | 1259 | 1668 | 2051 | -441, -354, -412, -264, -278, -411, -297, -317 (-336) * | 405, 451, 520, 601, 424, 414, 557, 576 (485) * | 846, 806, 932, 865, 702, 825, 854, 893 (850) * | -76, 122, 143, 37, 38, 131, 58, 30 | 143 |
| total sampled user | 93128 | 93253 | 94237 | 94464 | -310, -5308, 15, -418, -52, -257, -238, -269 (-263) | 1188, -4305, 1467, 954, 1195, 1082, 1174, 1210 (1181) | 1498, 1003, 1452, 1372, 1247, 1339, 1411, 1479 (1392) * | 56, -62, 288, -73, 6, 101, 384, 222 | 384 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, kept rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 0 | 0 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 0 | 229 | -219, -229, -267, -229, -219, -238, -276, -228 (-229) | 0 |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 47 | 42 | 257 | 57 | 199, 221, 181, 133, 171, 181, 228, 238 (190) | 28 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::handle_completion` | driver: completion | 0 | 0 | 371 | 562 | -153, -212, -191, -164, -172, -219, -124, -220 (-181) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 162 | 24 | 123, 133, 143, 161, 133, 152, 123, 190 (138) | 0 |
| worker | bench-server | `<ringline_tls::conn::UnbufferedConnectionCommon<ringline_tls::server::server_conn::ServerConnectionData>>::pro` | payload: tls record | 512 | 512 | 485 | 533 | -125, -57, -67, 8, -58, -29, -67, -67 (-62) | 94 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | 62 | -67, -67, -48, -57, -57, -86, -67, -48 (-62) | 0 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 249 | 268 | 356 | 414 | -48, -23, 28, -135, -57, -19, -76, -172 (-53) | 94 |
| worker | bench-server | `<ringline::connection::ConnectionTable>::get_mut` | driver: other ringline | 5 | 9 | 62 | 14 | 47, 62, 48, 57, 57, 48, 76, 38 (52) | 19 |
| worker | bench-server | `aws_lc_0_47_0_aes_hw_ctr32_encrypt_blocks` | payload: cipher | 502 | 493 | 452 | 505 | 75, 20, -125, 55, -77, -29, -86, -67 (-48) | 66 |
| worker | libc.so.6 | `0x0000000000162a86` | other | 117 | 89 | 152 | 86 | 114, 41, 38, 104, 105, 38, 38, -29 (40) | 141 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 142 | 181 | -67, -46, -67, -29, -10, -95, -0, -19 (-38) | 0 |
| worker | bench-server | `<bench_server::run_ringline::EchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accept::{closur` | app: bench-server | 460 | 441 | 383 | 352 | 37, 44, 85, 122, -29, -19, 38, -1 (37) | 104 |
| worker | bench-server | `ringline::tls::unbuffered::encrypt_chunk` | payload: tls record | 305 | 258 | 261 | 238 | 38, -6, 95, 37, 9, 66, 57, -38 (37) | 93 |
| worker | libc.so.6 | `0x00000000001629ee` | other | 103 | 122 | 90 | 124 | -29, -43, 9, -20, -0, -48, -38, -48 (-33) | 75 |
| worker | bench-server | `<alloc::collections::vec_deque::VecDeque<ringline::backend::portable::driver::PendingSend>>::push_back_mut` | driver: send | 0 | 0 | 219 | 214 | -29, 23, 38, -1, 66, -38, 76, 38 (30) | 0 |
| worker | libc.so.6 | `0x0000000000162a7c` | other | 75 | 61 | 90 | 62 | 28, -4, -0, 66, 57, 28, 76, -10 (28) | 141 |
| worker | bench-server | `aws_lc_0_47_0_aesni_gcm_encrypt` | payload: cipher | 399 | 380 | 342 | 357 | 75, -68, -39, 8, 85, -19, -29, -39 (-24) | 94 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 152 | 171 | -29, -56, 9, -29, -19, 9, -0, -38 (-24) | 0 |
| worker | libc.so.6 | `0x00000000001629f3` | other | 113 | 127 | 100 | 119 | -19, 41, 9, -39, 19, -29, -67, -48 (-24) | 122 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::wait_for_io` | driver: loop | 0 | 0 | 0 | 29 | -38, -19, -19, -10, -10, -29, -29, -38 (-24) | 0 |
| worker | libc.so.6 | `cfree` | allocator | 202 | 197 | 115 | 105 | 9, 12, -29, 47, 57, -29, 28, 142 (20) | 56 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 208 | 229 | -0, 6, 19, -10, -48, -29, -57, -48 (-20) | 0 |
| worker | libc.so.6 | `0x00000000001629e4` | other | 103 | 94 | 76 | 105 | -48, 5, -0, -96, -0, -19, -38, -19 (-19) | 47 |
| worker | bench-server | `aead_aes_gcm_tls13_seal_scatter` | payload: cipher | 89 | 80 | 55 | 81 | -67, -3, -0, -0, -38, -19, -29, -19 (-19) | 28 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::wake_writable` | driver: loop | 0 | 0 | 38 | 43 | -38, 25, -10, -29, -38, 9, -29, 9 (-19) | 0 |
| worker | bench-server | `<ringline_tls::conn::ConnectionCore<ringline_tls::server::server_conn::ServerConnectionData>>::deframe` | payload: tls record | 61 | 70 | 86 | 67 | 38, 14, -0, 19, 19, 19, 9, 19 (19) | 28 |
| worker | bench-server | `aws_lc_0_47_0_aesni_gcm_decrypt` | payload: cipher | 131 | 141 | 120 | 133 | -29, -17, -10, -48, -10, -0, -19, -38 (-18) | 38 |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 238 | 219 | 38, 16, 19, 56, -0, -0, 38, 9 (17) | 0 |
| worker | bench-server | `ringline::tls::backend_portable_uring::encrypt_to_chunks` | payload: tls record | 0 | 0 | 67 | 81 | -0, -14, -19, -29, -38, -19, 9, -10 (-17) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::mark_send_dirty` | driver: other ringline | 0 | 0 | 74 | 95 | -19, -14, -0, 19, -38, 28, -19, -19 (-16) | 0 |

## User instructions:u per op by role, rs rounds all: 8 (slots 2,4,8,10,14,16,20,22)

counted instructions:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round -166, -91, -161, -273, -93, -182, -336, -162; portable - uring per round 1082, 1120, 1161, 1233, 1085, 1061, 908, 1149; portable-base - uring per round 1248, 1211, 1322, 1506, 1177, 1243, 1245, 1311; uring2 - uring per round -65, 16, 9, 133, -8, 8, 13, 24

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 498 | 484 | 380 | 366 | -29, -80, 85, -30, 38, -19, 47, 123 (9) | -136, -130, -22, -99, -174, -80, -80, -13 (-90) | -107, -50, -107, -69, -212, -61, -127, -136 (-107) | -57, -28, 179, 19, -37, 47, 66, -75 | 179 |
| app: bench-server | 465 | 451 | 390 | 357 | 37, 34, 85, 132, -19, -10, 28, 18 (31) | -117, -8, -22, -52, -108, -109, 33, -70 (-61) | -155, -42, -107, -184, -89, -99, 5, -89 (-94) | 19, 37, -18, 19, 38, -38, 113, -75 | 113 |
| driver: clock | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, -9, 0, 0, 0 (0) | 0, 0, 0, 0, -9, 0, 0, 0 (0) | 0, 0, 0, 0, 9, 0, 9, 9 | 9 |
| driver: completion | 732 | 752 | 1269 | 1567 | -288, -331, -354, -253, -211, -410, -220, -164 (-270) * | 503, 525, 533, 596, 504, 531, 618, 655 (532) * | 792, 857, 887, 849, 714, 942, 838, 819 (843) * | -66, 66, 11, 19, 76, 141, 38, 10 | 141 |
| driver: loop | 455 | 484 | 399 | 466 | -153, -23, -58, -11, -67, -0, -76, -153 (-62) | -99, -74, -13, 5, -79, -118, -61, -80 (-77) | 55, -51, 44, 16, -12, -117, 16, 73 (16) | -10, 56, 132, 19, -37, -10, 19, 19 | 132 |
| driver: other ringline | 1446 | 1507 | 1374 | 1238 | 169, 181, 169, 14, 18, 103, 369, 179 (169) * | -162, -66, -37, -165, -49, -78, 113, -105 (-72) | -331, -247, -206, -180, -66, -181, -256, -284 (-226) * | -1, 28, -54, 84, 38, 9, 124, 77 | 124 |
| driver: send | 1212 | 1259 | 1835 | 1888 | -118, -129, 35, -92, 36, -163, 46, -203 (-105) | 566, 517, 635, 468, 700, 509, 728, 727 (601) * | 684, 646, 600, 560, 664, 672, 683, 930 (668) * | -85, 75, 40, 47, -46, -19, 86, 142 | 142 |
| other | 2849 | 2798 | 3091 | 3093 | -101, -250, 90, 122, -127, -69, -193, 166 (-85) | 432, -21, 306, 295, 274, 185, 19, 255 (264) | 533, 229, 216, 173, 400, 254, 212, 89 (222) * | 83, -38, -117, 75, -140, 55, -184, 182 | 184 |
| other dso: [vdso] | 0 | 0 | 10 | 0 | 10, 0, 0, 19, 29, 19, -10, 0 (5) | 10, 0, 0, 19, 29, 10, 10, 0 (10) | 0, 0, 0, 0, 0, -9, 19, 0 (0) | 0, 0, 0, 9, 0, -0, 0, 9 | 9 |
| other dso: libngtcp2_crypto_gnutls.so.8.2.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| payload: cipher | 83022 | 82977 | 82964 | 82987 | 208, -4560, -99, -346, 387, 190, -131, -212 (-115) | 97, -5083, 158, -91, 162, 137, -211, 15 (56) | -110, -523, 257, 255, -225, -54, -80, 227 (-67) | 88, -407, 167, -204, 321, -102, 156, 97 | 407 |
| payload: tls record | 2525 | 2456 | 2509 | 2509 | -43, -149, 62, 28, -136, 102, -98, -23 (-33) | 95, 36, -69, -21, -53, 96, 4, -175 (-8) | 137, 185, -131, -49, 83, -7, 102, -152 (38) | 84, 150, -52, -160, -215, 18, -44, -175 | 215 |
| driver: completion + loop | 1183 | 1259 | 1668 | 2051 | -441, -354, -412, -264, -278, -411, -297, -317 (-336) * | 405, 451, 520, 601, 424, 414, 557, 576 (485) * | 846, 806, 932, 865, 702, 825, 854, 893 (850) * | -76, 122, 143, 37, 38, 131, 58, 30 | 143 |
| total sampled user | 93128 | 93253 | 94237 | 94464 | -310, -5308, 15, -418, -52, -257, -238, -269 (-263) | 1188, -4305, 1467, 954, 1195, 1082, 1174, 1210 (1181) | 1498, 1003, 1452, 1372, 1247, 1339, 1411, 1479 (1392) * | 56, -62, 288, -73, 6, 101, 384, 222 | 384 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, all rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 0 | 0 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 0 | 229 | -219, -229, -267, -229, -219, -238, -276, -228 (-229) | 0 |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 47 | 42 | 257 | 57 | 199, 221, 181, 133, 171, 181, 228, 238 (190) | 28 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::handle_completion` | driver: completion | 0 | 0 | 371 | 562 | -153, -212, -191, -164, -172, -219, -124, -220 (-181) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 162 | 24 | 123, 133, 143, 161, 133, 152, 123, 190 (138) | 0 |
| worker | bench-server | `<ringline_tls::conn::UnbufferedConnectionCommon<ringline_tls::server::server_conn::ServerConnectionData>>::pro` | payload: tls record | 512 | 512 | 485 | 533 | -125, -57, -67, 8, -58, -29, -67, -67 (-62) | 94 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | 62 | -67, -67, -48, -57, -57, -86, -67, -48 (-62) | 0 |
| worker | bench-server | `<ringline::runtime::send_completion::SendCompletions>::cancel` | driver: send | 249 | 268 | 356 | 414 | -48, -23, 28, -135, -57, -19, -76, -172 (-53) | 94 |
| worker | bench-server | `<ringline::connection::ConnectionTable>::get_mut` | driver: other ringline | 5 | 9 | 62 | 14 | 47, 62, 48, 57, 57, 48, 76, 38 (52) | 19 |
| worker | bench-server | `aws_lc_0_47_0_aes_hw_ctr32_encrypt_blocks` | payload: cipher | 502 | 493 | 452 | 505 | 75, 20, -125, 55, -77, -29, -86, -67 (-48) | 66 |
| worker | libc.so.6 | `0x0000000000162a86` | other | 117 | 89 | 152 | 86 | 114, 41, 38, 104, 105, 38, 38, -29 (40) | 141 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 142 | 181 | -67, -46, -67, -29, -10, -95, -0, -19 (-38) | 0 |
| worker | bench-server | `<bench_server::run_ringline::EchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accept::{closur` | app: bench-server | 460 | 441 | 383 | 352 | 37, 44, 85, 122, -29, -19, 38, -1 (37) | 104 |
| worker | bench-server | `ringline::tls::unbuffered::encrypt_chunk` | payload: tls record | 305 | 258 | 261 | 238 | 38, -6, 95, 37, 9, 66, 57, -38 (37) | 93 |
| worker | libc.so.6 | `0x00000000001629ee` | other | 103 | 122 | 90 | 124 | -29, -43, 9, -20, -0, -48, -38, -48 (-33) | 75 |
| worker | bench-server | `<alloc::collections::vec_deque::VecDeque<ringline::backend::portable::driver::PendingSend>>::push_back_mut` | driver: send | 0 | 0 | 219 | 214 | -29, 23, 38, -1, 66, -38, 76, 38 (30) | 0 |
| worker | libc.so.6 | `0x0000000000162a7c` | other | 75 | 61 | 90 | 62 | 28, -4, -0, 66, 57, 28, 76, -10 (28) | 141 |
| worker | bench-server | `aws_lc_0_47_0_aesni_gcm_encrypt` | payload: cipher | 399 | 380 | 342 | 357 | 75, -68, -39, 8, 85, -19, -29, -39 (-24) | 94 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::settle_entries` | driver: send | 0 | 0 | 152 | 171 | -29, -56, 9, -29, -19, 9, -0, -38 (-24) | 0 |
| worker | libc.so.6 | `0x00000000001629f3` | other | 113 | 127 | 100 | 119 | -19, 41, 9, -39, 19, -29, -67, -48 (-24) | 122 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::wait_for_io` | driver: loop | 0 | 0 | 0 | 29 | -38, -19, -19, -10, -10, -29, -29, -38 (-24) | 0 |
| worker | libc.so.6 | `cfree` | allocator | 202 | 197 | 115 | 105 | 9, 12, -29, 47, 57, -29, 28, 142 (20) | 56 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 208 | 229 | -0, 6, 19, -10, -48, -29, -57, -48 (-20) | 0 |
| worker | libc.so.6 | `0x00000000001629e4` | other | 103 | 94 | 76 | 105 | -48, 5, -0, -96, -0, -19, -38, -19 (-19) | 47 |
| worker | bench-server | `aead_aes_gcm_tls13_seal_scatter` | payload: cipher | 89 | 80 | 55 | 81 | -67, -3, -0, -0, -38, -19, -29, -19 (-19) | 28 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::wake_writable` | driver: loop | 0 | 0 | 38 | 43 | -38, 25, -10, -29, -38, 9, -29, 9 (-19) | 0 |
| worker | bench-server | `<ringline_tls::conn::ConnectionCore<ringline_tls::server::server_conn::ServerConnectionData>>::deframe` | payload: tls record | 61 | 70 | 86 | 67 | 38, 14, -0, 19, 19, 19, 9, 19 (19) | 28 |
| worker | bench-server | `aws_lc_0_47_0_aesni_gcm_decrypt` | payload: cipher | 131 | 141 | 120 | 133 | -29, -17, -10, -48, -10, -0, -19, -38 (-18) | 38 |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 238 | 219 | 38, 16, 19, 56, -0, -0, 38, 9 (17) | 0 |
| worker | bench-server | `ringline::tls::backend_portable_uring::encrypt_to_chunks` | payload: tls record | 0 | 0 | 67 | 81 | -0, -14, -19, -29, -38, -19, 9, -10 (-17) | 0 |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx>::mark_send_dirty` | driver: other ringline | 0 | 0 | 74 | 95 | -19, -14, -0, 19, -38, 28, -19, -19 (-16) | 0 |

## User cycles:u per op by role, rs rounds kept: 8 (slots 2,4,8,10,14,16,20,22)

counted cycles:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round -548, -184, -242, -1109, -504, -343, 667, 274; portable - uring per round 3130, 3790, 3588, 3807, 4002, 3626, 3335, 3825; portable-base - uring per round 3678, 3974, 3830, 4917, 4506, 3969, 2669, 3552; uring2 - uring per round -122, -1002, -18, -68, 239, -298, -537, -311

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 376 | 381 | 340 | 310 | 58, -93, 53, 48, 18, -42, 11, 69 (33) | -66, -129, 1, 64, -50, -85, -48, 22 (-49) | -124, -36, -52, 15, -69, -43, -58, -47 (-50) | -103, -26, 26, 120, -37, 62, 10, -52 | 120 |
| app: bench-server | 586 | 572 | 540 | 565 | 29, -34, 181, 135, -64, 112, -0, -139 (15) | -48, 38, -13, -17, -15, 51, -30, -125 (-16) | -78, 72, -194, -152, 49, -61, -30, 14 (-45) | 114, -8, 116, 56, 27, -98, 111, -117 | 117 |
| driver: clock | 10 | 13 | 7 | 17 | 0, -14, -7, -0, -14, 7, -13, 14 (-3) | -13, 6, -12, -6, 7, 21, 0, 1 (1) | -13, 21, -6, -6, 20, 14, 14, -13 (4) | -0, -6, -19, -6, 13, 6, 6, 6 | 19 |
| driver: completion | 865 | 852 | 1620 | 2053 | -95, -598, 115, -76, -681, 59, -582, -485 (-290) | 1135, 865, 985, 861, 827, 1039, 707, 662 (863) * | 1231, 1463, 870, 937, 1508, 981, 1289, 1146 (1188) * | 50, -6, -31, 30, 117, -5, -7, -143 | 143 |
| driver: loop | 674 | 714 | 799 | 883 | 0, -190, 187, 157, -167, -17, -77, -239 (-47) | 221, 179, -6, 149, 71, 180, 70, -75 (110) | 221, 369, -193, -8, 238, 198, 147, 164 (181) | 159, 67, -19, 87, -11, -16, 1, -48 | 159 |
| driver: other ringline | 2314 | 2194 | 2210 | 2192 | 757, -362, 473, 215, -331, 308, -39, -267 (88) | 257, -79, -282, 69, 237, 63, 115, -475 (66) | -499, 283, -755, -145, 568, -245, 154, -208 (-177) | 156, -401, -241, 458, 172, -183, 315, -372 | 458 |
| driver: send | 1766 | 1677 | 2508 | 2560 | 183, -251, 479, 72, -435, 259, -15, -582 (28) | 772, 903, 603, 639, 878, 952, 835, 513 (804) * | 589, 1154, 124, 566, 1313, 693, 850, 1095 (772) * | 93, -19, -11, 224, 81, -91, 83, -128 | 224 |
| other | 6172 | 5676 | 5562 | 6131 | 1165, -785, 1239, 966, -1463, 729, -1058, -1156 (-28) | 941, 612, -753, -76, 921, 347, -782, -1499 (136) | -224, 1397, -1992, -1041, 2384, -382, 276, -344 (-284) | 1089, -619, -225, 652, 555, -749, 375, -916 | 1089 |
| other dso: [vdso] | 19 | 19 | 24 | 10 | 20, 6, -0, 20, 13, -0, -6, 0 (3) | 8, -6, -6, 21, 1, -5, 14, -12 (-2) | -12, -12, -6, 0, -12, -5, 21, -12 (-9) | 13, -7, -6, 13, -6, -0, 19, -6 | 19 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libsudo_util.so.0.0.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: perf | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: rezolus | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: systemd-journald | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| payload: cipher | 46239 | 47199 | 48869 | 48035 | -3399, -2948, -2138, -2756, 3617, -1375, 2920, 2930 (-1757) | -1440, -4172, 3560, 3001, 1255, 1320, 2945, 4894 (2133) | 1959, -1224, 5699, 5757, -2362, 2696, 25, 1964 (1962) | -2759, -23, -255, -1159, -964, 1925, -1552, 2015 | 2759 |
| payload: copy | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| payload: tls record | 3851 | 3704 | 3558 | 3779 | 584, -369, 353, 209, -862, 659, -573, -659 (-80) | 341, 260, -576, 121, 266, 169, -306, -772 (145) | -243, 630, -929, -88, 1128, -490, 267, -113 (-100) | 531, -345, -208, 474, 157, -350, 361, -289 | 531 |
| driver: completion + loop | 1578 | 1531 | 2422 | 2967 | -95, -788, 302, 81, -848, 41, -659, -724 (-377) | 1356, 1044, 979, 1010, 897, 1220, 778, 587 (994) * | 1451, 1832, 677, 929, 1746, 1178, 1436, 1311 (1374) * | 209, 61, -50, 117, 107, -20, -6, -191 | 209 |
| total sampled user | 62879 | 62657 | 66599 | 66269 | -698, -5638, 935, -1010, -369, 697, 567, -515 (-442) | 2108, -1521, 3502, 4826, 4397, 4051, 3522, 3131 (3512) | 2806, 4117, 2567, 5836, 4766, 3354, 2955, 3646 (3500) * | -657, -1394, -875, 948, 105, 501, -280, -50 | 1394 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, kept rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 3 | 0 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 41952 | 43217 | 44989 | 43785 | -3826, -2007, -2435, -3161, 4406, -1741, 3806, 3816 (-1874) | 3277 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 0 | 355 | -358, -382, -292, -294, -366, -353, -395, -337 (-355) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 260 | 27 | 281, 230, 264, 235, 209, 290, 177, 237 (236) | 0 |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 102 | 92 | 284 | 92 | 214, 166, 189, 127, 161, 195, 198, 149 (177) | 38 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::handle_completion` | driver: completion | 0 | 0 | 424 | 599 | -65, -289, -43, -117, -233, -83, -168, -288 (-143) | 0 |
| worker | bench-server | `aws_lc_0_47_0_aes_hw_encrypt` | payload: cipher | 820 | 770 | 610 | 793 | -26, -243, 45, 30, -288, 37, -234, -267 (-130) | 119 |
| worker | libc.so.6 | `0x0000000000162a86` | other | 275 | 184 | 283 | 164 | 147, -4, 88, 152, 140, 161, 104, -107 (122) | 345 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | 71 | -88, -68, -75, -55, -61, -88, -54, -74 (-71) | 0 |
| worker | bench-server | `<ringline::connection::ConnectionTable>::get_mut` | driver: other ringline | 16 | 19 | 98 | 30 | 107, 55, 74, 67, 27, 74, 75, 61 (70) | 25 |
| worker | libc.so.6 | `0x0000000000162a7c` | other | 211 | 146 | 226 | 140 | 147, -51, 40, 119, 94, 80, 43, -33 (62) | 313 |
| worker | bench-server | `<ringline_tls::crypto::aws_lc_rs::tls13::GcmMessageEncrypter as ringline_tls::crypto::cipher::MessageEncrypter` | payload: cipher | 419 | 419 | 402 | 392 | 111, -99, 87, 62, -97, 86, -143, 49 (55) | 92 |
| worker | libc.so.6 | `0x00000000001629fb` | other | 1399 | 1470 | 1398 | 1492 | 351, -293, 408, 246, -509, 7, -131, -102 (-47) | 255 |
| worker | libc.so.6 | `0x0000000000162a05` | other | 1667 | 1687 | 1631 | 1753 | 416, -243, 163, 311, -505, 161, -435, -67 (47) | 374 |
| worker | libc.so.6 | `0x0000000000162a81` | other | 166 | 163 | 118 | 234 | -122, -56, 33, 47, -164, 188, -86, -33 (-45) | 458 |
| worker | libc.so.6 | `0x00000000001629ee` | other | 255 | 258 | 211 | 245 | -63, -26, 46, 2, -76, -21, -138, -120 (-44) | 166 |
| worker | bench-server | `<ringline_tls::conn::UnbufferedConnectionCommon<ringline_tls::server::server_conn::ServerConnectionData>>::pro` | payload: tls record | 714 | 702 | 649 | 738 | 48, -77, 25, -11, -133, 85, -200, -152 (-44) | 146 |
| worker | bench-server | `aws_lc_0_47_0_aesni_gcm_decrypt` | payload: cipher | 182 | 178 | 144 | 195 | -15, -70, -34, 11, -89, -21, -38, -107 (-36) | 77 |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 294 | 260 | 112, 5, 40, 131, -49, 127, -30, 28 (34) | 0 |
| worker | libc.so.6 | `cfree` | allocator | 154 | 155 | 118 | 106 | 53, 33, -14, 45, 33, -41, -12, 55 (33) | 63 |
| worker | bench-server | `aead_aes_gcm_tls13_seal_scatter` | payload: cipher | 140 | 156 | 108 | 132 | -42, -33, -0, -15, -21, -41, -59, -26 (-30) | 64 |
| worker | bench-server | `_aesni_ctr32_6x` | payload: cipher | 368 | 352 | 327 | 394 | 57, -174, 19, 89, -77, 25, -90, -154 (-29) | 122 |
| worker | bench-server | `<bench_server::run_ringline::EchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accept::{closur` | app: bench-server | 570 | 549 | 521 | 545 | 23, -59, 168, 121, -51, 99, 33, -146 (28) | 123 |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 473 | 497 | 144, -51, 114, 116, -57, 106, -54, -79 (27) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_start` | driver: other ringline | 0 | 0 | 243 | 257 | 5, -36, 13, 10, -22, -28, -37, -39 (-25) | 0 |
| worker | bench-server | `<ringline_tls::conn::unbuffered::ReadTraffic<ringline_tls::server::server_conn::ServerConnectionData>>::next_r` | payload: tls record | 144 | 140 | 131 | 159 | -21, -81, 6, 52, -55, -14, -25, -47 (-23) | 56 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 306 | 309 | -56, -31, 60, 29, -15, 53, -70, -66 (-23) | 0 |
| worker | libc.so.6 | `malloc` | allocator | 144 | 147 | 132 | 121 | 26, -69, 27, -36, 26, 20, 1, 28 (23) | 77 |
| worker | bench-server | `aead_aes_gcm_open_gather_impl` | payload: cipher | 487 | 457 | 454 | 486 | 138, -22, 86, 96, -118, 65, -95, -146 (22) | 146 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 203 | 231 | -62, -28, -21, -10, -22, -14, 56, -93 (-21) | 0 |
| worker | bench-server | `aws_lc_0_47_0_aes_hw_ctr32_encrypt_blocks` | payload: cipher | 249 | 282 | 236 | 266 | -15, -15, -103, 35, -29, -15, -58, -26 (-21) | 44 |

## User cycles:u per op by role, rs rounds all: 8 (slots 2,4,8,10,14,16,20,22)

counted cycles:u per op in the same runs (perf stat, all vCPUs): portable - portable-base per round -548, -184, -242, -1109, -504, -343, 667, 274; portable - uring per round 3130, 3790, 3588, 3807, 4002, 3626, 3335, 3825; portable-base - uring per round 3678, 3974, 3830, 4917, 4506, 3969, 2669, 3552; uring2 - uring per round -122, -1002, -18, -68, 239, -298, -537, -311

| group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | portable - uring per round (median) | portable-base - uring per round (median) | floor uring2 - uring per round | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| allocator | 376 | 381 | 340 | 310 | 58, -93, 53, 48, 18, -42, 11, 69 (33) | -66, -129, 1, 64, -50, -85, -48, 22 (-49) | -124, -36, -52, 15, -69, -43, -58, -47 (-50) | -103, -26, 26, 120, -37, 62, 10, -52 | 120 |
| app: bench-server | 586 | 572 | 540 | 565 | 29, -34, 181, 135, -64, 112, -0, -139 (15) | -48, 38, -13, -17, -15, 51, -30, -125 (-16) | -78, 72, -194, -152, 49, -61, -30, 14 (-45) | 114, -8, 116, 56, 27, -98, 111, -117 | 117 |
| driver: clock | 10 | 13 | 7 | 17 | 0, -14, -7, -0, -14, 7, -13, 14 (-3) | -13, 6, -12, -6, 7, 21, 0, 1 (1) | -13, 21, -6, -6, 20, 14, 14, -13 (4) | -0, -6, -19, -6, 13, 6, 6, 6 | 19 |
| driver: completion | 865 | 852 | 1620 | 2053 | -95, -598, 115, -76, -681, 59, -582, -485 (-290) | 1135, 865, 985, 861, 827, 1039, 707, 662 (863) * | 1231, 1463, 870, 937, 1508, 981, 1289, 1146 (1188) * | 50, -6, -31, 30, 117, -5, -7, -143 | 143 |
| driver: loop | 674 | 714 | 799 | 883 | 0, -190, 187, 157, -167, -17, -77, -239 (-47) | 221, 179, -6, 149, 71, 180, 70, -75 (110) | 221, 369, -193, -8, 238, 198, 147, 164 (181) | 159, 67, -19, 87, -11, -16, 1, -48 | 159 |
| driver: other ringline | 2314 | 2194 | 2210 | 2192 | 757, -362, 473, 215, -331, 308, -39, -267 (88) | 257, -79, -282, 69, 237, 63, 115, -475 (66) | -499, 283, -755, -145, 568, -245, 154, -208 (-177) | 156, -401, -241, 458, 172, -183, 315, -372 | 458 |
| driver: send | 1766 | 1677 | 2508 | 2560 | 183, -251, 479, 72, -435, 259, -15, -582 (28) | 772, 903, 603, 639, 878, 952, 835, 513 (804) * | 589, 1154, 124, 566, 1313, 693, 850, 1095 (772) * | 93, -19, -11, 224, 81, -91, 83, -128 | 224 |
| other | 6172 | 5676 | 5562 | 6131 | 1165, -785, 1239, 966, -1463, 729, -1058, -1156 (-28) | 941, 612, -753, -76, 921, 347, -782, -1499 (136) | -224, 1397, -1992, -1041, 2384, -382, 276, -344 (-284) | 1089, -619, -225, 652, 555, -749, 375, -916 | 1089 |
| other dso: [vdso] | 19 | 19 | 24 | 10 | 20, 6, -0, 20, 13, -0, -6, 0 (3) | 8, -6, -6, 21, 1, -5, 14, -12 (-2) | -12, -12, -6, 0, -12, -5, 21, -12 (-9) | 13, -7, -6, 13, -6, -0, 19, -6 | 19 |
| other dso: ld-linux-x86-64.so.2 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libsudo_util.so.0.0.0 | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: libsystemd-shared-257.so | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: perf | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: rezolus | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| other dso: systemd-journald | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| payload: cipher | 46239 | 47199 | 48869 | 48035 | -3399, -2948, -2138, -2756, 3617, -1375, 2920, 2930 (-1757) | -1440, -4172, 3560, 3001, 1255, 1320, 2945, 4894 (2133) | 1959, -1224, 5699, 5757, -2362, 2696, 25, 1964 (1962) | -2759, -23, -255, -1159, -964, 1925, -1552, 2015 | 2759 |
| payload: copy | 0 | 0 | 0 | 0 | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 (0) | 0, 0, 0, 0, 0, 0, 0, 0 | 0 |
| payload: tls record | 3851 | 3704 | 3558 | 3779 | 584, -369, 353, 209, -862, 659, -573, -659 (-80) | 341, 260, -576, 121, 266, 169, -306, -772 (145) | -243, 630, -929, -88, 1128, -490, 267, -113 (-100) | 531, -345, -208, 474, 157, -350, 361, -289 | 531 |
| driver: completion + loop | 1578 | 1531 | 2422 | 2967 | -95, -788, 302, 81, -848, 41, -659, -724 (-377) | 1356, 1044, 979, 1010, 897, 1220, 778, 587 (994) * | 1451, 1832, 677, 929, 1746, 1178, 1436, 1311 (1374) * | 209, 61, -50, 117, 107, -20, -6, -191 | 209 |
| total sampled user | 62879 | 62657 | 66599 | 66269 | -698, -5638, 935, -1010, -369, 697, 567, -515 (-442) | 2108, -1521, 3502, 4826, 4397, 4051, 3522, 3131 (3512) | 2806, 4117, 2567, 5836, 4766, 3354, 2955, 3646 (3500) * | -657, -1394, -875, 948, 105, 501, -280, -50 | 1394 |

`*`: same sign in every round and |median| above the floor's max |uring2 - uring|.

Symbols matched by EXTRA_COMPLETION, all rounds (median per op per arm):

| class | dso | symbol | uring | uring2 | portable | portable-base |
|---|---|---|---|---|---|---|
| worker | bench-server | `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>` | 0 | 0 | 3 | 0 |

Rows by |portable - portable-base| (median), top 30:

| class | dso | symbol | group | uring | uring2 | portable | portable-base | portable - portable-base per round (median) | floor max abs |
|---|---|---|---|---|---|---|---|---|---|
| worker | bench-server | `_aesni_ctr32_ghash_6x` | payload: cipher | 41952 | 43217 | 44989 | 43785 | -3826, -2007, -2435, -3161, 4406, -1741, 3806, 3816 (-1874) | 3277 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::on_op_cqe` | driver: completion | 0 | 0 | 0 | 355 | -358, -382, -292, -294, -366, -353, -395, -337 (-355) | 0 |
| worker | bench-server | `<ringline::backend::portable::uring::UringBackend>::reap` | driver: completion | 0 | 0 | 260 | 27 | 281, 230, 264, 235, 209, 290, 177, 237 (236) | 0 |
| worker | bench-server | `<ringline::runtime::Executor>::wake_recv` | driver: other ringline | 102 | 92 | 284 | 92 | 214, 166, 189, 127, 161, 195, 198, 149 (177) | 38 |
| worker | bench-server | `<ringline::backend::portable::event_loop::AsyncEventLoop<..>>::handle_completion` | driver: completion | 0 | 0 | 424 | 599 | -65, -289, -43, -117, -233, -83, -168, -288 (-143) | 0 |
| worker | bench-server | `aws_lc_0_47_0_aes_hw_encrypt` | payload: cipher | 820 | 770 | 610 | 793 | -26, -243, 45, 30, -288, 37, -234, -267 (-130) | 119 |
| worker | libc.so.6 | `0x0000000000162a86` | other | 275 | 184 | 283 | 164 | 147, -4, 88, 152, 140, 161, 104, -107 (122) | 345 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::abort_drain_pending` | driver: other ringline | 0 | 0 | 0 | 71 | -88, -68, -75, -55, -61, -88, -54, -74 (-71) | 0 |
| worker | bench-server | `<ringline::connection::ConnectionTable>::get_mut` | driver: other ringline | 16 | 19 | 98 | 30 | 107, 55, 74, 67, 27, 74, 75, 61 (70) | 25 |
| worker | libc.so.6 | `0x0000000000162a7c` | other | 211 | 146 | 226 | 140 | 147, -51, 40, 119, 94, 80, 43, -33 (62) | 313 |
| worker | bench-server | `<ringline_tls::crypto::aws_lc_rs::tls13::GcmMessageEncrypter as ringline_tls::crypto::cipher::MessageEncrypter` | payload: cipher | 419 | 419 | 402 | 392 | 111, -99, 87, 62, -97, 86, -143, 49 (55) | 92 |
| worker | libc.so.6 | `0x00000000001629fb` | other | 1399 | 1470 | 1398 | 1492 | 351, -293, 408, 246, -509, 7, -131, -102 (-47) | 255 |
| worker | libc.so.6 | `0x0000000000162a05` | other | 1667 | 1687 | 1631 | 1753 | 416, -243, 163, 311, -505, 161, -435, -67 (47) | 374 |
| worker | libc.so.6 | `0x0000000000162a81` | other | 166 | 163 | 118 | 234 | -122, -56, 33, 47, -164, 188, -86, -33 (-45) | 458 |
| worker | libc.so.6 | `0x00000000001629ee` | other | 255 | 258 | 211 | 245 | -63, -26, 46, 2, -76, -21, -138, -120 (-44) | 166 |
| worker | bench-server | `<ringline_tls::conn::UnbufferedConnectionCommon<ringline_tls::server::server_conn::ServerConnectionData>>::pro` | payload: tls record | 714 | 702 | 649 | 738 | 48, -77, 25, -11, -133, 85, -200, -152 (-44) | 146 |
| worker | bench-server | `aws_lc_0_47_0_aesni_gcm_decrypt` | payload: cipher | 182 | 178 | 144 | 195 | -15, -70, -34, 11, -89, -21, -38, -107 (-36) | 77 |
| worker | bench-server | `ringline::tls::backend_portable_uring::feed_tls_received` | payload: tls record | 0 | 0 | 294 | 260 | 112, 5, 40, 131, -49, 127, -30, 28 (34) | 0 |
| worker | libc.so.6 | `cfree` | allocator | 154 | 155 | 118 | 106 | 53, 33, -14, 45, 33, -41, -12, 55 (33) | 63 |
| worker | bench-server | `aead_aes_gcm_tls13_seal_scatter` | payload: cipher | 140 | 156 | 108 | 132 | -42, -33, -0, -15, -21, -41, -59, -26 (-30) | 64 |
| worker | bench-server | `_aesni_ctr32_6x` | payload: cipher | 368 | 352 | 327 | 394 | 57, -174, 19, 89, -77, 25, -90, -154 (-29) | 122 |
| worker | bench-server | `<bench_server::run_ringline::EchoHandler as ringline::runtime::handler::AsyncEventHandler>::on_accept::{closur` | app: bench-server | 570 | 549 | 521 | 545 | 23, -59, 168, 121, -51, 99, 33, -146 (28) | 123 |
| worker | bench-server | `<ringline::backend::portable::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner` | driver: send | 0 | 0 | 473 | 497 | 144, -51, 114, 116, -57, 106, -54, -79 (27) | 0 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arrival_feed_start` | driver: other ringline | 0 | 0 | 243 | 257 | 5, -36, 13, 10, -22, -28, -37, -39 (-25) | 0 |
| worker | bench-server | `<ringline_tls::conn::unbuffered::ReadTraffic<ringline_tls::server::server_conn::ServerConnectionData>>::next_r` | payload: tls record | 144 | 140 | 131 | 159 | -21, -81, 6, 52, -55, -14, -25, -47 (-23) | 56 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::arm_recv` | driver: loop | 0 | 0 | 306 | 309 | -56, -31, 60, 29, -15, 53, -70, -66 (-23) | 0 |
| worker | libc.so.6 | `malloc` | allocator | 144 | 147 | 132 | 121 | 26, -69, 27, -36, 26, 20, 1, 28 (23) | 77 |
| worker | bench-server | `aead_aes_gcm_open_gather_impl` | payload: cipher | 487 | 457 | 454 | 486 | 138, -22, 86, 96, -118, 65, -95, -146 (22) | 146 |
| worker | bench-server | `<ringline::backend::portable::driver::Driver>::complete_send` | driver: send | 0 | 0 | 203 | 231 | -62, -28, -21, -10, -22, -14, 56, -93 (-21) | 0 |
| worker | bench-server | `aws_lc_0_47_0_aes_hw_ctr32_encrypt_blocks` | payload: cipher | 249 | 282 | 236 | 266 | -15, -15, -103, 35, -29, -15, -58, -26 (-21) | 44 |
