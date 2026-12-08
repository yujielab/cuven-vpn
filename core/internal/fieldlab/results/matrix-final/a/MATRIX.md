# Competitive matrix — 我们的实验室测量

Commit 90739180, 2026-12-07T15:46:40Z, 4 CPUs (Intel(R) Xeon(R) Processor @ 2.30GHz), kernel 6.18.44-fc-v1300. n = 10 kept runs per cell (cap 30), inner TCP cubic, bulk window 20s, reconnect outage 10s, 10 pages per page run.

Each figure: mean [95 % interval]. The mark after a contender's figure is the reference row's paired verdict against it: ▲ the reference leads, ▼ the reference loses, = tie, · not decided (fewer than 10 pairs, or a row failed). ⚑k: k runs failed (kept at the penalty value). Lower is better except goodput.

A contender appears in the tables of the paths it ran on (a guard row may run on some paths only).

| Contender | Version |
|---|---|
| hysteria2-brutal | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) |
| hysteria2-bbr | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) |
| tuic-v5 | sing-box v1.14.7 (h1:CUyKmi6yuSNXJlK+F5pANVZf2c3xS7Sv+CaXhVZ5PQE=, built from source) |
| wireguard | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee (h1:hByBPN/P/BVzJ591rJfvNhdoL94vmBtRbnVw77QJL20=, built from source) |
| vless-reality-vision | xray v1.260327.0 (h1:g4TzxMwyPrxslZh6uD+FiG3lXKTrnNO+b4ky2OhogHE=, built from source) |

## clean: 20 Mbit/s 80 ms

| Contender | bulk upload (counted at the receiver) (Mbit/s) | connect, cold (ms) | connect, cold, on the wire (ms) | connect, cold, launch to ready (ms) | connect, warm (ms) | reconnect after a 10s outage (ms) | page load p50 (s) | page load p95 (s) | bulk download (Mbit/s) | client CPU per GB (CPU-s/GB) | server CPU per GB (CPU-s/GB) | client peak memory (MiB) | server peak memory (MiB) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **Solomon 标准** (ref) | 16.6 [16.4, 16.8] | 361 [359, 363] | 360 [355, 366] | 196 [193, 198] | 165 [164, 165] | 1524 [1333, 1715] | — | — | — | — | — | — | — |
| Solomon 高安全 | 17.5 [17.5, 17.5] · | 361 [357, 364] = | 359 [354, 364] = | 195 [193, 197] = | 165 [164, 165] = | 1230 [891, 1570] = | — | — | — | — | — | — | — |
| Solomon 强混淆 | 15.7 [14.6, 16.8] · | 420 [410, 431] ▲ | 416 [404, 429] ▲ | 201 [197, 204] = | 206 [201, 210] ▲ | 1417 [1139, 1696] = | — | — | — | — | — | — | — |
| Solomon 优先TCP | 16.1 [15.8, 16.3] = | 507 [505, 509] ▲ | 501 [500, 502] ▲ | 343 [341, 345] ▲ | 164 [163, 165] = | 1385 [1282, 1488] = | — | — | — | — | — | — | — |
| Solomon 自动CC | 16.6 [16.3, 16.9] · | 359 [357, 360] = | 357 [353, 361] = | 194 [192, 195] = | 164 [164, 165] = | 1395 [1087, 1703] = | — | — | — | — | — | — | — |
| Solomon 标准-trmBBRv1 | 16.7 [16.6, 16.8] = | 359 [357, 362] = | 360 [354, 366] = | 195 [192, 198] = | 164 [164, 165] = | 1374 [1076, 1672] = | — | — | — | — | — | — | — |
| hysteria2-brutal | 19.1 [19.1, 19.1] · | 377 [357, 397] = | 376 [356, 396] = | 212 [192, 232] = | 165 [164, 166] = | 174 [173, 175] ▼ | 1.10 [1.10, 1.10] · | 1.33 [1.33, 1.33] · | 19.2 [19.2, 19.3] · | 75.1 [73.2, 77.0] · | 72.5 [70.8, 74.3] · | 27.7 [27.5, 27.9] · | 27.2 [27.1, 27.4] · |
| hysteria2-bbr | 18.6 [18.6, 18.6] · | 380 [358, 402] = | 379 [357, 400] = | 215 [194, 236] = | 165 [164, 165] = | 176 [173, 178] ▼ | 1.10 [1.10, 1.10] · | 1.38 [1.33, 1.43] · | 18.7 [18.7, 18.7] · | 86.5 [82.9, 90.1] · | 69.2 [66.6, 71.8] · | 27.1 [27.0, 27.1] · | 27.1 [27.0, 27.2] · |
| tuic-v5 | 18.6 [18.6, 18.6] · | 231 [229, 234] ▼ | 167 [165, 168] ▼ | 63.0 [61.5, 64.4] ▼ | 82.6 [82.3, 82.9] ▼ | 93.3 [92.0, 94.6] ▼ | 0.95 [0.94, 0.95] · | 1.20 [1.17, 1.23] · | 18.7 [18.7, 18.7] · | 86.5 [84.5, 88.4] · | 67.6 [66.1, 69.1] · | 43.3 [43.0, 43.5] · | 43.3 [43.0, 43.6] · |
| wireguard | 18.5 [18.5, 18.5] · | 299 [298, 301] ▼ | 251 [247, 254] ▼ | 71.8 [70.8, 72.9] ▼ | 163 [163, 164] = | 173 [172, 175] ▼ | 2.04 [1.99, 2.09] · | 2.31 [2.23, 2.38] · | 18.5 [18.5, 18.5] · | 85.5 [81.7, 89.3] · | 53.1 [50.2, 55.9] · | 12.4 [12.0, 12.7] · | 9.95 [9.72, 10.2] · |
| vless-reality-vision | 19.2 [19.2, 19.3] ▼ | 515 [512, 518] ▲ | 457 [440, 474] ▲ | 64.7 [62.5, 66.9] ▼ | 449 [448, 450] ▲ | 459 [458, 460] ▼ | 6.28 [6.21, 6.34] · | 6.58 [6.54, 6.62] · | 19.2 [19.2, 19.3] · | 40.8 [39.5, 42.2] · | 0.85 [0.77, 0.94] · | 30.3 [30.2, 30.4] · | 33.1 [32.8, 33.4] · |

## 1 % loss: 20 Mbit/s 80 ms

| Contender | bulk upload (counted at the receiver) (Mbit/s) | connect, cold (ms) | connect, cold, on the wire (ms) | connect, cold, launch to ready (ms) | connect, warm (ms) | reconnect after a 10s outage (ms) | page load p50 (s) | page load p95 (s) | bulk download (Mbit/s) | client CPU per GB (CPU-s/GB) | server CPU per GB (CPU-s/GB) | client peak memory (MiB) | server peak memory (MiB) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| hysteria2-brutal | 19.1 [19.1, 19.2] · | 394 [381, 406] · | 392 [380, 405] · | 229 [217, 242] · | 164 [164, 165] · | 175 [173, 177] · | 1.13 [1.11, 1.16] · | 1.44 [1.40, 1.48] · | 19.1 [19.1, 19.2] · | 76.0 [74.3, 77.6] · | 73.6 [72.4, 74.9] · | 28.7 [28.6, 28.9] · | 28.1 [27.9, 28.2] · |
| hysteria2-bbr | 19.0 [18.8, 19.1] · | 410 [380, 441] · | 409 [378, 440] · | 233 [232, 234] · | 164 [164, 165] · | 184 [161, 206] · | 1.14 [1.12, 1.17] · | 1.49 [1.45, 1.53] · | 18.9 [18.7, 19.0] · | 79.0 [77.0, 81.0] · | 70.7 [68.9, 72.5] · | 28.1 [28.0, 28.2] · | 28.0 [28.0, 28.1] · |
| tuic-v5 | 18.9 [18.8, 18.9] · | 256 [200, 312] · | 191 [135, 247] · | 63.4 [62.7, 64.2] · | 83.1 [82.2, 83.9] · | 92.0 [90.8, 93.2] · | 0.99 [0.97, 1.01] · | 1.29 [1.24, 1.35] · | 18.8 [18.7, 19.0] · | 76.6 [74.2, 79.1] · | 67.4 [65.1, 69.6] · | 43.4 [43.1, 43.7] · | 43.0 [42.7, 43.2] · |
| wireguard | 1.49 [1.33, 1.65] · | 811 [-347, 1968] · | 766 [-390, 1923] · | 72.7 [70.9, 74.5] · | 163 [162, 165] · | 173 [172, 174] · | 2.27 [2.22, 2.32] · | 3.09 [2.86, 3.33] · | 1.36 [1.24, 1.48] · | 125 [116, 134] · | 97.3 [89.6, 105] · | 7.77 [7.56, 7.98] · | 7.70 [7.38, 8.02] · |
| vless-reality-vision | 1.64 [1.47, 1.81] · | 513 [512, 514] · | 448 [447, 449] · | 63.7 [63.3, 64.2] · | 448 [448, 448] · | 477 [445, 509] · | 6.35 [6.23, 6.47] · | 7.03 [6.88, 7.18] · | 1.53 [1.42, 1.64] · | 50.0 [47.8, 52.2] · | 2.79 [1.20, 4.39] · | 30.5 [30.3, 30.6] · | 33.7 [33.4, 34.1] · |

## 10 % loss: 20 Mbit/s 80 ms

| Contender | bulk upload (counted at the receiver) (Mbit/s) | connect, cold (ms) | connect, cold, on the wire (ms) | connect, cold, launch to ready (ms) | connect, warm (ms) | reconnect after a 10s outage (ms) | page load p50 (s) | page load p95 (s) | bulk download (Mbit/s) | client CPU per GB (CPU-s/GB) | server CPU per GB (CPU-s/GB) | client peak memory (MiB) | server peak memory (MiB) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| hysteria2-brutal | 19.0 [19.0, 19.1] · | 501 [347, 654] · | 500 [347, 653] · | 267 [161, 372] · | 217 [163, 271] · | 222 [173, 272] · | 1.37 [1.33, 1.41] · | 1.72 [1.60, 1.84] · | 19.1 [19.0, 19.1] · | 59.6 [56.9, 62.4] · | 64.4 [62.2, 66.6] · | 30.2 [29.8, 30.6] · | 28.1 [28.0, 28.2] · |
| hysteria2-bbr | 17.2 [17.0, 17.3] · | 625 [395, 856] · | 623 [393, 854] · | 336 [272, 400] · | 202 [157, 248] · | 213 [175, 250] · | 1.63 [1.60, 1.66] · | 2.06 [1.97, 2.15] · | 17.2 [17.1, 17.4] · | 83.3 [81.0, 85.6] · | 87.5 [85.7, 89.3] · | 27.0 [26.9, 27.1] · | 27.0 [26.9, 27.1] · |
| tuic-v5 | 17.0 [16.4, 17.5] · | 472 [226, 719] · | 415 [172, 658] · | 62.7 [61.1, 64.3] · | 98.8 [61.9, 136] · | 102 [78.9, 125] · | 1.27 [1.22, 1.32] · | 1.72 [1.59, 1.84] · | 17.3 [17.2, 17.4] · | 82.4 [79.4, 85.4] · | 87.6 [85.1, 90.0] · | 42.1 [41.7, 42.4] · | 41.3 [41.0, 41.5] · |
| wireguard | 0.32 [0.31, 0.34] · | 1920 [197, 3642] · | 1867 [145, 3589] · | 70.2 [69.3, 71.2] · | 293 [61.5, 525] · | 243 [167, 319] · | 6.65 [5.91, 7.39] · | 12.9 [9.91, 15.9] · | 0.30 [0.26, 0.34] · | 199 [185, 213] · | 162 [149, 175] · | 7.51 [7.27, 7.74] · | 7.36 [7.12, 7.61] · |
| vless-reality-vision | 0.41 [0.39, 0.44] · | 1170 [215, 2125] · | 1105 [150, 2061] · | 63.9 [62.8, 64.9] · | 842 [348, 1336] · | 616 [546, 686] · | 32.3 [-0.82, 65.3] ⚑2 · | 37.6 [6.33, 68.8] ⚑2 · | 0.38 [0.35, 0.41] · | 63.5 [60.0, 66.9] · | 3.81 [-0.77, 8.40] · | 29.4 [29.3, 29.5] · | 32.9 [32.7, 33.1] · |

## Scoreboard: the reference against each contender, over every cell

| Contender | reference leads ▲ | ties = | reference loses ▼ | not decided · |
|---|---|---|---|---|
| Solomon 高安全 | 0 | 5 | 0 | 1 |
| Solomon 强混淆 | 3 | 2 | 0 | 1 |
| Solomon 优先TCP | 3 | 3 | 0 | 0 |
| Solomon 自动CC | 0 | 5 | 0 | 1 |
| Solomon 标准-trmBBRv1 | 0 | 6 | 0 | 0 |
| hysteria2-brutal | 0 | 4 | 1 | 34 |
| hysteria2-bbr | 0 | 4 | 1 | 34 |
| tuic-v5 | 0 | 0 | 5 | 34 |
| wireguard | 0 | 1 | 4 | 34 |
| vless-reality-vision | 3 | 0 | 3 | 33 |

Method: Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so.
