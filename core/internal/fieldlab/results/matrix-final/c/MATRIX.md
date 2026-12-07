# Competitive matrix — 我们的实验室测量

Commit 90739180, 2026-12-07T16:04:14Z, 4 CPUs (Intel(R) Xeon(R) Processor @ 2.30GHz), kernel 6.18.44-fc-v1300. n = 10 kept runs per cell (cap 30), inner TCP cubic, bulk window 20s, reconnect outage 10s, 10 pages per page run.

Each figure: mean [95 % interval]. The mark after a contender's figure is the reference row's paired verdict against it: ▲ the reference leads, ▼ the reference loses, = tie, · not decided (fewer than 10 pairs, or a row failed). ⚑k: k runs failed (kept at the penalty value). Lower is better except goodput.

A contender appears in the tables of the paths it ran on (a guard row may run on some paths only).

| Contender | Version |
|---|---|
| Solomon 标准 | this checkout (90739180) |
| Solomon 高安全 | this checkout (90739180) |
| Solomon 强混淆 | this checkout (90739180) |
| Solomon 优先TCP | this checkout (90739180) |
| Solomon 自动CC | this checkout (90739180) |

## 150 ms RTT: 20 Mbit/s clean

| Contender | bulk upload (counted at the receiver) (Mbit/s) | connect, cold (ms) | connect, cold, on the wire (ms) | connect, cold, launch to ready (ms) | connect, warm (ms) | reconnect after a 10s outage (ms) | page load p50 (s) | page load p95 (s) | bulk download (Mbit/s) | client CPU per GB (CPU-s/GB) | server CPU per GB (CPU-s/GB) | client peak memory (MiB) | server peak memory (MiB) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **Solomon 标准** (ref) | 16.0 [15.5, 16.5] | 639 [637, 641] | 637 [632, 642] | 334 [332, 336] | 305 [304, 305] | 1915 [1508, 2323] | 1.88 [1.84, 1.92] | 2.45 [2.32, 2.57] | 16.0 [15.5, 16.4] | 193 [188, 198] | 231 [225, 237] | 33.1 [31.6, 34.6] | 51.1 [50.9, 51.3] |
| Solomon 高安全 | 17.5 [17.5, 17.5] ▼ | 641 [638, 643] = | 640 [634, 646] = | 336 [334, 338] = | 305 [304, 305] = | 1949 [1529, 2369] = | 1.90 [1.82, 1.98] · | 2.46 [2.37, 2.55] · | 16.6 [16.5, 16.6] = | 183 [179, 187] ▼ | 222 [218, 227] = | 34.4 [32.4, 36.3] = | 51.4 [51.1, 51.6] = |
| Solomon 强混淆 | 16.6 [16.4, 16.8] = | 694 [687, 700] ▲ | 695 [686, 704] ▲ | 341 [337, 345] = | 355 [347, 363] ▲ | 1826 [1454, 2199] = | 2.07 [2.04, 2.10] · | 2.83 [2.69, 2.97] · | 16.3 [16.1, 16.4] = | 174 [170, 177] ▼ | 135 [133, 137] ▼ | 33.3 [32.1, 34.5] = | 50.6 [50.4, 50.8] = |
| Solomon 优先TCP | 14.9 [14.1, 15.6] ▲ | 931 [923, 940] ▲ | 926 [921, 931] ▲ | 627 [618, 635] ▲ | 305 [303, 306] = | 1385 [1204, 1566] ▼ | 1.91 [1.87, 1.95] · | 2.55 [2.40, 2.69] · | 15.2 [14.9, 15.5] = | 56.6 [51.1, 62.0] ▼ | 59.4 [52.0, 66.9] ▼ | 41.2 [40.5, 41.9] ▲ | 53.2 [52.5, 53.9] = |
| Solomon 自动CC | 16.3 [16.1, 16.6] = | 639 [637, 641] = | 634 [632, 637] = | 334 [332, 336] = | 305 [304, 305] = | 2047 [1772, 2321] = | 1.91 [1.86, 1.95] · | 2.47 [2.35, 2.58] · | 16.2 [16.2, 16.3] = | 192 [188, 196] = | 231 [225, 236] = | 33.7 [31.9, 35.6] = | 51.1 [50.8, 51.4] = |

bulk upload (counted at the receiver): NOT COMPARABLE ON THIS HOST: void rate Solomon 高安全 11/22 vs reference 6/25 (Fisher p = 0.0774)  
bulk download: NOT COMPARABLE ON THIS HOST: void rate Solomon 强混淆 9/21 vs reference 3/21 (Fisher p = 0.0855); void rate Solomon 自动CC 8/21 vs reference 3/21 (Fisher p = 0.159)  
client CPU per GB: NOT COMPARABLE ON THIS HOST: void rate Solomon 强混淆 9/21 vs reference 3/21 (Fisher p = 0.0855); void rate Solomon 自动CC 8/21 vs reference 3/21 (Fisher p = 0.159)  
server CPU per GB: NOT COMPARABLE ON THIS HOST: void rate Solomon 强混淆 9/21 vs reference 3/21 (Fisher p = 0.0855); void rate Solomon 自动CC 8/21 vs reference 3/21 (Fisher p = 0.159)  
client peak memory: NOT COMPARABLE ON THIS HOST: void rate Solomon 强混淆 9/21 vs reference 3/21 (Fisher p = 0.0855); void rate Solomon 自动CC 8/21 vs reference 3/21 (Fisher p = 0.159)  
server peak memory: NOT COMPARABLE ON THIS HOST: void rate Solomon 强混淆 9/21 vs reference 3/21 (Fisher p = 0.0855); void rate Solomon 自动CC 8/21 vs reference 3/21 (Fisher p = 0.159)

## loopback in-process

| Contender | client CPU per GB, paced 50 % up (CPU-s/GB) | client CPU per GB, paced 50 % down (CPU-s/GB) | client CPU per GB, paced 80 % up (CPU-s/GB) | client CPU per GB, paced 80 % down (CPU-s/GB) | relay CPU per GB, paced 50 % up (CPU-s/GB) | relay CPU per GB, paced 50 % down (CPU-s/GB) | relay CPU per GB, paced 80 % up (CPU-s/GB) | relay CPU per GB, paced 80 % down (CPU-s/GB) | wgserver CPU per GB, paced 50 % up (CPU-s/GB) | wgserver CPU per GB, paced 50 % down (CPU-s/GB) | wgserver CPU per GB, paced 80 % up (CPU-s/GB) | wgserver CPU per GB, paced 80 % down (CPU-s/GB) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **Solomon HTTPS/3** (ref) | 9.65 [9.47, 9.82] | 9.06 [8.52, 9.59] | 8.46 [8.10, 8.81] | 9.00 [8.50, 9.51] | 6.03 [5.77, 6.30] | 8.24 [7.98, 8.49] | 5.51 [5.30, 5.72] | 7.53 [7.04, 8.02] | 3.47 [3.34, 3.61] | 3.70 [3.41, 3.99] | 3.01 [2.86, 3.17] | 3.10 [2.90, 3.30] |
| Solomon TCP carrier | 6.92 [6.78, 7.05] ▼ | 7.91 [7.42, 8.41] ▼ | 6.24 [5.99, 6.49] ▼ | 8.03 [7.65, 8.42] = | 5.36 [5.08, 5.65] ▼ | 7.56 [7.31, 7.81] ▼ | 5.15 [5.00, 5.29] ▼ | 6.82 [6.53, 7.12] = | 3.61 [3.49, 3.74] = | 3.74 [3.57, 3.91] = | 3.23 [3.15, 3.32] ▲ | 3.37 [3.21, 3.54] ▲ |
| wireguard-go (bare) | 2.42 [2.29, 2.54] ▼ | 3.61 [3.29, 3.94] ▼ | 2.60 [2.47, 2.72] ▼ | 3.39 [3.20, 3.57] ▼ | 0.00 [0.00, 0.00] = | 0.00 [0.00, 0.00] = | 0.00 [0.00, 0.00] = | 0.00 [0.00, 0.00] = | 3.22 [3.05, 3.38] ▼ | 2.63 [2.47, 2.80] ▼ | 2.72 [2.56, 2.88] ▼ | 2.45 [2.32, 2.57] ▼ |

## Scoreboard: the reference against each contender, over every cell

| Contender | reference leads ▲ | ties = | reference loses ▼ | not decided · |
|---|---|---|---|---|
| Solomon 高安全 | 0 | 9 | 2 | 2 |
| Solomon 强混淆 | 3 | 6 | 2 | 2 |
| Solomon 优先TCP | 5 | 3 | 3 | 2 |
| Solomon 自动CC | 0 | 11 | 0 | 2 |
| Solomon TCP carrier | 2 | 4 | 6 | 0 |
| wireguard-go (bare) | 0 | 4 | 8 | 0 |

Method: Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so.
