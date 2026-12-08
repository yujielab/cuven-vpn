# Competitive matrix — 我们的实验室测量

Commit 0ba492c, 2026-12-08T06:22:58Z, 4 CPUs (Intel(R) Xeon(R) Processor), kernel 6.18.44-fc-v1362. n = 10 kept runs per cell (cap 30), inner TCP cubic, bulk window 20s, reconnect outage 10s, 10 pages per page run.

Each figure: mean [95 % interval]. The mark after a contender's figure is the reference row's paired verdict against it: ▲ the reference leads, ▼ the reference loses, = tie, · not decided (fewer than 10 pairs, or a row failed). ⚑k: k runs failed (kept at the penalty value). Lower is better except goodput.

A contender appears in the tables of the paths it ran on (a guard row may run on some paths only).

| Contender | Version |
|---|---|
| Solomon 标准 | this checkout (0ba492c) |
| Solomon 标准-spec | this checkout (0ba492c) |
| Solomon 标准-spec-旧中继 | this checkout (0ba492c) |
| tuic-v5 | sing-box v1.14.7 (h1:CUyKmi6yuSNXJlK+F5pANVZf2c3xS7Sv+CaXhVZ5PQE=, built from source) |
| wireguard | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee (h1:hByBPN/P/BVzJ591rJfvNhdoL94vmBtRbnVw77QJL20=, built from source) |
| hysteria2-bbr | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) |

## clean: 20 Mbit/s 80 ms

| Contender | connect, cold (ms) | connect, cold, on the wire (ms) | connect, cold, launch to ready (ms) | connect, warm (ms) |
|---|---|---|---|---|
| **Solomon 标准** (ref) | 273 [271, 274] | 266 [266, 267] | 190 [189, 192] | 81.7 [81.5, 81.9] |
| Solomon 标准-spec | 177 [177, 178] ▼ | 173 [171, 175] ▼ | 95.6 [94.8, 96.3] ▼ | 81.7 [81.5, 81.9] = |
| Solomon 标准-spec-旧中继 | 177 [176, 178] ▼ | 171 [171, 172] ▼ | 95.4 [94.6, 96.2] ▼ | 81.7 [81.6, 81.8] = |
| tuic-v5 | 225 [224, 226] ▼ | 164 [164, 164] ▼ | 60.1 [58.9, 61.2] ▼ | 81.3 [81.1, 81.4] = |
| wireguard | 295 [294, 295] ▲ | 247 [242, 252] ▼ | 66.1 [65.5, 66.7] ▼ | 161 [161, 161] ▲ |
| hysteria2-bbr | 388 [387, 389] ▲ | 387 [386, 388] ▲ | 225 [224, 226] ▲ | 162 [162, 163] ▲ |

Solomon sessions (the client's report per run, over every cell of this path): Solomon 标准: 0-RTT in 0 of 10 runs, carrier=https3 granted=cw+fec+dup+spl+ev4+trm+bb1; Solomon 标准-spec: 0-RTT in 0 of 10 runs, carrier=none carrier=https3 granted=cw+fec+dup+spl+ev4+trm+bb1+spc; Solomon 标准-spec-旧中继: 0-RTT in 0 of 10 runs, carrier=none carrier=https3 granted=cw+fec+dup+spl+ev4+trm+bb1

## 3 % loss: 20 Mbit/s 80 ms

| Contender | connect, cold (ms) | connect, cold, on the wire (ms) | connect, cold, launch to ready (ms) | connect, warm (ms) |
|---|---|---|---|---|
| **Solomon 标准** (ref) | 358 [226, 490] | 357 [224, 491] | 250 [134, 366] | 89.6 [71.4, 108] |
| Solomon 标准-spec | 294 [194, 394] = | 289 [188, 389] = | 185 [106, 264] = | 91.2 [69.5, 113] = |
| Solomon 标准-spec-旧中继 | 323 [211, 436] = | 318 [205, 431] = | 232 [123, 341] = | 100 [72.3, 128] = |
| tuic-v5 | 270 [202, 338] = | 209 [141, 277] = | 60.1 [59.5, 60.6] ▼ | 81.4 [81.3, 81.5] = |
| wireguard | 819 [-341, 1979] = | 773 [-386, 1931] = | 66.2 [65.6, 66.7] ▼ | 161 [161, 162] ▲ |
| hysteria2-bbr | 453 [369, 537] = | 451 [367, 535] = | 291 [207, 375] = | 162 [162, 162] ▲ |

Solomon sessions (the client's report per run, over every cell of this path): Solomon 标准: 0-RTT in 0 of 10 runs, carrier=https3 granted=cw+fec+dup+spl+ev4+trm+bb1 carrier=tcp granted=cw+dup; Solomon 标准-spec: 0-RTT in 0 of 10 runs, carrier=none carrier=https3 granted=cw+fec+dup+spl+ev4+trm+bb1+spc; Solomon 标准-spec-旧中继: 0-RTT in 0 of 10 runs, carrier=none carrier=https3 granted=cw+fec+dup+spl+ev4+trm+bb1

## 150 ms RTT: 20 Mbit/s clean

| Contender | connect, cold (ms) | connect, cold, on the wire (ms) | connect, cold, launch to ready (ms) | connect, warm (ms) |
|---|---|---|---|---|
| **Solomon 标准** (ref) | 482 [481, 482] | 479 [477, 480] | 329 [328, 330] | 152 [152, 152] |
| Solomon 标准-spec | 319 [318, 321] ▼ | 313 [312, 315] ▼ | 167 [166, 169] ▼ | 152 [152, 152] = |
| Solomon 标准-spec-旧中继 | 318 [317, 320] ▼ | 313 [312, 314] ▼ | 167 [165, 168] ▼ | 152 [152, 152] = |
| tuic-v5 | 366 [365, 367] ▼ | 305 [304, 305] ▼ | 60.0 [59.3, 60.7] ▼ | 152 [151, 152] = |
| wireguard | 505 [504, 506] = | 453 [452, 453] ▼ | 66.3 [65.9, 66.8] ▼ | 301 [301, 302] ▲ |
| hysteria2-bbr | 640 [638, 643] ▲ | 639 [637, 642] ▲ | 338 [336, 340] = | 302 [302, 302] ▲ |

Solomon sessions (the client's report per run, over every cell of this path): Solomon 标准: 0-RTT in 0 of 10 runs, carrier=https3 granted=cw+fec+dup+spl+ev4+trm+bb1; Solomon 标准-spec: 0-RTT in 0 of 10 runs, carrier=none carrier=https3 granted=cw+fec+dup+spl+ev4+trm+bb1+spc; Solomon 标准-spec-旧中继: 0-RTT in 0 of 10 runs, carrier=none carrier=https3 granted=cw+fec+dup+spl+ev4+trm+bb1

## Scoreboard: the reference against each contender, over every cell

| Contender | reference leads ▲ | ties = | reference loses ▼ | not decided · |
|---|---|---|---|---|
| Solomon 标准-spec | 0 | 6 | 6 | 0 |
| Solomon 标准-spec-旧中继 | 0 | 6 | 6 | 0 |
| tuic-v5 | 0 | 5 | 7 | 0 |
| wireguard | 4 | 3 | 5 | 0 |
| hysteria2-bbr | 8 | 4 | 0 | 0 |

Method: Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so.
