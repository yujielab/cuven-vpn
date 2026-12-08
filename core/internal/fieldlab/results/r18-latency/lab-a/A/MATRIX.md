# Competitive matrix — 我们的实验室测量

Commit 689dd0e, 2026-12-08T05:36:03Z, 4 CPUs (Intel(R) Xeon(R) Processor @ 2.10GHz), kernel 6.18.44-fc-v1362. n = 10 kept runs per cell (cap 30), inner TCP cubic, bulk window 20s, reconnect outage 10s, 10 pages per page run.

Each figure: mean [95 % interval]. The mark after a contender's figure is the reference row's paired verdict against it: ▲ the reference leads, ▼ the reference loses, = tie, · not decided (fewer than 10 pairs, or a row failed). ⚑k: k runs failed (kept at the penalty value). Lower is better except goodput.

A contender appears in the tables of the paths it ran on (a guard row may run on some paths only).

| Contender | Version |
|---|---|
| Solomon 标准 | this checkout (689dd0e) |
| Solomon 标准-qcap | this checkout (689dd0e) |
| hysteria2-bbr | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) |
| tuic-v5 | sing-box v1.14.7 (h1:CUyKmi6yuSNXJlK+F5pANVZf2c3xS7Sv+CaXhVZ5PQE=, built from source) |
| hysteria2-brutal | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) |

## bloated: 1 s FIFO, 20 Mbit/s 80 ms

| Contender | working latency p50 (upload) (ms) | working latency p95 (upload) (ms) | goodput under probes (upload) (Mbit/s) |
|---|---|---|---|
| **Solomon 标准** (ref) | 124 [119, 129] | 156 [151, 161] | 18.5 [18.5, 18.5] |
| Solomon 标准-qcap | 92.1 [91.7, 92.5] · | 106 [104, 107] · | 18.5 [18.1, 18.9] · |
| hysteria2-bbr | 113 [109, 117] · | 145 [140, 150] · | 18.6 [18.5, 18.6] · |
| tuic-v5 | 112 [109, 114] · | 142 [136, 147] · | 18.6 [18.6, 18.6] · |
| hysteria2-brutal | 341 [339, 343] · | 551 [548, 555] · | 19.2 [19.2, 19.2] · |

Solomon sessions (the client's report per run, over every cell of this path): Solomon 标准: 0-RTT in 0 of 32 runs, carrier=https3 granted=cw+fec+dup+spl+ev4+trm+bb1; Solomon 标准-qcap: 0-RTT in 0 of 30 runs, carrier=https3 granted=cw+fec+dup+spl+ev4+trm+bb1

## Scoreboard: the reference against each contender, over every cell

| Contender | reference leads ▲ | ties = | reference loses ▼ | not decided · |
|---|---|---|---|---|
| Solomon 标准-qcap | 0 | 0 | 0 | 3 |
| hysteria2-bbr | 0 | 0 | 0 | 3 |
| tuic-v5 | 0 | 0 | 0 | 3 |
| hysteria2-brutal | 0 | 0 | 0 | 3 |

Method: Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so.
