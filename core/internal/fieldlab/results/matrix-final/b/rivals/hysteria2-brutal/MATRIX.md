# Competitive matrix — 我们的实验室测量

Commit 90739180, 2026-12-07T20:12:46Z, 4 CPUs (Intel(R) Xeon(R) Processor @ 2.30GHz), kernel 6.18.44-fc-v1300. n = 10 kept runs per cell (cap 30), inner TCP cubic, bulk window 20s, reconnect outage 10s, 10 pages per page run.

Each figure: mean [95 % interval]. The mark after a contender's figure is the reference row's paired verdict against it: ▲ the reference leads, ▼ the reference loses, = tie, · not decided (fewer than 10 pairs, or a row failed). ⚑k: k runs failed (kept at the penalty value). Lower is better except goodput.

A contender appears in the tables of the paths it ran on (a guard row may run on some paths only).

| Contender | Version |
|---|---|
| hysteria2-brutal | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) |

## 3 % loss: 20 Mbit/s 80 ms

| Contender | bulk upload (counted at the receiver) (Mbit/s) | connect, cold (ms) | connect, cold, on the wire (ms) | connect, cold, launch to ready (ms) | connect, warm (ms) | reconnect after a 10s outage (ms) | page load p50 (s) | page load p95 (s) | bulk download (Mbit/s) | client CPU per GB (CPU-s/GB) | server CPU per GB (CPU-s/GB) | client peak memory (MiB) | server peak memory (MiB) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| hysteria2-brutal | 19.1 [18.9, 19.2] · | 550 [456, 643] · | 548 [453, 642] · | 342 [251, 432] · | 164 [164, 164] · | 202 [169, 236] · | 1.23 [1.20, 1.25] · | 1.54 [1.48, 1.60] · | 19.1 [19.1, 19.2] · | 83.1 [78.8, 87.4] · | 80.1 [76.7, 83.4] · | 28.1 [27.7, 28.4] · | 27.2 [27.1, 27.3] · |

## 300 ms RTT: 20 Mbit/s clean

| Contender | bulk upload (counted at the receiver) (Mbit/s) | connect, cold (ms) | connect, cold, on the wire (ms) | connect, cold, launch to ready (ms) | connect, warm (ms) | reconnect after a 10s outage (ms) | page load p50 (s) | page load p95 (s) | bulk download (Mbit/s) | client CPU per GB (CPU-s/GB) | server CPU per GB (CPU-s/GB) | client peak memory (MiB) | server peak memory (MiB) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| hysteria2-brutal | 18.2 [18.0, 18.4] · | 1245 [1236, 1254] · | 1245 [1236, 1254] · | 640 [631, 649] · | 604 [604, 605] · | 613 [611, 615] · | 1.98 [1.98, 1.98] · | 2.21 [2.21, 2.22] · | 18.3 [18.1, 18.6] · | 95.0 [91.7, 98.3] · | 80.8 [77.7, 83.8] · | 32.4 [32.2, 32.6] · | 29.6 [29.5, 29.8] · |

## UDP blocked: 20 Mbit/s 80 ms, every UDP packet dropped

| Contender | bulk upload (counted at the receiver) (Mbit/s) | connect, cold (ms) | connect, cold, on the wire (ms) | connect, cold, launch to ready (ms) | connect, warm (ms) | reconnect after a 10s outage (ms) | page load p50 (s) | page load p95 (s) | bulk download (Mbit/s) | client CPU per GB (CPU-s/GB) | server CPU per GB (CPU-s/GB) | client peak memory (MiB) | server peak memory (MiB) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| hysteria2-brutal | no runs · | no runs · | no runs · | no runs · | no runs · | no runs · | no runs · | no runs · | no runs · | no runs · | no runs · | no runs · | no runs · |

## Scoreboard: the reference against each contender, over every cell

| Contender | reference leads ▲ | ties = | reference loses ▼ | not decided · |
|---|---|---|---|---|
| hysteria2-brutal | 0 | 0 | 0 | 39 |

Method: Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so.
