# Competitive matrix — 我们的实验室测量

Commit 1793a6c8, 2026-12-08T05:27:01Z, 4 CPUs (Intel(R) Xeon(R) Processor @ 2.10GHz), kernel 6.18.44-fc-v1362. n = 1 kept runs per cell (cap 2), inner TCP cubic, bulk window 5s, reconnect outage 3s, 3 pages per page run.

**Smoke run (n = 1 < 10): no figure here is a result.**

Each figure: mean [95 % interval]. The mark after a contender's figure is the reference row's paired verdict against it: ▲ the reference leads, ▼ the reference loses, = tie, · not decided (fewer than 10 pairs, or a row failed). ⚑k: k runs failed (kept at the penalty value). Lower is better except goodput.

A contender appears in the tables of the paths it ran on (a guard row may run on some paths only).

| Contender | Version |
|---|---|
| Rome | ROME-v1, cuven-wg-relay and cuven-romecore-labclient (mobile.Engine) from this checkout (b4e17a7b+dirty) |
| hysteria2-bbr | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) |
| hysteria2-brutal | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) |

## clean: 20 Mbit/s 80 ms

| Contender | bulk upload (counted at the receiver) (Mbit/s) | connect, cold (ms) | connect, cold, on the wire (ms) | connect, cold, launch to ready (ms) | connect, warm (ms) | reconnect after a 3s outage (ms) | page load p50 (s) | page load p95 (s) | bulk download (Mbit/s) | client CPU per GB (CPU-s/GB) | server CPU per GB (CPU-s/GB) | client peak memory (MiB) | server peak memory (MiB) | working latency (RPM) | working latency (upload) (RPM) | inner QUIC (HTTP/3) download (Mbit/s) | real-time UDP loss (%) | real-time UDP jitter (ms) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **Rome** (ref) | 19.2 [19.2, 19.2] | 268 [268, 268] | 261 [261, 261] | 185 [185, 185] | 82.6 [82.6, 82.6] | 92.6 [92.6, 92.6] | no runs | no runs | 19.2 [19.2, 19.2] | 177 [177, 177] | 80.8 [80.8, 80.8] | 36.3 [36.3, 36.3] | 26.9 [26.9, 26.9] | 424 [424, 424] | 531 [531, 531] | 18.0 [18.0, 18.0] | 0.00 [0.00, 0.00] | 0.71 [0.71, 0.71] |
| hysteria2-bbr | 18.7 [18.7, 18.7] · | 394 [394, 394] · | 394 [394, 394] · | 230 [230, 230] · | 163 [163, 163] · | 174 [174, 174] · | 1.28 [1.28, 1.28] · | 1.33 [1.33, 1.33] · | 19.3 [19.3, 19.3] · | 82.4 [82.4, 82.4] · | 63.6 [63.6, 63.6] · | 28.5 [28.5, 28.5] · | 28.5 [28.5, 28.5] · | 454 [454, 454] · | 484 [484, 484] · | 17.7 [17.7, 17.7] · | 0.00 [0.00, 0.00] · | 0.70 [0.70, 0.70] · |
| hysteria2-brutal | 19.2 [19.2, 19.2] · | 402 [402, 402] · | 400 [400, 400] · | 239 [239, 239] · | 164 [164, 164] · | 171 [171, 171] · | 1.28 [1.28, 1.28] · | 1.33 [1.33, 1.33] · | 18.9 [18.9, 18.9] · | 78.1 [78.1, 78.1] · | 69.8 [69.8, 69.8] · | 28.5 [28.5, 28.5] · | 28.0 [28.0, 28.0] · | 372 [372, 372] · | 373 [373, 373] · | 17.6 [17.6, 17.6] · | 0.00 [0.00, 0.00] · | 0.57 [0.57, 0.57] · |

Sessions (the Solomon or Rome client's report per run, over every cell of this path): Rome: 0-RTT in 0 of 16 runs, carrier=rome-q

page load p50: NOT COMPARABLE ON THIS HOST: the reference Rome kept no run (2 of 2 void); void rate hysteria2-bbr 0/1 vs reference 2/2 (Fisher p = 0.333); void rate hysteria2-brutal 0/1 vs reference 2/2 (Fisher p = 0.333)  
page load p95: NOT COMPARABLE ON THIS HOST: the reference Rome kept no run (2 of 2 void); void rate hysteria2-bbr 0/1 vs reference 2/2 (Fisher p = 0.333); void rate hysteria2-brutal 0/1 vs reference 2/2 (Fisher p = 0.333)  
bulk download: NOT COMPARABLE ON THIS HOST: void rate hysteria2-bbr 0/1 vs reference 1/2 (Fisher p = 1)  
client CPU per GB: NOT COMPARABLE ON THIS HOST: void rate hysteria2-bbr 0/1 vs reference 1/2 (Fisher p = 1)  
server CPU per GB: NOT COMPARABLE ON THIS HOST: void rate hysteria2-bbr 0/1 vs reference 1/2 (Fisher p = 1)  
client peak memory: NOT COMPARABLE ON THIS HOST: void rate hysteria2-bbr 0/1 vs reference 1/2 (Fisher p = 1)  
server peak memory: NOT COMPARABLE ON THIS HOST: void rate hysteria2-bbr 0/1 vs reference 1/2 (Fisher p = 1)  
working latency: NOT COMPARABLE ON THIS HOST: void rate hysteria2-bbr 1/2 vs reference 0/1 (Fisher p = 1)

## Scoreboard: the reference against each contender, over every cell

| Contender | reference leads ▲ | ties = | reference loses ▼ | not decided · |
|---|---|---|---|---|
| hysteria2-bbr | 0 | 0 | 0 | 18 |
| hysteria2-brutal | 0 | 0 | 0 | 18 |

Method: Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; Cuven Rome rows (-rome) are the same engine on a Rome session (StartRome) fed from a kernel TUN device, against the same relay with -rome-users; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准, or the row marked ref) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so.
