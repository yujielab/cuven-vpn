# Competitive matrix — 我们的实验室测量

Commit 9f72ac6, 2026-12-08T05:31:14Z, 4 CPUs (Intel(R) Xeon(R) Processor @ 2.10GHz), kernel 6.18.44-fc-v1362. n = 3 kept runs per cell (cap 9), inner TCP cubic, bulk window 20s, reconnect outage 10s, 10 pages per page run.

**Smoke run (n = 3 < 10): no figure here is a result.**

Each figure: mean [95 % interval]. The mark after a contender's figure is the reference row's paired verdict against it: ▲ the reference leads, ▼ the reference loses, = tie, · not decided (fewer than 10 pairs, or a row failed). ⚑k: k runs failed (kept at the penalty value). Lower is better except goodput.

A contender appears in the tables of the paths it ran on (a guard row may run on some paths only).

| Contender | Version |
|---|---|
| Solomon 优先TCP | this checkout (160b8ab) |
| Solomon S4 | this checkout (160b8ab) |
| Solomon S12 | this checkout (160b8ab) |
| Solomon S16 | this checkout (160b8ab) |
| Solomon A8 | this checkout (160b8ab) |
| Solomon A16 | this checkout (160b8ab) |

## 3 % loss: 20 Mbit/s 80 ms

| Contender | bulk upload (counted at the receiver) (Mbit/s) | bulk download (Mbit/s) |
|---|---|---|
| Solomon 优先TCP | 0.86 [0.72, 1.00] · | 6.87 [2.04, 11.7] · |
| Solomon S4 | 2.40 [2.16, 2.65] · | 11.6 [9.93, 13.2] · |
| Solomon S12 | 5.65 [4.82, 6.48] · | 11.7 [8.51, 14.9] · |
| Solomon S16 | 5.98 [4.93, 7.02] · | 11.3 [10.1, 12.5] · |
| Solomon A8 | 3.84 [3.39, 4.28] · | 11.5 [9.80, 13.1] · |
| Solomon A16 | 6.08 [4.40, 7.77] · | 11.6 [9.20, 14.0] · |

Solomon sessions (the client's report per run, over every cell of this path): Solomon 优先TCP: 0-RTT in 0 of 9 runs, carrier=tcp granted=cw+dup; Solomon S4: 0-RTT in 0 of 6 runs, carrier=tcp granted=cw+dup; Solomon S12: 0-RTT in 0 of 7 runs, carrier=tcp granted=cw+dup; Solomon S16: 0-RTT in 0 of 10 runs, carrier=tcp granted=cw+dup; Solomon A8: 0-RTT in 0 of 6 runs, carrier=tcp granted=cw+dup; Solomon A16: 0-RTT in 0 of 6 runs, carrier=tcp granted=cw+dup

## Scoreboard: the reference against each contender, over every cell

| Contender | reference leads ▲ | ties = | reference loses ▼ | not decided · |
|---|---|---|---|---|
| Solomon 优先TCP | 0 | 0 | 0 | 2 |
| Solomon S4 | 0 | 0 | 0 | 2 |
| Solomon S12 | 0 | 0 | 0 | 2 |
| Solomon S16 | 0 | 0 | 0 | 2 |
| Solomon A8 | 0 | 0 | 0 | 2 |
| Solomon A16 | 0 | 0 | 0 | 2 |

Method: Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so.
