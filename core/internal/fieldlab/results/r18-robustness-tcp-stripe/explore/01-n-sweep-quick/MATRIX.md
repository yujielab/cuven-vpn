# Competitive matrix — 我们的实验室测量

Commit c2de38a, 2026-12-08T04:33:58Z, 4 CPUs (Intel(R) Xeon(R) Processor @ 2.10GHz), kernel 6.18.44-fc-v1362. n = 3 kept runs per cell (cap 6), inner TCP cubic, bulk window 10s, reconnect outage 5s, 5 pages per page run.

**Smoke run (n = 3 < 10): no figure here is a result.**

Each figure: mean [95 % interval]. The mark after a contender's figure is the reference row's paired verdict against it: ▲ the reference leads, ▼ the reference loses, = tie, · not decided (fewer than 10 pairs, or a row failed). ⚑k: k runs failed (kept at the penalty value). Lower is better except goodput.

A contender appears in the tables of the paths it ran on (a guard row may run on some paths only).

| Contender | Version |
|---|---|
| Solomon S2 | this checkout (c2de38a) |
| Solomon S4 | this checkout (c2de38a) |
| Solomon S8 | this checkout (c2de38a) |
| Solomon S16 | this checkout (c2de38a) |

## 3 % loss: 20 Mbit/s 80 ms

| Contender | bulk upload (counted at the receiver) (Mbit/s) | bulk download (Mbit/s) |
|---|---|---|
| Solomon S2 | 1.52 [1.31, 1.73] · | 10.0 [8.00, 12.1] · |
| Solomon S4 | 2.58 [2.23, 2.94] · | 10.3 [8.21, 12.4] · |
| Solomon S8 | 3.35 [1.86, 4.85] · | 9.60 [6.25, 12.9] · |
| Solomon S16 | 4.04 [1.47, 6.60] · | 9.79 [7.54, 12.0] · |

Solomon sessions (the client's report per run, over every cell of this path): Solomon S2: 0-RTT in 0 of 6 runs, carrier=tcp granted=cw+dup; Solomon S4: 0-RTT in 0 of 6 runs, carrier=tcp granted=cw+dup; Solomon S8: 0-RTT in 0 of 6 runs, carrier=tcp granted=cw+dup; Solomon S16: 0-RTT in 0 of 6 runs, carrier=tcp granted=cw+dup

## Scoreboard: the reference against each contender, over every cell

| Contender | reference leads ▲ | ties = | reference loses ▼ | not decided · |
|---|---|---|---|---|
| Solomon S2 | 0 | 0 | 0 | 2 |
| Solomon S4 | 0 | 0 | 0 | 2 |
| Solomon S8 | 0 | 0 | 0 | 2 |
| Solomon S16 | 0 | 0 | 0 | 2 |

Method: Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so.
