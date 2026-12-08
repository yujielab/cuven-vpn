**我们的实验室测量**

**Diagnostic run, not for publication** (n=3 < 10: smoke run, not for publication)

Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so. Executed rival binaries (SHA-256): .

### bulk upload (counted at the receiver), 3 % loss: 20 Mbit/s 80 ms [sender set cubic] — goodput over 20s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon U8 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (9f72ac6) | 3 / 0 / 1 | 4.00 | 3.54 – 4.47 | 3.90 (3.90 – 4.06; 3.89 – 4.16); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon L2 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (9f72ac6) | 3 / 0 / 1 | 3.83 | 3.31 – 4.36 | 3.76 (3.72 – 3.92; 3.69 – 4.01); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon L2NC | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (9f72ac6) | 3 / 0 / 1 | 3.13 | 2.80 – 3.46 | 3.11 (3.06 – 3.19; 3.03 – 3.24); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon L2N | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (9f72ac6) | 3 / 0 / 0 | 2.92 | 2.38 – 3.46 | 2.95 (2.82 – 3.03; 2.74 – 3.08); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon U8, the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic, run 0 (seed 1592590336): failed, not compared: void: bridge delivery lag p99 ≤ 950µs over 25370 packets exceeds 500µs
- Solomon L2, the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic, run 1 (seed 1592590337): failed, not compared: void: bridge delivery lag p99 ≤ 725µs over 21975 packets exceeds 500µs
- Solomon L2NC, the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic, run 0 (seed 1592590336): failed, not compared: void: 11 bridge stalls (lag > 5ms) in 25.172s, more than the 3 allowed

「我们的实验室测量」 · commit `9f72ac6` · 2026-12-08 05:06 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 3.42 → 0.62

### bulk download, 3 % loss: 20 Mbit/s 80 ms [sender set cubic] — goodput over 20s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon U8 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (9f72ac6) | 3 / 0 / 0 | 12.45 | 8.10 – 16.80 | 11.59 (11.44 – 13.03; 11.35 – 13.89); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon L2NC | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (9f72ac6) | 3 / 0 / 0 | 12.18 | 10.73 – 13.63 | 12.38 (11.95 – 12.51; 11.69 – 12.58); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon L2N | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (9f72ac6) | 3 / 0 / 0 | 11.94 | 9.77 – 14.10 | 11.49 (11.43 – 12.21; 11.40 – 12.65); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon L2 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (9f72ac6) | 3 / 0 / 0 | 11.82 | 9.97 – 13.68 | 11.41 (11.39 – 12.05; 11.38 – 12.43); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

「我们的实验室测量」 · commit `9f72ac6` · 2026-12-08 05:06 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 3.42 → 0.62

