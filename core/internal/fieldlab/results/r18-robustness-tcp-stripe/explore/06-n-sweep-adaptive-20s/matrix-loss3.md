**我们的实验室测量**

**Diagnostic run, not for publication** (n=3 < 10: smoke run, not for publication)

Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so. Executed rival binaries (SHA-256): .

### bulk upload (counted at the receiver), 3 % loss: 20 Mbit/s 80 ms [sender set cubic] — goodput over 20s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon A16 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (160b8ab) | 3 / 0 / 0 | 6.08 | 4.40 – 7.77 | 6.14 (5.76 – 6.43; 5.53 – 6.61); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon S16 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (160b8ab) | 3 / 0 / 4 | 5.98 | 4.93 – 7.02 | 5.81 (5.74 – 6.13; 5.69 – 6.33); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon S12 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (160b8ab) | 3 / 0 / 0 | 5.65 | 4.82 – 6.48 | 5.72 (5.50 – 5.83; 5.38 – 5.90); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon A8 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (160b8ab) | 3 / 0 / 0 | 3.84 | 3.39 – 4.28 | 3.74 (3.73 – 3.89; 3.73 – 3.98); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon S4 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (35b9599) | 3 / 0 / 0 | 2.40 | 2.16 – 2.65 | 2.40 (2.35 – 2.45; 2.33 – 2.48); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon 优先TCP | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (9f72ac6) | 3 / 0 / 3 | 0.86 | 0.72 – 1.00 | 0.83 (0.83 – 0.88; 0.83 – 0.91); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon S16, the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic, run 0 (seed 1592590336): failed, not compared: void: 4 bridge stalls (lag > 5ms) in 25.221s, more than the 3 allowed
- Solomon S16, the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic, run 2 (seed 1592590338): failed, not compared: void: bridge delivery lag p99 ≤ 725µs over 29418 packets exceeds 500µs
- Solomon S16, the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic, run 3 (seed 1592590339): failed, not compared: void: bridge delivery lag p99 ≤ 1.05ms over 34616 packets exceeds 500µs
- Solomon S16, the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic, run 4 (seed 1592590340): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 25.096s, more than the 3 allowed
- Solomon 优先TCP, the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic, run 0 (seed 1592590336): failed, not compared: void: bridge delivery lag p99 ≤ 1.1ms over 4020 packets exceeds 500µs
- Solomon 优先TCP, the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic, run 3 (seed 1592590339): failed, not compared: void: bridge delivery lag p99 ≤ 575µs over 4366 packets exceeds 500µs
- Solomon 优先TCP, the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic, run 4 (seed 1592590340): failed, not compared: void: bridge delivery lag p99 ≤ 2.375ms over 3848 packets exceeds 500µs

「我们的实验室测量」 · commit `9f72ac6` · 2026-12-08 05:31 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.64 → 0.92

### bulk download, 3 % loss: 20 Mbit/s 80 ms [sender set cubic] — goodput over 20s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon S12 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (160b8ab) | 3 / 0 / 1 | 11.69 | 8.51 – 14.87 | 11.78 (11.07 – 12.35; 10.65 – 12.70); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon A16 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (160b8ab) | 3 / 0 / 0 | 11.60 | 9.20 – 13.99 | 11.11 (11.04 – 11.91; 11.00 – 12.39); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon S4 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (160b8ab) | 3 / 0 / 0 | 11.56 | 9.93 – 13.20 | 11.50 (11.22 – 11.88; 11.05 – 12.10); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon A8 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (160b8ab) | 3 / 0 / 0 | 11.47 | 9.80 – 13.14 | 11.57 (11.16 – 11.83; 10.92 – 11.99); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon S16 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (160b8ab) | 3 / 0 / 0 | 11.31 | 10.15 – 12.47 | 11.31 (11.08 – 11.54; 10.93 – 11.68); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon 优先TCP | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (160b8ab) | 3 / 0 / 0 | 6.87 | 2.04 – 11.70 | 7.54 (6.11 – 7.97; 5.25 – 8.23); 33 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon S12, the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic, run 1 (seed 1592590337): failed, not compared: void: 7 bridge stalls (lag > 5ms) in 25.095s, more than the 3 allowed

「我们的实验室测量」 · commit `9f72ac6` · 2026-12-08 05:31 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.64 → 0.92

