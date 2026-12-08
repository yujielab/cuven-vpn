**我们的实验室测量**

**Diagnostic run, not for publication** (n=3 < 10: smoke run, not for publication)

Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so. Executed rival binaries (SHA-256): .

### bulk upload (counted at the receiver), 3 % loss: 20 Mbit/s 80 ms [sender set cubic] — goodput over 10s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon B1 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 3.50 | 2.21 – 4.79 | 3.30 (3.21 – 3.69; 3.15 – 3.93); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon H300 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 3.34 | 1.58 – 5.10 | 3.47 (3.02 – 3.72; 2.76 – 3.88); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon NoRS | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 1.38 | 0.78 – 1.97 | 1.40 (1.27 – 1.50; 1.18 – 1.56); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon H100 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 1.29 | 1.04 – 1.54 | 1.26 (1.23 – 1.33; 1.22 – 1.37); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

「我们的实验室测量」 · commit `c2de38a` · 2026-12-08 04:42 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.62 → 0.57

### bulk download, 3 % loss: 20 Mbit/s 80 ms [sender set cubic] — goodput over 10s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon B1 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 10.46 | 5.57 – 15.35 | 9.74 (9.35 – 11.21; 9.11 – 12.10); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon H300 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 9.27 | 0.01 – 18.53 | 11.25 (8.11 – 11.42; 6.23 – 11.53); 33 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon H100 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 4.72 | 2.25 – 7.18 | 4.60 (4.19 – 5.18; 3.95 – 5.53); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon NoRS | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 1 | 2.69 | -1.94 – 7.32 | 1.98 (1.63 – 3.39; 1.42 – 4.24); 33 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon NoRS, the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic, run 1 (seed 1592590337): failed, not compared: void: bridge delivery lag p99 ≤ 825µs over 9937 packets exceeds 500µs

「我们的实验室测量」 · commit `c2de38a` · 2026-12-08 04:42 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.62 → 0.57

