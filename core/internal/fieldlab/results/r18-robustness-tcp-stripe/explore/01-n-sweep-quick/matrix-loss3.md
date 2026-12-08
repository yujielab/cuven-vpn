**我们的实验室测量**

**Diagnostic run, not for publication** (n=3 < 10: smoke run, not for publication)

Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so. Executed rival binaries (SHA-256): .

### bulk upload (counted at the receiver), 3 % loss: 20 Mbit/s 80 ms [sender set cubic] — goodput over 10s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon S16 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 4.04 | 1.47 – 6.60 | 4.42 (3.65 – 4.62; 3.18 – 4.74); 33 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon S8 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 3.35 | 1.86 – 4.85 | 3.29 (3.04 – 3.64; 2.89 – 3.85); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon S4 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 2.58 | 2.23 – 2.94 | 2.57 (2.51 – 2.65; 2.47 – 2.70); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon S2 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 1.52 | 1.31 – 1.73 | 1.55 (1.49 – 1.57; 1.45 – 1.58); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

「我们的实验室测量」 · commit `c2de38a` · 2026-12-08 04:33 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.25 → 0.64

### bulk download, 3 % loss: 20 Mbit/s 80 ms [sender set cubic] — goodput over 10s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon S4 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 10.29 | 8.21 – 12.38 | 10.50 (9.93 – 10.75; 9.59 – 10.91); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon S2 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 10.03 | 8.00 – 12.06 | 9.80 (9.58 – 10.37; 9.45 – 10.71); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon S16 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 9.79 | 7.54 – 12.04 | 10.03 (9.41 – 10.29; 9.04 – 10.45); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon S8 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 9.60 | 6.25 – 12.94 | 10.08 (9.08 – 10.36; 8.47 – 10.52); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

「我们的实验室测量」 · commit `c2de38a` · 2026-12-08 04:33 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.25 → 0.64

