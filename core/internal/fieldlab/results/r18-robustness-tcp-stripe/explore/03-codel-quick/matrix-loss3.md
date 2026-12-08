**我们的实验室测量**

**Diagnostic run, not for publication** (n=3 < 10: smoke run, not for publication)

Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so. Executed rival binaries (SHA-256): .

### bulk upload (counted at the receiver), 3 % loss: 20 Mbit/s 80 ms [sender set cubic] — goodput over 10s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon D1 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 4.06 | 1.67 – 6.46 | 4.44 (3.70 – 4.61; 3.26 – 4.71); 33 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon C500 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 3.98 | 3.11 – 4.85 | 3.85 (3.78 – 4.12; 3.74 – 4.27); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon C50 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 3.95 | 2.63 – 5.27 | 3.93 (3.68 – 4.21; 3.53 – 4.38); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

「我们的实验室测量」 · commit `c2de38a` · 2026-12-08 04:54 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.64 → 0.96

### bulk download, 3 % loss: 20 Mbit/s 80 ms [sender set cubic] — goodput over 10s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon C500 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (9f72ac6) | 3 / 0 / 0 | 12.46 | 4.94 – 19.97 | 13.56 (11.30 – 14.17; 9.94 – 14.54); 33 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon C50 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 11.76 | 7.55 – 15.97 | 11.97 (10.97 – 12.65; 10.37 – 13.07); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon D1 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (c2de38a) | 3 / 0 / 0 | 11.23 | 8.70 – 13.77 | 10.73 (10.65 – 11.57; 10.59 – 12.07); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

「我们的实验室测量」 · commit `c2de38a` · 2026-12-08 04:54 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.64 → 0.96

