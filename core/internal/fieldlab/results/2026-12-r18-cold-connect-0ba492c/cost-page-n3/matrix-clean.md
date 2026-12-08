**我们的实验室测量**

**Diagnostic run, not for publication** (n=3 < 10: smoke run, not for publication)

Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so. Executed rival binaries (SHA-256): .

### bulk download, clean: 20 Mbit/s 80 ms [sender set cubic] — goodput over 20s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: clean: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon 标准 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (0ba492c) | 3 / 0 / 0 | 18.57 | 18.53 – 18.60 | 18.56 (18.56 – 18.57; 18.56 – 18.58); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |
| Solomon 标准-spec | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (0ba492c) | 3 / 0 / 0 | 18.55 | 18.46 – 18.63 | 18.53 (18.53 – 18.56; 18.53 – 18.57); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | +0.02 (-0.09 – +0.12), +0.1 %, 3 pairs · +0.02 (-0.09 – +0.12), +0.1 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

「我们的实验室测量」 · commit `0ba492c` · 2026-12-08 06:32 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.59 → 0.87

### client CPU per GB, clean: 20 Mbit/s 80 ms [sender set cubic] — client processes' user+system CPU per GB of download goodput (CPU-s/GB)

Path: clean: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon 标准-spec | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (0ba492c) | 3 / 0 / 0 | 126.40 | 112.44 – 140.35 | 125.18 (123.33 – 128.85; 122.22 – 131.05); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -8.48 (-32.92 – +15.95), -6.7 %, 3 pairs · -8.48 (-32.92 – +15.95), -6.7 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon 标准 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (0ba492c) | 3 / 0 / 0 | 134.88 | 121.77 – 147.99 | 134.69 (132.19 – 137.47; 130.70 – 139.14); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |

「我们的实验室测量」 · commit `0ba492c` · 2026-12-08 06:32 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.59 → 0.87

### server CPU per GB, clean: 20 Mbit/s 80 ms [sender set cubic] — server-side processes' user+system CPU per GB of download goodput (CPU-s/GB)

Path: clean: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon 标准 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (0ba492c) | 3 / 0 / 0 | 60.44 | 57.19 – 63.69 | 60.67 (59.85 – 61.14; 59.36 – 61.43); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |
| Solomon 标准-spec | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (0ba492c) | 3 / 0 / 0 | 61.80 | 59.67 – 63.93 | 61.94 (61.41 – 62.26; 61.09 – 62.45); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | +1.36 (-0.87 – +3.59), +2.2 %, 3 pairs · +1.36 (-0.87 – +3.59), +2.2 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

「我们的实验室测量」 · commit `0ba492c` · 2026-12-08 06:32 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.59 → 0.87

### client peak memory, clean: 20 Mbit/s 80 ms [sender set cubic] — sum of the client processes' peak RSS (VmHWM) after a bulk download (MiB)

Path: clean: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon 标准 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (0ba492c) | 3 / 0 / 0 | 34.20 | 32.64 – 35.76 | 34.29 (33.91 – 34.53; 33.69 – 34.68); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |
| Solomon 标准-spec | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (0ba492c) | 3 / 0 / 0 | 35.03 | 31.99 – 38.06 | 35.29 (34.49 – 35.69; 34.01 – 35.94); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | +0.83 (-0.66 – +2.31), +2.4 %, 3 pairs · +0.83 (-0.66 – +2.31), +2.4 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

「我们的实验室测量」 · commit `0ba492c` · 2026-12-08 06:32 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.59 → 0.87

### server peak memory, clean: 20 Mbit/s 80 ms [sender set cubic] — sum of the server-side processes' peak RSS (VmHWM) after a bulk download (MiB)

Path: clean: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon 标准 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (0ba492c) | 3 / 0 / 0 | 47.21 | 46.99 – 47.44 | 47.23 (47.17 – 47.26; 47.14 – 47.28); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |
| Solomon 标准-spec | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (0ba492c) | 3 / 0 / 0 | 47.48 | 46.90 – 48.06 | 47.55 (47.39 – 47.61; 47.29 – 47.65); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | +0.27 (-0.33 – +0.86), +0.6 %, 3 pairs · +0.27 (-0.33 – +0.86), +0.6 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

「我们的实验室测量」 · commit `0ba492c` · 2026-12-08 06:32 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.59 → 0.87

### page load p50, clean: 20 Mbit/s 80 ms [sender set cubic] — median of 10 page loads (50 hosts, 1–200 KB each) per run (s)

Path: clean: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon 标准-spec | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (0ba492c) | 3 / 0 / 0 | 0.94 | 0.94 – 0.94 | 0.94 (0.94 – 0.94; 0.94 – 0.94); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | -0.00 (-0.00 – +0.00), -0.0 %, 3 pairs · -0.00 (-0.00 – +0.00), -0.0 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon 标准 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (0ba492c) | 3 / 0 / 0 | 0.94 | 0.94 – 0.94 | 0.94 (0.94 – 0.94; 0.94 – 0.94); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |

「我们的实验室测量」 · commit `0ba492c` · 2026-12-08 06:32 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.59 → 0.87

### page load p95, clean: 20 Mbit/s 80 ms [sender set cubic] — 95th percentile (nearest rank) of 10 page loads per run (s)

Path: clean: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon 标准 | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (0ba492c) | 3 / 0 / 0 | 1.19 | 1.18 – 1.20 | 1.19 (1.19 – 1.20; 1.19 – 1.20); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |
| Solomon 标准-spec | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (0ba492c) | 3 / 0 / 0 | 1.20 | 1.18 – 1.21 | 1.20 (1.20 – 1.20; 1.19 – 1.20); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | +0.00 (-0.01 – +0.02), +0.3 %, 3 pairs · +0.00 (-0.01 – +0.02), +0.3 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

「我们的实验室测量」 · commit `0ba492c` · 2026-12-08 06:32 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.59 → 0.87

