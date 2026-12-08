**我们的实验室测量**

**Diagnostic run, not for publication** (n=3 < 10: smoke run, not for publication)

Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference row (标准) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so. Executed rival binaries (SHA-256): xray sha256 07c0adc2a14c75f7a4fa13791bf457f503558b4b4624f8119d70028ba9f1e337.

### bulk upload (counted at the receiver), 3 % loss: 20 Mbit/s 80 ms [sender set cubic] — goodput over 10s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| vless-reality-vision | the proxy's own outer TCP: the namespaces' default reno (the driver's cubic ends at the SOCKS proxy) | xray v1.260327.0 (h1:g4TzxMwyPrxslZh6uD+FiG3lXKTrnNO+b4ky2OhogHE=, built from source) | 3 / 0 / 1 | 0.92 | 0.42 – 1.42 | 0.93 (0.82 – 1.02; 0.76 – 1.08); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| Solomon 优先TCP | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (7b534e0) | 3 / 0 / 0 | 0.77 | 0.51 – 1.03 | 0.81 (0.73 – 0.83; 0.69 – 0.84); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- vless-reality-vision, the proxy's own outer TCP: the namespaces' default reno (the driver's cubic ends at the SOCKS proxy), run 1 (seed 1592590337): failed, not compared: void: bridge delivery lag p99 ≤ 1.425ms over 2368 packets exceeds 500µs

「我们的实验室测量」 · commit `7b534e0` · 2026-12-08 04:20 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 3.76 → 0.22

### bulk download, 3 % loss: 20 Mbit/s 80 ms [sender set cubic] — goodput over 10s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss: 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon 优先TCP | the carrier the mode picks (QUIC or the outer TCP) over the inner TCP's cubic | this checkout (e27f316) | 3 / 0 / 0 | 7.48 | 6.75 – 8.22 | 7.64 (7.39 – 7.65; 7.24 – 7.66); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| vless-reality-vision | the proxy's own outer TCP: the namespaces' default reno (the driver's cubic ends at the SOCKS proxy) | xray v1.260327.0 (h1:g4TzxMwyPrxslZh6uD+FiG3lXKTrnNO+b4ky2OhogHE=, built from source) | 2 / 0 / 4 — capped | 0.86 | 0.61 – 1.12 | 0.86 (0.85 – 0.87; 0.85 – 0.88); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- vless-reality-vision, the proxy's own outer TCP: the namespaces' default reno (the driver's cubic ends at the SOCKS proxy), run 0 (seed 1592590336): failed, not compared: void: bridge delivery lag p99 ≤ 2.35ms over 1532 packets exceeds 500µs
- vless-reality-vision, the proxy's own outer TCP: the namespaces' default reno (the driver's cubic ends at the SOCKS proxy), run 1 (seed 1592590337): failed, not compared: void: bridge delivery lag p99 ≤ 2.375ms over 1980 packets exceeds 500µs
- vless-reality-vision, the proxy's own outer TCP: the namespaces' default reno (the driver's cubic ends at the SOCKS proxy), run 2 (seed 1592590338): failed, not compared: void: bridge delivery lag p99 ≤ 725µs over 2264 packets exceeds 500µs
- vless-reality-vision, the proxy's own outer TCP: the namespaces' default reno (the driver's cubic ends at the SOCKS proxy), run 3 (seed 1592590339): failed, not compared: void: bridge delivery lag p99 ≤ 650µs over 1499 packets exceeds 500µs

「我们的实验室测量」 · commit `7b534e0` · 2026-12-08 04:20 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 3.76 → 0.22

