**我们的实验室测量**

**Diagnostic run, not for publication** (CUVEN_FIELDLAB_SECONDS=8, n=3 < 10, void runs, Solomon HTTPS/3: 7 of 64 (10.9 %), void runs, Solomon HTTPS/3, BBRv3 upload: 6 of 60 (10.0 %), void runs, WireGuard (wireguard-go), MTU 1280 control: 6 of 62 (9.7 %), bulk upload (counted at the receiver), clean 20 Mbit/s 80 ms [sender set cubic]: NOT COMPARABLE ON THIS HOST: void rate WireGuard (wireguard-go), MTU 1280 control 1/4 vs reference 0/4 (Fisher p = 1), working latency, 1 % loss [sender set cubic]: NOT COMPARABLE ON THIS HOST: void rate Solomon HTTPS/3, BBRv3 upload 2/9 vs reference 0/9 (Fisher p = 0.471), bulk download, 1 % loss [sender set cubic]: NOT COMPARABLE ON THIS HOST: void rate WireGuard (wireguard-go), MTU 1280 control 1/4 vs reference 0/4 (Fisher p = 1), working latency, bloat 1 s FIFO [sender set cubic]: NOT COMPARABLE ON THIS HOST: void rate Solomon HTTPS/3, BBRv3 upload 0/6 vs reference 3/6 (Fisher p = 0.182); void rate WireGuard (wireguard-go), MTU 1280 control 1/6 vs reference 3/6 (Fisher p = 0.545), bulk upload (counted at the receiver), bloat 1 s FIFO [sender set cubic]: NOT COMPARABLE ON THIS HOST: void rate Solomon HTTPS/3, BBRv3 upload 1/4 vs reference 0/4 (Fisher p = 1), bulk download, bloat 1 s FIFO [sender set cubic]: NOT COMPARABLE ON THIS HOST: void rate WireGuard (wireguard-go), MTU 1280 control 0/5 vs reference 2/6 (Fisher p = 0.455))

Speed cells (dns, core/internal/fieldlab/speed). Every run is a fresh bridge, origin and session; rows pair by run index and seed (common random numbers). The bridge is two network namespaces joined by TUNs with advlab/emulate applied to every packet in each direction, so TCP and UDP cross the same loss, delay, rate and queue. The access-1400 cells ("1400 B access link (client kernel knows it; downstream > 1400 B dropped, no ICMP)") give the client a 1400 B link its kernel knows and drop server packets above 1400 B without ICMP; they are not the blackhole-1400 or fragment-1400 models (fragment-1400: an in-path fragmenter that ignores DF, no PMTUD signal). A run the bridge limited (overflow; delivery lag p99 > 500 µs over ≥ 1000 packets; any lag > 50 ms; too many stalls of lag > 5 ms) is void and rerun, as is a run whose setup failed or whose requests did not reach the origin from the row's own address. No client-side GSO/GRO, as on iOS: wireguard-go clients use fieldlab.NoOffloadBind, the Solomon client runs with QUIC_GO_DISABLE_GSO=true (servers keep Linux defaults). The bridge runs on half the CPUs and every row's processes on the others (PathKind gives the split); in a job under 10 s (connect, page load) no lag may exceed a quarter of the round trip; a connect may have no stall, a longer job one plus one per 10 s). A cell whose void rates differ by row (Fisher's exact p < 0.05, or more than 20 points from the reference), whose reference kept no run, or that runs at 100 Mbit/s on a host under 8 CPUs, is not comparable on this host and not published. Before each cell every row runs once on a clean version of the path; a row that does not connect there is not run, with its error, never penalised. A protocol failure (a timeout, a refused connection) is kept at the deadline (times) or 0 (rates) and flagged; a row that does not connect across the path (a client not ready by its deadline, a first request timing out through the tunnel) is such a failure, never a rerun. Mode says which congestion controller crosses the lossy path, which is not always the sender set: Solomon's TCP carrier downloads over the relay's BBR in every sender set. The container allows only reno and bbr as a namespace default, so sender set cubic means cubic on the harness sockets and reno as the namespace default; on these paths cubic and reno measured alike for direct kernel TCP (R5: 96.5/96.5 vs 95.5/96.5 Mbit/s clean at 100 Mbit/s, 200 ms; 1.44/1.35 vs 1.47/1.47 at 1 %, 80 ms; 0.65/0.84 vs 0.72/0.93 at 3 %, 80 ms).

### working latency (upload), clean 20 Mbit/s 80 ms [sender set cubic] — application round trips per minute under a bulk upload (RPM)

Path: clean 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon HTTPS/3, BBRv3 upload | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 3 / 0 / 1 | 469.49 | 300.94 – 638.03 | 508.26 (449.70 – 508.65; 414.57 – 508.89); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -45.18 (-143.01 – +52.65), -9.6 %, 3 pairs · -45.18 (-143.01 – +52.65), -9.6 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard (wireguard-go), MTU 1280 control | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 2 | 441.00 | 439.74 – 442.25 | 441.04 (440.76 – 441.26; 440.59 – 441.39); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -0.23 (-2.49 – +2.03), -0.1 %, 3 pairs · -0.23 (-2.49 – +2.03), -0.1 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 4 / 0 / 1 | 428.43 | 389.18 – 467.69 | 440.50 (428.01 – 440.93; 406.06 – 441.15); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 2 (seed 1592590338): failed, not compared: void: bridge delivery lag p99 ≤ 900µs over 51159 packets exceeds 500µs
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 2 (seed 1592590338): failed, not compared: void: bridge delivery lag p99 ≤ 775µs over 36449 packets exceeds 500µs
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 3 (seed 1592590339): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 13.444s, more than the 2 allowed
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 2 (seed 1592590338): failed, not compared: void: bridge delivery lag p99 ≤ 525µs over 51575 packets exceeds 500µs

「我们的实验室测量」 · commit `36774840` · 2026-12-07 06:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.46 → 1.12

### working latency, clean 20 Mbit/s 80 ms [sender set cubic] — application round trips per minute under a bulk download (RPM)

Path: clean 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard (wireguard-go), MTU 1280 control | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 4 / 0 / 1 | 440.74 | 440.53 – 440.95 | 440.77 (440.69 – 440.82; 440.61 – 440.84); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -0.14 (-0.57 – +0.30), -0.0 %, 3 pairs · -0.14 (-0.57 – +0.30), -0.0 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon HTTPS/3, BBRv3 upload | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 4 / 0 / 0 | 440.31 | 438.62 – 441.99 | 440.64 (440.11 – 440.84; 439.30 – 441.04); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -0.84 (-2.88 – +1.19), -0.2 %, 3 pairs · -0.84 (-2.88 – +1.19), -0.2 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 4 / 0 / 1 | 440.13 | 438.74 – 441.51 | 440.54 (440.08 – 440.58; 439.33 – 440.60); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 0 (seed 1592590336): failed, not compared: void: 3 bridge stalls (lag > 5ms) in 13.422s, more than the 2 allowed
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 1 (seed 1592590337): failed, not compared: void: bridge delivery lag p99 ≤ 1.55ms over 50642 packets exceeds 500µs

「我们的实验室测量」 · commit `36774840` · 2026-12-07 06:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.46 → 1.12

### bulk upload (counted at the receiver), clean 20 Mbit/s 80 ms [sender set cubic] — goodput over 8s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: clean 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4) — NOT COMPARABLE ON THIS HOST: void rate WireGuard (wireguard-go), MTU 1280 control 1/4 vs reference 0/4 (Fisher p = 1)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard (wireguard-go), MTU 1280 control | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 1 | 18.33 | 18.32 – 18.33 | 18.33 (18.33 – 18.33; 18.33 – 18.33); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -1.15 (-1.16 – -1.14), -6.3 %, 3 pairs · -1.15 (-1.16 – -1.14), -6.3 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 4 / 0 / 0 | 17.18 | 17.17 – 17.18 | 17.18 (17.18 – 17.18; 17.18 – 17.18); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |
| Solomon HTTPS/3, BBRv3 upload | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 3 / 0 / 0 | 16.91 | 16.90 – 16.93 | 16.92 (16.91 – 16.92; 16.91 – 16.92); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | +0.27 (+0.26 – +0.27), +1.6 %, 3 pairs · +0.27 (+0.26 – +0.27), +1.6 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 1 (seed 1592590337): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 13.091s, more than the 2 allowed

「我们的实验室测量」 · commit `36774840` · 2026-12-07 06:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.46 → 1.12

### bulk download, clean 20 Mbit/s 80 ms [sender set cubic] — goodput over 8s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: clean 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard (wireguard-go), MTU 1280 control | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 18.31 | 18.22 – 18.40 | 18.33 (18.30 – 18.33; 18.28 – 18.33); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -1.20 (-1.29 – -1.11), -6.5 %, 3 pairs · -1.20 (-1.29 – -1.11), -6.5 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 3 / 0 / 0 | 17.11 | 17.11 – 17.11 | 17.11 (17.11 – 17.11; 17.11 – 17.11); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |
| Solomon HTTPS/3, BBRv3 upload | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 3 / 0 / 0 | 17.10 | 17.08 – 17.12 | 17.11 (17.10 – 17.11; 17.09 – 17.11); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | +0.01 (-0.01 – +0.04), +0.1 %, 3 pairs · +0.01 (-0.01 – +0.04), +0.1 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

「我们的实验室测量」 · commit `36774840` · 2026-12-07 06:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.46 → 1.12

### working latency (upload), 1 % loss [sender set cubic] — application round trips per minute under a bulk upload (RPM)

Path: 1 % loss (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 9 / 9 / 0 — capped | 0.00 | 0.00 – 0.00 | 0.00 (0.00 – 0.00; 0.00 – 0.00); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | 「此路径上无法工作」 fails on this path (9/9 runs flagged: failed: bulk rpm-up at 1.7 Mbit/s did not load the line); reference |
| Solomon HTTPS/3, BBRv3 upload | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 9 / 9 / 0 — capped | 0.00 | 0.00 – 0.00 | 0.00 (0.00 – 0.00; 0.00 – 0.00); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | 「此路径上无法工作」 fails on this path (9/9 runs flagged: failed: bulk rpm-up at 1.8 Mbit/s did not load the line); both fail on this path (flagged: ref 100 %, this 100 %) |
| WireGuard (wireguard-go), MTU 1280 control | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 9 / 9 / 0 — capped | 0.00 | 0.00 – 0.00 | 0.00 (0.00 – 0.00; 0.00 – 0.00); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | 「此路径上无法工作」 fails on this path (9/9 runs flagged: failed: bulk rpm-up at 1.6 Mbit/s did not load the line); both fail on this path (flagged: ref 100 %, this 100 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 0 (seed 1592590336): flagged, kept at 0.00: failed: bulk rpm-up at 1.7 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 1 (seed 1592590337): flagged, kept at 0.00: failed: bulk rpm-up at 1.2 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 2 (seed 1592590338): flagged, kept at 0.00: failed: bulk rpm-up at 1.4 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 3 (seed 1592590339): flagged, kept at 0.00: failed: bulk rpm-up at 1.2 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 4 (seed 1592590340): flagged, kept at 0.00: failed: bulk rpm-up at 1.9 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 5 (seed 1592590341): flagged, kept at 0.00: failed: bulk rpm-up at 1.2 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 6 (seed 1592590342): flagged, kept at 0.00: failed: bulk rpm-up at 1.2 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 7 (seed 1592590343): flagged, kept at 0.00: failed: bulk rpm-up at 1.1 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 8 (seed 1592590344): flagged, kept at 0.00: failed: bulk rpm-up at 1.4 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 0 (seed 1592590336): flagged, kept at 0.00: failed: bulk rpm-up at 1.8 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 1 (seed 1592590337): flagged, kept at 0.00: failed: bulk rpm-up at 1.2 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 2 (seed 1592590338): flagged, kept at 0.00: failed: bulk rpm-up at 1.7 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 3 (seed 1592590339): flagged, kept at 0.00: failed: bulk rpm-up at 1.1 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 4 (seed 1592590340): flagged, kept at 0.00: failed: bulk rpm-up at 1.6 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 5 (seed 1592590341): flagged, kept at 0.00: failed: bulk rpm-up at 1.4 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 6 (seed 1592590342): flagged, kept at 0.00: failed: bulk rpm-up at 1.5 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 7 (seed 1592590343): flagged, kept at 0.00: failed: bulk rpm-up at 1.3 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 8 (seed 1592590344): flagged, kept at 0.00: failed: bulk rpm-up at 1.2 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 0 (seed 1592590336): flagged, kept at 0.00: failed: bulk rpm-up at 1.6 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 1 (seed 1592590337): flagged, kept at 0.00: failed: bulk rpm-up at 1.1 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 2 (seed 1592590338): flagged, kept at 0.00: failed: bulk rpm-up at 1.5 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 3 (seed 1592590339): flagged, kept at 0.00: failed: bulk rpm-up at 1.0 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 4 (seed 1592590340): flagged, kept at 0.00: failed: bulk rpm-up at 1.8 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 5 (seed 1592590341): flagged, kept at 0.00: failed: bulk rpm-up at 1.4 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 6 (seed 1592590342): flagged, kept at 0.00: failed: bulk rpm-up at 1.5 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 7 (seed 1592590343): flagged, kept at 0.00: failed: bulk rpm-up at 1.3 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 8 (seed 1592590344): flagged, kept at 0.00: failed: bulk rpm-up at 1.5 Mbit/s did not load the line

「我们的实验室测量」 · commit `36774840` · 2026-12-07 06:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.46 → 1.12

### working latency, 1 % loss [sender set cubic] — application round trips per minute under a bulk download (RPM)

Path: 1 % loss (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4) — NOT COMPARABLE ON THIS HOST: void rate Solomon HTTPS/3, BBRv3 upload 2/9 vs reference 0/9 (Fisher p = 0.471)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 9 / 9 / 0 — capped | 0.00 | 0.00 – 0.00 | 0.00 (0.00 – 0.00; 0.00 – 0.00); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | 「此路径上无法工作」 fails on this path (9/9 runs flagged: failed: bulk rpm at 1.4 Mbit/s did not load the line); reference |
| Solomon HTTPS/3, BBRv3 upload | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 7 / 7 / 2 — capped | 0.00 | 0.00 – 0.00 | 0.00 (0.00 – 0.00; 0.00 – 0.00); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | 「此路径上无法工作」 fails on this path (7/7 runs flagged: failed: bulk rpm at 1.3 Mbit/s did not load the line); both fail on this path (flagged: ref 100 %, this 100 %) |
| WireGuard (wireguard-go), MTU 1280 control | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 9 / 9 / 0 — capped | 0.00 | 0.00 – 0.00 | 0.00 (0.00 – 0.00; 0.00 – 0.00); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | 「此路径上无法工作」 fails on this path (9/9 runs flagged: failed: bulk rpm at 1.3 Mbit/s did not load the line); both fail on this path (flagged: ref 100 %, this 100 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 0 (seed 1592590336): flagged, kept at 0.00: failed: bulk rpm at 1.4 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 1 (seed 1592590337): flagged, kept at 0.00: failed: bulk rpm at 0.9 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 2 (seed 1592590338): flagged, kept at 0.00: failed: bulk rpm at 0.9 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 3 (seed 1592590339): flagged, kept at 0.00: failed: bulk rpm at 1.5 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 4 (seed 1592590340): flagged, kept at 0.00: failed: bulk rpm at 1.1 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 5 (seed 1592590341): flagged, kept at 0.00: failed: bulk rpm at 1.3 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 6 (seed 1592590342): flagged, kept at 0.00: failed: bulk rpm at 1.4 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 7 (seed 1592590343): flagged, kept at 0.00: failed: bulk rpm at 1.4 Mbit/s did not load the line
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 8 (seed 1592590344): flagged, kept at 0.00: failed: bulk rpm at 1.2 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 0 (seed 1592590336): flagged, kept at 0.00: failed: bulk rpm at 1.3 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 1 (seed 1592590337): flagged, kept at 0.00: failed: bulk rpm at 0.9 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 2 (seed 1592590338): flagged, kept at 0.00: failed: bulk rpm at 0.9 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 3 (seed 1592590339): failed, not compared: void: bridge delivery lag p99 ≤ 750µs over 6018 packets exceeds 500µs
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 4 (seed 1592590340): flagged, kept at 0.00: failed: bulk rpm at 1.4 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 5 (seed 1592590341): flagged, kept at 0.00: failed: bulk rpm at 1.3 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 6 (seed 1592590342): flagged, kept at 0.00: failed: bulk rpm at 1.1 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 7 (seed 1592590343): flagged, kept at 0.00: failed: bulk rpm at 1.1 Mbit/s did not load the line
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 8 (seed 1592590344): failed, not compared: void: bridge delivery lag p99 ≤ 675µs over 4556 packets exceeds 500µs
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 0 (seed 1592590336): flagged, kept at 0.00: failed: bulk rpm at 1.3 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 1 (seed 1592590337): flagged, kept at 0.00: failed: bulk rpm at 1.0 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 2 (seed 1592590338): flagged, kept at 0.00: failed: bulk rpm at 0.8 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 3 (seed 1592590339): flagged, kept at 0.00: failed: bulk rpm at 1.2 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 4 (seed 1592590340): flagged, kept at 0.00: failed: bulk rpm at 1.2 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 5 (seed 1592590341): flagged, kept at 0.00: failed: bulk rpm at 1.3 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 6 (seed 1592590342): flagged, kept at 0.00: failed: bulk rpm at 1.2 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 7 (seed 1592590343): flagged, kept at 0.00: failed: bulk rpm at 1.8 Mbit/s did not load the line
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 8 (seed 1592590344): flagged, kept at 0.00: failed: bulk rpm at 1.2 Mbit/s did not load the line

「我们的实验室测量」 · commit `36774840` · 2026-12-07 06:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.46 → 1.12

### bulk upload (counted at the receiver), 1 % loss [sender set cubic] — goodput over 8s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 1 % loss (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 3 / 0 / 0 | 1.59 | 0.29 – 2.88 | 1.70 (1.36 – 1.87; 1.15 – 1.98); 33 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |
| Solomon HTTPS/3, BBRv3 upload | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 3 / 0 / 0 | 1.53 | 0.56 – 2.49 | 1.57 (1.34 – 1.73; 1.21 – 1.83); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | +0.06 (-0.28 – +0.41), +4.1 %, 3 pairs · +0.06 (-0.28 – +0.41), +4.1 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard (wireguard-go), MTU 1280 control | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 1.41 | 0.64 – 2.17 | 1.51 (1.28 – 1.58; 1.15 – 1.63); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | +0.18 (-0.36 – +0.72), +12.7 %, 3 pairs · +0.18 (-0.36 – +0.72), +12.7 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

「我们的实验室测量」 · commit `36774840` · 2026-12-07 06:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.46 → 1.12

### bulk download, 1 % loss [sender set cubic] — goodput over 8s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 1 % loss (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4) — NOT COMPARABLE ON THIS HOST: void rate WireGuard (wireguard-go), MTU 1280 control 1/4 vs reference 0/4 (Fisher p = 1)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 4 / 0 / 0 | 1.24 | 0.82 – 1.66 | 1.21 (1.02 – 1.43; 1.01 – 1.49); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |
| WireGuard (wireguard-go), MTU 1280 control | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 1 | 1.16 | 0.56 – 1.76 | 1.26 (1.07 – 1.29; 0.96 – 1.32); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | +0.15 (+0.06 – +0.25), +13.1 %, 3 pairs · +0.15 (+0.06 – +0.25), +13.1 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon HTTPS/3, BBRv3 upload | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 3 / 0 / 0 | 1.03 | 0.65 – 1.42 | 0.99 (0.95 – 1.10; 0.92 – 1.16); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | +0.15 (-0.22 – +0.52), +14.7 %, 3 pairs · +0.15 (-0.22 – +0.52), +14.7 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 1 (seed 1592590337): failed, not compared: void: bridge delivery lag p99 ≤ 750µs over 3108 packets exceeds 500µs

「我们的实验室测量」 · commit `36774840` · 2026-12-07 06:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.46 → 1.12

### working latency (upload), bloat 1 s FIFO [sender set cubic] — application round trips per minute under a bulk upload (RPM)

Path: bloat 1 s FIFO (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon HTTPS/3, BBRv3 upload | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 3 / 0 / 0 | 650.66 | 317.95 – 983.37 | 727.84 (611.93 – 727.98; 542.38 – 728.07); 33 % < 70 % of median, 100 % ≥ 15 Mbit/s | -506.40 (-945.35 – -67.44), -77.8 %, 3 pairs · -506.40 (-945.35 – -67.44), -77.8 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 3 / 0 / 0 | 144.26 | 38.02 – 250.50 | 119.61 (119.57 – 156.63; 119.55 – 178.84); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |
| WireGuard (wireguard-go), MTU 1280 control | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 116.81 | 107.57 – 126.04 | 118.92 (115.72 – 118.95; 113.80 – 118.97); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | +27.46 (-88.02 – +142.93), +23.5 %, 3 pairs · +27.46 (-88.02 – +142.93), +23.5 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

「我们的实验室测量」 · commit `36774840` · 2026-12-07 06:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.46 → 1.12

### working latency, bloat 1 s FIFO [sender set cubic] — application round trips per minute under a bulk download (RPM)

Path: bloat 1 s FIFO (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4) — NOT COMPARABLE ON THIS HOST: void rate Solomon HTTPS/3, BBRv3 upload 0/6 vs reference 3/6 (Fisher p = 0.182); void rate WireGuard (wireguard-go), MTU 1280 control 1/6 vs reference 3/6 (Fisher p = 0.545)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 3 / 0 / 3 | 219.77 | 3.99 – 435.55 | 267.01 (193.27 – 269.89; 149.03 – 271.62); 33 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |
| Solomon HTTPS/3, BBRv3 upload | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 6 / 0 / 0 | 161.52 | 93.58 – 229.47 | 120.32 (119.83 – 204.05; 119.79 – 244.45); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | +54.18 (-158.51 – +266.87), +32.7 %, 3 pairs · +54.18 (-158.51 – +266.87), +32.7 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard (wireguard-go), MTU 1280 control | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 5 / 0 / 1 | 117.75 | 114.20 – 121.29 | 118.96 (118.96 – 119.07; 115.17 – 119.09); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | +102.88 (-117.98 – +323.75), +88.0 %, 3 pairs · +102.88 (-117.98 – +323.75), +88.0 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 0 (seed 1592590336): failed, not compared: void: 3 bridge stalls (lag > 5ms) in 13.816s, more than the 2 allowed
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 1 (seed 1592590337): failed, not compared: void: 3 bridge stalls (lag > 5ms) in 13.784s, more than the 2 allowed
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 2 (seed 1592590338): failed, not compared: void: bridge delivery lag p99 ≤ 2.725ms over 55335 packets exceeds 500µs
- WireGuard (wireguard-go), MTU 1280 control, the inner TCP's cubic (WireGuard adds no controller), run 2 (seed 1592590338): failed, not compared: void: 3 bridge stalls (lag > 5ms) in 13.833s, more than the 2 allowed

「我们的实验室测量」 · commit `36774840` · 2026-12-07 06:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.46 → 1.12

### bulk upload (counted at the receiver), bloat 1 s FIFO [sender set cubic] — goodput over 8s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: bloat 1 s FIFO (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4) — NOT COMPARABLE ON THIS HOST: void rate Solomon HTTPS/3, BBRv3 upload 1/4 vs reference 0/4 (Fisher p = 1)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard (wireguard-go), MTU 1280 control | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 18.33 | 18.33 – 18.33 | 18.33 (18.33 – 18.33; 18.33 – 18.33); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -1.14 (-1.15 – -1.13), -6.2 %, 3 pairs · -1.14 (-1.15 – -1.13), -6.2 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 4 / 0 / 0 | 17.19 | 17.18 – 17.20 | 17.19 (17.19 – 17.19; 17.18 – 17.20); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |
| Solomon HTTPS/3, BBRv3 upload | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 3 / 0 / 1 | 16.44 | 16.21 – 16.67 | 16.41 (16.38 – 16.47; 16.37 – 16.51); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | +0.76 (+0.52 – +0.99), +4.6 %, 3 pairs · +0.76 (+0.52 – +0.99), +4.6 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 2 (seed 1592590338): failed, not compared: void: 3 bridge stalls (lag > 5ms) in 13.093s, more than the 2 allowed

「我们的实验室测量」 · commit `36774840` · 2026-12-07 06:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.46 → 1.12

### bulk download, bloat 1 s FIFO [sender set cubic] — goodput over 8s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: bloat 1 s FIFO (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4) — NOT COMPARABLE ON THIS HOST: void rate WireGuard (wireguard-go), MTU 1280 control 0/5 vs reference 2/6 (Fisher p = 0.455)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard (wireguard-go), MTU 1280 control | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 5 / 0 / 0 | 18.33 | 18.33 – 18.33 | 18.33 (18.33 – 18.33; 18.33 – 18.33); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -1.23 (-1.25 – -1.21), -6.7 %, 3 pairs · -1.23 (-1.25 – -1.21), -6.7 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon HTTPS/3, BBRv3 upload | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 4 / 0 / 2 | 17.27 | 17.13 – 17.40 | 17.23 (17.23 – 17.27; 17.22 – 17.35); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -0.19 (-0.43 – +0.06), -1.1 %, 3 pairs · -0.19 (-0.43 – +0.06), -1.1 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 4 / 0 / 2 | 17.10 | 17.09 – 17.11 | 17.09 (17.09 – 17.10; 17.09 – 17.11); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 1 (seed 1592590337): failed, not compared: void: 7 bridge stalls (lag > 5ms) in 13.092s, more than the 2 allowed
- Solomon HTTPS/3, BBRv3 upload, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 3 (seed 1592590339): failed, not compared: void: 3 bridge stalls (lag > 5ms) in 13.093s, more than the 2 allowed
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 0 (seed 1592590336): failed, not compared: void: 4 bridge stalls (lag > 5ms) in 13.095s, more than the 2 allowed
- Solomon HTTPS/3, the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic, run 1 (seed 1592590337): failed, not compared: void: 3 bridge stalls (lag > 5ms) in 13.091s, more than the 2 allowed

「我们的实验室测量」 · commit `36774840` · 2026-12-07 06:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.46 → 1.12

### upload share against one NewReno flow, bloat 1 s FIFO [sender set cubic] — the row's share of goodput beside one direct NewReno upload (50 = even) (%)

Path: bloat 1 s FIFO (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard (wireguard-go), MTU 1280 control | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 13.16 | 4.44 – 21.88 | 11.17 (11.14 – 14.19; 11.11 – 16.01); 0 % < 70 % of median, 33 % ≥ 15 Mbit/s | -6.03 (-11.01 – -1.04), -45.8 %, 3 pairs · -6.03 (-11.01 – -1.04), -45.8 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon HTTPS/3, BBRv3 upload | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 3 / 0 / 0 | 7.51 | 2.70 – 12.31 | 6.49 (6.39 – 8.11; 6.33 – 9.09); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | -0.37 (-7.95 – +7.21), -4.9 %, 3 pairs · -0.37 (-7.95 – +7.21), -4.9 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (36774840) | 3 / 0 / 0 | 7.14 | 3.40 – 10.87 | 6.32 (6.27 – 7.59; 6.24 – 8.36); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |

「我们的实验室测量」 · commit `36774840` · 2026-12-07 06:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.46 → 1.12


