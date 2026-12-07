## Post-fix table, pre-merge for edge's relay: dev 4a5581fc + shape 1b399075 + edge fdf204b0 (local merge 9aacc08f)

**我们的实验室测量**

Bulk transfer through the tunnel: a warm-up of max(3 s, 20 × RTT), then goodput over 10s counted from the first read after it, by when the bytes are read (upload: by the server, as it receives them). Rows run interleaved: at each run index every row that still needs runs goes once, in an order rotated by the index, on the same path seed. A run the harness fails (a helper does not start or exits, no data after the warm-up) is rerun and never compared. A run with a gap of 1s or more between reads inside the span, or on a clean path a goodput below 10 % of the path rate, is flagged and kept at its measured value. Rows run until the reference row (Solomon, app default) has 10 kept pairs with every other row, or 20 run indices (then the comparison is unstable). Each comparison is the paired difference over seeds, analysed over clean pairs and over all kept pairs; a lead or a loss needs both to show ≥ 10 pairs, a 95 % interval excluding zero, and ≥ 5 % relative difference. Mean with a Student-t 95 % interval, median and IQR. Server and client are separate processes on loopback; fieldlab's userspace proxy (advlab/emulate links) shapes the tunnel's UDP; loopback has no 1500-byte path MTU. Inner TCP is gVisor CUBIC with SACK at both ends for every row here (a different inner TCP stack from the kernel TCP that proxy rows would use). No client-side GSO/GRO, as on iOS: Solomon's client (quic-go) sends without UDP GSO (QUIC_GO_DISABLE_GSO=true, which the client helper requires), and the bare WireGuard client uses fieldlab.NoOffloadBind (one datagram per send and per read, no UDP_SEGMENT, no UDP_GRO). Servers keep their Linux defaults. Upload results are read out of band (the server's file) when the tunnel did not deliver them; each run's JSON says which (resultSource). POST-FIX, PRE-MERGE for edge's relay: measured on a local merge 9aacc08f of dev 4a5581fc (batch 6: hs c349ce5 A+B, patch 22) + shape 1b399075 + edge fdf204b0 (docs conflicts resolved to dev's side; no code conflicts), clean build, one runner process per path. No client-side GSO/GRO (quic-go GSO off; NoOffloadBind for WireGuard). The 1400-byte cells wait for option C. Solomon's two modes on download (~17 and ~8 Mbit/s, both cover levels) are the lab's inner TCP, not Solomon: agile traced the slow mode to gVisor's RTO handling (a lost retransmission in SACK recovery fires the RTO, ssthresh collapses to 2; every 7.8–8.9 Mbit/s run had server inner Timeouts 1, no run at 14 or more had one). This run predates the per-run inner TCP counters, so its runs carry no "inner RTO" marks; read the slow share of Solomon's download rows as that mode. Rarer slow uploads (one 关闭 run at 0.95 flagged) have a cause still under study.

### [post-fix, pre-merge for edge's relay (dev 4a5581fc + edge fdf204b0), not for the README] bulk download — goodput (Mbit/s)

Path: clean: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 17.94 | 16.87 – 19.01 | 18.51 (18.46 – 18.51; 17.26 – 18.51); 0 % < 70 % of median, 90 % ≥ 15 Mbit/s | -2.84 (-6.28 – +0.59), -15.8 %, 10 pairs · -2.84 (-6.28 – +0.59), -15.8 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 11 / 1 / 0 | 16.39 | 12.58 – 20.19 | 18.81 (17.02 – 18.81; 14.52 – 18.81); 9 % < 70 % of median, 82 % ≥ 15 Mbit/s | -2.93 (-6.46 – +0.61), -16.2 %, 10 pairs · -1.09 (-6.25 – +4.08), -6.6 %, 11 pairs | tie (flagged: ref 0 %, this 9 %) |
| Solomon | 标准, HTTPS/3, cover 平衡 (app default) | 9aacc08f3c9c | 11 / 0 / 0 | 15.30 | 12.56 – 18.04 | 16.96 (16.84 – 17.29; 8.34 – 17.29); 18 % < 70 % of median, 82 % ≥ 15 Mbit/s | — | reference |
| Solomon | 标准, HTTPS/3, cover 关闭 (non-default user setting) | 9aacc08f3c9c | 10 / 0 / 0 | 13.19 | 9.29 – 17.10 | 16.87 (8.84 – 17.29; 7.97 – 17.29); 40 % < 70 % of median, 60 % ≥ 15 Mbit/s | +1.90 (-3.11 – +6.92), +14.4 %, 10 pairs · +1.90 (-3.11 – +6.92), +14.4 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard, userspace, MTU 1420, run 1 (seed 2): flagged, kept at 0.00: tunnel did not carry a connection: context deadline exceeded

「我们的实验室测量」 · commit `9aacc08f3c9c` · 2026-12-07 02:11 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.19 → 1.59

### [post-fix, pre-merge for edge's relay (dev 4a5581fc + edge fdf204b0), not for the README] bulk upload — goodput (Mbit/s)

Path: clean: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 18.20 | 17.30 – 19.10 | 18.57 (18.55 – 18.64; 18.16 – 18.66); 0 % < 70 % of median, 90 % ≥ 15 Mbit/s | -1.18 (-2.08 – -0.27), -6.5 %, 10 pairs · -1.18 (-2.08 – -0.27), -6.5 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 17.88 | 17.29 – 18.48 | 18.32 (17.62 – 18.41; 16.47 – 18.42); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -0.86 (-1.45 – -0.27), -4.8 %, 10 pairs · -0.86 (-1.45 – -0.27), -4.8 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡 (app default) | 9aacc08f3c9c | 11 / 0 / 0 | 17.02 | 17.02 – 17.03 | 17.03 (17.02 – 17.03; 17.02 – 17.03); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |
| Solomon | 标准, HTTPS/3, cover 关闭 (non-default user setting) | 9aacc08f3c9c | 11 / 1 / 0 | 15.57 | 12.31 – 18.83 | 17.03 (17.03 – 17.03; 17.02 – 17.03); 9 % < 70 % of median, 91 % ≥ 15 Mbit/s | -0.01 (-0.01 – +0.00), -0.0 %, 10 pairs · +1.46 (-1.80 – +4.71), +9.4 %, 11 pairs | tie (flagged: ref 0 %, this 9 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 关闭, run 2 (seed 3): flagged, kept at 0.95: goodput 0.95 Mbit/s < 10 % of the path rate on a clean path

「我们的实验室测量」 · commit `9aacc08f3c9c` · 2026-12-07 02:11 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.19 → 1.59

### [post-fix, pre-merge for edge's relay (dev 4a5581fc + edge fdf204b0), not for the README] bulk download — goodput (Mbit/s)

Path: deep queue: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 3 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 18.72 | 18.67 – 18.77 | 18.70 (18.67 – 18.78; 18.65 – 18.81); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -3.25 (-5.87 – -0.63), -17.4 %, 10 pairs · -3.25 (-5.87 – -0.63), -17.4 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 18.42 | 18.34 – 18.49 | 18.45 (18.32 – 18.51; 18.31 – 18.51); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -2.95 (-5.55 – -0.35), -16.0 %, 10 pairs · -2.95 (-5.55 – -0.35), -16.0 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 关闭 (non-default user setting) | 9aacc08f3c9c | 10 / 0 / 0 | 16.38 | 14.36 – 18.39 | 17.29 (17.29 – 17.29; 16.18 – 17.29); 10 % < 70 % of median, 90 % ≥ 15 Mbit/s | -0.91 (-4.45 – +2.63), -5.5 %, 10 pairs · -0.91 (-4.45 – +2.63), -5.5 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡 (app default) | 9aacc08f3c9c | 10 / 0 / 0 | 15.47 | 12.86 – 18.07 | 17.29 (16.69 – 17.29; 8.79 – 17.29); 20 % < 70 % of median, 80 % ≥ 15 Mbit/s | — | reference |

「我们的实验室测量」 · commit `9aacc08f3c9c` · 2026-12-07 02:11 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.19 → 1.59

### [post-fix, pre-merge for edge's relay (dev 4a5581fc + edge fdf204b0), not for the README] bulk upload — goodput (Mbit/s)

Path: deep queue: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 3 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 18.74 | 18.74 – 18.74 | 18.74 (18.74 – 18.74; 18.73 – 18.74); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -1.73 (-1.76 – -1.70), -9.2 %, 10 pairs · -1.73 (-1.76 – -1.70), -9.2 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 18.45 | 18.38 – 18.52 | 18.48 (18.48 – 18.48; 18.45 – 18.48); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -1.44 (-1.52 – -1.36), -7.8 %, 10 pairs · -1.44 (-1.52 – -1.36), -7.8 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡 (app default) | 9aacc08f3c9c | 10 / 0 / 0 | 17.01 | 16.98 – 17.04 | 17.02 (17.02 – 17.02; 17.00 – 17.03); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | reference |
| Solomon | 标准, HTTPS/3, cover 关闭 (non-default user setting) | 9aacc08f3c9c | 10 / 0 / 0 | 16.48 | 15.24 – 17.72 | 17.02 (17.02 – 17.03; 16.47 – 17.03); 10 % < 70 % of median, 90 % ≥ 15 Mbit/s | +0.53 (-0.71 – +1.78), +3.2 %, 10 pairs · +0.53 (-0.71 – +1.78), +3.2 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |

「我们的实验室测量」 · commit `9aacc08f3c9c` · 2026-12-07 02:11 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.19 → 1.59

### [post-fix, pre-merge for edge's relay (dev 4a5581fc + edge fdf204b0), not for the README] bulk download — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 0.66 | 0.58 – 0.75 | 0.65 (0.62 – 0.69; 0.56 – 0.81); 10 % < 70 % of median, 0 % ≥ 15 Mbit/s | -0.07 (-0.14 – +0.01), -10.1 %, 10 pairs · -0.07 (-0.14 – +0.01), -10.1 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡 (app default) | 9aacc08f3c9c | 10 / 0 / 0 | 0.59 | 0.51 – 0.68 | 0.56 (0.53 – 0.61; 0.52 – 0.65); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |
| Solomon | 标准, HTTPS/3, cover 关闭 (non-default user setting) | 9aacc08f3c9c | 10 / 0 / 0 | 0.58 | 0.51 – 0.66 | 0.57 (0.51 – 0.63; 0.47 – 0.72); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | +0.01 (-0.05 – +0.06), +1.6 %, 10 pairs · +0.01 (-0.05 – +0.06), +1.6 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 0.58 | 0.51 – 0.66 | 0.57 (0.54 – 0.60; 0.51 – 0.71); 10 % < 70 % of median, 0 % ≥ 15 Mbit/s | +0.01 (-0.04 – +0.07), +2.3 %, 10 pairs · +0.01 (-0.04 – +0.07), +2.3 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |

「我们的实验室测量」 · commit `9aacc08f3c9c` · 2026-12-07 02:11 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.19 → 1.59

### [post-fix, pre-merge for edge's relay (dev 4a5581fc + edge fdf204b0), not for the README] bulk upload — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 0.66 | 0.58 – 0.74 | 0.63 (0.58 – 0.70; 0.56 – 0.84); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | -0.05 (-0.12 – +0.02), -7.5 %, 10 pairs · -0.05 (-0.12 – +0.02), -7.5 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 关闭 (non-default user setting) | 9aacc08f3c9c | 10 / 0 / 0 | 0.62 | 0.56 – 0.69 | 0.62 (0.54 – 0.70; 0.52 – 0.73); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | -0.01 (-0.07 – +0.04), -2.2 %, 10 pairs · -0.01 (-0.07 – +0.04), -2.2 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 0.62 | 0.54 – 0.69 | 0.59 (0.53 – 0.70; 0.53 – 0.77); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | -0.01 (-0.07 – +0.05), -1.1 %, 10 pairs · -0.01 (-0.07 – +0.05), -1.1 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡 (app default) | 9aacc08f3c9c | 10 / 0 / 0 | 0.61 | 0.54 – 0.69 | 0.57 (0.54 – 0.67; 0.52 – 0.71); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |

「我们的实验室测量」 · commit `9aacc08f3c9c` · 2026-12-07 02:11 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.19 → 1.59

