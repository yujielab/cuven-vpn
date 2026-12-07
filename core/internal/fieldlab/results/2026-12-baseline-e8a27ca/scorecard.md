## Baseline before hs A+B, patch 22 and edge's relay raise (dev e8a27ca) — not for the README

**我们的实验室测量**

Bulk transfer through the tunnel: a warm-up of max(3 s, 20 × RTT), then goodput over 10s counted from the first read after it, by when the bytes are read (upload: by the server, as it receives them). Rows run interleaved: at each run index every row that still needs runs goes once, in an order rotated by the index, on the same path seed. A run the harness fails (a helper does not start or exits, no data after the warm-up) is rerun and never compared. A run with a gap of 1s or more between reads inside the span, or on a clean path a goodput below 10 % of the path rate, is flagged and kept at its measured value. Rows run until the reference row (Solomon, app default) has 10 kept pairs with every other row, or 20 run indices (then the comparison is unstable). Each comparison is the paired difference over seeds, analysed over clean pairs and over all kept pairs; a lead or a loss needs both to show ≥ 10 pairs, a 95 % interval excluding zero, and ≥ 5 % relative difference. Mean with a Student-t 95 % interval, median and IQR. Server and client are separate processes on loopback; fieldlab's userspace proxy (advlab/emulate links) shapes the tunnel's UDP; loopback has no 1500-byte path MTU. Inner TCP is gVisor CUBIC with SACK at both ends for every row here (a different inner TCP stack from the kernel TCP that proxy rows would use). BASELINE before hs A+B, patch 22 and edge's relay raise: dev at e8a27ca, before the HTTPS/3 throughput fixes; not for the README. Measured on e8a27ca (four runs split by -paths, clean build); re-rendered with the verdict rules of the render tool's commit (the 2026-12-06 dead-row addendum applies). The 1400-byte cell is the PMTU black hole (no ICMP); the fragmenting cell and the client-crash rule came after this run. WireGuard's spread is "gVisor inner TCP, unpaced slow start": in its low runs (deep queue, MTU 1280, ~9.3 Mbit/s) the unpaced slow start overshoots (cwnd 652 at 1 s into a 3 BDP queue), the burst loss takes a retransmission too, one RTO sets ssthresh to 2, and CUBIC congestion avoidance climbs from 2 (cwnd 22, 54, 195 at 5, 8, 11 s) for the rest of the span (server inner TCP: Timeouts 1, SACKRecovery 2, Retransmits 31–36); its high runs leave slow start at cwnd 242–401 without an RTO. The trace is identical across seeds. Until rows with kernel inner TCP exist, read WireGuard's spread as this stack's.
 Client-side Linux offloads iOS lacks, in this run: the bare WireGuard client (wireguard-go default bind) used UDP GSO and GRO; Solomon's client (quic-go) used UDP GSO; with no local link MTU on loopback they never met EMSGSIZE.

### [BASELINE e8a27ca, before the fixes, not for the README] bulk download — goodput (Mbit/s)

Path: clean: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 17.50 | 15.74 – 19.26 | 18.79 (17.95 – 18.81; 14.17 – 18.81); 10 % < 70 % of median, 80 % ≥ 15 Mbit/s | -5.05 (-6.96 – -3.15), -28.9 %, 10 pairs · -5.05 (-6.96 – -3.15), -28.9 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 12 / 2 / 0 | 13.39 | 9.26 – 17.52 | 15.22 (13.74 – 17.13; 1.43 – 18.51); 17 % < 70 % of median, 50 % ≥ 15 Mbit/s | -3.62 (-5.01 – -2.22), -22.5 %, 10 pairs · -0.99 (-5.04 – +3.06), -7.4 %, 12 pairs | tie (flagged: ref 0 %, this 17 %) |
| Solomon | 标准, HTTPS/3, cover 平衡 (app default) | e8a27ca9f2dc | 12 / 0 / 0 | 12.40 | 12.20 – 12.60 | 12.28 (12.18 – 12.44; 12.14 – 12.80); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |
| Solomon | 标准, HTTPS/3, cover 关闭 (non-default user setting) | e8a27ca9f2dc | 10 / 0 / 0 | 12.31 | 12.13 – 12.48 | 12.23 (12.19 – 12.30; 12.15 – 12.40); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | +0.14 (-0.17 – +0.44), +1.1 %, 10 pairs · +0.14 (-0.17 – +0.44), +1.1 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Hysteria 2 | Brutal, rate = path rate (best case) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |
| Hysteria 2 | BBR (no bandwidth) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard, userspace, MTU 1280, run 7 (seed 8): flagged, kept at 0.07: goodput 0.07 Mbit/s < 10 % of the path rate on a clean path
- WireGuard, userspace, MTU 1280, run 10 (seed 11): flagged, kept at 0.06: goodput 0.06 Mbit/s < 10 % of the path rate on a clean path

「我们的实验室测量」 · commit `e8a27ca9f2dc` · 2026-12-06 23:21 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.42 → 2.01

### [BASELINE e8a27ca, before the fixes, not for the README] bulk upload — goodput (Mbit/s)

Path: clean: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 11 / 1 / 0 | 15.72 | 12.12 – 19.33 | 17.73 (17.48 – 18.33; 9.12 – 18.33); 18 % < 70 % of median, 82 % ≥ 15 Mbit/s | -5.70 (-7.72 – -3.69), -33.3 %, 10 pairs · -4.29 (-7.92 – -0.67), -27.3 %, 11 pairs | loss (flagged: ref 0 %, this 9 %) |
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 11 / 1 / 0 | 14.77 | 10.70 – 18.84 | 17.90 (12.45 – 18.62; 9.21 – 18.73); 27 % < 70 % of median, 73 % ≥ 15 Mbit/s | -4.81 (-7.47 – -2.15), -29.6 %, 10 pairs · -3.34 (-7.38 – +0.70), -22.6 %, 11 pairs | tie (flagged: ref 0 %, this 9 %) |
| Solomon | 标准, HTTPS/3, cover 关闭 (non-default user setting) | e8a27ca9f2dc | 10 / 0 / 0 | 11.46 | 11.33 – 11.58 | 11.44 (11.31 – 11.57; 11.29 – 11.69); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | -0.04 (-0.21 – +0.13), -0.4 %, 10 pairs · -0.04 (-0.21 – +0.13), -0.4 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡 (app default) | e8a27ca9f2dc | 11 / 0 / 0 | 11.43 | 11.33 – 11.53 | 11.47 (11.33 – 11.55; 11.23 – 11.58); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |
| Hysteria 2 | Brutal, rate = path rate (best case) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |
| Hysteria 2 | BBR (no bandwidth) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard, userspace, MTU 1280, run 7 (seed 8): flagged, kept at 1.73: goodput 1.73 Mbit/s < 10 % of the path rate on a clean path
- WireGuard, userspace, MTU 1420, run 6 (seed 7): flagged, kept at 0.00: tunnel did not carry a connection: context deadline exceeded

「我们的实验室测量」 · commit `e8a27ca9f2dc` · 2026-12-06 23:21 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.42 → 2.01

### [BASELINE e8a27ca, before the fixes, not for the README] bulk download — goodput (Mbit/s)

Path: deep queue: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 3 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 16.90 | 14.20 – 19.60 | 18.64 (18.61 – 18.68; 9.75 – 18.81); 20 % < 70 % of median, 80 % ≥ 15 Mbit/s | -4.66 (-7.40 – -1.92), -27.6 %, 10 pairs · -4.66 (-7.40 – -1.92), -27.6 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 16.53 | 13.81 – 19.24 | 18.27 (18.24 – 18.28; 9.34 – 18.51); 20 % < 70 % of median, 80 % ≥ 15 Mbit/s | -4.30 (-7.00 – -1.59), -26.0 %, 10 pairs · -4.30 (-7.00 – -1.59), -26.0 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 关闭 (non-default user setting) | e8a27ca9f2dc | 10 / 0 / 0 | 12.32 | 12.14 – 12.49 | 12.27 (12.17 – 12.32; 12.14 – 12.42); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | -0.08 (-0.27 – +0.11), -0.7 %, 10 pairs · -0.08 (-0.27 – +0.11), -0.7 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡 (app default) | e8a27ca9f2dc | 10 / 0 / 0 | 12.23 | 12.14 – 12.33 | 12.24 (12.20 – 12.29; 12.11 – 12.38); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |
| Hysteria 2 | Brutal, rate = path rate (best case) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |
| Hysteria 2 | BBR (no bandwidth) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |

「我们的实验室测量」 · commit `e8a27ca9f2dc` · 2026-12-06 23:21 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.42 → 2.01

### [BASELINE e8a27ca, before the fixes, not for the README] bulk upload — goodput (Mbit/s)

Path: deep queue: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 3 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 18.74 | 18.74 – 18.74 | 18.74 (18.74 – 18.74; 18.74 – 18.74); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -7.27 (-7.56 – -6.98), -38.8 %, 10 pairs · -7.27 (-7.56 – -6.98), -38.8 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 18.48 | 18.47 – 18.49 | 18.48 (18.48 – 18.48; 18.48 – 18.48); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -7.01 (-7.30 – -6.72), -37.9 %, 10 pairs · -7.01 (-7.30 – -6.72), -37.9 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡 (app default) | e8a27ca9f2dc | 10 / 0 / 0 | 11.47 | 11.18 – 11.76 | 11.38 (11.34 – 11.53; 11.08 – 12.03); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |
| Solomon | 标准, HTTPS/3, cover 关闭 (non-default user setting) | e8a27ca9f2dc | 10 / 0 / 0 | 11.29 | 11.10 – 11.48 | 11.29 (11.14 – 11.42; 10.95 – 11.64); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | +0.18 (-0.18 – +0.54), +1.6 %, 10 pairs · +0.18 (-0.18 – +0.54), +1.6 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Hysteria 2 | Brutal, rate = path rate (best case) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |
| Hysteria 2 | BBR (no bandwidth) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |

「我们的实验室测量」 · commit `e8a27ca9f2dc` · 2026-12-06 23:21 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.42 → 2.01

### [BASELINE e8a27ca, before the fixes, not for the README] bulk download — goodput (Mbit/s)

Path: cellular-like: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1400 (PMTU black hole both ways, no ICMP) (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 16.36 | 14.97 – 17.75 | 16.67 (14.50 – 18.08; 13.80 – 18.51); 0 % < 70 % of median, 70 % ≥ 15 Mbit/s | -8.42 (-9.79 – -7.05), -51.4 %, 10 pairs · -8.42 (-9.79 – -7.05), -51.4 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 关闭 (non-default user setting) | e8a27ca9f2dc | 10 / 0 / 0 | 7.92 | 7.67 – 8.17 | 7.86 (7.67 – 8.13; 7.57 – 8.28); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | +0.02 (-0.34 – +0.39), +0.3 %, 10 pairs · +0.02 (-0.34 – +0.39), +0.3 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡 (app default) | e8a27ca9f2dc | 20 / 0 / 0 — capped | 7.88 | 7.74 – 8.03 | 7.87 (7.62 – 8.11; 7.52 – 8.23); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 20 / 20 / 0 — capped | 0.00 | 0.00 – 0.00 | 0.00 (0.00 – 0.00; 0.00 – 0.00); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | working row alone: 7.88 (7.74 – 8.03), n = 20 | 「此路径上无法工作」 fails on this path (20/20 runs flagged: tunnel did not carry a connection: context deadline exceeded); other row fails on this path (20/20 runs flagged: tunnel did not carry a connection: context deadline exceeded) (flagged: ref 0 %, this 100 %) |
| Hysteria 2 | Brutal, rate = path rate (best case) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |
| Hysteria 2 | BBR (no bandwidth) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard, userspace, MTU 1420, run 0 (seed 1): flagged, kept at 0.00: tunnel did not carry a connection: context deadline exceeded
- WireGuard, userspace, MTU 1420, run 1 (seed 2): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 2 (seed 3): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 3 (seed 4): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 4 (seed 5): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 5 (seed 6): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 6 (seed 7): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 7 (seed 8): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 8 (seed 9): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 9 (seed 10): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 10 (seed 11): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 11 (seed 12): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 12 (seed 13): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 13 (seed 14): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 14 (seed 15): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 15 (seed 16): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 16 (seed 17): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 17 (seed 18): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 18 (seed 19): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 19 (seed 20): flagged, kept at 0.00: stall: no data for 10s inside the span

「我们的实验室测量」 · commit `e8a27ca9f2dc` · 2026-12-06 23:21 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.42 → 2.01

### [BASELINE e8a27ca, before the fixes, not for the README] bulk upload — goodput (Mbit/s)

Path: cellular-like: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1400 (PMTU black hole both ways, no ICMP) (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 17.86 | 17.38 – 18.34 | 17.95 (17.44 – 18.43; 17.30 – 18.48); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -14.70 (-15.25 – -14.15), -82.3 %, 10 pairs · -14.70 (-15.25 – -14.15), -82.3 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡 (app default) | e8a27ca9f2dc | 20 / 0 / 0 — capped | 3.14 | 3.03 – 3.25 | 3.10 (3.01 – 3.25; 2.84 – 3.41); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |
| Solomon | 标准, HTTPS/3, cover 关闭 (non-default user setting) | e8a27ca9f2dc | 10 / 0 / 0 | 3.12 | 2.96 – 3.29 | 3.09 (3.05 – 3.28; 2.78 – 3.36); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | +0.04 (-0.24 – +0.32), +1.3 %, 10 pairs · +0.04 (-0.24 – +0.32), +1.3 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 20 / 20 / 0 — capped | 0.00 | 0.00 – 0.00 | 0.00 (0.00 – 0.00; 0.00 – 0.00); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | working row alone: 3.14 (3.03 – 3.25), n = 20 | 「此路径上无法工作」 fails on this path (20/20 runs flagged: stall: no data for 10s inside the span); other row fails on this path (20/20 runs flagged: stall: no data for 10s inside the span) (flagged: ref 0 %, this 100 %) |
| Hysteria 2 | Brutal, rate = path rate (best case) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |
| Hysteria 2 | BBR (no bandwidth) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard, userspace, MTU 1420, run 0 (seed 1): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 1 (seed 2): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 2 (seed 3): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 3 (seed 4): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 4 (seed 5): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 5 (seed 6): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 6 (seed 7): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 7 (seed 8): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 8 (seed 9): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 9 (seed 10): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 10 (seed 11): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 11 (seed 12): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 12 (seed 13): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 13 (seed 14): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 14 (seed 15): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 15 (seed 16): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 16 (seed 17): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 17 (seed 18): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 18 (seed 19): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 19 (seed 20): flagged, kept at 0.00: stall: no data for 10s inside the span

「我们的实验室测量」 · commit `e8a27ca9f2dc` · 2026-12-06 23:21 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.42 → 2.01

### [BASELINE e8a27ca, before the fixes, not for the README] bulk download — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 0.65 | 0.57 – 0.73 | 0.63 (0.59 – 0.68; 0.55 – 0.80); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | -0.08 (-0.14 – -0.03), -12.9 %, 10 pairs · -0.08 (-0.14 – -0.03), -12.9 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 关闭 (non-default user setting) | e8a27ca9f2dc | 10 / 0 / 0 | 0.58 | 0.47 – 0.69 | 0.55 (0.51 – 0.62; 0.46 – 0.68); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | -0.01 (-0.06 – +0.04), -2.5 %, 10 pairs · -0.01 (-0.06 – +0.04), -2.5 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 0.58 | 0.51 – 0.65 | 0.57 (0.56 – 0.61; 0.46 – 0.72); 10 % < 70 % of median, 0 % ≥ 15 Mbit/s | -0.01 (-0.06 – +0.03), -2.2 %, 10 pairs · -0.01 (-0.06 – +0.03), -2.2 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡 (app default) | e8a27ca9f2dc | 10 / 0 / 0 | 0.57 | 0.48 – 0.65 | 0.56 (0.50 – 0.65; 0.43 – 0.68); 10 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |
| Hysteria 2 | Brutal, rate = path rate (best case) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |
| Hysteria 2 | BBR (no bandwidth) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |

「我们的实验室测量」 · commit `e8a27ca9f2dc` · 2026-12-06 23:21 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.42 → 2.01

### [BASELINE e8a27ca, before the fixes, not for the README] bulk upload — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 关闭 (non-default user setting) | e8a27ca9f2dc | 11 / 0 / 0 | 0.64 | 0.55 – 0.72 | 0.63 (0.56 – 0.74; 0.49 – 0.79); 9 % < 70 % of median, 0 % ≥ 15 Mbit/s | -0.03 (-0.13 – +0.06), -5.0 %, 10 pairs · -0.08 (-0.22 – +0.06), -12.7 %, 11 pairs | tie (flagged: ref 8 %, this 0 %) |
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 12 / 1 / 0 | 0.62 | 0.48 – 0.76 | 0.64 (0.56 – 0.80; 0.53 – 0.83); 8 % < 70 % of median, 0 % ≥ 15 Mbit/s | -0.07 (-0.16 – +0.01), -10.8 %, 10 pairs · -0.06 (-0.25 – +0.12), -10.0 %, 12 pairs | tie (flagged: ref 8 %, this 8 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 12 / 1 / 0 | 0.56 | 0.43 – 0.69 | 0.56 (0.51 – 0.69; 0.47 – 0.76); 8 % < 70 % of median, 0 % ≥ 15 Mbit/s | +0.00 (-0.09 – +0.10), +0.7 %, 10 pairs · -0.00 (-0.17 – +0.17), -0.1 %, 12 pairs | tie (flagged: ref 8 %, this 8 %) |
| Solomon | 标准, HTTPS/3, cover 平衡 (app default) | e8a27ca9f2dc | 12 / 1 / 0 | 0.56 | 0.43 – 0.69 | 0.59 (0.52 – 0.65; 0.44 – 0.73); 8 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |
| Hysteria 2 | Brutal, rate = path rate (best case) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |
| Hysteria 2 | BBR (no bandwidth) | app/v2.14.0 (c2b181e, built from source by tlab) | 0 / 0 / 0 | — | — | — | — | not run: rival rows run in tlab's container (this session's permission check refuses executing downloaded third-party binaries); not yet joined to this scorecard |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard, userspace, MTU 1420, run 7 (seed 8): flagged, kept at 0.00: tunnel did not carry a connection: context deadline exceeded
- WireGuard, userspace, MTU 1280, run 3 (seed 4): flagged, kept at 0.00: connection failed: fieldlab: upload result: read tcp 10.77.0.2:50381->10.77.0.1:9000: i/o timeout
- Solomon, 标准, HTTPS/3, cover 平衡, run 6 (seed 7): flagged, kept at 0.00: connection failed: fieldlab: upload result: read tcp 10.77.0.2:41311->10.77.0.1:9000: i/o timeout

「我们的实验室测量」 · commit `e8a27ca9f2dc` · 2026-12-06 23:21 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.42 → 2.01

