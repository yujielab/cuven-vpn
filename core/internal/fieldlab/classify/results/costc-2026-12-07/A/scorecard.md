**我们的实验室测量**

Bulk transfer through the tunnel: a warm-up of max(3 s, 20 × RTT), then goodput over 10s counted from the first read after it, by when the bytes are read (upload: by the server, as it receives them). Rows run interleaved: at each run index every row that still needs runs goes once, in an order rotated by the index, on the same path seed. A run the harness fails (a helper does not start or exits, no data after the warm-up) is rerun and never compared. A run with a gap of 1s or more between reads inside the span, or on a clean path a goodput below 10 % of the path rate, is flagged and kept at its measured value. Rows run until the reference row (Solomon, app default) has 10 kept pairs with every other row, or 20 run indices (then the comparison is unstable). Each comparison is the paired difference over seeds, analysed over clean pairs and over all kept pairs; a lead or a loss needs both to show ≥ 10 pairs, a 95 % interval excluding zero, and ≥ 5 % relative difference. Mean with a Student-t 95 % interval, median and IQR. Server and client are separate processes on loopback; fieldlab's userspace proxy (advlab/emulate links) shapes the tunnel's UDP; loopback has no 1500-byte path MTU. Inner TCP is gVisor CUBIC with SACK at both ends for every row here (a different inner TCP stack from the kernel TCP that proxy rows would use).

### bulk download — goodput (Mbit/s)

Path: clean: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR) | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1420 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 18.49 | 18.12 – 18.86 | 18.81 (18.06 – 18.81) | -6.18 (-6.56 – -5.80), -33.4 %, 10 pairs · -6.18 (-6.56 – -5.80), -33.4 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 18.30 | 17.83 – 18.77 | 18.51 (18.51 – 18.51) | -5.99 (-6.44 – -5.54), -32.7 %, 10 pairs · -5.99 (-6.44 – -5.54), -32.7 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1240 (MSS clamp) (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 12.40 | 9.36 – 15.43 | 9.20 (9.14 – 17.32) | -0.09 (-3.12 – +2.95), -0.7 %, 10 pairs · -0.09 (-3.12 – +2.95), -0.7 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280 (parametrised row) | ef9a7fd6b02a | 11 / 0 / 0 | 12.31 | 12.26 – 12.36 | 12.31 (12.27 – 12.35) | — | reference |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1340 (parametrised row) | ef9a7fd6b02a | 11 / 1 / 0 | 11.04 | 8.58 – 13.50 | 12.13 (12.05 – 12.19) | +0.15 (+0.04 – +0.27), +1.3 %, 10 pairs · +1.27 (-1.22 – +3.76), +11.5 %, 11 pairs | tie (flagged: ref 0 %, this 9 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1200 (MSS clamp) (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 10.28 | 7.67 – 12.89 | 8.95 (8.10 – 9.13) | +2.03 (-0.61 – +4.68), +19.8 %, 10 pairs · +2.03 (-0.61 – +4.68), +19.8 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1360 (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 7.91 | 7.71 – 8.11 | 7.86 (7.72 – 8.03) | +4.41 (+4.19 – +4.62), +55.7 %, 10 pairs · +4.41 (+4.19 – +4.62), +55.7 %, 10 pairs | lead (flagged: ref 0 %, this 0 %) |

Failed and flagged runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1340, run 7 (seed 8): flagged, kept at 0.00: tunnel did not come up: WireGuard peer handshake: context deadline exceeded

「我们的实验室测量」 · commit `ef9a7fd6b02a` · 2026-12-06 23:58 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.05 → 0.07

### bulk upload — goodput (Mbit/s)

Path: clean: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR) | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1280 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 18.17 | 17.86 – 18.48 | 18.33 (18.31 – 18.40) | -6.64 (-7.01 – -6.28), -36.6 %, 10 pairs · -6.64 (-7.01 – -6.28), -36.6 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1420 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 17.80 | 15.95 – 19.64 | 18.60 (18.57 – 18.65) | -6.27 (-8.09 – -4.46), -35.3 %, 10 pairs · -6.27 (-8.09 – -4.46), -35.3 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1200 (MSS clamp) (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 11.77 | 11.71 – 11.83 | 11.74 (11.69 – 11.83) | -0.24 (-0.37 – -0.11), -2.1 %, 10 pairs · -0.24 (-0.37 – -0.11), -2.1 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1240 (MSS clamp) (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 11.76 | 11.73 – 11.79 | 11.77 (11.74 – 11.79) | -0.24 (-0.38 – -0.10), -2.0 %, 10 pairs · -0.24 (-0.38 – -0.10), -2.0 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280 (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 11.52 | 11.38 – 11.67 | 11.56 (11.44 – 11.65) | — | reference |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1340 (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 10.79 | 10.62 – 10.97 | 10.68 (10.62 – 11.00) | +0.73 (+0.61 – +0.86), +6.8 %, 10 pairs · +0.73 (+0.61 – +0.86), +6.8 %, 10 pairs | lead (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1360 (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 3.49 | 3.32 – 3.66 | 3.44 (3.33 – 3.70) | +8.03 (+7.78 – +8.29), +230.2 %, 10 pairs · +8.03 (+7.78 – +8.29), +230.2 %, 10 pairs | lead (flagged: ref 0 %, this 0 %) |

「我们的实验室测量」 · commit `ef9a7fd6b02a` · 2026-12-06 23:58 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.05 → 0.07

### bulk download — goodput (Mbit/s)

Path: cellular-like, PMTU black hole (no ICMP): 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1400 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR) | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1280 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 17.64 | 16.52 – 18.76 | 18.51 (17.05 – 18.51) | -9.72 (-10.84 – -8.60), -55.1 %, 10 pairs · -9.72 (-10.84 – -8.60), -55.1 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1200 (MSS clamp) (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 15.55 | 13.13 – 17.96 | 17.15 (17.14 – 17.15) | -7.63 (-9.99 – -5.27), -49.1 %, 10 pairs · -7.63 (-9.99 – -5.27), -49.1 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1240 (MSS clamp) (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 14.08 | 11.10 – 17.05 | 17.24 (9.29 – 17.33) | -6.16 (-9.05 – -3.27), -43.8 %, 10 pairs · -6.16 (-9.05 – -3.27), -43.8 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1360 (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 8.10 | 7.93 – 8.28 | 8.05 (7.95 – 8.31) | -0.18 (-0.44 – +0.07), -2.3 %, 10 pairs · -0.18 (-0.44 – +0.07), -2.3 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280 (parametrised row) | ef9a7fd6b02a | 20 / 0 / 0 — capped | 7.94 | 7.79 – 8.09 | 8.00 (7.71 – 8.18) | — | reference |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1340 (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 7.85 | 7.64 – 8.07 | 7.90 (7.61 – 8.07) | +0.07 (-0.26 – +0.39), +0.8 %, 10 pairs · +0.07 (-0.26 – +0.39), +0.8 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1420 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 20 / 20 / 0 — capped | 0.00 | 0.00 – 0.00 | 0.00 (0.00 – 0.00) | working row alone: 7.94 (7.79 – 8.09), n = 20 | 「此路径上无法工作」 fails on this path (20/20 runs flagged: stall: no data for 10s inside the span); other row fails on this path (20/20 runs flagged: stall: no data for 10s inside the span) (flagged: ref 0 %, this 100 %) |

Failed and flagged runs:

- WireGuard, userspace, MTU 1420, run 0 (seed 1001): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 1 (seed 1002): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 2 (seed 1003): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 3 (seed 1004): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 4 (seed 1005): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 5 (seed 1006): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 6 (seed 1007): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 7 (seed 1008): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 8 (seed 1009): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 9 (seed 1010): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 10 (seed 1011): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 11 (seed 1012): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 12 (seed 1013): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 13 (seed 1014): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 14 (seed 1015): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 15 (seed 1016): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 16 (seed 1017): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 17 (seed 1018): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 18 (seed 1019): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 19 (seed 1020): flagged, kept at 0.00: stall: no data for 10s inside the span

「我们的实验室测量」 · commit `ef9a7fd6b02a` · 2026-12-06 23:58 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.05 → 0.07

### bulk upload — goodput (Mbit/s)

Path: cellular-like, PMTU black hole (no ICMP): 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1400 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR) | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1280 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 18.19 | 17.92 – 18.47 | 18.34 (18.31 – 18.41) | -14.81 (-15.14 – -14.49), -81.4 %, 10 pairs · -14.81 (-15.14 – -14.49), -81.4 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1240 (MSS clamp) (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 11.78 | 11.73 – 11.83 | 11.79 (11.72 – 11.81) | -8.40 (-8.55 – -8.24), -71.3 %, 10 pairs · -8.40 (-8.55 – -8.24), -71.3 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1200 (MSS clamp) (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 11.72 | 11.68 – 11.77 | 11.69 (11.67 – 11.77) | -8.34 (-8.51 – -8.18), -71.2 %, 10 pairs · -8.34 (-8.51 – -8.18), -71.2 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1360 (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 3.76 | 3.59 – 3.93 | 3.69 (3.64 – 3.96) | -0.38 (-0.57 – -0.20), -10.1 %, 10 pairs · -0.38 (-0.57 – -0.20), -10.1 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280 (parametrised row) | ef9a7fd6b02a | 20 / 0 / 0 — capped | 3.38 | 3.28 – 3.48 | 3.45 (3.21 – 3.57) | — | reference |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1340 (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 3.22 | 3.03 – 3.42 | 3.27 (3.02 – 3.43) | +0.16 (-0.12 – +0.43), +4.8 %, 10 pairs · +0.16 (-0.12 – +0.43), +4.8 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1420 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 20 / 20 / 0 — capped | 0.00 | 0.00 – 0.00 | 0.00 (0.00 – 0.00) | working row alone: 3.38 (3.28 – 3.48), n = 20 | 「此路径上无法工作」 fails on this path (20/20 runs flagged: stall: no data for 10s inside the span); other row fails on this path (20/20 runs flagged: stall: no data for 10s inside the span) (flagged: ref 0 %, this 100 %) |

Failed and flagged runs:

- WireGuard, userspace, MTU 1420, run 0 (seed 1001): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 1 (seed 1002): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 2 (seed 1003): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 3 (seed 1004): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 4 (seed 1005): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 5 (seed 1006): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 6 (seed 1007): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 7 (seed 1008): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 8 (seed 1009): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 9 (seed 1010): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 10 (seed 1011): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 11 (seed 1012): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 12 (seed 1013): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 13 (seed 1014): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 14 (seed 1015): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 15 (seed 1016): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 16 (seed 1017): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 17 (seed 1018): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 18 (seed 1019): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 19 (seed 1020): flagged, kept at 0.00: stall: no data for 10s inside the span

「我们的实验室测量」 · commit `ef9a7fd6b02a` · 2026-12-06 23:58 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.05 → 0.07

### bulk download — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR) | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1360 (parametrised row) | ef9a7fd6b02a | 11 / 0 / 0 | 0.82 | 0.77 – 0.86 | 0.82 (0.77 – 0.87) | -0.22 (-0.28 – -0.17), -27.7 %, 10 pairs · -0.29 (-0.43 – -0.14), -35.0 %, 11 pairs | loss (flagged: ref 8 %, this 0 %) |
| WireGuard | userspace, MTU 1420 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 11 / 0 / 0 | 0.70 | 0.64 – 0.75 | 0.69 (0.63 – 0.74) | -0.12 (-0.17 – -0.06), -16.6 %, 10 pairs · -0.16 (-0.28 – -0.05), -23.4 %, 11 pairs | loss (flagged: ref 8 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1340 (parametrised row) | ef9a7fd6b02a | 11 / 0 / 0 | 0.64 | 0.60 – 0.69 | 0.61 (0.60 – 0.68) | -0.06 (-0.12 – -0.00), -9.3 %, 10 pairs · -0.11 (-0.23 – +0.01), -17.0 %, 11 pairs | tie (flagged: ref 8 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 12 / 1 / 0 | 0.55 | 0.43 – 0.67 | 0.59 (0.55 – 0.63) | -0.02 (-0.07 – +0.03), -3.2 %, 10 pairs · -0.02 (-0.18 – +0.13), -4.1 %, 12 pairs | tie (flagged: ref 8 %, this 8 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280 (parametrised row) | ef9a7fd6b02a | 12 / 1 / 0 | 0.53 | 0.41 – 0.65 | 0.58 (0.51 – 0.63) | — | reference |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1200 (MSS clamp) (parametrised row) | ef9a7fd6b02a | 11 / 1 / 0 | 0.51 | 0.39 – 0.64 | 0.56 (0.50 – 0.63) | +0.02 (-0.01 – +0.05), +3.4 %, 10 pairs · +0.02 (-0.01 – +0.04), +3.4 %, 11 pairs | tie (flagged: ref 8 %, this 9 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1240 (MSS clamp) (parametrised row) | ef9a7fd6b02a | 11 / 1 / 0 | 0.51 | 0.39 – 0.63 | 0.54 (0.51 – 0.61) | +0.02 (-0.02 – +0.06), +4.0 %, 10 pairs · +0.02 (-0.01 – +0.05), +4.0 %, 11 pairs | tie (flagged: ref 8 %, this 9 %) |

Failed and flagged runs:

- WireGuard, userspace, MTU 1280, run 10 (seed 2011): flagged, kept at 0.00: tunnel did not carry a connection: context deadline exceeded
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, run 4 (seed 2005): flagged, kept at 0.00: tunnel did not come up: WireGuard peer handshake: context deadline exceeded
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1200 (MSS clamp), run 4 (seed 2005): flagged, kept at 0.00: tunnel did not come up: WireGuard peer handshake: context deadline exceeded
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1240 (MSS clamp), run 4 (seed 2005): flagged, kept at 0.00: tunnel did not come up: WireGuard peer handshake: context deadline exceeded

「我们的实验室测量」 · commit `ef9a7fd6b02a` · 2026-12-06 23:58 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.05 → 0.07

### bulk upload — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR) | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1280 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 11 / 0 / 0 | 0.65 | 0.59 – 0.71 | 0.65 (0.60 – 0.67) | -0.01 (-0.06 – +0.04), -1.8 %, 10 pairs · -0.07 (-0.20 – +0.06), -10.1 %, 11 pairs | tie (flagged: ref 8 %, this 0 %) |
| WireGuard | userspace, MTU 1420 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 12 / 1 / 0 | 0.63 | 0.50 – 0.76 | 0.69 (0.64 – 0.72) | -0.05 (-0.09 – -0.02), -7.6 %, 10 pairs · -0.04 (-0.24 – +0.15), -7.0 %, 12 pairs | tie (flagged: ref 8 %, this 8 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280 (parametrised row) | ef9a7fd6b02a | 12 / 1 / 0 | 0.59 | 0.46 – 0.71 | 0.65 (0.61 – 0.67) | — | reference |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1340 (parametrised row) | ef9a7fd6b02a | 12 / 1 / 0 | 0.57 | 0.45 – 0.69 | 0.61 (0.58 – 0.66) | +0.03 (-0.01 – +0.06), +4.7 %, 10 pairs · +0.02 (-0.18 – +0.21), +2.7 %, 12 pairs | tie (flagged: ref 8 %, this 8 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1360 (parametrised row) | ef9a7fd6b02a | 12 / 1 / 0 | 0.56 | 0.44 – 0.67 | 0.59 (0.58 – 0.65) | +0.04 (+0.01 – +0.07), +6.1 %, 10 pairs · +0.03 (-0.15 – +0.21), +5.5 %, 12 pairs | tie (flagged: ref 8 %, this 8 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1240 (MSS clamp) (parametrised row) | ef9a7fd6b02a | 12 / 1 / 0 | 0.55 | 0.43 – 0.67 | 0.58 (0.55 – 0.64) | +0.04 (-0.01 – +0.09), +7.0 %, 10 pairs · +0.04 (-0.14 – +0.22), +6.5 %, 12 pairs | tie (flagged: ref 8 %, this 8 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1200 (MSS clamp) (parametrised row) | ef9a7fd6b02a | 12 / 1 / 0 | 0.54 | 0.42 – 0.65 | 0.58 (0.54 – 0.63) | +0.04 (+0.01 – +0.07), +7.2 %, 10 pairs · +0.05 (-0.12 – +0.22), +9.4 %, 12 pairs | tie (flagged: ref 8 %, this 8 %) |

Failed and flagged runs:

- WireGuard, userspace, MTU 1420, run 10 (seed 2011): flagged, kept at 0.00: connection failed: fieldlab: upload result: read tcp 10.77.0.2:63133->10.77.0.1:9000: i/o timeout
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, run 8 (seed 2009): flagged, kept at 0.00: connection failed: fieldlab: upload result: read tcp 10.77.0.2:59600->10.77.0.1:9000: i/o timeout
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1340, run 4 (seed 2005): flagged, kept at 0.00: tunnel did not come up: WireGuard peer handshake: context deadline exceeded
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1360, run 4 (seed 2005): flagged, kept at 0.00: tunnel did not come up: WireGuard peer handshake: context deadline exceeded
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1240 (MSS clamp), run 4 (seed 2005): flagged, kept at 0.00: tunnel did not come up: WireGuard peer handshake: context deadline exceeded
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, inner TCP MTU 1200 (MSS clamp), run 10 (seed 2011): flagged, kept at 0.00: connection failed: fieldlab: upload result: read tcp 10.77.0.2:46392->10.77.0.1:9000: i/o timeout

「我们的实验室测量」 · commit `ef9a7fd6b02a` · 2026-12-06 23:58 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.05 → 0.07

