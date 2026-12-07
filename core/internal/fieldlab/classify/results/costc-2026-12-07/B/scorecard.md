**我们的实验室测量**

Bulk transfer through the tunnel: a warm-up of max(3 s, 20 × RTT), then goodput over 10s counted from the first read after it, by when the bytes are read (upload: by the server, as it receives them). Rows run interleaved: at each run index every row that still needs runs goes once, in an order rotated by the index, on the same path seed. A run the harness fails (a helper does not start or exits, no data after the warm-up) is rerun and never compared. A run with a gap of 1s or more between reads inside the span, or on a clean path a goodput below 10 % of the path rate, is flagged and kept at its measured value. Rows run until the reference row (Solomon, app default) has 10 kept pairs with every other row, or 20 run indices (then the comparison is unstable). Each comparison is the paired difference over seeds, analysed over clean pairs and over all kept pairs; a lead or a loss needs both to show ≥ 10 pairs, a 95 % interval excluding zero, and ≥ 5 % relative difference. Mean with a Student-t 95 % interval, median and IQR. Server and client are separate processes on loopback; fieldlab's userspace proxy (advlab/emulate links) shapes the tunnel's UDP; loopback has no 1500-byte path MTU. Inner TCP is gVisor CUBIC with SACK at both ends for every row here (a different inner TCP stack from the kernel TCP that proxy rows would use).

### bulk download — goodput (Mbit/s)

Path: clean: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR) | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 强, inner MTU 1280 (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 12.38 | 10.37 – 14.39 | 11.68 (10.05 – 13.52) | -0.08 (-2.05 – +1.89), -0.6 %, 10 pairs · -0.08 (-2.05 – +1.89), -0.6 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280 (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 12.30 | 12.25 – 12.35 | 12.29 (12.25 – 12.33) | — | reference |
| Solomon | 标准, HTTPS/3, cover 关闭, inner MTU 1280 (parametrised row) | ef9a7fd6b02a | 10 / 0 / 0 | 12.25 | 12.18 – 12.32 | 12.24 (12.19 – 12.31) | +0.05 (-0.02 – +0.11), +0.4 %, 10 pairs · +0.05 (-0.02 – +0.11), +0.4 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |

「我们的实验室测量」 · commit `ef9a7fd6b02a` · 2026-12-07 01:49 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.07 → 0.69

### bulk upload — goodput (Mbit/s)

Path: clean: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR) | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 强, inner MTU 1280 (parametrised row) | ef9a7fd6b02a | 11 / 0 / 0 | 13.76 | 11.56 – 15.96 | 13.49 (10.39 – 17.01) | -2.24 (-4.73 – +0.25), -16.2 %, 10 pairs · -3.26 (-6.44 – -0.08), -23.7 %, 11 pairs | tie (flagged: ref 9 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 关闭, inner MTU 1280 (parametrised row) | ef9a7fd6b02a | 11 / 0 / 0 | 11.45 | 11.33 – 11.57 | 11.52 (11.27 – 11.59) | +0.11 (-0.11 – +0.34), +1.0 %, 10 pairs · -0.95 (-3.34 – +1.43), -8.3 %, 11 pairs | tie (flagged: ref 9 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280 (parametrised row) | ef9a7fd6b02a | 11 / 1 / 0 | 10.50 | 8.15 – 12.84 | 11.54 (11.45 – 11.67) | — | reference |

Failed and flagged runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, run 9 (seed 10): flagged, kept at 0.00: tunnel did not come up: WireGuard peer handshake: context deadline exceeded

「我们的实验室测量」 · commit `ef9a7fd6b02a` · 2026-12-07 01:49 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.07 → 0.69

