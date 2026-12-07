## LOSSY-1 gate, pre-merge, not for the README: local merge 4c736471 = shape f675dcfd + shield 8da69119, built with -tags lossrepair; loss-1 n=3, loss-3 n=1

**我们的实验室测量**

Bulk transfer through the tunnel: a warm-up of max(3 s, 20 × RTT), then goodput over 10s counted from the first read after it, by when the bytes are read (upload: by the server, as it receives them). Rows run interleaved: at each run index every row that still needs runs goes once, in an order rotated by the index, on the same path seed. A run the harness fails (a helper does not start or exits, no data after the warm-up) is rerun and never compared. A run with a gap of 1s or more between reads inside the span, or on a clean path a goodput below 10 % of the path rate, is flagged and kept at its measured value. Rows run until the reference row (Solomon, app default) has 3 kept pairs with every other row, or 3 run indices (then the comparison is unstable). Each comparison is the paired difference over seeds, analysed over clean pairs and over all kept pairs; a lead or a loss needs both to show ≥ 10 pairs, a 95 % interval excluding zero, and ≥ 5 % relative difference. Mean with a Student-t 95 % interval, median and IQR. Server and client are separate processes on loopback; fieldlab's userspace proxy (advlab/emulate links) shapes the tunnel's UDP; loopback has no 1500-byte path MTU. Inner TCP is gVisor CUBIC with SACK at both ends for every row here: the lab's stand-in, not a device kernel's TCP; a run whose bulk sender's inner TCP had an RTO is marked "inner RTO (lab stand-in)" and kept (a different inner TCP stack from the kernel TCP that proxy rows would use). No client-side GSO/GRO, as on iOS: Solomon's client (quic-go) sends without UDP GSO (QUIC_GO_DISABLE_GSO=true, which the client helper requires), and the bare WireGuard client uses fieldlab.NoOffloadBind (one datagram per send and per read, no UDP_SEGMENT, no UDP_GRO). Servers keep their Linux defaults. Upload results are read out of band (the server's file) when the tunnel did not deliver them; each run's JSON says which (resultSource).

### [pre-merge, not for the README (LOSSY-1 gate)] bulk download — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair on (relay -fec, client lossrepair) (parametrised row) | 4c736471086d | 3 / 0 / 0 | 1.32 | 1.10 – 1.53 | 1.36 (1.29 – 1.37; 1.25 – 1.37); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 67 % in-tunnel loss | -0.42 (-2.04 – +1.19), -32.1 %, 3 pairs · -0.42 (-2.04 – +1.19), -32.1 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 1.16 | 0.65 – 1.67 | 1.17 (1.06 – 1.26; 0.99 – 1.32); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 33 % in-tunnel loss | -0.26 (-2.12 – +1.59), -22.8 %, 3 pairs · -0.26 (-2.12 – +1.59), -22.8 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off (parametrised row) | 4c736471086d | 3 / 0 / 0 | 0.89 | -0.93 – 2.72 | 1.22 (0.63 – 1.31; 0.29 – 1.37); 33 % < 70 % of median, 0 % ≥ 15 Mbit/s, 33 % inner RTO, 67 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair on (relay -fec, client lossrepair), run 0 (seed 1): in-tunnel loss, kept at 1.36: the bulk sender retransmitted 53 inner segments, the path dropped 40
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair on (relay -fec, client lossrepair), run 2 (seed 3): in-tunnel loss, kept at 1.22: the bulk sender retransmitted 74 inner segments, the path dropped 33
- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 0.95: the bulk sender retransmitted 26 inner segments, the path dropped 25
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 1 (seed 2): in-tunnel loss, kept at 1.41: the bulk sender retransmitted 34 inner segments, the path dropped 33
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 2 (seed 3): inner RTO (lab stand-in), kept at 0.05: the bulk sender's gVisor TCP had 34 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 2 (seed 3): in-tunnel loss, kept at 0.05: the bulk sender retransmitted 133 inner segments, the path dropped 6

「我们的实验室测量」 · commit `4c736471086d` · 2026-12-07 05:04 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.03 → 0.10

### [pre-merge, not for the README (LOSSY-1 gate)] bulk upload — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair on (relay -fec, client lossrepair) (parametrised row) | 4c736471086d | 3 / 0 / 0 | 1.61 | 1.19 – 2.04 | 1.67 (1.55 – 1.71; 1.47 – 1.73); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -0.46 (-0.98 – +0.06), -28.3 %, 3 pairs · -0.46 (-0.98 – +0.06), -28.3 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 1.27 | 1.05 – 1.49 | 1.23 (1.22 – 1.30; 1.21 – 1.34); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -0.11 (-0.38 – +0.15), -8.9 %, 3 pairs · -0.11 (-0.38 – +0.15), -8.9 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off (parametrised row) | 4c736471086d | 3 / 0 / 0 | 1.16 | 0.90 – 1.41 | 1.19 (1.12 – 1.21; 1.07 – 1.23); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 33 % inner RTO, 100 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 0 (seed 1): inner RTO (lab stand-in), kept at 1.24: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 0 (seed 1): in-tunnel loss, kept at 1.24: the bulk sender retransmitted 38 inner segments, the path dropped 23
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 1 (seed 2): in-tunnel loss, kept at 1.04: the bulk sender retransmitted 33 inner segments, the path dropped 23
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 2 (seed 3): in-tunnel loss, kept at 1.19: the bulk sender retransmitted 40 inner segments, the path dropped 25

「我们的实验室测量」 · commit `4c736471086d` · 2026-12-07 05:04 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.03 → 0.10

### [pre-merge, not for the README (LOSSY-1 gate)] bulk download — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair on (relay -fec, client lossrepair) (parametrised row) | 4c736471086d | 1 / 0 / 0 | 0.84 | 0.84 – 0.84 | 0.84 (0.84 – 0.84; 0.84 – 0.84); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -0.39 (-0.39 – -0.39), -46.1 %, 1 pairs · -0.39 (-0.39 – -0.39), -46.1 %, 1 pairs | n/a (1 pairs, 1 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off (parametrised row) | 4c736471086d | 1 / 0 / 0 | 0.46 | 0.46 – 0.46 | 0.46 (0.46 – 0.46; 0.46 – 0.46); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 100 % inner RTO, 0 % in-tunnel loss | — | reference |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 1 / 0 / 0 | 0.43 | 0.43 – 0.43 | 0.43 (0.43 – 0.43; 0.43 – 0.43); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 100 % inner RTO, 100 % in-tunnel loss | +0.03 (+0.03 – +0.03), +6.4 %, 1 pairs · +0.03 (+0.03 – +0.03), +6.4 %, 1 pairs | n/a (1 pairs, 1 clean, < 10) (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 0 (seed 1): inner RTO (lab stand-in), kept at 0.46: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 0 (seed 1): inner RTO (lab stand-in), kept at 0.43: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 0.43: the bulk sender retransmitted 43 inner segments, the path dropped 40

「我们的实验室测量」 · commit `4c736471086d` · 2026-12-07 05:04 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.03 → 0.10

### [pre-merge, not for the README (LOSSY-1 gate)] bulk upload — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair on (relay -fec, client lossrepair) (parametrised row) | 4c736471086d | 1 / 0 / 0 | 0.64 | 0.64 – 0.64 | 0.64 (0.64 – 0.64; 0.64 – 0.64); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -0.08 (-0.08 – -0.08), -11.9 %, 1 pairs · -0.08 (-0.08 – -0.08), -11.9 %, 1 pairs | n/a (1 pairs, 1 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off (parametrised row) | 4c736471086d | 1 / 0 / 0 | 0.57 | 0.57 – 0.57 | 0.57 (0.57 – 0.57; 0.57 – 0.57); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | — | reference |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 1 / 0 / 0 | 0.54 | 0.54 – 0.54 | 0.54 (0.54 – 0.54; 0.54 – 0.54); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | +0.03 (+0.03 – +0.03), +5.2 %, 1 pairs · +0.03 (+0.03 – +0.03), +5.2 %, 1 pairs | n/a (1 pairs, 1 clean, < 10) (flagged: ref 0 %, this 0 %) |

「我们的实验室测量」 · commit `4c736471086d` · 2026-12-07 05:04 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.03 → 0.10

