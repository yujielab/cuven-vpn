**我们的实验室测量**

Bulk transfer through the tunnel: a warm-up of max(3 s, 20 × RTT), then goodput over 10s counted from the first read after it, by when the bytes are read (upload: by the server, as it receives them). Rows run interleaved: at each run index every row that still needs runs goes once, in an order rotated by the index, on the same path seed. A run the harness fails (a helper does not start or exits, no data after the warm-up) is rerun and never compared. A run with a gap of 1s or more between reads inside the span, or on a clean path a goodput below 10 % of the path rate, is flagged and kept at its measured value. Rows run until the reference row (Solomon, app default) has 3 kept pairs with every other row, or 6 run indices (then the comparison is unstable). Each comparison is the paired difference over seeds, analysed over clean pairs and over all kept pairs; a lead or a loss needs both to show ≥ 10 pairs, a 95 % interval excluding zero, and ≥ 5 % relative difference. Mean with a Student-t 95 % interval, median and IQR. Server and client are separate processes on loopback; fieldlab's userspace proxy (advlab/emulate links) shapes the tunnel's UDP; loopback has no 1500-byte path MTU. Inner TCP is gVisor CUBIC with SACK at both ends for every row here: the lab's stand-in, not a device kernel's TCP; a run whose bulk sender's inner TCP had an RTO is marked "inner RTO (lab stand-in)" and kept (a different inner TCP stack from the kernel TCP that proxy rows would use). No client-side GSO/GRO, as on iOS: Solomon's client (quic-go) sends without UDP GSO (QUIC_GO_DISABLE_GSO=true, which the client helper requires), and the bare WireGuard client uses fieldlab.NoOffloadBind (one datagram per send and per read, no UDP_SEGMENT, no UDP_GRO). Servers keep their Linux defaults. Upload results are read out of band (the server's file) when the tunnel did not deliver them; each run's JSON says which (resultSource).

### bulk download — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair on (relay -fec, client LossRepair) (parametrised row) | b5a2954e21c5 | 3 / 0 / 0 | 1.42 | 1.05 – 1.79 | 1.37 (1.34 – 1.48; 1.32 – 1.55); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 33 % in-tunnel loss | -0.30 (-0.72 – +0.11), -21.3 %, 3 pairs · -0.30 (-0.72 – +0.11), -21.3 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 1.16 | 0.64 – 1.68 | 1.16 (1.05 – 1.26; 0.99 – 1.32); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 33 % in-tunnel loss | -0.04 (-0.33 – +0.26), -3.1 %, 3 pairs · -0.04 (-0.33 – +0.26), -3.1 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off (parametrised row) | b5a2954e21c5 | 3 / 0 / 0 | 1.12 | 0.80 – 1.44 | 1.19 (1.08 – 1.20; 1.02 – 1.20); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 67 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair on (relay -fec, client LossRepair), run 2 (seed 3): in-tunnel loss, kept at 1.31: the bulk sender retransmitted 47 inner segments, the path dropped 33
- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 0.95: the bulk sender retransmitted 26 inner segments, the path dropped 25
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 1 (seed 2): in-tunnel loss, kept at 1.19: the bulk sender retransmitted 27 inner segments, the path dropped 25
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 2 (seed 3): in-tunnel loss, kept at 1.20: the bulk sender retransmitted 98 inner segments, the path dropped 26

「我们的实验室测量」 · commit `b5a2954e21c5` · 2026-12-07 05:01 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.16 → 1.13

### bulk upload — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair on (relay -fec, client LossRepair) (parametrised row) | b5a2954e21c5 | 3 / 0 / 0 | 1.65 | 0.99 – 2.30 | 1.72 (1.54 – 1.79; 1.43 – 1.84); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 67 % in-tunnel loss | -0.37 (-0.92 – +0.18), -22.5 %, 3 pairs · -0.37 (-0.92 – +0.18), -22.5 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off (parametrised row) | b5a2954e21c5 | 3 / 0 / 0 | 1.28 | 1.06 – 1.49 | 1.24 (1.23 – 1.31; 1.22 – 1.35); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 33 % inner RTO, 100 % in-tunnel loss | — | reference |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 1.26 | 1.05 – 1.48 | 1.22 (1.21 – 1.29; 1.21 – 1.34); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | +0.01 (-0.34 – +0.36), +0.9 %, 3 pairs · +0.01 (-0.34 – +0.36), +0.9 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair on (relay -fec, client LossRepair), run 1 (seed 2): in-tunnel loss, kept at 1.72: the bulk sender retransmitted 84 inner segments, the path dropped 34
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair on (relay -fec, client LossRepair), run 2 (seed 3): in-tunnel loss, kept at 1.35: the bulk sender retransmitted 47 inner segments, the path dropped 34
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 0 (seed 1): inner RTO (lab stand-in), kept at 1.38: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 0 (seed 1): in-tunnel loss, kept at 1.38: the bulk sender retransmitted 36 inner segments, the path dropped 25
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 1 (seed 2): in-tunnel loss, kept at 1.21: the bulk sender retransmitted 31 inner segments, the path dropped 24
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 2 (seed 3): in-tunnel loss, kept at 1.24: the bulk sender retransmitted 39 inner segments, the path dropped 26

「我们的实验室测量」 · commit `b5a2954e21c5` · 2026-12-07 05:01 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.16 → 1.13

