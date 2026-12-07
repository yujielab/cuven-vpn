## TCP-TERM official arm n=10, dev 5a356769 (production: BBRv3 up, BBRv1 down), -tags tcpterm

**我们的实验室测量**

Bulk transfer through the tunnel: a warm-up of max(3 s, 20 × RTT), then goodput over 10s counted from the first read after it, by when the bytes are read, leaving out its first second (seconds 2-10 of a 10 s span; a tunnel's warm-up backlog drains into it) (upload: by the server, as it receives them). Rows run interleaved: at each run index every row that still needs runs goes once, in an order rotated by the index, on the same path seed. A run the harness fails (a helper does not start or exits, no data after the warm-up) is rerun and never compared. A run with a gap of 1s or more between reads inside the span, or on a clean path a goodput below 10 % of the path rate, is flagged and kept at its measured value. Rows run until the reference row (Solomon, app default) has 10 kept pairs with every other row, or 20 run indices (then the comparison is unstable). Each comparison is the paired difference over seeds, analysed over clean pairs and over all kept pairs; a lead or a loss needs both to show ≥ 10 pairs, a 95 % interval excluding zero, and ≥ 5 % relative difference. Mean with a Student-t 95 % interval, median and IQR. Server and client are separate processes on loopback; fieldlab's userspace proxy (advlab/emulate links) shapes the tunnel's UDP; loopback has no 1500-byte path MTU. Inner TCP is gVisor CUBIC with SACK at both ends for every row here: the lab's stand-in, not a device kernel's TCP; a run whose bulk sender's inner TCP had an RTO is marked "inner RTO (lab stand-in)" and kept (a different inner TCP stack from the kernel TCP that proxy rows would use). No client-side GSO/GRO, as on iOS: Solomon's client (quic-go) sends without UDP GSO (QUIC_GO_DISABLE_GSO=true, which the client helper requires), and the bare WireGuard client uses fieldlab.NoOffloadBind (one datagram per send and per read, no UDP_SEGMENT, no UDP_GRO). Servers keep their Linux defaults. Upload results are read out of band (the server's file) when the tunnel did not deliver them; each run's JSON says which (resultSource).

### bulk download — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 0792f4d63fe0 | 10 / 0 / 0 | 18.93 | 18.75 – 19.11 | 18.89 (18.78 – 19.05; 18.69 – 19.31); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -17.79 (-17.98 – -17.61), -94.0 %, 10 pairs · -17.79 (-17.98 – -17.61), -94.0 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 1.14 | 1.03 – 1.24 | 1.17 (1.03 – 1.23; 0.95 – 1.29); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 30 % inner RTO, 40 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 0.96: the bulk sender retransmitted 26 inner segments, the path dropped 25
- WireGuard, userspace, MTU 1280, run 4 (seed 5): inner RTO (lab stand-in), kept at 0.88: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 4 (seed 5): in-tunnel loss, kept at 0.88: the bulk sender retransmitted 36 inner segments, the path dropped 27
- WireGuard, userspace, MTU 1280, run 5 (seed 6): inner RTO (lab stand-in), kept at 1.24: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 5 (seed 6): in-tunnel loss, kept at 1.24: the bulk sender retransmitted 35 inner segments, the path dropped 19
- WireGuard, userspace, MTU 1280, run 8 (seed 9): inner RTO (lab stand-in), kept at 1.14: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 8 (seed 9): in-tunnel loss, kept at 1.14: the bulk sender retransmitted 36 inner segments, the path dropped 24

「我们的实验室测量」 · commit `0792f4d63fe0` · 2026-12-07 06:31 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.80 → 0.70

### bulk upload — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 0792f4d63fe0 | 10 / 0 / 0 | 18.21 | 17.76 – 18.66 | 18.04 (17.92 – 18.22; 17.82 – 18.68); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 20 % inner RTO, 0 % in-tunnel loss | -17.00 (-17.49 – -16.51), -93.3 %, 10 pairs · -17.00 (-17.49 – -16.51), -93.3 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 1.21 | 1.05 – 1.37 | 1.23 (1.07 – 1.35; 0.91 – 1.44); 10 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 30 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), run 3 (seed 4): inner RTO (lab stand-in), kept at 18.56: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), run 6 (seed 7): inner RTO (lab stand-in), kept at 19.82: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 5 (seed 6): in-tunnel loss, kept at 1.20: the bulk sender retransmitted 56 inner segments, the path dropped 55
- WireGuard, userspace, MTU 1280, run 6 (seed 7): in-tunnel loss, kept at 1.31: the bulk sender retransmitted 24 inner segments, the path dropped 22
- WireGuard, userspace, MTU 1280, run 8 (seed 9): in-tunnel loss, kept at 1.03: the bulk sender retransmitted 31 inner segments, the path dropped 30

「我们的实验室测量」 · commit `0792f4d63fe0` · 2026-12-07 06:31 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.80 → 0.70

### bulk download — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 0792f4d63fe0 | 10 / 0 / 0 | 18.88 | 18.66 – 19.11 | 19.05 (18.58 – 19.14; 18.47 – 19.15); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -18.27 (-18.50 – -18.05), -96.8 %, 10 pairs · -18.27 (-18.50 – -18.05), -96.8 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 0.61 | 0.54 – 0.67 | 0.60 (0.58 – 0.61; 0.55 – 0.73); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 70 % inner RTO, 60 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard, userspace, MTU 1280, run 0 (seed 1): inner RTO (lab stand-in), kept at 0.43: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 0.43: the bulk sender retransmitted 41 inner segments, the path dropped 40
- WireGuard, userspace, MTU 1280, run 1 (seed 2): inner RTO (lab stand-in), kept at 0.72: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 1 (seed 2): in-tunnel loss, kept at 0.72: the bulk sender retransmitted 31 inner segments, the path dropped 30
- WireGuard, userspace, MTU 1280, run 3 (seed 4): inner RTO (lab stand-in), kept at 0.57: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 4 (seed 5): in-tunnel loss, kept at 0.60: the bulk sender retransmitted 36 inner segments, the path dropped 35
- WireGuard, userspace, MTU 1280, run 5 (seed 6): inner RTO (lab stand-in), kept at 0.79: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 5 (seed 6): in-tunnel loss, kept at 0.79: the bulk sender retransmitted 33 inner segments, the path dropped 27
- WireGuard, userspace, MTU 1280, run 7 (seed 8): inner RTO (lab stand-in), kept at 0.60: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 7 (seed 8): in-tunnel loss, kept at 0.60: the bulk sender retransmitted 40 inner segments, the path dropped 39
- WireGuard, userspace, MTU 1280, run 8 (seed 9): inner RTO (lab stand-in), kept at 0.59: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 9 (seed 10): inner RTO (lab stand-in), kept at 0.59: the bulk sender's gVisor TCP had 2 RTO(s)
- WireGuard, userspace, MTU 1280, run 9 (seed 10): in-tunnel loss, kept at 0.59: the bulk sender retransmitted 32 inner segments, the path dropped 27

「我们的实验室测量」 · commit `0792f4d63fe0` · 2026-12-07 06:31 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.80 → 0.70

### bulk upload — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 0792f4d63fe0 | 10 / 0 / 0 | 14.83 | 13.88 – 15.77 | 14.85 (14.03 – 15.49; 13.13 – 16.47); 0 % < 70 % of median, 50 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -14.22 (-15.19 – -13.25), -95.9 %, 10 pairs · -14.22 (-15.19 – -13.25), -95.9 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (parametrised row) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 10 / 0 / 0 | 0.61 | 0.51 – 0.70 | 0.55 (0.51 – 0.70; 0.48 – 0.79); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 90 % inner RTO, 100 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard, userspace, MTU 1280, run 0 (seed 1): inner RTO (lab stand-in), kept at 0.47: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 0.47: the bulk sender retransmitted 33 inner segments, the path dropped 31
- WireGuard, userspace, MTU 1280, run 1 (seed 2): inner RTO (lab stand-in), kept at 0.79: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 1 (seed 2): in-tunnel loss, kept at 0.79: the bulk sender retransmitted 39 inner segments, the path dropped 38
- WireGuard, userspace, MTU 1280, run 2 (seed 3): inner RTO (lab stand-in), kept at 0.73: the bulk sender's gVisor TCP had 3 RTO(s)
- WireGuard, userspace, MTU 1280, run 2 (seed 3): in-tunnel loss, kept at 0.73: the bulk sender retransmitted 56 inner segments, the path dropped 36
- WireGuard, userspace, MTU 1280, run 3 (seed 4): inner RTO (lab stand-in), kept at 0.52: the bulk sender's gVisor TCP had 6 RTO(s)
- WireGuard, userspace, MTU 1280, run 3 (seed 4): in-tunnel loss, kept at 0.52: the bulk sender retransmitted 121 inner segments, the path dropped 106
- WireGuard, userspace, MTU 1280, run 4 (seed 5): inner RTO (lab stand-in), kept at 0.53: the bulk sender's gVisor TCP had 2 RTO(s)
- WireGuard, userspace, MTU 1280, run 4 (seed 5): in-tunnel loss, kept at 0.53: the bulk sender retransmitted 33 inner segments, the path dropped 26
- WireGuard, userspace, MTU 1280, run 5 (seed 6): in-tunnel loss, kept at 0.58: the bulk sender retransmitted 36 inner segments, the path dropped 34
- WireGuard, userspace, MTU 1280, run 6 (seed 7): inner RTO (lab stand-in), kept at 0.62: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 6 (seed 7): in-tunnel loss, kept at 0.62: the bulk sender retransmitted 48 inner segments, the path dropped 42
- WireGuard, userspace, MTU 1280, run 7 (seed 8): inner RTO (lab stand-in), kept at 0.51: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 7 (seed 8): in-tunnel loss, kept at 0.51: the bulk sender retransmitted 42 inner segments, the path dropped 33
- WireGuard, userspace, MTU 1280, run 8 (seed 9): inner RTO (lab stand-in), kept at 0.49: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 8 (seed 9): in-tunnel loss, kept at 0.49: the bulk sender retransmitted 35 inner segments, the path dropped 32
- WireGuard, userspace, MTU 1280, run 9 (seed 10): inner RTO (lab stand-in), kept at 0.83: the bulk sender's gVisor TCP had 5 RTO(s)
- WireGuard, userspace, MTU 1280, run 9 (seed 10): in-tunnel loss, kept at 0.83: the bulk sender retransmitted 141 inner segments, the path dropped 112

「我们的实验室测量」 · commit `0792f4d63fe0` · 2026-12-07 06:31 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.80 → 0.70

