## TCP-TERM official arm, dev 6da4c055 (production coupling, no lab hooks), -tags tcpterm; n=3

**我们的实验室测量**

Bulk transfer through the tunnel: a warm-up of max(3 s, 20 × RTT), then goodput over 10s counted from the first read after it, by when the bytes are read, leaving out its first second (seconds 2-10 of a 10 s span; a tunnel's warm-up backlog drains into it) (upload: by the server, as it receives them). Rows run interleaved: at each run index every row that still needs runs goes once, in an order rotated by the index, on the same path seed. A run the harness fails (a helper does not start or exits, no data after the warm-up) is rerun and never compared. A run with a gap of 1s or more between reads inside the span, or on a clean path a goodput below 10 % of the path rate, is flagged and kept at its measured value. Rows run until the reference row (Solomon, app default) has 3 kept pairs with every other row, or 6 run indices (then the comparison is unstable). Each comparison is the paired difference over seeds, analysed over clean pairs and over all kept pairs; a lead or a loss needs both to show ≥ 10 pairs, a 95 % interval excluding zero, and ≥ 5 % relative difference. Mean with a Student-t 95 % interval, median and IQR. Server and client are separate processes on loopback; fieldlab's userspace proxy (advlab/emulate links) shapes the tunnel's UDP; loopback has no 1500-byte path MTU. Inner TCP is gVisor CUBIC with SACK at both ends for every row here: the lab's stand-in, not a device kernel's TCP; a run whose bulk sender's inner TCP had an RTO is marked "inner RTO (lab stand-in)" and kept (a different inner TCP stack from the kernel TCP that proxy rows would use). No client-side GSO/GRO, as on iOS: Solomon's client (quic-go) sends without UDP GSO (QUIC_GO_DISABLE_GSO=true, which the client helper requires), and the bare WireGuard client uses fieldlab.NoOffloadBind (one datagram per send and per read, no UDP_SEGMENT, no UDP_GRO). Servers keep their Linux defaults. Upload results are read out of band (the server's file) when the tunnel did not deliver them; each run's JSON says which (resultSource).

### bulk download — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 6da4c055d808 | 3 / 0 / 0 | 18.99 | 18.22 – 19.76 | 18.95 (18.83 – 19.13; 18.75 – 19.24); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -17.78 (-18.80 – -16.76), -93.6 %, 3 pairs · -17.78 (-18.80 – -16.76), -93.6 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off (parametrised row) | 6da4c055d808 | 3 / 0 / 0 | 1.21 | 0.96 – 1.46 | 1.24 (1.17 – 1.27; 1.13 – 1.29); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 67 % inner RTO, 67 % in-tunnel loss | — | reference |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 1.16 | 0.65 – 1.66 | 1.15 (1.05 – 1.26; 1.00 – 1.32); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | +0.05 (-0.57 – +0.68), +4.6 %, 3 pairs · +0.05 (-0.57 – +0.68), +4.6 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 1 (seed 2): inner RTO (lab stand-in), kept at 1.24: the bulk sender's gVisor TCP had 3 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 1 (seed 2): in-tunnel loss, kept at 1.24: the bulk sender retransmitted 112 inner segments, the path dropped 19
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): inner RTO (lab stand-in), kept at 1.10: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): in-tunnel loss, kept at 1.10: the bulk sender retransmitted 159 inner segments, the path dropped 22

「我们的实验室测量」 · commit `6da4c055d808` · 2026-12-07 06:10 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.21 → 0.38

### bulk upload — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 6da4c055d808 | 3 / 0 / 0 | 18.11 | 17.33 – 18.89 | 18.21 (17.98 – 18.28; 17.85 – 18.33); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -16.88 (-17.73 – -16.04), -93.2 %, 3 pairs · -16.88 (-17.73 – -16.04), -93.2 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 1.27 | 1.04 – 1.50 | 1.23 (1.22 – 1.30; 1.21 – 1.34); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -0.05 (-0.46 – +0.36), -3.6 %, 3 pairs · -0.05 (-0.46 – +0.36), -3.6 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off (parametrised row) | 6da4c055d808 | 3 / 0 / 0 | 1.22 | 0.89 – 1.55 | 1.19 (1.15 – 1.28; 1.13 – 1.33); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 33 % inner RTO, 67 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 1 (seed 2): inner RTO (lab stand-in), kept at 1.11: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 1 (seed 2): in-tunnel loss, kept at 1.11: the bulk sender retransmitted 37 inner segments, the path dropped 24
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): in-tunnel loss, kept at 1.19: the bulk sender retransmitted 35 inner segments, the path dropped 24

「我们的实验室测量」 · commit `6da4c055d808` · 2026-12-07 06:10 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.21 → 0.38

### bulk download — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 6da4c055d808 | 3 / 0 / 0 | 18.95 | 17.77 – 20.13 | 19.20 (18.80 – 19.23; 18.56 – 19.25); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -18.35 (-19.76 – -16.95), -96.8 %, 3 pairs · -18.35 (-19.76 – -16.95), -96.8 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off (parametrised row) | 6da4c055d808 | 3 / 0 / 0 | 0.60 | 0.37 – 0.83 | 0.56 (0.55 – 0.63; 0.54 – 0.68); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 67 % inner RTO, 67 % in-tunnel loss | — | reference |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 0.54 | 0.15 – 0.94 | 0.53 (0.46 – 0.62; 0.42 – 0.67); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 67 % inner RTO, 100 % in-tunnel loss | +0.06 (-0.19 – +0.30), +10.6 %, 3 pairs · +0.06 (-0.19 – +0.30), +10.6 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 1 (seed 2): inner RTO (lab stand-in), kept at 0.71: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 1 (seed 2): in-tunnel loss, kept at 0.71: the bulk sender retransmitted 56 inner segments, the path dropped 43
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): inner RTO (lab stand-in), kept at 0.53: the bulk sender's gVisor TCP had 2 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): in-tunnel loss, kept at 0.53: the bulk sender retransmitted 64 inner segments, the path dropped 39
- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 0.39: the bulk sender retransmitted 42 inner segments, the path dropped 40
- WireGuard, userspace, MTU 1280, run 1 (seed 2): inner RTO (lab stand-in), kept at 0.71: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 1 (seed 2): in-tunnel loss, kept at 0.71: the bulk sender retransmitted 32 inner segments, the path dropped 30
- WireGuard, userspace, MTU 1280, run 2 (seed 3): inner RTO (lab stand-in), kept at 0.53: the bulk sender's gVisor TCP had 2 RTO(s)
- WireGuard, userspace, MTU 1280, run 2 (seed 3): in-tunnel loss, kept at 0.53: the bulk sender retransmitted 44 inner segments, the path dropped 35

「我们的实验室测量」 · commit `6da4c055d808` · 2026-12-07 06:10 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.21 → 0.38

### bulk upload — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 6da4c055d808 | 3 / 0 / 0 | 13.28 | 6.05 – 20.51 | 12.39 (11.65 – 14.46; 11.21 – 15.70); 0 % < 70 % of median, 33 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -12.66 (-19.84 – -5.49), -95.4 %, 3 pairs · -12.66 (-19.84 – -5.49), -95.4 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 0.66 | 0.32 – 0.99 | 0.68 (0.59 – 0.73; 0.55 – 0.76); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 100 % inner RTO, 100 % in-tunnel loss | -0.04 (-0.19 – +0.11), -6.3 %, 3 pairs · -0.04 (-0.19 – +0.11), -6.3 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off (parametrised row) | 6da4c055d808 | 3 / 0 / 0 | 0.61 | 0.39 – 0.84 | 0.67 (0.59 – 0.67; 0.54 – 0.67); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 67 % inner RTO, 67 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard, userspace, MTU 1280, run 0 (seed 1): inner RTO (lab stand-in), kept at 0.51: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 0.51: the bulk sender retransmitted 33 inner segments, the path dropped 32
- WireGuard, userspace, MTU 1280, run 1 (seed 2): inner RTO (lab stand-in), kept at 0.78: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 1 (seed 2): in-tunnel loss, kept at 0.78: the bulk sender retransmitted 39 inner segments, the path dropped 38
- WireGuard, userspace, MTU 1280, run 2 (seed 3): inner RTO (lab stand-in), kept at 0.68: the bulk sender's gVisor TCP had 2 RTO(s)
- WireGuard, userspace, MTU 1280, run 2 (seed 3): in-tunnel loss, kept at 0.68: the bulk sender retransmitted 38 inner segments, the path dropped 31
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 0 (seed 1): inner RTO (lab stand-in), kept at 0.51: the bulk sender's gVisor TCP had 3 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 0 (seed 1): in-tunnel loss, kept at 0.51: the bulk sender retransmitted 44 inner segments, the path dropped 42
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): inner RTO (lab stand-in), kept at 0.67: the bulk sender's gVisor TCP had 2 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): in-tunnel loss, kept at 0.67: the bulk sender retransmitted 58 inner segments, the path dropped 42

「我们的实验室测量」 · commit `6da4c055d808` · 2026-12-07 06:10 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.21 → 0.38

### bulk download — goodput (Mbit/s)

Path: clean: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 6da4c055d808 | 3 / 0 / 0 | 18.81 | 18.81 – 18.81 | 18.81 (18.81 – 18.81; 18.81 – 18.81); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -4.34 (-15.59 – +6.91), -23.1 %, 3 pairs · -4.34 (-15.59 – +6.91), -23.1 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off (parametrised row) | 6da4c055d808 | 4 / 0 / 0 | 15.13 | 8.89 – 21.37 | 17.08 (15.12 – 17.09; 11.60 – 17.09); 25 % < 70 % of median, 75 % ≥ 15 Mbit/s, 25 % inner RTO, 100 % in-tunnel loss | — | reference |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 4 / 1 / 0 | 13.70 | -0.58 – 27.98 | 18.02 (13.30 – 18.42; 5.47 – 18.47); 25 % < 70 % of median, 75 % ≥ 15 Mbit/s, 25 % inner RTO, 25 % in-tunnel loss | -3.71 (-13.83 – +6.41), -20.4 %, 3 pairs · +1.43 (-15.75 – +18.60), +10.4 %, 4 pairs | n/a (4 pairs, 3 clean, < 10) (flagged: ref 0 %, this 25 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 0 (seed 1): in-tunnel loss, kept at 17.08: the bulk sender retransmitted 1364 inner segments, the path dropped 548
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 1 (seed 2): in-tunnel loss, kept at 17.09: the bulk sender retransmitted 1115 inner segments, the path dropped 275
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): inner RTO (lab stand-in), kept at 9.24: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): in-tunnel loss, kept at 9.24: the bulk sender retransmitted 1205 inner segments, the path dropped 541
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 3 (seed 4): in-tunnel loss, kept at 17.10: the bulk sender retransmitted 1543 inner segments, the path dropped 554
- WireGuard, userspace, MTU 1280, run 0 (seed 1): flagged, kept at 0.25: goodput 0.25 Mbit/s < 10 % of the path rate on a clean path
- WireGuard, userspace, MTU 1280, run 0 (seed 1): inner RTO (lab stand-in), kept at 0.25: the bulk sender's gVisor TCP had 31 RTO(s)
- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 0.25: the bulk sender retransmitted 1398 inner segments, the path dropped 1396

「我们的实验室测量」 · commit `6da4c055d808` · 2026-12-07 06:10 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.21 → 0.38

### bulk upload — goodput (Mbit/s)

Path: clean: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 6da4c055d808 | 4 / 0 / 0 | 19.64 | 19.46 – 19.81 | 19.61 (19.57 – 19.67; 19.55 – 19.75); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 25 % inner RTO, 0 % in-tunnel loss | -2.61 (-2.94 – -2.27), -13.3 %, 3 pairs · -6.85 (-20.36 – +6.65), -34.9 %, 4 pairs | n/a (4 pairs, 3 clean, < 10) (flagged: ref 25 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 4 / 0 / 0 | 17.69 | 16.25 – 19.13 | 17.92 (17.22 – 18.38; 16.79 – 18.41); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 25 % in-tunnel loss | -0.42 (-2.73 – +1.90), -2.4 %, 3 pairs · -4.90 (-19.23 – +9.43), -27.7 %, 4 pairs | n/a (4 pairs, 3 clean, < 10) (flagged: ref 25 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off (parametrised row) | 6da4c055d808 | 4 / 1 / 0 | 12.78 | -0.72 – 26.29 | 17.03 (12.78 – 17.03; 5.14 – 17.03); 25 % < 70 % of median, 75 % ≥ 15 Mbit/s, 25 % inner RTO, 100 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), run 1 (seed 2): inner RTO (lab stand-in), kept at 19.63: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 3 (seed 4): in-tunnel loss, kept at 17.46: the bulk sender retransmitted 731 inner segments, the path dropped 730
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 0 (seed 1): in-tunnel loss, kept at 17.03: the bulk sender retransmitted 1202 inner segments, the path dropped 387
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 1 (seed 2): flagged, kept at 0.05: goodput 0.05 Mbit/s < 10 % of the path rate on a clean path
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 1 (seed 2): inner RTO (lab stand-in), kept at 0.05: the bulk sender's gVisor TCP had 30 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 1 (seed 2): in-tunnel loss, kept at 0.05: the bulk sender retransmitted 872 inner segments, the path dropped 433
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): in-tunnel loss, kept at 17.03: the bulk sender retransmitted 1210 inner segments, the path dropped 222
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 3 (seed 4): in-tunnel loss, kept at 17.02: the bulk sender retransmitted 678 inner segments, the path dropped 364

「我们的实验室测量」 · commit `6da4c055d808` · 2026-12-07 06:10 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.21 → 0.38

