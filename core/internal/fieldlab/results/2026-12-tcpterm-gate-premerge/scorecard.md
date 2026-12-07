## TCP-TERM gate, pre-merge, not for the README: local merge 538f211a = shape 88155848 + edge 3f89a0d6 + hs 54793762, -tags tcpterm; n=3

**我们的实验室测量**

Bulk transfer through the tunnel: a warm-up of max(3 s, 20 × RTT), then goodput over 10s counted from the first read after it, by when the bytes are read (upload: by the server, as it receives them). Rows run interleaved: at each run index every row that still needs runs goes once, in an order rotated by the index, on the same path seed. A run the harness fails (a helper does not start or exits, no data after the warm-up) is rerun and never compared. A run with a gap of 1s or more between reads inside the span, or on a clean path a goodput below 10 % of the path rate, is flagged and kept at its measured value. Rows run until the reference row (Solomon, app default) has 3 kept pairs with every other row, or 3 run indices (then the comparison is unstable). Each comparison is the paired difference over seeds, analysed over clean pairs and over all kept pairs; a lead or a loss needs both to show ≥ 10 pairs, a 95 % interval excluding zero, and ≥ 5 % relative difference. Mean with a Student-t 95 % interval, median and IQR. Server and client are separate processes on loopback; fieldlab's userspace proxy (advlab/emulate links) shapes the tunnel's UDP; loopback has no 1500-byte path MTU. Inner TCP is gVisor CUBIC with SACK at both ends for every row here: the lab's stand-in, not a device kernel's TCP; a run whose bulk sender's inner TCP had an RTO is marked "inner RTO (lab stand-in)" and kept (a different inner TCP stack from the kernel TCP that proxy rows would use). No client-side GSO/GRO, as on iOS: Solomon's client (quic-go) sends without UDP GSO (QUIC_GO_DISABLE_GSO=true, which the client helper requires), and the bare WireGuard client uses fieldlab.NoOffloadBind (one datagram per send and per read, no UDP_SEGMENT, no UDP_GRO). Servers keep their Linux defaults. Upload results are read out of band (the server's file) when the tunnel did not deliver them; each run's JSON says which (resultSource).

### [pre-merge, not for the README (TCP-TERM gate)] bulk download — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 538f211afa8e | 3 / 0 / 0 | 2.12 | 2.06 – 2.17 | 2.13 (2.11 – 2.13; 2.10 – 2.13); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -0.88 (-1.17 – -0.60), -41.7 %, 3 pairs · -0.88 (-1.17 – -0.60), -41.7 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off (parametrised row) | 538f211afa8e | 3 / 0 / 0 | 1.23 | 0.99 – 1.47 | 1.24 (1.19 – 1.28; 1.16 – 1.31); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 33 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): in-tunnel loss, kept at 1.24: the bulk sender retransmitted 96 inner segments, the path dropped 26

「我们的实验室测量」 · commit `538f211afa8e` · 2026-12-07 05:15 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.01 → 0.20

### [pre-merge, not for the README (TCP-TERM gate)] bulk upload — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 538f211afa8e | 3 / 0 / 0 | 2.38 | 2.01 – 2.75 | 2.33 (2.30 – 2.44; 2.28 – 2.50); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -1.05 (-1.54 – -0.56), -44.0 %, 3 pairs · -1.05 (-1.54 – -0.56), -44.0 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off (parametrised row) | 538f211afa8e | 3 / 0 / 0 | 1.33 | 1.12 – 1.55 | 1.29 (1.28 – 1.36; 1.28 – 1.40); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 33 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): in-tunnel loss, kept at 1.29: the bulk sender retransmitted 66 inner segments, the path dropped 26

「我们的实验室测量」 · commit `538f211afa8e` · 2026-12-07 05:15 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.01 → 0.20

### [pre-merge, not for the README (TCP-TERM gate)] bulk download — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 538f211afa8e | 3 / 0 / 0 | 1.21 | 0.72 – 1.70 | 1.31 (1.15 – 1.32; 1.05 – 1.33); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -0.61 (-1.01 – -0.20), -50.2 %, 3 pairs · -0.61 (-1.01 – -0.20), -50.2 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off (parametrised row) | 538f211afa8e | 3 / 0 / 0 | 0.60 | 0.44 – 0.76 | 0.57 (0.57 – 0.63; 0.56 – 0.66); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 67 % inner RTO, 67 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 1 (seed 2): inner RTO (lab stand-in), kept at 0.68: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 1 (seed 2): in-tunnel loss, kept at 0.68: the bulk sender retransmitted 66 inner segments, the path dropped 39
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): inner RTO (lab stand-in), kept at 0.57: the bulk sender's gVisor TCP had 3 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): in-tunnel loss, kept at 0.57: the bulk sender retransmitted 66 inner segments, the path dropped 40

「我们的实验室测量」 · commit `538f211afa8e` · 2026-12-07 05:15 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.01 → 0.20

### [pre-merge, not for the README (TCP-TERM gate)] bulk upload — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 538f211afa8e | 3 / 0 / 0 | 1.26 | 0.82 – 1.70 | 1.23 (1.16 – 1.34; 1.12 – 1.41); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 100 % inner RTO, 0 % in-tunnel loss | -0.63 (-0.79 – -0.46), -49.6 %, 3 pairs · -0.63 (-0.79 – -0.46), -49.6 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off (parametrised row) | 538f211afa8e | 3 / 0 / 0 | 0.63 | 0.35 – 0.92 | 0.61 (0.57 – 0.68; 0.55 – 0.73); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 100 % inner RTO, 33 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), run 0 (seed 1): inner RTO (lab stand-in), kept at 1.10: the bulk sender's gVisor TCP had 4 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), run 1 (seed 2): inner RTO (lab stand-in), kept at 1.23: the bulk sender's gVisor TCP had 2 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), run 2 (seed 3): inner RTO (lab stand-in), kept at 1.45: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 0 (seed 1): inner RTO (lab stand-in), kept at 0.54: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 1 (seed 2): inner RTO (lab stand-in), kept at 0.61: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): inner RTO (lab stand-in), kept at 0.76: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination off, run 2 (seed 3): in-tunnel loss, kept at 0.76: the bulk sender retransmitted 40 inner segments, the path dropped 39

「我们的实验室测量」 · commit `538f211afa8e` · 2026-12-07 05:15 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.01 → 0.20

