## TCP-TERM upload: BBRv3 (ref) vs BBRv1, n=10, dev 5a356769 + f73e169b/45317be8, -tags tcpterm

**我们的实验室测量**

Bulk transfer through the tunnel: a warm-up of max(3 s, 20 × RTT), then goodput over 10s counted from the first read after it, by when the bytes are read, leaving out its first second (seconds 2-10 of a 10 s span; a tunnel's warm-up backlog drains into it) (upload: by the server, as it receives them). Rows run interleaved: at each run index every row that still needs runs goes once, in an order rotated by the index, on the same path seed. A run the harness fails (a helper does not start or exits, no data after the warm-up) is rerun and never compared. A run with a gap of 1s or more between reads inside the span, or on a clean path a goodput below 10 % of the path rate, is flagged and kept at its measured value. Rows run until the reference row (Solomon, app default) has 10 kept pairs with every other row, or 20 run indices (then the comparison is unstable). Each comparison is the paired difference over seeds, analysed over clean pairs and over all kept pairs; a lead or a loss needs both to show ≥ 10 pairs, a 95 % interval excluding zero, and ≥ 5 % relative difference. Mean with a Student-t 95 % interval, median and IQR. Server and client are separate processes on loopback; fieldlab's userspace proxy (advlab/emulate links) shapes the tunnel's UDP; loopback has no 1500-byte path MTU. Inner TCP is gVisor CUBIC with SACK at both ends for every row here: the lab's stand-in, not a device kernel's TCP; a run whose bulk sender's inner TCP had an RTO is marked "inner RTO (lab stand-in)" and kept (a different inner TCP stack from the kernel TCP that proxy rows would use). No client-side GSO/GRO, as on iOS: Solomon's client (quic-go) sends without UDP GSO (QUIC_GO_DISABLE_GSO=true, which the client helper requires), and the bare WireGuard client uses fieldlab.NoOffloadBind (one datagram per send and per read, no UDP_SEGMENT, no UDP_GRO). Servers keep their Linux defaults. Upload results are read out of band (the server's file) when the tunnel did not deliver them; each run's JSON says which (resultSource).

### bulk upload — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), upload BBRv1 (lab: experimental BBRv3 off) (parametrised row) | 45317be8745a | 10 / 0 / 0 | 19.08 | 18.94 – 19.23 | 19.14 (19.09 – 19.20; 18.92 – 19.21); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 10 % inner RTO, 0 % in-tunnel loss | -4.73 (-6.54 – -2.92), -24.8 %, 10 pairs · -4.73 (-6.54 – -2.92), -24.8 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 45317be8745a | 10 / 0 / 0 | 14.35 | 12.52 – 16.18 | 14.56 (12.87 – 16.51; 12.14 – 16.77); 10 % < 70 % of median, 50 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), upload BBRv1 (lab: experimental BBRv3 off), run 1 (seed 2): inner RTO (lab stand-in), kept at 18.57: the bulk sender's gVisor TCP had 1 RTO(s)

「我们的实验室测量」 · commit `45317be8745a` · 2026-12-07 06:56 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.19 → 1.57

### bulk upload — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), upload BBRv1 (lab: experimental BBRv3 off) (parametrised row) | 45317be8745a | 10 / 0 / 0 | 18.89 | 18.73 – 19.04 | 18.84 (18.74 – 18.95; 18.71 – 19.03); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 60 % inner RTO, 0 % in-tunnel loss | -0.66 (-1.08 – -0.24), -3.5 %, 10 pairs · -0.66 (-1.08 – -0.24), -3.5 %, 10 pairs | tie (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm) (parametrised row) | 45317be8745a | 10 / 0 / 0 | 18.22 | 17.92 – 18.53 | 18.12 (18.04 – 18.26; 17.91 – 18.56); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), upload BBRv1 (lab: experimental BBRv3 off), run 1 (seed 2): inner RTO (lab stand-in), kept at 18.73: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), upload BBRv1 (lab: experimental BBRv3 off), run 2 (seed 3): inner RTO (lab stand-in), kept at 18.86: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), upload BBRv1 (lab: experimental BBRv3 off), run 3 (seed 4): inner RTO (lab stand-in), kept at 18.63: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), upload BBRv1 (lab: experimental BBRv3 off), run 4 (seed 5): inner RTO (lab stand-in), kept at 18.72: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), upload BBRv1 (lab: experimental BBRv3 off), run 6 (seed 7): inner RTO (lab stand-in), kept at 18.95: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, TCP termination on (trm), upload BBRv1 (lab: experimental BBRv3 off), run 9 (seed 10): inner RTO (lab stand-in), kept at 18.99: the bulk sender's gVisor TCP had 1 RTO(s)

「我们的实验室测量」 · commit `45317be8745a` · 2026-12-07 06:56 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.19 → 1.57

