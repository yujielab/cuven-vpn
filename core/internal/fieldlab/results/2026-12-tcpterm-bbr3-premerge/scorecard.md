## TCP-TERM x BBRv3, pre-merge, not for the README: local merge 0ae51509 = shape 88155848 + edge 3f89a0d6 + hs 54793762 + shield 3365d461 (and 5aa050d5 by hand), -tags tcpterm; clean n=1, loss-1 n=3, loss-3 n=1

**我们的实验室测量**

Bulk transfer through the tunnel: a warm-up of max(3 s, 20 × RTT), then goodput over 10s counted from the first read after it, by when the bytes are read (upload: by the server, as it receives them). Rows run interleaved: at each run index every row that still needs runs goes once, in an order rotated by the index, on the same path seed. A run the harness fails (a helper does not start or exits, no data after the warm-up) is rerun and never compared. A run with a gap of 1s or more between reads inside the span, or on a clean path a goodput below 10 % of the path rate, is flagged and kept at its measured value. Rows run until the reference row (Solomon, app default) has 1 kept pairs with every other row, or 1 run indices (then the comparison is unstable). Each comparison is the paired difference over seeds, analysed over clean pairs and over all kept pairs; a lead or a loss needs both to show ≥ 10 pairs, a 95 % interval excluding zero, and ≥ 5 % relative difference. Mean with a Student-t 95 % interval, median and IQR. Server and client are separate processes on loopback; fieldlab's userspace proxy (advlab/emulate links) shapes the tunnel's UDP; loopback has no 1500-byte path MTU. Inner TCP is gVisor CUBIC with SACK at both ends for every row here: the lab's stand-in, not a device kernel's TCP; a run whose bulk sender's inner TCP had an RTO is marked "inner RTO (lab stand-in)" and kept (a different inner TCP stack from the kernel TCP that proxy rows would use). No client-side GSO/GRO, as on iOS: Solomon's client (quic-go) sends without UDP GSO (QUIC_GO_DISABLE_GSO=true, which the client helper requires), and the bare WireGuard client uses fieldlab.NoOffloadBind (one datagram per send and per read, no UDP_SEGMENT, no UDP_GRO). Servers keep their Linux defaults. Upload results are read out of band (the server's file) when the tunnel did not deliver them; each run's JSON says which (resultSource).

### [pre-merge, not for the README (TCP-TERM x BBRv3)] bulk download — goodput (Mbit/s)

Path: clean: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination on (trm) (parametrised row) | 0ae515090dfd | 1 / 0 / 0 | 20.75 | 20.75 – 20.75 | 20.75 (20.75 – 20.75; 20.75 – 20.75); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | — | reference |

「我们的实验室测量」 · commit `0ae515090dfd` · 2026-12-07 05:23 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.63 → 0.47

### [pre-merge, not for the README (TCP-TERM x BBRv3)] bulk upload — goodput (Mbit/s)

Path: clean: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination on (trm) (parametrised row) | 0ae515090dfd | 1 / 0 / 0 | 2.56 | 2.56 – 2.56 | 2.56 (2.56 – 2.56; 2.56 – 2.56); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 100 % inner RTO, 0 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination on (trm), run 0 (seed 1): inner RTO (lab stand-in), kept at 2.56: the bulk sender's gVisor TCP had 11 RTO(s)

「我们的实验室测量」 · commit `0ae515090dfd` · 2026-12-07 05:23 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.63 → 0.47

### [pre-merge, not for the README (TCP-TERM x BBRv3)] bulk download — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination on (trm) (parametrised row) | 0ae515090dfd | 3 / 0 / 0 | 18.92 | 17.96 – 19.89 | 19.12 (18.80 – 19.15; 18.61 – 19.17); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -17.78 (-18.66 – -16.90), -93.9 %, 3 pairs · -17.78 (-18.66 – -16.90), -93.9 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination off (parametrised row) | 0ae515090dfd | 3 / 0 / 0 | 1.15 | 1.00 – 1.29 | 1.13 (1.11 – 1.17; 1.11 – 1.19); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 100 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination off, run 0 (seed 1): in-tunnel loss, kept at 1.10: the bulk sender retransmitted 30 inner segments, the path dropped 27
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination off, run 1 (seed 2): in-tunnel loss, kept at 1.21: the bulk sender retransmitted 31 inner segments, the path dropped 25
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination off, run 2 (seed 3): in-tunnel loss, kept at 1.13: the bulk sender retransmitted 28 inner segments, the path dropped 27

「我们的实验室测量」 · commit `0ae515090dfd` · 2026-12-07 05:23 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.63 → 0.47

### [pre-merge, not for the README (TCP-TERM x BBRv3)] bulk upload — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination on (trm) (parametrised row) | 0ae515090dfd | 3 / 0 / 0 | 18.76 | 17.33 – 20.18 | 18.44 (18.43 – 18.93; 18.42 – 19.22); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 67 % inner RTO, 0 % in-tunnel loss | -17.66 (-19.18 – -16.15), -94.2 %, 3 pairs · -17.66 (-19.18 – -16.15), -94.2 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination off (parametrised row) | 0ae515090dfd | 3 / 0 / 0 | 1.10 | 0.99 – 1.20 | 1.10 (1.08 – 1.12; 1.06 – 1.13); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 100 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination on (trm), run 0 (seed 1): inner RTO (lab stand-in), kept at 18.44: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination on (trm), run 2 (seed 3): inner RTO (lab stand-in), kept at 19.42: the bulk sender's gVisor TCP had 2 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination off, run 0 (seed 1): in-tunnel loss, kept at 1.13: the bulk sender retransmitted 53 inner segments, the path dropped 21
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination off, run 1 (seed 2): in-tunnel loss, kept at 1.10: the bulk sender retransmitted 28 inner segments, the path dropped 24
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination off, run 2 (seed 3): in-tunnel loss, kept at 1.05: the bulk sender retransmitted 71 inner segments, the path dropped 25

「我们的实验室测量」 · commit `0ae515090dfd` · 2026-12-07 05:23 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.63 → 0.47

### [pre-merge, not for the README (TCP-TERM x BBRv3)] bulk download — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination on (trm) (parametrised row) | 0ae515090dfd | 1 / 0 / 0 | 16.64 | 16.64 – 16.64 | 16.64 (16.64 – 16.64; 16.64 – 16.64); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -16.26 (-16.26 – -16.26), -97.7 %, 1 pairs · -16.26 (-16.26 – -16.26), -97.7 %, 1 pairs | n/a (1 pairs, 1 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination off (parametrised row) | 0ae515090dfd | 1 / 0 / 0 | 0.38 | 0.38 – 0.38 | 0.38 (0.38 – 0.38; 0.38 – 0.38); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 100 % inner RTO, 100 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination off, run 0 (seed 1): inner RTO (lab stand-in), kept at 0.38: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination off, run 0 (seed 1): in-tunnel loss, kept at 0.38: the bulk sender retransmitted 105 inner segments, the path dropped 52

「我们的实验室测量」 · commit `0ae515090dfd` · 2026-12-07 05:23 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.63 → 0.47

### [pre-merge, not for the README (TCP-TERM x BBRv3)] bulk upload — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination on (trm) (parametrised row) | 0ae515090dfd | 1 / 0 / 0 | 13.58 | 13.58 – 13.58 | 13.58 (13.58 – 13.58; 13.58 – 13.58); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 100 % inner RTO, 0 % in-tunnel loss | -12.97 (-12.97 – -12.97), -95.5 %, 1 pairs · -12.97 (-12.97 – -12.97), -95.5 %, 1 pairs | n/a (1 pairs, 1 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination off (parametrised row) | 0ae515090dfd | 1 / 0 / 0 | 0.60 | 0.60 – 0.60 | 0.60 (0.60 – 0.60; 0.60 – 0.60); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 100 % inner RTO, 0 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination on (trm), run 0 (seed 1): inner RTO (lab stand-in), kept at 13.58: the bulk sender's gVisor TCP had 3 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, outer CC BBRv3 both ways (lab install, gate not passed), TCP termination off, run 0 (seed 1): inner RTO (lab stand-in), kept at 0.60: the bulk sender's gVisor TCP had 2 RTO(s)

「我们的实验室测量」 · commit `0ae515090dfd` · 2026-12-07 05:23 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.63 → 0.47

