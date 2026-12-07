**我们的实验室测量**

Bulk transfer through the tunnel: a warm-up of max(3 s, 20 × RTT), then goodput over 10s counted from the first read after it, by when the bytes are read (upload: by the server, as it receives them). Rows run interleaved: at each run index every row that still needs runs goes once, in an order rotated by the index, on the same path seed. A run the harness fails (a helper does not start or exits, no data after the warm-up) is rerun and never compared. A run with a gap of 1s or more between reads inside the span, or on a clean path a goodput below 10 % of the path rate, is flagged and kept at its measured value. Rows run until the reference row (Solomon, app default) has 1 kept pairs with every other row, or 2 run indices (then the comparison is unstable). Each comparison is the paired difference over seeds, analysed over clean pairs and over all kept pairs; a lead or a loss needs both to show ≥ 10 pairs, a 95 % interval excluding zero, and ≥ 5 % relative difference. Mean with a Student-t 95 % interval, median and IQR. Server and client are separate processes on loopback; fieldlab's userspace proxy (advlab/emulate links) shapes the tunnel's UDP; loopback has no 1500-byte path MTU. Inner TCP is gVisor CUBIC with SACK at both ends for every row here: the lab's stand-in, not a device kernel's TCP; a run whose bulk sender's inner TCP had an RTO is marked "inner RTO (lab stand-in)" and kept (a different inner TCP stack from the kernel TCP that proxy rows would use). No client-side GSO/GRO, as on iOS: Solomon's client (quic-go) sends without UDP GSO (QUIC_GO_DISABLE_GSO=true, which the client helper requires), and the bare WireGuard client uses fieldlab.NoOffloadBind (one datagram per send and per read, no UDP_SEGMENT, no UDP_GRO). Servers keep their Linux defaults. Upload results are read out of band (the server's file) when the tunnel did not deliver them; each run's JSON says which (resultSource).

### bulk download — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair on (relay -fec, client LossRepair) (parametrised row) | 6925954dd322 | 1 / 0 / 0 | 0.71 | 0.71 – 0.71 | 0.71 (0.71 – 0.71; 0.71 – 0.71); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -0.30 (-0.30 – -0.30), -41.9 %, 1 pairs · -0.30 (-0.30 – -0.30), -41.9 %, 1 pairs | n/a (1 pairs, 1 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off (parametrised row) | 6925954dd322 | 1 / 0 / 0 | 0.41 | 0.41 – 0.41 | 0.41 (0.41 – 0.41; 0.41 – 0.41); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 100 % inner RTO, 0 % in-tunnel loss | — | reference |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 1 / 0 / 0 | 0.37 | 0.37 – 0.37 | 0.37 (0.37 – 0.37; 0.37 – 0.37); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 100 % in-tunnel loss | +0.04 (+0.04 – +0.04), +11.0 %, 1 pairs · +0.04 (+0.04 – +0.04), +11.0 %, 1 pairs | n/a (1 pairs, 1 clean, < 10) (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 0 (seed 1): inner RTO (lab stand-in), kept at 0.41: the bulk sender's gVisor TCP had 4 RTO(s)
- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 0.37: the bulk sender retransmitted 41 inner segments, the path dropped 37

「我们的实验室测量」 · commit `6925954dd322` · 2026-12-07 05:11 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.44 → 0.11

### bulk upload — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair on (relay -fec, client LossRepair) (parametrised row) | 6925954dd322 | 1 / 0 / 0 | 0.61 | 0.61 – 0.61 | 0.61 (0.61 – 0.61; 0.61 – 0.61); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -0.08 (-0.08 – -0.08), -12.7 %, 1 pairs · -0.08 (-0.08 – -0.08), -12.7 %, 1 pairs | n/a (1 pairs, 1 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off (parametrised row) | 6925954dd322 | 1 / 0 / 0 | 0.54 | 0.54 – 0.54 | 0.54 (0.54 – 0.54; 0.54 – 0.54); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 100 % inner RTO, 0 % in-tunnel loss | — | reference |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 1 / 0 / 0 | 0.52 | 0.52 – 0.52 | 0.52 (0.52 – 0.52; 0.52 – 0.52); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 100 % in-tunnel loss | +0.02 (+0.02 – +0.02), +2.9 %, 1 pairs · +0.02 (+0.02 – +0.02), +2.9 %, 1 pairs | n/a (1 pairs, 1 clean, < 10) (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, loss repair off, run 0 (seed 1): inner RTO (lab stand-in), kept at 0.54: the bulk sender's gVisor TCP had 1 RTO(s)
- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 0.52: the bulk sender retransmitted 32 inner segments, the path dropped 31

「我们的实验室测量」 · commit `6925954dd322` · 2026-12-07 05:11 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.44 → 0.11

