## Option C arms, pre-merge, not for the README: dev 86af8eb0 + shape 18a75349 + hs 6d111538 (local merge 05b98c05)

**我们的实验室测量**

Bulk transfer through the tunnel: a warm-up of max(3 s, 20 × RTT), then goodput over 10s counted from the first read after it, by when the bytes are read (upload: by the server, as it receives them). Rows run interleaved: at each run index every row that still needs runs goes once, in an order rotated by the index, on the same path seed. A run the harness fails (a helper does not start or exits, no data after the warm-up) is rerun and never compared. A run with a gap of 1s or more between reads inside the span, or on a clean path a goodput below 10 % of the path rate, is flagged and kept at its measured value. Rows run until the reference row (Solomon, app default) has 3 kept pairs with every other row, or 6 run indices (then the comparison is unstable). Each comparison is the paired difference over seeds, analysed over clean pairs and over all kept pairs; a lead or a loss needs both to show ≥ 10 pairs, a 95 % interval excluding zero, and ≥ 5 % relative difference. Mean with a Student-t 95 % interval, median and IQR. Server and client are separate processes on loopback; fieldlab's userspace proxy (advlab/emulate links) shapes the tunnel's UDP; loopback has no 1500-byte path MTU. Inner TCP is gVisor CUBIC with SACK at both ends for every row here: the lab's stand-in, not a device kernel's TCP; a run whose bulk sender's inner TCP had an RTO is marked "inner RTO (lab stand-in)" and kept (a different inner TCP stack from the kernel TCP that proxy rows would use). No client-side GSO/GRO, as on iOS: Solomon's client (quic-go) sends without UDP GSO (QUIC_GO_DISABLE_GSO=true, which the client helper requires), and the bare WireGuard client uses fieldlab.NoOffloadBind (one datagram per send and per read, no UDP_SEGMENT, no UDP_GRO). Servers keep their Linux defaults. Upload results are read out of band (the server's file) when the tunnel did not deliver them; each run's JSON says which (resultSource). Option C (Split envelopes) arms, n = 3 per row and direction (below the 10 pairs a verdict needs: read medians and ranges). Solomon split=0 is the reference; split=1 sets the relay's NEG spl offer (-split-envelopes), the client asks by default. Measured on a local merge 05b98c05 of dev 86af8eb0, shape 18a75349 and hs 6d111538 (not edge's relay raise). access-1400 is not run here (the UDP proxy cannot model a client-side link MTU); fragment-1400 stands in. Per-run counters: client carrier (capsules, datagrams, Split pieces; client side, so capsules are upload only), relay operator counters (no capsule or split counts in this tree), inner TCP both ends, path drops.

### [pre-merge, not for the README (option C arms; dev 86af8eb0 + hs 6d111538)] bulk download — goodput (Mbit/s)

Path: clean: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 18.81 | 18.81 – 18.82 | 18.81 (18.81 – 18.81; 18.81 – 18.82); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -2.97 (-7.43 – +1.49), -15.8 %, 3 pairs · -2.97 (-7.43 – +1.49), -15.8 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 18.18 | 16.75 – 19.60 | 18.51 (18.01 – 18.51; 17.71 – 18.51); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -2.33 (-7.52 – +2.86), -12.8 %, 3 pairs · -2.33 (-7.52 – +2.86), -12.8 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes on (relay -split-envelopes) (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 17.09 | 17.09 – 17.09 | 17.09 (17.09 – 17.09; 17.09 – 17.09); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -1.24 (-5.70 – +3.22), -7.2 %, 3 pairs · -1.24 (-5.70 – +3.22), -7.2 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 15.85 | 11.39 – 20.31 | 16.67 (15.23 – 16.88; 14.37 – 17.00); 0 % < 70 % of median, 67 % ≥ 15 Mbit/s, 0 % inner RTO, 100 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 0 (seed 1): in-tunnel loss, kept at 16.67: the bulk sender retransmitted 2 inner segments, the path dropped 0
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 1 (seed 2): in-tunnel loss, kept at 17.08: the bulk sender retransmitted 1404 inner segments, the path dropped 534
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 2 (seed 3): in-tunnel loss, kept at 13.79: the bulk sender retransmitted 1084 inner segments, the path dropped 109

「我们的实验室测量」 · commit `05b98c05fab9` · 2026-12-07 03:36 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.08 → 1.99

### [pre-merge, not for the README (option C arms; dev 86af8eb0 + hs 6d111538)] bulk upload — goodput (Mbit/s)

Path: clean: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 18.45 | 18.39 – 18.52 | 18.45 (18.44 – 18.46; 18.43 – 18.47); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 33 % in-tunnel loss | -7.06 (-7.33 – -6.79), -38.3 %, 3 pairs · -7.06 (-7.33 – -6.79), -38.3 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 18.13 | 16.03 – 20.23 | 18.57 (17.86 – 18.62; 17.44 – 18.65); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -6.74 (-9.13 – -4.35), -37.2 %, 3 pairs · -6.74 (-9.13 – -4.35), -37.2 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes on (relay -split-envelopes) (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 17.03 | 17.02 – 17.04 | 17.03 (17.03 – 17.03; 17.02 – 17.03); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -5.64 (-5.95 – -5.33), -33.1 %, 3 pairs · -5.64 (-5.95 – -5.33), -33.1 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 11.39 | 11.08 – 11.70 | 11.38 (11.33 – 11.45; 11.29 – 11.49); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 100 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 18.48: the bulk sender retransmitted 753 inner segments, the path dropped 752
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 0 (seed 1): in-tunnel loss, kept at 11.52: the bulk sender retransmitted 14 inner segments, the path dropped 0
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 1 (seed 2): in-tunnel loss, kept at 11.27: the bulk sender retransmitted 17 inner segments, the path dropped 0
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 2 (seed 3): in-tunnel loss, kept at 11.38: the bulk sender retransmitted 17 inner segments, the path dropped 0

「我们的实验室测量」 · commit `05b98c05fab9` · 2026-12-07 03:36 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.08 → 1.99

### [pre-merge, not for the README (option C arms; dev 86af8eb0 + hs 6d111538)] bulk download — goodput (Mbit/s)

Path: deep queue: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 3 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 18.69 | 18.66 – 18.72 | 18.69 (18.68 – 18.70; 18.68 – 18.70); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -1.61 (-1.63 – -1.58), -8.6 %, 3 pairs · -1.61 (-1.63 – -1.58), -8.6 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 18.51 | 18.50 – 18.51 | 18.51 (18.51 – 18.51; 18.51 – 18.51); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -1.42 (-1.43 – -1.42), -7.7 %, 3 pairs · -1.42 (-1.43 – -1.42), -7.7 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 17.08 | 17.08 – 17.09 | 17.08 (17.08 – 17.08; 17.08 – 17.08); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 100 % in-tunnel loss | — | reference |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes on (relay -split-envelopes) (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 16.89 | 16.45 – 17.34 | 16.90 (16.80 – 16.98; 16.75 – 17.04); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 33 % in-tunnel loss | +0.19 (-0.25 – +0.64), +1.1 %, 3 pairs · +0.19 (-0.25 – +0.64), +1.1 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 0 (seed 1): in-tunnel loss, kept at 17.08: the bulk sender retransmitted 959 inner segments, the path dropped 52
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 1 (seed 2): in-tunnel loss, kept at 17.09: the bulk sender retransmitted 1070 inner segments, the path dropped 0
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 2 (seed 3): in-tunnel loss, kept at 17.08: the bulk sender retransmitted 970 inner segments, the path dropped 0
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes on (relay -split-envelopes), run 1 (seed 2): in-tunnel loss, kept at 17.07: the bulk sender retransmitted 2 inner segments, the path dropped 0

「我们的实验室测量」 · commit `05b98c05fab9` · 2026-12-07 03:36 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.08 → 1.99

### [pre-merge, not for the README (option C arms; dev 86af8eb0 + hs 6d111538)] bulk upload — goodput (Mbit/s)

Path: deep queue: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 3 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 18.74 | 18.73 – 18.74 | 18.74 (18.74 – 18.74; 18.73 – 18.74); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -7.57 (-8.08 – -7.07), -40.4 %, 3 pairs · -7.57 (-8.08 – -7.07), -40.4 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 18.48 | 18.48 – 18.48 | 18.48 (18.48 – 18.48; 18.48 – 18.48); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -7.32 (-7.82 – -6.82), -39.6 %, 3 pairs · -7.32 (-7.82 – -6.82), -39.6 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes on (relay -split-envelopes) (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 17.03 | 17.02 – 17.04 | 17.03 (17.03 – 17.03; 17.03 – 17.03); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -5.87 (-6.36 – -5.38), -34.5 %, 3 pairs · -5.87 (-6.36 – -5.38), -34.5 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 11.16 | 10.66 – 11.66 | 11.28 (11.10 – 11.28; 11.00 – 11.28); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 100 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 0 (seed 1): in-tunnel loss, kept at 11.28: the bulk sender retransmitted 18 inner segments, the path dropped 0
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 1 (seed 2): in-tunnel loss, kept at 11.28: the bulk sender retransmitted 16 inner segments, the path dropped 0
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 2 (seed 3): in-tunnel loss, kept at 10.93: the bulk sender retransmitted 16 inner segments, the path dropped 0

「我们的实验室测量」 · commit `05b98c05fab9` · 2026-12-07 03:36 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.08 → 1.99

### [pre-merge, not for the README (option C arms; dev 86af8eb0 + hs 6d111538)] bulk download — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes on (relay -split-envelopes) (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 1.31 | 0.78 – 1.84 | 1.30 (1.20 – 1.41; 1.14 – 1.48); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 33 % inner RTO, 0 % in-tunnel loss | -0.01 (-0.57 – +0.55), -0.8 %, 3 pairs · -0.01 (-0.57 – +0.55), -0.8 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 1.30 | 1.26 – 1.33 | 1.30 (1.29 – 1.31; 1.29 – 1.31); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 67 % in-tunnel loss | — | reference |
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 1.30 | 0.73 – 1.86 | 1.30 (1.18 – 1.41; 1.11 – 1.48); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 33 % in-tunnel loss | +0.00 (-0.54 – +0.55), +0.1 %, 3 pairs · +0.00 (-0.54 – +0.55), +0.1 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 1.15 | 0.64 – 1.67 | 1.16 (1.05 – 1.26; 0.98 – 1.32); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | +0.15 (-0.35 – +0.64), +12.7 %, 3 pairs · +0.15 (-0.35 – +0.64), +12.7 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes on (relay -split-envelopes), run 0 (seed 1): inner RTO (lab stand-in), kept at 1.52: the bulk sender's gVisor TCP had 1 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 1 (seed 2): in-tunnel loss, kept at 1.30: the bulk sender retransmitted 30 inner segments, the path dropped 28
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 2 (seed 3): in-tunnel loss, kept at 1.31: the bulk sender retransmitted 44 inner segments, the path dropped 27
- WireGuard, userspace, MTU 1420, run 0 (seed 1): in-tunnel loss, kept at 1.06: the bulk sender retransmitted 26 inner segments, the path dropped 25

「我们的实验室测量」 · commit `05b98c05fab9` · 2026-12-07 03:36 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.08 → 1.99

### [pre-merge, not for the README (option C arms; dev 86af8eb0 + hs 6d111538)] bulk upload — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy, gVisor inner TCP) — inner-TCP-limited

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 1.45 | 0.94 – 1.95 | 1.41 (1.34 – 1.54; 1.29 – 1.61); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 67 % in-tunnel loss | — | reference |
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 1.37 | 1.14 – 1.61 | 1.32 (1.32 – 1.40; 1.32 – 1.45); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | +0.07 (-0.22 – +0.37), +5.3 %, 3 pairs · +0.07 (-0.22 – +0.37), +5.3 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes on (relay -split-envelopes) (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 1.33 | 1.06 – 1.59 | 1.27 (1.27 – 1.36; 1.26 – 1.41); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | +0.12 (-0.16 – +0.40), +9.1 %, 3 pairs · +0.12 (-0.16 – +0.40), +9.1 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 1.27 | 1.07 – 1.46 | 1.23 (1.22 – 1.29; 1.22 – 1.33); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | +0.18 (-0.14 – +0.50), +14.2 %, 3 pairs · +0.18 (-0.14 – +0.50), +14.2 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 0 (seed 1): in-tunnel loss, kept at 1.41: the bulk sender retransmitted 29 inner segments, the path dropped 25
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 2 (seed 3): in-tunnel loss, kept at 1.66: the bulk sender retransmitted 141 inner segments, the path dropped 32

「我们的实验室测量」 · commit `05b98c05fab9` · 2026-12-07 03:36 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.08 → 1.99

### [pre-merge, not for the README (option C arms; dev 86af8eb0 + hs 6d111538)] bulk download — goodput (Mbit/s)

Path: 1400 B path, PMTU black hole both ways (no ICMP): 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1400 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 4 / 0 / 0 | 17.34 | 13.64 – 21.05 | 18.51 (17.34 – 18.51; 15.25 – 18.51); 0 % < 70 % of median, 75 % ≥ 15 Mbit/s, 0 % inner RTO, 25 % in-tunnel loss | -8.06 (-11.98 – -4.14), -47.5 %, 3 pairs · -10.67 (-19.23 – -2.11), -61.5 %, 4 pairs | unstable (4 pairs < 10 at the run cap) (flagged: ref 17 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes on (relay -split-envelopes) (parametrised row) | 05b98c05fab9 | 4 / 0 / 0 | 15.89 | 15.89 – 15.90 | 15.90 (15.89 – 15.90; 15.89 – 15.90); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -7.00 (-12.27 – -1.72), -44.0 %, 3 pairs · -9.22 (-16.82 – -1.63), -58.0 %, 4 pairs | unstable (4 pairs < 10 at the run cap) (flagged: ref 17 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off (parametrised row) | 05b98c05fab9 | 6 / 1 / 0 — capped | 7.11 | 3.16 – 11.05 | 7.98 (7.16 – 8.50; 3.45 – 9.89); 17 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 83 % in-tunnel loss | — | reference |
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 6 / 6 / 0 — capped | 0.00 | 0.00 – 0.00 | 0.00 (0.00 – 0.00; 0.00 – 0.00); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 100 % inner RTO, 0 % in-tunnel loss | working row alone: 7.11 (3.16 – 11.05), n = 6 | 「此路径上无法工作」 fails on this path (6/6 runs flagged: stall: no data for 10s inside the span); other row fails on this path (6/6 runs flagged: stall: no data for 10s inside the span) (flagged: ref 17 %, this 100 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 13.85: the bulk sender retransmitted 1917 inner segments, the path dropped 1914
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 0 (seed 1): in-tunnel loss, kept at 6.91: the bulk sender retransmitted 1970 inner segments, the path dropped 536
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 1 (seed 2): in-tunnel loss, kept at 11.13: the bulk sender retransmitted 670 inner segments, the path dropped 26
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 2 (seed 3): flagged, kept at 0.00: tunnel did not come up: WireGuard peer handshake: context deadline exceeded
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 3 (seed 4): in-tunnel loss, kept at 8.64: the bulk sender retransmitted 2896 inner segments, the path dropped 4
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 4 (seed 5): in-tunnel loss, kept at 8.05: the bulk sender retransmitted 2926 inner segments, the path dropped 4
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 5 (seed 6): in-tunnel loss, kept at 7.91: the bulk sender retransmitted 4479 inner segments, the path dropped 154
- WireGuard, userspace, MTU 1420, run 0 (seed 1): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 0 (seed 1): inner RTO (lab stand-in), kept at 0.00: the bulk sender's gVisor TCP had 5 RTO(s)
- WireGuard, userspace, MTU 1420, run 1 (seed 2): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 1 (seed 2): inner RTO (lab stand-in), kept at 0.00: the bulk sender's gVisor TCP had 5 RTO(s)
- WireGuard, userspace, MTU 1420, run 2 (seed 3): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 2 (seed 3): inner RTO (lab stand-in), kept at 0.00: the bulk sender's gVisor TCP had 5 RTO(s)
- WireGuard, userspace, MTU 1420, run 3 (seed 4): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 3 (seed 4): inner RTO (lab stand-in), kept at 0.00: the bulk sender's gVisor TCP had 5 RTO(s)
- WireGuard, userspace, MTU 1420, run 4 (seed 5): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 4 (seed 5): inner RTO (lab stand-in), kept at 0.00: the bulk sender's gVisor TCP had 5 RTO(s)
- WireGuard, userspace, MTU 1420, run 5 (seed 6): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 5 (seed 6): inner RTO (lab stand-in), kept at 0.00: the bulk sender's gVisor TCP had 5 RTO(s)

「我们的实验室测量」 · commit `05b98c05fab9` · 2026-12-07 03:36 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.08 → 1.99

### [pre-merge, not for the README (option C arms; dev 86af8eb0 + hs 6d111538)] bulk upload — goodput (Mbit/s)

Path: 1400 B path, PMTU black hole both ways (no ICMP): 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1400 (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 17.75 | 16.38 – 19.12 | 17.56 (17.44 – 17.96; 17.37 – 18.21); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -14.59 (-15.91 – -13.26), -82.2 %, 3 pairs · -14.59 (-15.91 – -13.26), -82.2 %, 3 pairs | unstable (3 pairs < 10 at the run cap) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes on (relay -split-envelopes) (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 11.94 | -5.21 – 29.08 | 15.92 (9.95 – 15.92; 6.36 – 15.93); 33 % < 70 % of median, 67 % ≥ 15 Mbit/s, 33 % inner RTO, 0 % in-tunnel loss | -8.77 (-26.06 – +8.51), -73.5 %, 3 pairs · -8.77 (-26.06 – +8.51), -73.5 %, 3 pairs | unstable (3 pairs < 10 at the run cap) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off (parametrised row) | 05b98c05fab9 | 6 / 0 / 0 — capped | 3.21 | 3.07 – 3.34 | 3.20 (3.11 – 3.29; 3.07 – 3.34); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 100 % in-tunnel loss | — | reference |
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 6 / 6 / 0 — capped | 0.00 | 0.00 – 0.00 | 0.00 (0.00 – 0.00; 0.00 – 0.00); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 100 % inner RTO, 0 % in-tunnel loss | working row alone: 3.21 (3.07 – 3.34), n = 6 | 「此路径上无法工作」 fails on this path (6/6 runs flagged: stall: no data for 10s inside the span); other row fails on this path (6/6 runs flagged: stall: no data for 10s inside the span) (flagged: ref 0 %, this 100 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes on (relay -split-envelopes), run 0 (seed 1): inner RTO (lab stand-in), kept at 3.97: the bulk sender's gVisor TCP had 9 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 0 (seed 1): in-tunnel loss, kept at 3.23: the bulk sender retransmitted 12 inner segments, the path dropped 4
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 1 (seed 2): in-tunnel loss, kept at 3.17: the bulk sender retransmitted 14 inner segments, the path dropped 4
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 2 (seed 3): in-tunnel loss, kept at 3.09: the bulk sender retransmitted 11 inner segments, the path dropped 4
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 3 (seed 4): in-tunnel loss, kept at 3.05: the bulk sender retransmitted 15 inner segments, the path dropped 4
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 4 (seed 5): in-tunnel loss, kept at 3.37: the bulk sender retransmitted 18 inner segments, the path dropped 4
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 5 (seed 6): in-tunnel loss, kept at 3.31: the bulk sender retransmitted 14 inner segments, the path dropped 4
- WireGuard, userspace, MTU 1420, run 0 (seed 1): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 0 (seed 1): inner RTO (lab stand-in), kept at 0.00: the bulk sender's gVisor TCP had 4 RTO(s)
- WireGuard, userspace, MTU 1420, run 1 (seed 2): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 1 (seed 2): inner RTO (lab stand-in), kept at 0.00: the bulk sender's gVisor TCP had 4 RTO(s)
- WireGuard, userspace, MTU 1420, run 2 (seed 3): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 2 (seed 3): inner RTO (lab stand-in), kept at 0.00: the bulk sender's gVisor TCP had 4 RTO(s)
- WireGuard, userspace, MTU 1420, run 3 (seed 4): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 3 (seed 4): inner RTO (lab stand-in), kept at 0.00: the bulk sender's gVisor TCP had 4 RTO(s)
- WireGuard, userspace, MTU 1420, run 4 (seed 5): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 4 (seed 5): inner RTO (lab stand-in), kept at 0.00: the bulk sender's gVisor TCP had 4 RTO(s)
- WireGuard, userspace, MTU 1420, run 5 (seed 6): flagged, kept at 0.00: stall: no data for 10s inside the span
- WireGuard, userspace, MTU 1420, run 5 (seed 6): inner RTO (lab stand-in), kept at 0.00: the bulk sender's gVisor TCP had 4 RTO(s)

「我们的实验室测量」 · commit `05b98c05fab9` · 2026-12-07 03:36 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.08 → 1.99

### [pre-merge, not for the README (option C arms; dev 86af8eb0 + hs 6d111538)] bulk download — goodput (Mbit/s)

Path: 1400 B path, fragmenting: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1400, oversize packets sent as two IPv4 fragments (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 18.31 | 17.30 – 19.31 | 18.52 (18.18 – 18.54; 17.98 – 18.55); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 33 % in-tunnel loss | -1.70 (-2.73 – -0.67), -9.3 %, 3 pairs · -1.70 (-2.73 – -0.67), -9.3 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes on (relay -split-envelopes) (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 16.84 | 16.82 – 16.86 | 16.84 (16.84 – 16.85; 16.83 – 16.85); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -0.23 (-0.29 – -0.18), -1.4 %, 3 pairs · -0.23 (-0.29 – -0.18), -1.4 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 16.61 | 16.57 – 16.64 | 16.61 (16.60 – 16.61; 16.60 – 16.62); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 100 % in-tunnel loss | — | reference |
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 15.70 | 5.17 – 26.23 | 17.77 (14.30 – 18.14; 12.22 – 18.36); 33 % < 70 % of median, 67 % ≥ 15 Mbit/s, 0 % inner RTO, 67 % in-tunnel loss | +0.91 (-9.65 – +11.46), +5.8 %, 3 pairs · +0.91 (-9.65 – +11.46), +5.8 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard, userspace, MTU 1420, run 0 (seed 1): in-tunnel loss, kept at 17.84: the bulk sender retransmitted 1296 inner segments, the path dropped 1287
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 0 (seed 1): in-tunnel loss, kept at 16.62: the bulk sender retransmitted 1032 inner segments, the path dropped 195
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 1 (seed 2): in-tunnel loss, kept at 16.60: the bulk sender retransmitted 1092 inner segments, the path dropped 185
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 2 (seed 3): in-tunnel loss, kept at 16.61: the bulk sender retransmitted 1089 inner segments, the path dropped 131
- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 10.83: the bulk sender retransmitted 2185 inner segments, the path dropped 2176
- WireGuard, userspace, MTU 1280, run 1 (seed 2): in-tunnel loss, kept at 17.77: the bulk sender retransmitted 1323 inner segments, the path dropped 1322

「我们的实验室测量」 · commit `05b98c05fab9` · 2026-12-07 03:36 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.08 → 1.99

### [pre-merge, not for the README (option C arms; dev 86af8eb0 + hs 6d111538)] bulk upload — goodput (Mbit/s)

Path: 1400 B path, fragmenting: 20 Mbit/s, 80ms RTT, 0.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1400, oversize packets sent as two IPv4 fragments (loopback UDP proxy, gVisor inner TCP)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| WireGuard | userspace, MTU 1280 (non-default, MTU matched to Solomon's) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 17.49 | 14.93 – 20.05 | 17.57 (17.00 – 18.02; 16.65 – 18.30); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 67 % in-tunnel loss | -5.95 (-8.50 – -3.39), -34.0 %, 3 pairs · -5.95 (-8.50 – -3.39), -34.0 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes on (relay -split-envelopes) (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 16.75 | 16.64 – 16.86 | 16.72 (16.72 – 16.76; 16.72 – 16.79); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s, 0 % inner RTO, 0 % in-tunnel loss | -5.20 (-5.99 – -4.42), -31.1 %, 3 pairs · -5.20 (-5.99 – -4.42), -31.1 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| WireGuard | userspace, MTU 1420 | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 0 | 15.69 | 4.24 – 27.14 | 18.28 (14.32 – 18.35; 11.95 – 18.39); 33 % < 70 % of median, 67 % ≥ 15 Mbit/s, 33 % inner RTO, 0 % in-tunnel loss | -4.14 (-15.29 – +7.00), -26.4 %, 3 pairs · -4.14 (-15.29 – +7.00), -26.4 %, 3 pairs | n/a (3 pairs, 3 clean, < 10) (flagged: ref 0 %, this 0 %) |
| Solomon | 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off (parametrised row) | 05b98c05fab9 | 3 / 0 / 0 | 11.54 | 10.81 – 12.28 | 11.40 (11.37 – 11.64; 11.36 – 11.79); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s, 0 % inner RTO, 100 % in-tunnel loss | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- WireGuard, userspace, MTU 1280, run 0 (seed 1): in-tunnel loss, kept at 18.48: the bulk sender retransmitted 746 inner segments, the path dropped 745
- WireGuard, userspace, MTU 1280, run 1 (seed 2): in-tunnel loss, kept at 17.57: the bulk sender retransmitted 1028 inner segments, the path dropped 1027
- WireGuard, userspace, MTU 1420, run 0 (seed 1): inner RTO (lab stand-in), kept at 10.37: the bulk sender's gVisor TCP had 2 RTO(s)
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 0 (seed 1): in-tunnel loss, kept at 11.40: the bulk sender retransmitted 18 inner segments, the path dropped 0
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 1 (seed 2): in-tunnel loss, kept at 11.88: the bulk sender retransmitted 15 inner segments, the path dropped 0
- Solomon, 标准, HTTPS/3, cover 平衡, inner MTU 1280, split envelopes off, run 2 (seed 3): in-tunnel loss, kept at 11.35: the bulk sender retransmitted 15 inner segments, the path dropped 0

「我们的实验室测量」 · commit `05b98c05fab9` · 2026-12-07 03:36 UTC · loopback UDP proxy, gVisor inner TCP · Intel(R) Xeon(R) Processor @ 2.10GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.08 → 1.99

