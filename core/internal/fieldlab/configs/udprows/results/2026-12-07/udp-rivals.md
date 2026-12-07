**我们的实验室测量**

tlab's UDP rivals on fieldlab's runner (configs/udprows): shape's gate paths and seeds (path index × 1000 + run index + 1), the rival's client and server on loopback with fieldlab.UDPProxy between them, the bulk stream through the client's SOCKS5 port; goodput over seconds 2–10 of a 10 s span after a 3 s warm-up. The proxied TCP legs are the host's loopback kernel TCP at each end (the rival terminates TCP; only its QUIC crosses the lossy path). Client QUIC_GO_DISABLE_GSO=true.

### bulk down, loss-3 — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy (fieldlab.UDPProxy), rival terminates TCP at each end)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| tuic-v5 | client QUIC GSO off |  | 10 / 0 / 0 | 19.13 | 18.83 – 19.43 | 19.27 (19.22 – 19.33; 18.68 – 19.36); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| hysteria2-bbr | client QUIC GSO off |  | 10 / 0 / 0 | 19.12 | 18.92 – 19.32 | 19.23 (19.13 – 19.29; 18.66 – 19.34); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |

「我们的实验室测量」 · commit `ba932f63` · 2026-12-07 06:34 UTC · loopback UDP proxy (fieldlab.UDPProxy), rival terminates TCP at each end · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.07 → 0.83

### bulk up, loss-3 — goodput (Mbit/s)

Path: 3 % loss: 20 Mbit/s, 80ms RTT, 3.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy (fieldlab.UDPProxy), rival terminates TCP at each end)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| hysteria2-bbr | client QUIC GSO off |  | 10 / 0 / 0 | 19.18 | 19.10 – 19.26 | 19.22 (19.09 – 19.26; 19.07 – 19.28); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| tuic-v5 | client QUIC GSO off |  | 10 / 0 / 0 | 19.06 | 18.82 – 19.30 | 19.24 (18.83 – 19.29; 18.64 – 19.37); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |

「我们的实验室测量」 · commit `ba932f63` · 2026-12-07 06:34 UTC · loopback UDP proxy (fieldlab.UDPProxy), rival terminates TCP at each end · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.07 → 0.83

### bulk down, loss-1 — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy (fieldlab.UDPProxy), rival terminates TCP at each end)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| hysteria2-bbr | client QUIC GSO off |  | 10 / 0 / 0 | 19.17 | 18.98 – 19.35 | 19.07 (18.95 – 19.37; 18.91 – 19.44); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| tuic-v5 | client QUIC GSO off |  | 10 / 0 / 0 | 19.02 | 18.87 – 19.17 | 18.95 (18.90 – 19.03; 18.89 – 19.14); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |

「我们的实验室测量」 · commit `ba932f63` · 2026-12-07 06:34 UTC · loopback UDP proxy (fieldlab.UDPProxy), rival terminates TCP at each end · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.07 → 0.83

### bulk up, loss-1 — goodput (Mbit/s)

Path: 1 % loss: 20 Mbit/s, 80ms RTT, 1.0 % loss each way, drop-tail queue = 1 BDP, path MTU 1500 (loopback UDP proxy (fieldlab.UDPProxy), rival terminates TCP at each end)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| tuic-v5 | client QUIC GSO off |  | 10 / 0 / 0 | 18.99 | 18.75 – 19.23 | 18.86 (18.81 – 18.96; 18.73 – 19.56); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| hysteria2-bbr | client QUIC GSO off |  | 10 / 0 / 0 | 18.91 | 18.71 – 19.11 | 18.86 (18.75 – 18.97; 18.67 – 19.05); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |

「我们的实验室测量」 · commit `ba932f63` · 2026-12-07 06:34 UTC · loopback UDP proxy (fieldlab.UDPProxy), rival terminates TCP at each end · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.07 → 0.83

