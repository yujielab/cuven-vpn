**我们的实验室测量**

### bulk upload (counted at the receiver), 3 % loss [sender set cubic] — goodput over 30s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| hysteria2-brutal | Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 1 | 19.11 | 19.04 – 19.18 | 19.11 (19.08 – 19.17; 19.01 – 19.19); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| romecore | sender set cubic |  | 10 / 0 / 5 | 18.40 | 18.32 – 18.48 | 18.44 (18.30 – 18.48; 18.25 – 18.51); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| hysteria2-bbr | Hysteria's BBR (QUIC) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 1 | 18.39 | 18.29 – 18.50 | 18.33 (18.30 – 18.45; 18.28 – 18.57); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| rome-newreno | sender set cubic |  | 10 / 0 / 1 | 1.24 | 1.20 – 1.28 | 1.25 (1.20 – 1.28; 1.19 – 1.29); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |
| romecore-t | sender set cubic |  | 10 / 0 / 1 | 0.88 | 0.84 – 0.93 | 0.89 (0.87 – 0.92; 0.80 – 0.95); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 6 (seed 1592590342): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.091s, more than the 4 allowed
- romecore, sender set cubic, run 3 (seed 1592590339): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- romecore, sender set cubic, run 4 (seed 1592590340): failed, not compared: void: 12 packets delivered more than 50ms late
- romecore, sender set cubic, run 7 (seed 1592590343): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 35.011s, more than the 4 allowed
- romecore, sender set cubic, run 8 (seed 1592590344): failed, not compared: void: 21 packets delivered more than 50ms late
- romecore, sender set cubic, run 13 (seed 1592590349): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- hysteria2-bbr, Hysteria's BBR (QUIC), run 7 (seed 1592590343): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 35.092s, more than the 4 allowed
- rome-newreno, sender set cubic, run 7 (seed 1592590343): failed, not compared: void: 5 packets delivered more than 50ms late
- romecore-t, sender set cubic, run 4 (seed 1592590340): failed, not compared: void: 1 packets delivered more than 50ms late

「我们的实验室测量」 · commit `` · 2026-12-07 18:23 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1300, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 1.25 → 0.00

