**我们的实验室测量**

### bulk upload (counted at the receiver), 10 % loss [sender set cubic] — goodput over 30s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 10 % loss (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| hysteria2-brutal | Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 2 | 19.13 | 19.02 – 19.24 | 19.13 (19.11 – 19.16; 18.93 – 19.20); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| romecore | sender set cubic |  | 10 / 0 / 1 | 17.11 | 16.99 – 17.24 | 17.10 (17.00 – 17.23; 16.93 – 17.26); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| hysteria2-bbr | Hysteria's BBR (QUIC) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 0 | 17.09 | 16.97 – 17.21 | 17.09 (17.06 – 17.21; 16.94 – 17.27); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| romecore-t | sender set cubic |  | 10 / 0 / 0 | 5.46 | -0.36 – 11.27 | 0.42 (0.40 – 12.96; 0.40 – 17.24); 0 % < 70 % of median, 30 % ≥ 15 Mbit/s | — | — |
| rome-newreno | sender set cubic |  | 10 / 0 / 0 | 0.61 | 0.59 – 0.63 | 0.61 (0.59 – 0.63; 0.59 – 0.64); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 2 (seed 1592590338): failed, not compared: void: 15 bridge stalls (lag > 5ms) in 35.09s, more than the 4 allowed
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 6 (seed 1592590342): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.092s, more than the 4 allowed
- romecore, sender set cubic, run 6 (seed 1592590342): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 35.011s, more than the 4 allowed

「我们的实验室测量」 · commit `` · 2026-12-07 18:59 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1300, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.95 → 0.00

