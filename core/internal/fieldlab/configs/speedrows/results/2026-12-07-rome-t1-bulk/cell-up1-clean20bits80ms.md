**我们的实验室测量**

### bulk upload (counted at the receiver), clean 20 Mbit/s 80 ms [sender set cubic] — goodput over 30s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: clean 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| romecore-t | sender set cubic |  | 10 / 0 / 0 | 19.19 | 19.18 – 19.19 | 19.19 (19.19 – 19.19; 19.18 – 19.19); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| rome-newreno | sender set cubic |  | 10 / 0 / 1 | 19.17 | 19.17 – 19.17 | 19.17 (19.17 – 19.17; 19.17 – 19.17); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| hysteria2-brutal | Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 2 | 19.09 | 19.06 – 19.12 | 19.10 (19.05 – 19.11; 19.04 – 19.14); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| hysteria2-bbr | Hysteria's BBR (QUIC) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 0 | 18.59 | 18.58 – 18.61 | 18.59 (18.58 – 18.61; 18.57 – 18.62); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| romecore | sender set cubic |  | 10 / 0 / 1 | 18.58 | 18.56 – 18.59 | 18.58 (18.56 – 18.59; 18.55 – 18.60); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- rome-newreno, sender set cubic, run 0 (seed 1592590336): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 35.009s, more than the 4 allowed
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 4 (seed 1592590340): failed, not compared: void: 8 bridge stalls (lag > 5ms) in 35.093s, more than the 4 allowed
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 5 (seed 1592590341): failed, not compared: void: 29 packets delivered more than 50ms late
- romecore, sender set cubic, run 6 (seed 1592590342): failed, not compared: void: 174 packets delivered more than 50ms late

「我们的实验室测量」 · commit `` · 2026-12-07 17:51 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1300, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.62 → 0.00

