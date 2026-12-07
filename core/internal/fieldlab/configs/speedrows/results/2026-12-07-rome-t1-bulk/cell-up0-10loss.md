**我们的实验室测量**

### bulk download, 10 % loss [sender set cubic] — goodput over 30s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 10 % loss (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| hysteria2-brutal | Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 2 | 19.17 | 19.10 – 19.23 | 19.14 (19.12 – 19.25; 19.07 – 19.28); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| romecore-t | sender set cubic |  | 10 / 0 / 2 | 17.66 | 17.51 – 17.81 | 17.64 (17.48 – 17.79; 17.43 – 17.95); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| romecore | sender set cubic |  | 10 / 0 / 2 | 17.36 | 17.33 – 17.39 | 17.37 (17.32 – 17.39; 17.31 – 17.40); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| hysteria2-bbr | Hysteria's BBR (QUIC) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 2 | 17.26 | 17.16 – 17.36 | 17.24 (17.17 – 17.36; 17.11 – 17.38); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| rome-newreno | sender set cubic |  | 10 / 0 / 1 | 0.52 | 0.49 – 0.55 | 0.53 (0.51 – 0.55; 0.48 – 0.57); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 0 (seed 1592590336): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 35.092s, more than the 4 allowed
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 7 (seed 1592590343): failed, not compared: void: 8 bridge stalls (lag > 5ms) in 35.092s, more than the 4 allowed
- romecore-t, sender set cubic, run 1 (seed 1592590337): failed, not compared: void: 7 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- romecore-t, sender set cubic, run 8 (seed 1592590344): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.009s, more than the 4 allowed
- romecore, sender set cubic, run 3 (seed 1592590339): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- romecore, sender set cubic, run 10 (seed 1592590346): failed, not compared: void: 1 packets delivered more than 50ms late
- hysteria2-bbr, Hysteria's BBR (QUIC), run 6 (seed 1592590342): failed, not compared: void: 30 packets delivered more than 50ms late
- hysteria2-bbr, Hysteria's BBR (QUIC), run 9 (seed 1592590345): failed, not compared: void: 8 bridge stalls (lag > 5ms) in 35.091s, more than the 4 allowed
- rome-newreno, sender set cubic, run 3 (seed 1592590339): failed, not compared: void: bridge delivery lag p99 ≤ 675µs over 2665 packets exceeds 500µs

「我们的实验室测量」 · commit `` · 2026-12-07 17:15 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1300, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.35 → 0.00

