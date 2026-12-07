**我们的实验室测量**

### bulk download, 3 % loss [sender set cubic] — goodput over 30s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| hysteria2-brutal | Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 9 | 19.16 | 19.13 – 19.19 | 19.16 (19.14 – 19.19; 19.11 – 19.20); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| romecore | sender set cubic |  | 10 / 0 / 3 | 18.65 | 18.61 – 18.69 | 18.63 (18.62 – 18.66; 18.61 – 18.69); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| hysteria2-bbr | Hysteria's BBR (QUIC) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 2 | 18.45 | 18.38 – 18.52 | 18.42 (18.37 – 18.54; 18.34 – 18.58); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| romecore-t | sender set cubic |  | 10 / 0 / 3 | 18.39 | 18.34 – 18.45 | 18.40 (18.33 – 18.46; 18.31 – 18.49); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| rome-newreno | sender set cubic |  | 10 / 0 / 2 | 1.07 | 1.03 – 1.12 | 1.05 (1.02 – 1.12; 1.01 – 1.15); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | — |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 3 (seed 1592590339): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 35.221s, more than the 4 allowed
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 8 (seed 1592590344): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 35.091s, more than the 4 allowed
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 9 (seed 1592590345): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.091s, more than the 4 allowed
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 10 (seed 1592590346): failed, not compared: void: 115 packets delivered more than 50ms late
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 13 (seed 1592590349): failed, not compared: void: 268 packets delivered more than 50ms late
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 14 (seed 1592590350): failed, not compared: void: 13 packets delivered more than 50ms late
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 15 (seed 1592590351): failed, not compared: void: 7 bridge stalls (lag > 5ms) in 35.092s, more than the 4 allowed
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 16 (seed 1592590352): failed, not compared: void: 25 bridge stalls (lag > 5ms) in 35.093s, more than the 4 allowed
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 17 (seed 1592590353): failed, not compared: void: 10 bridge stalls (lag > 5ms) in 35.092s, more than the 4 allowed
- romecore, sender set cubic, run 0 (seed 1592590336): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- romecore, sender set cubic, run 5 (seed 1592590341): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- romecore, sender set cubic, run 11 (seed 1592590347): failed, not compared: void: 32 packets delivered more than 50ms late
- hysteria2-bbr, Hysteria's BBR (QUIC), run 1 (seed 1592590337): failed, not compared: void: 5 packets delivered more than 50ms late
- hysteria2-bbr, Hysteria's BBR (QUIC), run 8 (seed 1592590344): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 35.094s, more than the 4 allowed
- romecore-t, sender set cubic, run 0 (seed 1592590336): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- romecore-t, sender set cubic, run 3 (seed 1592590339): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- romecore-t, sender set cubic, run 5 (seed 1592590341): failed, not compared: void: 7 bridge stalls (lag > 5ms) in 35.008s, more than the 4 allowed
- rome-newreno, sender set cubic, run 1 (seed 1592590337): failed, not compared: void: bridge delivery lag p99 ≤ 525µs over 5176 packets exceeds 500µs
- rome-newreno, sender set cubic, run 3 (seed 1592590339): failed, not compared: void: 4 packets delivered more than 50ms late

「我们的实验室测量」 · commit `` · 2026-12-07 16:02 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1300, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.59 → 0.00

