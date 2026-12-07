**我们的实验室测量**

### bulk download, clean 20 Mbit/s 80 ms [sender set cubic] — goodput over 30s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: clean 20 Mbit/s 80 ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| rome-newreno | sender set cubic |  | 10 / 0 / 4 | 19.21 | 19.19 – 19.23 | 19.22 (19.22 – 19.22; 19.21 – 19.23); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| hysteria2-brutal | Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 2 | 19.17 | 19.14 – 19.20 | 19.18 (19.15 – 19.19; 19.11 – 19.20); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| romecore | sender set cubic |  | 10 / 0 / 5 | 19.05 | 19.04 – 19.05 | 19.05 (19.04 – 19.05; 19.04 – 19.05); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| romecore-t | sender set cubic |  | 10 / 0 / 9 | 18.76 | 18.70 – 18.83 | 18.81 (18.68 – 18.81; 18.63 – 18.84); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |
| hysteria2-bbr | Hysteria's BBR (QUIC) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 8 | 18.66 | 18.65 – 18.68 | 18.66 (18.66 – 18.67; 18.65 – 18.67); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | — | — |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- rome-newreno, sender set cubic, run 9 (seed 1592590345): failed, not compared: void: 24 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- rome-newreno, sender set cubic, run 10 (seed 1592590346): failed, not compared: void: 15 packets delivered more than 50ms late
- rome-newreno, sender set cubic, run 11 (seed 1592590347): failed, not compared: void: 11 bridge stalls (lag > 5ms) in 35.009s, more than the 4 allowed
- rome-newreno, sender set cubic, run 12 (seed 1592590348): failed, not compared: void: 12 bridge stalls (lag > 5ms) in 35.011s, more than the 4 allowed
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 1 (seed 1592590337): failed, not compared: void: 11 packets delivered more than 50ms late
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 10 (seed 1592590346): failed, not compared: void: 7 bridge stalls (lag > 5ms) in 35.092s, more than the 4 allowed
- romecore, sender set cubic, run 7 (seed 1592590343): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- romecore, sender set cubic, run 9 (seed 1592590345): failed, not compared: void: 7 bridge stalls (lag > 5ms) in 35.012s, more than the 4 allowed
- romecore, sender set cubic, run 10 (seed 1592590346): failed, not compared: void: 16 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- romecore, sender set cubic, run 11 (seed 1592590347): failed, not compared: void: 12 bridge stalls (lag > 5ms) in 35.009s, more than the 4 allowed
- romecore, sender set cubic, run 12 (seed 1592590348): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- romecore-t, sender set cubic, run 0 (seed 1592590336): failed, not compared: void: 7 bridge stalls (lag > 5ms) in 35.011s, more than the 4 allowed
- romecore-t, sender set cubic, run 1 (seed 1592590337): failed, not compared: void: 7 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- romecore-t, sender set cubic, run 8 (seed 1592590344): failed, not compared: void: 8 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- romecore-t, sender set cubic, run 9 (seed 1592590345): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 35.012s, more than the 4 allowed
- romecore-t, sender set cubic, run 11 (seed 1592590347): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.011s, more than the 4 allowed
- romecore-t, sender set cubic, run 12 (seed 1592590348): failed, not compared: void: 8 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- romecore-t, sender set cubic, run 13 (seed 1592590349): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.01s, more than the 4 allowed
- romecore-t, sender set cubic, run 14 (seed 1592590350): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 35.009s, more than the 4 allowed
- romecore-t, sender set cubic, run 16 (seed 1592590352): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.008s, more than the 4 allowed
- hysteria2-bbr, Hysteria's BBR (QUIC), run 3 (seed 1592590339): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 35.09s, more than the 4 allowed
- hysteria2-bbr, Hysteria's BBR (QUIC), run 4 (seed 1592590340): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 35.089s, more than the 4 allowed
- hysteria2-bbr, Hysteria's BBR (QUIC), run 7 (seed 1592590343): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.091s, more than the 4 allowed
- hysteria2-bbr, Hysteria's BBR (QUIC), run 9 (seed 1592590345): failed, not compared: void: 9 bridge stalls (lag > 5ms) in 35.09s, more than the 4 allowed
- hysteria2-bbr, Hysteria's BBR (QUIC), run 11 (seed 1592590347): failed, not compared: void: 11 bridge stalls (lag > 5ms) in 35.091s, more than the 4 allowed
- hysteria2-bbr, Hysteria's BBR (QUIC), run 12 (seed 1592590348): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.091s, more than the 4 allowed
- hysteria2-bbr, Hysteria's BBR (QUIC), run 13 (seed 1592590349): failed, not compared: void: 7 bridge stalls (lag > 5ms) in 35.093s, more than the 4 allowed
- hysteria2-bbr, Hysteria's BBR (QUIC), run 14 (seed 1592590350): failed, not compared: void: 5 bridge stalls (lag > 5ms) in 35.094s, more than the 4 allowed

「我们的实验室测量」 · commit `` · 2026-12-07 15:15 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1300, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.00 → 0.00

