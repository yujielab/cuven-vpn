# Rome T1 bulk tables (2026-12-07, tlab's container)

Rows romecore, romecore-t (product client, carriers Q and T), rome-newreno, hysteria2-bbr, hysteria2-brutal through dns's
void-rerunning speed.BulkCell (N=10 kept runs, MaxRuns 20, sender set cubic, 30 s after warm-up), paths clean 20 Mbit/s
80 ms, 3 % and 10 % loss, both directions. Scratch tree (worktree.txt: edge 55320668 + hs b18239d0 + shape 0514fcd6 with
tlab's romelab Product rows), harness t1_test.go.txt, binaries binaries.sha256. One JSON/MD per cell.

| Mbit/s (mean) | romecore | romecore-t | rome-newreno | hysteria2-bbr | hysteria2-brutal |
|---|---|---|---|---|---|
| down clean | 19.05 | 18.76 | 19.21 | 18.66 | 19.17 |
| down 3 % | 18.65 | 18.39 | 1.07 | 18.45 | 19.16 |
| down 10 % | 17.36 | 17.66 | 0.53 | 17.26 | 19.17 |
| up clean | 18.58 | 19.19 | 19.17 | 18.59 | 19.09 |
| up 3 % | 18.40 | 0.88 | 1.24 | 18.39 | 19.11 |
| up 10 % | 17.11 | 5.46 (median 0.42; bimodal) | 0.61 | 17.09 | 19.13 |

romecore-t's upload rides the client's carrier TCP, which here runs the namespace default (sender set cubic): 0.88 Mbit/s
at 3 % is Mathis's loss-based TCP rate at 80 ms (≈1.0). Download is relay-sent and holds. Brutal's 19+ under loss is its
fixed-rate sender (no congestion response).
