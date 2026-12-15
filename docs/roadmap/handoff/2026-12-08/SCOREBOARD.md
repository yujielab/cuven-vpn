# Solomon scoreboard at the 2026-12-08 pause

Solomon 标准, the default, against the best rival in each cell. These are measured results already on file; nothing was
re-measured for this table. Under the owner's rule of SGT 12/8 (「打平也算」), a tie counts as met: within 5 %, or a
paired CI that includes zero. The copy bar is in `COPY-BAR.md`.

**10 of 17 met (3 leads, 7 ties); 7 behind.** Correction at the pause: warm connect was first listed as a lead. TUIC also connects warm in 82 ms, so it is a tie; the lead is over HY2 only.

| Result | Cell | Solomon | Best rival | Source, caveat |
|---|---|---|---|---|
| lead | In-tunnel h3 at 10 % i.i.d. loss | 10.36 Mbit/s (median 11.28) | HY2 0.36 | results/rivals/h3-down. 2/27 Solomon collapses. HY2 1200 B DATAGRAM cap fragments inner packets. Full n=20 rerun not done. |
| lead | Real-time UDP loss through the tunnel | 0 % | 18.8 % | shield, n=3 |
| tie | Warm connect | 82 ms | TUIC 82 ms (HY2 165 ms) | throughput handoff, n=3 |
| lead | CPU vs HY2 (v2.14.0) | 0.64–0.81× | 1× | efficiency |
| tie | Clean bulk TCP | link speed | link speed | link-bound |
| tie | 3 % loss upload | tie | | matrix-final |
| tie | Working latency, bloated upload (RPM, higher is better) | 517 | TUIC 535, HY2-bbr 530 | throughput. The latency track's n=3 p50 is 137 vs 121 ms; confirm at n=10. |
| tie | Clean page load | 0.946 s | TUIC 0.951 s | latency, n=5. The p95 68 s stall is fixed on a branch (BUG #3). |
| tie | Passive/active stealth | AUC at ceiling | same | tlab, stealth |
| tie | Survives a QUIC or a TCP block | ~0.4 s same-relay switch | multi-protocol urltest also survives | the re-check (witigun8s) downgraded this from a lead |
| behind | Reconnect after an outage | 1052 ms | TUIC 93 ms | prototype 121 ms (fork, off) |
| behind | Clean in-tunnel h3 | −14 to −18 % | HY2-bbr 16.90 | CoDel + FEC self-loss; all off gives 16.3 |
| behind | Cold connect | 278 ms | TUIC 231 ms | speculative first flight under test |
| behind | 高安全 / 优先TCP under loss | 0.7 Mbit/s | 18.5 | robustness tcp-stripe |
| behind | Idle wake-ups per hour | 486 | HY2 354 | keepers 216; tell check (tlab) needed |
| behind | Relay IP blocked | single endpoint in the shipped app | urltest ~1.5 min | 2-address race recovers in 2.4 s; needs app multi-endpoint and a 2nd relay address |
| behind | Upload CPU vs WireGuard | 2.6× | 1× | no lever; WG has no obfuscation |

Prototype leads waiting for review (outage exit, low-queue BBRv1, upload queue cap, cold speculative flight, IP-block alternate, 高安全 reliable carriage, Rome patches) are in `STATUS-2026-12-08.md`.

Fixes in hand for wave 2 (`RESUME-PLAN.md`): h3 (FEC/CoDel), idle keepers, IP-block multi-endpoint, reconnect, cold
connect. If they land, the estimate is 14–15 of 17 met. The hardest cells are 高安全 under loss and CPU vs WG.
