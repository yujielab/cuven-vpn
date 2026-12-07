# HY2 (BBR) and TUIC on shape's trm gate cells, fieldlab runner, n=10: pre-merge, not for the README

configs/udprows at ba932f63. The runner is fieldlab.UDPProxy on loopback, with shape's loss-1 and loss-3 paths: 20 Mbit/s and 40 ms each way, Bernoulli loss each way, a 1-BDP drop-tail queue, MTU 1500. The seeds are shape's: path index × 1000 + run index + 1. Warm-up is 3 s; goodput counts seconds 2–10 of a 10 s span. Rival clients run with QUIC_GO_DISABLE_GSO=true. The rival terminates TCP at each end, so only its QUIC crosses the lossy path; the TCP legs are loopback kernel TCP.

Caveat: for a few minutes early in this run, short classcell smoke captures ran in the same container. No run was flagged, and the values match the rest of the run.

Mbit/s, median (range), n = 10 each, no run flagged or void.

| cell | HY2 BBR | TUIC |
|---|---|---|
| 1 % down | 19.07 (18.91–19.65) | 18.95 (18.85–19.59) |
| 1 % up | 18.86 (18.63–19.63) | 18.86 (18.72–19.68) |
| 3 % down | 19.23 (18.55–19.35) | 19.27 (18.05–19.47) |
| 3 % up | 19.22 (18.97–19.34) | 19.24 (18.44–19.39) |
