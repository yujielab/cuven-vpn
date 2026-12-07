# Reference rows for shield's LOSSY-1 (fec) and TCP-TERM (trm) gates: pre-merge, not for the README

The runner is dns's netns bridge (claude/r16-dns@343be4f3) with tlab's speedrows at cf245206. It uses dns's bulk paths "1 % loss" and "3 % loss": 20 Mbit/s and 40 ms each way, Bernoulli loss each way, the bridge's default queue. The window is 10 s after dns's warm-up of max(5 s, 20 RTT). Inner TCP is kernel cubic, and the rival clients run with QUIC_GO_DISABLE_GSO=true. The WireGuard row is dns's BareWireGuard (vendored wireguard-go, NoOffloadBind).

Shape's gate runs on fieldlab.UDPProxy, with gVisor inner TCP, a 1-BDP queue and a 3 s warm-up. This is therefore a cross-runner comparison: not paired, and no verdict across the two runners.

Bulk goodput, Mbit/s: median (runs).

| path, direction | WireGuard | Hysteria 2 Brutal | Hysteria 2 BBR | TUIC (BBR) |
|---|---|---|---|---|
| 1 %, download (n=3) | 1.22 (0.97–1.41) | 18.99 (18.98–18.99) | 19.21 (19.07–19.25) | 18.68 (18.63–19.25) |
| 1 %, upload (n=3) | 1.75 (1.23–2.01) | 19.04 (18.82–19.04) | 19.07 (19.02–19.26) | 18.62 (18.35–19.11) |
| 3 %, download (n=1) | 0.61 | 19.23 | 18.73 | 18.74 |
| 3 %, upload (n=1) | 0.53 | 19.48 | 18.11 | 18.23 |

No run was flagged or void.

## 1 %, seconds 2–10 (the lead's window rule for comparing with shape's runner), n=3

The rows were rerun because the saved runs keep no per-second series. dns's warmFor got a local +1 s (1loss-s2to10.local.patch, not committed to dns's package) and the window was 9 s, which is the same as counting seconds 2–10 of a 10 s window after warm-up. The bridge's stall and lag checks still cover the whole run.

| direction | WireGuard | Hysteria 2 Brutal | Hysteria 2 BBR | TUIC (BBR) |
|---|---|---|---|---|
| download | 1.18 (0.92–1.44) | 19.17 (19.01–19.29) | 19.25 (19.11–19.31) | 18.52 (18.43–18.55) |
| upload | 1.56 (1.02–2.07) | 19.07 (18.87–19.16) | 19.09 (19.00–19.11) | 18.34 (18.10–18.59) |
