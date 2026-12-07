**我们的实验室测量**

**Diagnostic run, not for publication** (CUVEN_FIELDLAB_PATHS=1 % loss, CUVEN_FIELDLAB_SECONDS=10, FIELDLAB_RIVALS=hysteria2-brutal,hysteria2-bbr,tuic-v5, FIELDLAB_REFERENCE=wg, n=3 < 10)

dns's speed cells (core/internal/fieldlab/speed: fresh bridge, origin and session per run; rows paired by run index and seed; clean-path preflight per row, a row that does not connect there is not run; void rules and the NOT COMPARABLE judgement as in speed_test.go) over tlab's rivals (core/internal/fieldlab/configs, each configured as its documentation recommends, cited per row) beside dns's rows, all on tlab's container. Rivals' clients run with QUIC_GO_DISABLE_GSO=true. The wireguard-go and amneziawg-go rivals are the rival binary with its own Linux offloads (not iOS-like), as shipped on Linux, unpatched; the iOS-like WireGuard reference for parity is dns's WireGuard row (vendored wireguard-go with fieldlab.NewNoOffloadBind). Row.Binary is the SHA-256 of the binary carrying the row's traffic (the rival's client; the runner itself for dns's rows), Row.Harness that of this test binary; every executed rival binary is listed at the end. Executed rival binaries (SHA-256): hysteria sha256 c7f819b5f4f0efdbfd96e4a271545d0d02443b061b72ab4a42bc70151d78c37e; sing-box sha256 9f9d60626e2d5f7edc0ad07c40744d3c9ab1d42cb52d5625fcd811ff5465210f.

### bulk download, 1 % loss [sender set cubic] — goodput over 10s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 1 % loss (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| hysteria2-bbr | Hysteria's BBR (QUIC) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 3 / 0 / 1 | 19.17 | 18.94 – 19.41 | 19.21 (19.14 – 19.23; 19.09 – 19.24); 0 % < 70 % of median | — | — |
| hysteria2-brutal | Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 3 / 0 / 3 | 18.99 | 18.97 – 19.01 | 18.99 (18.99 – 18.99; 18.98 – 18.99); 0 % < 70 % of median | — | — |
| tuic-v5 | BBR (QUIC, congestion_control bbr) | sing-box v1.14.7 (h1:CUyKmi6yuSNXJlK+F5pANVZf2c3xS7Sv+CaXhVZ5PQE=, built from source) | 3 / 0 / 0 | 18.85 | 17.99 – 19.72 | 18.68 (18.66 – 18.97; 18.64 – 19.14); 0 % < 70 % of median | — | — |
| WireGuard (wireguard-go) | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 1 | 1.20 | 0.64 – 1.76 | 1.22 (1.09 – 1.32; 1.02 – 1.37); 0 % < 70 % of median | — | — |

Failed and flagged runs:

- hysteria2-bbr, Hysteria's BBR (QUIC), run 2 (seed 1592590338): failed, not compared: void: 4 bridge stalls (lag > 5ms) in 15.1s, more than the 2 allowed
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 0 (seed 1592590336): failed, not compared: void: 3 bridge stalls (lag > 5ms) in 15.105s, more than the 2 allowed
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 3 (seed 1592590339): failed, not compared: void: 7 bridge stalls (lag > 5ms) in 15.101s, more than the 2 allowed
- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 4 (seed 1592590340): failed, not compared: void: 97 packets delivered more than 50ms late
- WireGuard (wireguard-go), the inner TCP's cubic (WireGuard adds no controller), run 0 (seed 1592590336): failed, not compared: void: bridge delivery lag p99 ≤ 600µs over 3489 packets exceeds 500µs

「我们的实验室测量」 · commit `343be4f3+dirty` · 2026-12-07 05:05 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.45 → 0.70

### bulk upload (counted at the receiver), 1 % loss [sender set cubic] — goodput over 10s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 1 % loss (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| hysteria2-bbr | Hysteria's BBR (QUIC) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 3 / 0 / 2 | 19.12 | 18.80 – 19.44 | 19.07 (19.05 – 19.17; 19.03 – 19.22); 0 % < 70 % of median | — | — |
| hysteria2-brutal | Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 3 / 0 / 0 | 18.97 | 18.65 – 19.28 | 19.04 (18.93 – 19.04; 18.86 – 19.04); 0 % < 70 % of median | — | — |
| tuic-v5 | BBR (QUIC, congestion_control bbr) | sing-box v1.14.7 (h1:CUyKmi6yuSNXJlK+F5pANVZf2c3xS7Sv+CaXhVZ5PQE=, built from source) | 3 / 0 / 0 | 18.69 | 17.73 – 19.65 | 18.62 (18.48 – 18.86; 18.40 – 19.01); 0 % < 70 % of median | — | — |
| WireGuard (wireguard-go) | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 3 / 0 / 1 | 1.66 | 0.68 – 2.65 | 1.75 (1.49 – 1.88; 1.34 – 1.96); 0 % < 70 % of median | — | — |

Failed and flagged runs:

- hysteria2-bbr, Hysteria's BBR (QUIC), run 0 (seed 1592590336): failed, not compared: void: 3 bridge stalls (lag > 5ms) in 15.108s, more than the 2 allowed
- hysteria2-bbr, Hysteria's BBR (QUIC), run 3 (seed 1592590339): failed, not compared: void: 6 bridge stalls (lag > 5ms) in 15.097s, more than the 2 allowed
- WireGuard (wireguard-go), the inner TCP's cubic (WireGuard adds no controller), run 1 (seed 1592590337): failed, not compared: void: bridge delivery lag p99 ≤ 575µs over 3719 packets exceeds 500µs

「我们的实验室测量」 · commit `343be4f3+dirty` · 2026-12-07 05:05 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.45 → 0.70

