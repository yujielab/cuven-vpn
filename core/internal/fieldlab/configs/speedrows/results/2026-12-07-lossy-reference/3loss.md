**我们的实验室测量**

**Diagnostic run, not for publication** (CUVEN_FIELDLAB_PATHS=3 % loss, CUVEN_FIELDLAB_SECONDS=10, FIELDLAB_RIVALS=hysteria2-brutal,hysteria2-bbr,tuic-v5, FIELDLAB_REFERENCE=wg, n=1 < 10)

dns's speed cells (core/internal/fieldlab/speed: fresh bridge, origin and session per run; rows paired by run index and seed; clean-path preflight per row, a row that does not connect there is not run; void rules and the NOT COMPARABLE judgement as in speed_test.go) over tlab's rivals (core/internal/fieldlab/configs, each configured as its documentation recommends, cited per row) beside dns's rows, all on tlab's container. Rivals' clients run with QUIC_GO_DISABLE_GSO=true. The wireguard-go and amneziawg-go rivals are the rival binary with its own Linux offloads (not iOS-like), as shipped on Linux, unpatched; the iOS-like WireGuard reference for parity is dns's WireGuard row (vendored wireguard-go with fieldlab.NewNoOffloadBind). Row.Binary is the SHA-256 of the binary carrying the row's traffic (the rival's client; the runner itself for dns's rows), Row.Harness that of this test binary; every executed rival binary is listed at the end. Executed rival binaries (SHA-256): hysteria sha256 c7f819b5f4f0efdbfd96e4a271545d0d02443b061b72ab4a42bc70151d78c37e; sing-box sha256 9f9d60626e2d5f7edc0ad07c40744d3c9ab1d42cb52d5625fcd811ff5465210f.

### bulk download, 3 % loss [sender set cubic] — goodput over 10s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| hysteria2-brutal | Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 1 / 0 / 0 | 19.23 | 19.23 – 19.23 | 19.23 (19.23 – 19.23; 19.23 – 19.23); 0 % < 70 % of median | — | — |
| tuic-v5 | BBR (QUIC, congestion_control bbr) | sing-box v1.14.7 (h1:CUyKmi6yuSNXJlK+F5pANVZf2c3xS7Sv+CaXhVZ5PQE=, built from source) | 1 / 0 / 0 | 18.74 | 18.74 – 18.74 | 18.74 (18.74 – 18.74; 18.74 – 18.74); 0 % < 70 % of median | — | — |
| hysteria2-bbr | Hysteria's BBR (QUIC) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 1 / 0 / 0 | 18.73 | 18.73 – 18.73 | 18.73 (18.73 – 18.73; 18.73 – 18.73); 0 % < 70 % of median | — | — |
| WireGuard (wireguard-go) | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 1 / 0 / 0 | 0.61 | 0.61 – 0.61 | 0.61 (0.61 – 0.61; 0.61 – 0.61); 0 % < 70 % of median | — | — |

「我们的实验室测量」 · commit `343be4f3+dirty` · 2026-12-07 05:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.70 → 0.61

### bulk upload (counted at the receiver), 3 % loss [sender set cubic] — goodput over 10s after a warm-up of max(5 s, 20 RTT) (Mbit/s)

Path: 3 % loss (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| hysteria2-brutal | Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 1 / 0 / 0 | 19.48 | 19.48 – 19.48 | 19.48 (19.48 – 19.48; 19.48 – 19.48); 0 % < 70 % of median | — | — |
| tuic-v5 | BBR (QUIC, congestion_control bbr) | sing-box v1.14.7 (h1:CUyKmi6yuSNXJlK+F5pANVZf2c3xS7Sv+CaXhVZ5PQE=, built from source) | 1 / 0 / 0 | 18.23 | 18.23 – 18.23 | 18.23 (18.23 – 18.23; 18.23 – 18.23); 0 % < 70 % of median | — | — |
| hysteria2-bbr | Hysteria's BBR (QUIC) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 1 / 0 / 0 | 18.11 | 18.11 – 18.11 | 18.11 (18.11 – 18.11; 18.11 – 18.11); 0 % < 70 % of median | — | — |
| WireGuard (wireguard-go) | the inner TCP's cubic (WireGuard adds no controller) | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee | 1 / 0 / 0 | 0.53 | 0.53 – 0.53 | 0.53 (0.53 – 0.53; 0.53 – 0.53); 0 % < 70 % of median | — | — |

「我们的实验室测量」 · commit `343be4f3+dirty` · 2026-12-07 05:14 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor @ 2.30GHz, kernel 6.18.44-fc-v1252, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.70 → 0.61

