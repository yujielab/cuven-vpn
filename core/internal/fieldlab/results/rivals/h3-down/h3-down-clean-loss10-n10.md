**我们的实验室测量**

**Diagnostic run, not for publication** (CUVEN_FIELDLAB_PATHS=0 % loss, 80ms, CUVEN_FIELDLAB_SECONDS=20)

dns's speed cells (core/internal/fieldlab/speed: fresh bridge, origin and session per run; rows paired by run index and seed; clean-path preflight per row, a row that does not connect there is not run; void rules and the NOT COMPARABLE judgement as in speed_test.go) over tlab's rivals (core/internal/fieldlab/configs, each configured as its documentation recommends, cited per row) beside dns's rows, all on tlab's container. Rivals' clients run with QUIC_GO_DISABLE_GSO=true. The wireguard-go and amneziawg-go rivals are the rival binary with its own Linux offloads (not iOS-like), as shipped on Linux, unpatched; the iOS-like WireGuard reference for parity is dns's WireGuard row (vendored wireguard-go with fieldlab.NewNoOffloadBind). Row.Binary is the SHA-256 of the binary carrying the row's traffic (the rival's client; the runner itself for dns's rows), Row.Harness that of this test binary; every executed rival binary is listed at the end. Executed rival binaries (SHA-256): hysteria sha256 4d0e564af39298ff092868127ccadc1ac21ba4e86dcf98d3b61162d13d282766.

### inner QUIC (HTTP/3) download, 0 % loss, 80ms [sender set cubic] — goodput of an HTTP/3 bulk download through the row (Mbit/s)

Path: 0 % loss, 80ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| hysteria2-brutal | Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 1 | 17.59 | 17.55 – 17.63 | 17.61 (17.61 – 17.61; 17.59 – 17.61); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -3.18 (-3.95 – -2.41), -18.1 %, 10 pairs · -3.18 (-3.95 – -2.41), -18.1 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| hysteria2-bbr | Hysteria's BBR (QUIC) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 0 | 16.90 | 16.68 – 17.13 | 16.98 (16.97 – 17.02; 16.80 – 17.06); 0 % < 70 % of median, 100 % ≥ 15 Mbit/s | -2.30 (-2.97 – -1.63), -13.6 %, 10 pairs · -2.30 (-2.97 – -1.63), -13.6 %, 10 pairs | loss (flagged: ref 0 %, this 0 %) |
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (9d8be33) | 11 / 0 / 0 | 14.45 | 13.76 – 15.13 | 14.84 (13.71 – 15.18; 12.91 – 15.40); 0 % < 70 % of median, 36 % ≥ 15 Mbit/s | — | reference |

Failed, flagged, inner-RTO and in-tunnel-loss runs:

- hysteria2-brutal, Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end), run 4 (seed 1592590340): failed, not compared: void: 4 bridge stalls (lag > 5ms) in 25.183s, more than the 3 allowed

「我们的实验室测量」 · commit `9d8be33` · 2026-12-08 04:15 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.30 → 0.31

### inner QUIC (HTTP/3) download, 10 % loss, 80ms [sender set cubic] — goodput of an HTTP/3 bulk download through the row (Mbit/s)

Path: 10 % loss, 80ms (two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4)

| Protocol | Mode | Version | kept / flagged / failed | Mean | 95 % interval | Median (IQR; p10 – p90); slow, fast runs | Reference − this row, paired: clean pairs · all kept pairs | Verdict |
|---|---|---|---|---|---|---|---|---|
| Solomon HTTPS/3 | the outer QUIC NewReno (client and relay, the defaults) over the inner TCP's cubic | this checkout (a3256a1) | 10 / 0 / 0 | 10.36 | 7.81 – 12.91 | 11.28 (10.95 – 11.85; 9.55 – 12.16); 10 % < 70 % of median, 0 % ≥ 15 Mbit/s | — | reference |
| hysteria2-bbr | Hysteria's BBR (QUIC) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 0 | 0.36 | 0.34 – 0.39 | 0.36 (0.34 – 0.39; 0.32 – 0.40); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | +10.00 (+7.46 – +12.53), +2765.6 %, 10 pairs · +10.00 (+7.46 – +12.53), +2765.6 %, 10 pairs | lead (flagged: ref 0 %, this 0 %) |
| hysteria2-brutal | Brutal (QUIC, fixed send rate) over the proxied TCP's cubic (which ends at each proxy end) | hysteria v2.14.0 (h1:mp0p2QpKa9e8ZVIMB4rlDg60ieJQZ3V8ItaF+3azpAM=, built from source) | 10 / 0 / 0 | 0.36 | 0.34 – 0.38 | 0.36 (0.35 – 0.37; 0.34 – 0.38); 0 % < 70 % of median, 0 % ≥ 15 Mbit/s | +10.00 (+7.46 – +12.54), +2783.5 %, 10 pairs · +10.00 (+7.46 – +12.54), +2783.5 %, 10 pairs | lead (flagged: ref 0 %, this 0 %) |

「我们的实验室测量」 · commit `9d8be33` · 2026-12-08 04:15 UTC · two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; sender set cubic: harness sockets cubic, namespace default reno; bridge pinned to CPUs 0,1, rows (clients, servers, relays, origin, driver) to CPUs 2,3, of 4 · Intel(R) Xeon(R) Processor, kernel 6.18.44-fc-v1362, 4 CPUs (GOMAXPROCS 4), go1.26.11, linux/amd64 · load 0.30 → 0.31

