# Persona captures (DESIGN14 X0)

Captures the Adversary Lab's fingerprint suite (`core/internal/advlab/fingerprint`, build tag `advlab`) compares
Cuven's handshakes against. They come only from the container's **Chromium** (Chrome for Testing, headless, a fresh
profile per run; never branded Chrome), visiting the reserved name `relay.test`, mapped to a loopback listener that
never answers. No proxy, no other host, no user traffic, no resumption.

| File | Client | What |
|---|---|---|
| `chromium-158-quic-flights.jsonl` | Chromium 158.0.8127.36 | 60 first QUIC flights: each connection's client Initial datagrams up to the one that completes the ClientHello, as sent (protected with the Initial keys, which anyone can derive). JSON lines: a header, then one array of hex datagrams per connection. |

The random, the key shares, the connection IDs and the packet protection are the browser's random values for those
loopback connections.

To record again (replace the file, then update this table):

    CUVEN_CAPTURE=$PWD/testdata/personas/chromium-<v>-quic-flights.jsonl \
      go test -tags advlab -run TestCaptureChromiumQUIC ./internal/advlab/fingerprint

`CUVEN_CHROMIUM` overrides the binary and `CUVEN_CAPTURE_N` the count (default 60).

## What the suite measures with them

`go test -tags advlab -v -run Oracle ./internal/advlab/fingerprint` (logistic regression, 5-fold CV, bootstrap 95 %
interval; features are what a passive observer reads from the first flight):

- Oracle of the oracle (DESIGN14 P0): stock quic-go vs Chromium AUC ≥ 0.99 and two halves of the Chromium set
  within 0.03 of 0.5 (mean of 10 random splits, two-sided). Measured: 1.000, and 0.506. At N = 60 these check the
  pipeline's wiring rather than its power: one split's AUC under the null varies by about ±0.075, one deterministic
  field (the client SCID length) already separates stock quic-go, and the bootstrap resamples out-of-fold scores
  without refitting, so its intervals are too narrow.
- P2 oracle, persona `chromium-158-loopback` vs Chromium, per group. The gate is AUC ≤ 0.55 per group with N ≥ 2000
  per side; with 60 per side it is a measurement, not the gate. Measured after compiling the persona from these captures
  with `cuven-fpc` (2 Initial packets, first packet number 1, the chaos plan's measured ranges, GREASE transport-parameter length
  0–15):
  hello 0.85–0.93 (it varies with the persona's random draws), transport parameters 1.00, Initial packetization
  1.00. What still separates: the 8-byte client SCID (initial_source_connection_id's length,
  hence the hello length; WP-HOP), the
  transport-parameter and extension order, and the PADDING/PING counts of the chaos plan. The QUIC persona therefore
  stays off and 实验性.

## Compiling a persona from them

    go run -tags advlab ./cmd/cuven-fpc -persona chrometls/persona/testdata/chromium-158-loopback.json \
      -quic testdata/personas/chromium-158-quic-flights.jsonl -o out.json

It sets the measured first-flight fields (Initial size, DCID length, chaos ranges, GREASE transport-parameter length)
within the grammar's bounds and lists every deterministic field where persona and captures differ.
`TestCompileQUICFixedPoint` keeps the committed persona equal to what the compiler makes of the committed captures.
