# R18 robustness / tcp-stripe: 优先TCP under loss, past the single-flow limit

Sub-track of the R18 robustness track (branch `claude/r18-fable-robustness`). Status: **draft, measurements in
progress** — every figure below says how it was obtained (measured with n and interval, simulated, or argued).
Figures marked *n=3* chose between designs and are not results; the n=10 tables replace them as the runs finish.

Prototype: off by default on both ends. Relay flag `-tcp-stripe N` (default 0); client `wg.SetTCPStripes(N)` and
`wg.SetTCPStripeAdaptive(true)` (lab rows: `env:CUVEN_TCP_STRIPE=N`, `env:CUVEN_TCP_STRIPE_ADAPTIVE=1`). With either
side off, the TCP carrier's bytes are today's.

## 1. The problem

Solomon 优先TCP carries WireGuard packets in one HTTP/2 POST stream on one TLS connection. Under random loss the
kernel's TCP holds that one flow to the Mathis rate, about 1 Mbit/s at 3 % loss and 80 ms, whatever the tunnel does
above it. The relay's side of the connection is BBR already (`cmd/cuven-wg-relay/tcp_linux.go` sets it on the
listener), so the download does not collapse. The upload's sender is the phone's kernel: CUBIC on iOS, not
selectable by an app, Reno-like in this loss range. The only thing an app can change there is how many connections
it has.

Baseline in this lab (3 % loss both ways, 20 Mbit/s, 80 ms, lab default Reno for the client's sockets; quick and
n=3 runs, `results/.../explore/00`, `06`, `07`, `08`):

| 3 % loss | upload | download |
|---|---|---|
| Solomon 优先TCP (shipped) | 0.77–0.86 | 6.9–8.5 |
| VLESS+REALITY+Vision, lab default (server Reno) | 0.88–0.92 | 0.87 |
| VLESS+REALITY+Vision, server on BBR | 0.88 | 18.2 |

Two rivals matter. For the **upload** every TCP-only tool is bound the same way (0.9 Mbit/s). For the **download**
the best TCP rival is VLESS with its server on BBR, a common deployment: it terminates the app's TCP at the server
and sends the bytes on one BBR flow, so it reaches the line rate. NaiveProxy: not run (its client is a release asset
and release downloads return 403 here).

## 2. What was built

One carrier session spread over up to N TLS connections to the relay's TCP port
(`core/cuventransport/stripe.go`, `stripe_relay.go`, `core/wg/tcp_stripe.go`, `core/internal/sendq/popsome.go`).

- **The first connection is the carrier as today**: its request, bearer, codec, lease, takeover. The client asks
  with a NEG position (`stp`, proposal 41) and the relay grants it; both ride the fixed-width `x=` items, so asking
  and granting add no byte.
- **A further connection joins** with a new TLS connection (the same Chrome hello, the session cache), its own
  bearer as any carrier request, and a token in place of the client features, padded to their length: the session's
  stripe id and an HMAC of the *joining* connection's TLS exporter under a secret both ends derive from the *first*
  connection's exporter and the relay key. The token is bound to both TLS connections; it cannot be replayed on
  another one, and a party without the relay key and the first connection's secrets cannot make one. A joined
  connection adds no session, lease, slot or WireGuard socket. The relay admits at most `-tcp-stripe` connections
  per session; the client learns that limit from refusals and stops asking.
- **One connection means today's bytes.** Until a second connection has joined, envelopes travel as the plain
  carrier's DATAGRAM capsules. From then on each side numbers what it sends (a capsule type with a 32-bit sequence
  number, 4 bytes more per envelope), beginning on the first connection so the numbered envelopes follow the plain
  ones in order.
- **Scheduler: the writers pull.** Each connection has one writer that takes a small batch (4 KB) from the
  session's one send queue whenever its connection accepts more. A connection in loss recovery does not come back
  for more, so the others carry on. No weights, no estimates.
- **Receiver: a bounded resequencer.** Envelopes are released in the sender's order. A hole is waited for up to
  1.5 s or 1 MB of held envelopes, then given up on; an envelope that arrives after that is still delivered (the
  session's v4 codec accepts reordering within its window, as the HTTPS/3 carrier's does).
- **Adaptive N.** With `SetTCPStripeAdaptive`, the session opens a further connection (one per half second at
  most) only while the kernel reports loss: retransmissions on what it sends while envelopes wait, or segments
  received out of order on what it receives (Linux `tcpi_rcv_ooopack`, Darwin `tcpi_rxoutoforderbytes`). After 30 s
  without such a sample every joined connection is retired, without losing an envelope: the client ends the request
  body, the relay answers with an end capsule, the client closes. A clean path therefore keeps one connection.
- **Housekeeping.** A joined connection that dies is replaced; one whose write blocks for 10 s is closed and
  replaced; the first connection's death is the carrier's, as today.
- **Repair across connections** (built, measured, off): the receiver asks for a hole that outlives a delay and the
  sender sends that envelope again on another connection from a 512-envelope ring. See §6.

Old relays and old clients are unaffected: neither side sends anything new unless both switches are on.

## 3. Method

The lab of `scripts/lab/README.md`: two network namespaces, a userspace bridge with rate, delay and random loss on
every packet, kernel TCP at both ends, the app's engine (`mobile.Engine`) against `cuven-wg-relay` with the
installer's default flags, the inner flow a CUBIC bulk transfer. Path classes `loss1`, `loss3`, `loss10` (random
loss both ways) and `clean`, all 20 Mbit/s and 80 ms. Goodput over a 20 s window after a 5 s warm-up. The harness
voids a run whose bridge was late and repeats it.

Rows: 优先TCP (shipped), 条带A6 and 条带A12 (adaptive, at most 6 and 12 connections), VLESS+REALITY+Vision as the lab
runs it (both ends Reno), and the same with the Xray server's sockets on BBR (`FIELDLAB_VLESS_SERVER_CC=bbr`, a
separate invocation on the same host and build). A second set at 3 % loss puts the client's carrier sockets and the
Xray client on CUBIC (`CUVEN_TCP_CLIENT_CC`, `FIELDLAB_VLESS_CLIENT_CC`), the stand-in for an iPhone's kernel.

`results/r18-robustness-tcp-stripe/analyse.py` computes the tables from the harness's JSON.

## 4. Results

*(n=10 tables: being measured.)*

Design-choice runs so far (n=3 each, 20 s windows, 3 % loss, `explore/06`):

| connections | upload Mbit/s | download Mbit/s |
|---|---|---|
| 1 (shipped) | 0.86 [0.72, 1.00] | 6.9 [2.0, 11.7] |
| 4 | 2.40 [2.16, 2.65] | 11.6 [9.9, 13.2] |
| 8 (adaptive) | 3.84 [3.39, 4.28] | 11.5 [9.8, 13.1] |
| 12 | 5.65 [4.82, 6.48] | 11.7 [8.5, 14.9] |
| 16 | 5.98 [4.93, 7.02] | 11.3 [10.1, 12.5] |
| 16 (adaptive) | 6.08 [4.40, 7.77] | 11.6 [9.2, 14.0] |
