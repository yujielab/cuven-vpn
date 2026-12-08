# R18 robustness / tcp-stripe: 优先TCP under loss, past the single-flow limit

Sub-track of the R18 robustness track (branch `claude/r18-fable-robustness`). Status: **draft, measurements in
progress** — every figure below says how it was obtained (measured with n and interval, simulated, or argued).
Figures marked *n=3* chose between designs and are not results; the n=10 tables replace them as the runs finish.

## Status at the pause (2026-12-08 17:10 SGT)

The track was paused by the lead before the n=10 runs finished. What exists:

- **Measured, n=10 (one cell only):** clean path upload, shipped 优先TCP 16.19 [16.08, 16.30] Mbit/s against the
  *first* adaptive rule 15.67 [15.21, 16.12] (`explore/11`): that rule regressed the clean path and was replaced.
- **Measured, n=3 (design choices, not results):** everything in §1, §4 and §6. At 3 % loss, 20 s windows: upload
  0.86 (one connection) → 2.4 (4) → 3.8 (8) → 5.7 (12) → 6.0 (16) Mbit/s, VLESS 0.88; download 6.9–8.5 → about
  11.5 for 4 or more connections, VLESS 0.87 with a default server and 18.2 with its server on BBR.
- **Not measured:** no n=10 lead cell at 1, 3 or 10 % loss, so **no lead is claimed yet**; the final adaptive rule
  (queue test, persistence, relay hint) has only n=3 validation (clean: one connection in every run, upload 16.16;
  3 %: 5–6 connections within 6–12 s, upload 2.5 in a 10 s window); the CUBIC stand-in rows; CPU and memory from
  the cost cell; the n=40 observer run (smoke runs n=6–8 only); 10 % loss with any striping; page loads.
- **Expected from the n=3 runs, to be confirmed:** a clear upload lead over every TCP-only rival under loss
  (about 3× at 6 connections, 6× at 12); download ahead of VLESS on a default server and behind VLESS on a BBR
  server (about 12 against 18 Mbit/s at 3 %).

To resume: `final.sh` in §3's split (lossy uploads with the idle loops, then downloads, clean, the VLESS-on-BBR
rows and the CUBIC rows), about 4.5 h; then the observer run (`CUVEN_STRIPE_OBSERVER=1 CUVEN_STRIPE_OBSERVER_N=40
go test -tags advlab ./wg -run TestTCPStripeObserver`, 10 min); then fill §4, §7 and §8.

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
- **Adaptive N.** With `SetTCPStripeAdaptive`, the client opens a further connection (one per half second at
  most) only while a sender is losing packets that more connections would help with. Each end judges its own
  sender from its kernel's counters, four times a second: at least 0.5 % of the segments of the last second were
  retransmissions, on connections whose smoothed round trip stayed within 1.5× its minimum plus 10 ms (loss that
  comes with a standing queue is the connection filling its own bottleneck: TCP Veno's test); such samples kept
  coming for 1.5 s (a slow-start overshoot is one burst); and envelopes waited at some point in that second. The
  client applies this to its own connections; the relay applies it to its side and tells the client with an empty
  capsule (nothing is sent on a path without such loss). After 30 s without either, every joined connection is
  retired without losing an envelope: the client ends the request body, the relay answers with an end capsule,
  the client closes. A clean path therefore keeps one connection.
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

The runs were split by what the host needs, not by what the rows need: the lossy upload cells (a few hundred
packets a second) ran with an idle-priority busy loop on each CPU, the download and clean cells without. On this
guest an idle vCPU wakes late, and the harness, whose void rule was not touched (bridge delivery lag p99 above
0.5 ms), voided five of six low-rate runs without the loops; with them the high-rate cells void instead. Every
kept run passed the harness's unchanged rule.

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

## 5. Why the gain stops where it does

**Upload** scales with connections because each connection adds one Mathis-bound flow. It is sublinear (about
0.5 Mbit/s per connection at 3 %, against 0.86 for one) because past a few connections the carrier is no longer the
limit: the one inner TCP flow is. Measured on an 8-connection upload (`explore/logs/04-*`, one-second samples): the
session's send queue was empty in 9 of 10 samples, so the connections were waiting for the inner flow, not the
reverse. The inner flow sees no loss but a round trip of about 0.8 s, most of it head-of-line wait: with eight Reno
connections at 3 % loss one of them is nearly always in recovery or a retransmission timeout, and in-order delivery
waits for it. The inner CUBIC leaves slow start early (HyStart, at 58–140 packets in the samples) and then grows on
its time-based curve, so a 25 s transfer spends its first 10–15 s below the carrier's capacity. More connections
raise the ceiling; they do not shorten that ramp.

**Download** stops at about 11–12 Mbit/s for any connection count from 2 up (7–8 for one). The relay's BBR
connections have capacity to spare (their bandwidth estimates summed to 32 Mbit/s on a 20 Mbit/s path); the inner
flow from the origin is the limit, for the same reason plus the relay queue's CoDel, whose interval follows the
carrier's round trip (100–150 ms) while the inner flow needs its own (300–400 ms) to answer a drop. Loosening it
and enlarging the resequencer's hold gave +5 to +20 % at n=3 with overlapping intervals (`explore/09`, `10`); not
adopted.

**Consequence, stated plainly.** A tunnel that carries the app's TCP inside one ordered stream cannot match a proxy
that terminates it: VLESS with a BBR server downloads at 18.2 Mbit/s here at 3 % loss, Solomon 优先TCP with any
number of connections at about 12. Striping leads on the upload, where every TCP tool is bound by the phone's
kernel, and leads on the download only against VLESS on a default (Reno/CUBIC) server. Closing the download gap
means terminating TCP on the TCP carrier too (TCP-TERM's "the HTTP/2 carrier follows"). `docs/roadmap/TCP-TERM.md`
sets that aside because "the outer TCP already recovers carrier loss, so the inner TCP sees delay, not loss"; the
measurements here say the delay alone costs 35–60 % of the line rate at 3 % loss (argued from measured figures; the
terminated TCP carrier itself was not built in this track). Terminated streams would need exactly the ordered
striping built here to get past one flow on the upload.

## 6. What did not work (measured, n=3 unless said)

| Variant (8 connections, 3 % loss) | upload | download | reading |
|---|---|---|---|
| resequencer, hole timeout 1.5 s (adopted) | 3.35 | 9.6–11.2 | |
| no resequencer (deliver as it arrives) | 1.38 | 2.7 | the old objection holds: the inner TCP takes reordering as loss |
| hole timeout 100 ms | 1.29 | 4.7 | releasing early is reordering too |
| hole timeout 300 ms | 3.34 | 9.3 | equal to 1.5 s within noise |
| batch of one envelope per write | 3.50 | 10.5 | no gain |
| per-connection unsent low-water 2 KB (20 s windows) | 3.84 vs 4.00 | 11.8 vs 12.4 | no gain |
| + repair across connections after 100 ms | 2.92 | 11.9 | a third of all envelopes were sent twice: at 3 % loss a hole older than 100 ms is the normal state, and the copies cost upload capacity |
| relay CoDel target 50 ms / 500 ms (quick) | 3.95 / 3.98 vs 4.06 | 11.8 / 12.5 vs 11.2 | no upload effect; download within noise |

**The first adaptive rule regressed the clean path** (n=10, `explore/11`): "grow while the kernel retransmits
0.5 % with envelopes waiting, or receives 0.5 % out of order" opened 2 to 6 connections on the clean 20 Mbit/s
path, because a Reno flow that fills a bottleneck retransmits about 1 % there by its own doing, and the relay's
BBR overshoots at start. Upload 15.67 [15.21, 16.12] against 16.19 [16.08, 16.30] for the shipped carrier: −3 %,
plus the connection pattern on a path that needs none. The rule of §2 (queue test, persistence, the relay judging
its own side) replaced it; with it the clean path stayed on one connection in every validation run.

`explore/01`–`05`, `09`, `10`. The first quick runs (10 s windows) understate everything that depends on the inner
flow's ramp; the 20 s runs are the ones to read.

One exploration (`explore/08`) measured the plain carrier by mistake: after the move to NEG the engine did not ask
for striping (a parser-only field was used as the condition). Its four rows are four more n=3 samples of the
shipped carrier's download at 3 % loss (6.8–8.5 Mbit/s). The fix is in the build the n=10 runs use, and every
striped row's scorecard shows `stp` among the granted positions.

## 7. Cost

*(CPU per GB and peak RSS from the cost cell: being measured.)*

Bytes: nothing while the session has one connection. With more, 4 bytes per envelope (0.3 % of a full one), one
TLS handshake per joined connection (resumed from the session cache), and one HTTP/2 request and response.

Memory (argued from the code, to be checked against the cost cell): per joined connection two TLS record buffers,
the HTTP/2 connection's buffers, a 64 KiB capsule reader and three goroutines, about 150–200 KB; the resequencer
holds at most 1 MB by its bound (the high-water mark in the 3 % runs was below 100 KB on the upload, and up to
0.97 MB on a 20 Mbit/s download: the bound is sized for that); the repair ring is empty while repair is off. Six
connections: about 1 MB over the plain carrier plus up to 1 MB held, inside the Network Extension's budget.

## 8. What an observer sees

Measured with the Adversary Lab's classifiers on TLS records captured by a loopback proxy
(`TestTCPStripeObserver`, 我们自己的分类器，不代表审查系统; smoke run n=6–8 per arm so far, the n=40 run follows):

- **Fixed N** (connections opened at once): told from the plain carrier with AUC 1.00 on every feature set. The
  connection count alone does it.
- **Adaptive, clean path**: one connection, the plain carrier's bytes. The smoke run's AUC against the plain
  carrier is inside the null's range (plain against plain). Before the move to NEG and the plain-capsules rule the
  same arm was separable with AUC 1.00 from a 17-byte header and 4 bytes per envelope; both are gone.

Argued, not measured:

- **N parallel TLS connections to one address with one SNI** is what an HTTP/1.1 site looks like to a browser (six
  per host), what Chrome does to an HTTP/2 host across network partitions and for WebSockets, and what speed tests
  and multi-part uploaders do. In TLS 1.3 the negotiated ALPN is encrypted, so a passive observer cannot tell that
  these connections speak h2. An active prober that learns the relay speaks h2 and then sees six long-lived
  parallel connections to it has a second-order tell. Hence the proposed cap of 6 for the app; 12 and 16 are
  measured here for the trade-off, not proposed as a default.
- **When it shows**: only on a path that is losing packets while the device is sending or receiving in bulk, for
  the duration of that and 30 s more. A censor that wants to flag it has to watch lossy clients, which is where its
  own measurements are noisiest.
- **Joined connections** resume the TLS session (as a browser's further connections do), carry one request each,
  whose length matches the first connection's request within the HPACK coding of random characters, and open at
  least half a second apart.
- **Per-connection shape**: a joined connection carries a share of the session's records in 4 KB writes; the plain
  carrier coalesces up to 16 KB. Under loss both are dominated by the kernel's small windows. Not measured
  separately.
- **Mitigations not built**: joined connections to a second address or port of the relay (splits the count per
  address); a per-network memory of "lossy" so the first seconds of a bulk transfer need not ramp connections one
  by one; cover on joined connections.

## 9. DESIGN17 §4 rejected striping. What changed.

DESIGN17 §4 (owner decision dd63a5bb): "Striping one device's traffic over several carrier connections … In packet
mode it reorders inner TCP and adds a multi-connection pattern. I8 and the source-port remedy already address
per-flow policers."

That entry rejected striping as an accelerator against per-flow policers, for every user, by default. The reason
to reopen it is narrower and new: on a lossy path where only TCP gets through, the phone's kernel caps one
connection at about 1 Mbit/s and nothing but the connection count can change that; I8 and the source-port remedy do
nothing for random loss.

Both objections were tested rather than argued away:

- *It reorders inner TCP.* True of striping without a resequencer: measured 1.4 against 3.3 Mbit/s up and 2.7
  against about 10 down (§6). With the resequencer the inner flow sees order and delay; no run with the adopted
  settings gave up on an envelope at 1 or 3 % loss (the counters are in the logs).
- *It adds a multi-connection pattern.* True of fixed N (AUC 1.00). The adaptive rule keeps a clean path on one
  connection with today's bytes, and shows the pattern only under measured loss, capped (§8).

The proposal therefore stays inside what PRINCIPLES §4 allows: 实验性, off, negotiated, and inert on a clean path.

## 10. What has to hold in the field

- **The phone's kernel behaves like the lab's Reno at these loss rates.** iOS is CUBIC, which is Reno-like below
  the rates where its cubic term matters. The CUBIC rows (§4) check this on Linux's CUBIC; an iPhone was not
  measured.
- **The loss is random, not a policer or a queue.** Against a per-connection policer more connections also help;
  against a shared bottleneck with a full queue they take share from other traffic and add loss. The adaptive rule
  grows on any loss; it cannot tell the two apart. A guard (stop growing when the retransmission rate rises with
  the connection count) is not built.
- **TCP_NOTSENT_LOWAT bounds what a stalled connection holds.** On Linux a write blocks at the low-water mark. On
  Darwin the option gates writability events and Go's writes do not wait for them, so on iOS the bound is the
  socket's send buffer; a joined connection there should set a small SO_SNDBUF (argued; not measured on Darwin).
- **The relay sees N connections per striping session**: file descriptors and admission slots scale with it
  (`-tcp-stripe` is the bound).
- **h2lite**: the prototype stripes on the x/net HTTP/2 layer only (the default); the h2lite carrier ignores the
  switch.

## 11. To make it a product

1. The lead assigns the NEG position (the prototype uses 41, `stp`, listed in REGISTRY.md §1 as an R18 proposal,
   with its four key-derivation labels in §6).
2. An 实验性 switch in `ExperimentalSet` and a `Config` field in place of the process-wide `SetTCPStripes`; a
   `Stats` field for the connection count.
3. The SO_SNDBUF rule for Darwin; a device check on a real lossy path.
4. Decide the cap (6 proposed) and whether the installer turns `-tcp-stripe` on.

## 12. Files and switches

| | |
|---|---|
| relay switch | `cuven-wg-relay -tcp-stripe N` (0 off; 2–16) |
| client switch | `wg.SetTCPStripes(N)`, `wg.SetTCPStripeAdaptive(bool)`; lab `CUVEN_TCP_STRIPE`, `CUVEN_TCP_STRIPE_ADAPTIVE` |
| lab tuning | `CUVEN_TCP_STRIPE_{HOLE_MS,BATCH,LOWAT,NACK_MS,CODEL_MS,HOLD_KB,LOG}`, `CUVEN_TCP_CLIENT_CC`, `FIELDLAB_VLESS_{SERVER,CLIENT}_CC` |
| code | `core/cuventransport/stripe.go`, `stripe_relay.go`, `stripe_sockopt_*.go`; `core/wg/tcp_stripe.go`; `core/internal/sendq/popsome.go`; `core/netpath/lowat.go`, `labcc_*.go`; `core/cmd/cuven-wg-relay/flags_stripe.go`, `lab_stripe_fieldlab.go`; `core/internal/fieldlab/speed/stripe_lab.go` |
| hooks in shared files | `cuventransport/h2_relay.go` (join route, group in place of the plain conn), `cuventransport/features.go` (`NegStp`), `wg/tcp_carrier.go` (ask, start, relaxed order, lab CC), `wg/tcp_info_*.go` (out-of-order counter), `internal/fieldlab/speed/tunnels.go` (one line), `internal/fieldlab/configs/protocols.go` (rival CC), `README.md` (the flag) |
| tests | `cuventransport/stripe_test.go`, `wg/tcp_stripe_test.go`, `internal/sendq/popsome_test.go`, `wg/tcp_stripe_lab_test.go` (advlab) |
| results | `core/internal/fieldlab/results/r18-robustness-tcp-stripe/` |
