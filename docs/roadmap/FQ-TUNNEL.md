# FQ-TUNNEL: per-flow fair queueing in the tunnel (B9, idea 13) — design note

Shield, 2026-12-07. Status: proposal, nothing built. Goal: a bulk transfer sharing the tunnel adds no more than a few
tens of ms to a game, call or page load beside it. Measured by an RPM / latency-under-load cell.

## Where the standing queue is today

- **One `internal/sendq.Queue` per carrier connection**, in front of its writer: the client's HTTPS/3 and TCP carriers
  (`wg/https3.go`, `wg/tcp_carrier.go`) and the relay's per-session HTTPS/3 and H2 queues (`https3_relay.go`,
  `h2_relay.go`).
  - FIFO: 1024 items with one CoDel (RFC 8289) over all of them. The target is 5 % of the smoothed RTT, the interval
    the smoothed RTT.
  - CoDel keeps the queue short, but every flow waits behind the bulk flow's packets. A small flow's packets are also
    CoDel's drop candidates.
- **The queue holds sealed envelopes of WireGuard ciphertext.** The inner 5-tuple is not visible at the queue.

## The blocker: the relay never sees inner flows

The relay forwards WireGuard ciphertext between the client and the WireGuard server (kernel `wg0`, the same host when
installed by `cuvenctl`). WireGuard hides the inner header, so the relay's downlink queue cannot be classified by
inner flow. That is the direction where downloads run. "Classify by the inner 5-tuple before sealing" works only where
the plaintext exists:

| side | plaintext at | can classify |
|---|---|---|
| client upstream | the app's TUN packet, before wireguard-go encrypts | yes |
| server downstream | the WireGuard server's `wg0` egress (kernel), before encryption | yes, in the kernel |
| relay downstream (today's ask) | — | **no** |

## Proposal

**U — client upstream (1–2 days, `wg/` and `internal/sendq`).** Move the queue in front of encryption.

- A fair queue between the TUN ingress (`memoryTUN.inject`) and wireguard-go's `Read`: DRR over a hash of the inner
  5-tuple, or the 3-tuple for fragments and ICMP. Use 1024 buckets with a per-run random key, each with its own CoDel
  (the existing control law, per bucket), within the existing byte cap. New flows go first (the FQ-CoDel sparse-flow
  rule).
- wireguard-go encrypts in TUN-read order per peer, so reordering before encryption is invisible on the wire: nonces
  stay in order and sizes and timing come from the existing padding and cover.
- The carrier's `sendq` must stop being the bottleneck, or the standing queue just moves back there. wireguard-go
  reads from the FQ only while the carrier queue holds less than a small byte budget (≈ 2 × the pacing quantum, or
  about 5 ms at the current rate), with `Written()` as the wake-up.
- No change with a single flow: one bucket behaves like today's CoDel FIFO.
- Experimental row, off by default.

**D — downstream, where downloads run. Three options, for the lead to decide:**

1. **D1, server qdisc (recommended to try first).** `cuvenctl` installs `fq_codel` (or `cake flows`) on `wg0`'s egress.
   It helps only if the bottleneck queue is at `wg0`. Today it is the relay's per-session `sendq` (the carrier is
   slower than loopback). The relay would then keep each session's `sendq` shallow, as in U, and push back.
   - It cannot push back across the UDP socket. The relay can only drop, and dropping at the relay is not per flow.
   - So D1 needs a rate: the relay publishes each session's delivery rate (QUIC's) and the installer shapes each peer
     with a per-peer `cake` class at about 95 % of it.
   - Linux-only and heavy. Measure before building.
2. **D2, flow hint from the server.** A tiny userspace shim beside the kernel WireGuard server sees `wg0` plaintext
   egress and tells the relay each outgoing datagram's flow hash over a local socket. It is our own server, so no new
   wire bytes. Correlating ciphertext datagrams with plaintext packets is fragile (batching, GSO, ordering).
   Not recommended.
3. **D3, TCP-TERM.** With `trm` (标准 only), the relay already terminates TCP per CONNECT stream. It can schedule streams
   fairly (DRR across streams in its writer) and gets most of the win for web and app traffic. Games and calls (UDP)
   stay in the per-session FIFO, behind the bulk flow when the bulk is TCP via trm or other UDP. This is the cheapest
   downlink win, and it rides an already-planned path.

Recommendation: build **U**, measure the RPM cell upstream, and do **D3** where trm runs. Try **D1** only if the
upstream cell shows a large win, because downloads are where users feel it.

## Measurement

- dns's `RPMCell`: bulk in one direction plus a responsiveness probe (small request/response) in parallel. Report
  probe p50/p99 and RPM.
- Arms: Solomon FQ off/on, against WireGuard-1280, n = 3 at 20 Mbit/s with 80 ms and 1 BDP, plus a 4 BDP deep-queue
  path. Upload for U; download for D3 (with trm) and, later, D1.
- Win criterion: probe p99 under upload load at least 30 % lower with FQ on, goodput within 5 %. Otherwise stays off.

## Risks

- **Memory:** buckets allocate lazily, under the same byte cap.
- **Hash key:** one random key per run, never stored or sent.
- **Fingerprinting:** FQ changes only the order of inner packets before encryption. Envelope sizes and timing come
  from the existing padding and cover, so nothing new is visible.
- **Battery:** DRR costs O(1) per packet.
- **Interaction with LOSSY-1:** SeqData numbering happens after the FQ, at sealing, so they do not conflict.

## Result: U parked (2026-12-07)

RPM, n = 1 smoke, sender cubic, 10 s windows (`TestFairQueueRPM`), up / down (down is a control: U does not touch it):

| outer controller, path | FQ off | FQ on | WireGuard-1280 |
|---|---|---|---|
| NewReno, clean 20 Mbit/s 80 ms | 432 / 439 | 440 / 440 | 440 / 440 |
| NewReno, 1 s FIFO | 193 / 270 | 126 / 113 | 100 / 112 |
| BBRv3 upload (lab install), clean | 432 / 439 | 480 / 433 | 439 / 439 |
| BBRv3 upload (lab install), 1 s FIFO | 711 / 144 | 471 / 247 | 112 / 112 |

- **No consistent win.** The standing queue is in the path buffer, not in the tunnel. Even with BBRv3 upload, the
  tunnel's own queue never holds enough backlog for per-flow order to matter, and the controls move as much as the
  arms.
- **What helps working latency here is the outer controller:** BBRv3 upload on the 1 s FIFO path gave 711 RPM,
  against 193 with NewReno and 112 for WireGuard. That belongs to the tunnel-CC track.
- **U stays off and unreviewed. D3 is skipped.**
