# Handoff: hs (anti-DPI handshake) → app

Track hs, branch `claude/r16-hs`. What the app needs for DESIGN14 P1/P2 (X1, X2, X10).

## 1. 实验性功能 › QUIC 握手伪装（实验性） (W4, D-05)

A switch on the 实验性功能 page, **off by default**. It is not a 传输方式 option.

- Go API (core): `chrometls.SetQUICPersona(on bool)` and `chrometls.QUICPersonaOn() bool`, process-wide, in memory
  only. Please expose them from `core/mobile/experimental.go` (app track), for example `ExperimentalSetQUICPersona(bool)`
  and the getter, and call the setter at tunnel start from the saved switch (the extension process is the one that
  dials). Enrollment and the relay speed test read the same switch in the app process, so set it there too.
- Effect: the HTTPS/3 carrier, enrollment over QUIC and the relay speed test use the persona's QUIC ClientHello (uTLS),
  transport-parameter order and Initial shape. If the persona cannot be applied, the HTTPS/3 attempt fails and the TCP
  carrier takes over; it never falls back to a plain QUIC handshake.
- Residuals (stated, distinguishable from Chromium): the connection ID length, as the footer says; and the first
  Initial is capped at 1200 B (wg/https3.go `quicInitialPacketSize`, as the speed test caps it) where Chromium's is
  larger, so the handshake crosses a 1280-byte path MTU (IPv6's minimum, 464XLAT cellular; the owner's 5G failure,
  TestFieldWANConnect).
- Copy (Chinese):
  - Title: 「QUIC 握手伪装（实验性）」
  - Footer: 「让 HTTPS/3 通道的 QUIC 握手按浏览器的样子发出。参数已与 Chromium 的本机采集比对，但仍能被区分（例如连接 ID 长度），只用于测试；未在真实审查或限速网络上验证。若握手失败会自动改用 TCP 通道。」
- 对比测试 (WP-APP): arm A = off, arm B = on, per ROADMAP16 §4 ("Persona QUIC vs stock QUIC").
- 诊断's key-exchange line: `Tunnel.KeyExchange()` is the group the carrier's ServerHello selected, also with the
  switch on (the persona driver reads it from the ServerHello, since uTLS does not report it). When it is 0 (no TLS
  carrier yet, or a group that could not be read), show 「未知」, never 「后量子」 or the previous carrier's value.

## 1b. 实验性功能 › 数据包大小整形（实验性） (X6, DESIGN14 P5a)

A second switch on the 实验性功能 page, **off by default**, independent of the persona switch.

- Go API (core): `wg.SetWireShaping(on bool)` and `wg.WireShaping() bool`, process-wide, in memory only. Please expose
  them from `core/mobile/experimental.go` and call the setter at tunnel start from the saved switch (extension
  process); carriers dialled afterwards follow it.
- Effect: the HTTPS/3 carrier pads each packet it sends to one of a fixed set of sizes, so several small packets
  combined no longer show their exact total size. Upload only; the relay side is not built. About 2–4 % more upload
  data: about 2 % on typical traffic, more for small packets (TCP ACKs upstream of a download); TCP is unchanged.
- Copy (Chinese):
  - Title: 「数据包大小整形（实验性）」
  - Footer: 「把 HTTPS/3 通道发出的每个数据包补齐到固定的几种大小，使合并发送的数据看不出确切长度。只作用于上传方向，会多用约 2–4% 的上传流量（小数据包较多时偏高）；未在真实审查或限速网络上验证。」
- 对比测试 (WP-APP): arm A = off, arm B = on.

## 2. 模型 › 指纹 card (W4, after the `fingerprint` module registers)

The module `fingerprint` (order 60, kind params, site both) appears in ModulesList like the others once registered in W4.
Card title 「握手指纹参数」; notes as in `core/modules/kind_fingerprint.go`. No new fields.

## 3. Not needed

No new persistent storage: the persona session caches are per profile and in memory only.

## DESIGN17 control engine: patches 19 and 20, the client's tunnel controller (hs, W4)

- **Patch 19, for edge (relay hook, E4) and agile (BBRv3, E3).**
  - `github.com/quic-go/quic-go/congestion` (the fork's public package) defines `Controller`, the optional `SelfPacing` and `BypassExcluding`, and the built-ins `NewReno()` and `BBRv1()`.
  - `(*quic.Conn).SetCongestionControl(c)`:
    - allowed after the handshake is confirmed;
    - at most once per `quic.CongestionControlInterval` (10 s; `quic.ErrCongestionControlTooSoon`);
    - never from the connection's own goroutine.
  - A controller that panics or reports an invalid window or rate falls back to NewReno (`ConnectionStats.CCFallbacks`).
  - BBRv3 should not implement `BypassExcluding` (its samples include the bypass). 「断路器」 is `NewReno()` plus patch 15.
  - The relay calls it right after authorization for the granted controller.
- **agile's BBRv3 on the client:** set `wg.newBBR3` (wg/https3_cc.go) to the bbr3 package's constructor, in a Hook. Until then, BBRv3 uploads with NewReno and `UplinkCCStatus.BBR3Unavailable` is true.
- **Patch 20, for edge's synedit (A5):**
  - `(*quic.Conn).MaxDatagramPayload()`;
  - the HTTP/3 carrier's `maxDatagramPayload()` is the largest envelope one DATAGRAM carries now (after the quarter stream ID and context ID).
- **The client (E4/E7), for decide (自动, E5) and the app (E7):**
  - Each HTTPS/3 carrier connection resolves `Config.TunnelCC` once (自动 through `Config.CCChooser`). wire's NEG bits and the upload controller follow that same answer.
  - After authorization:
    - NewReno changes nothing;
    - 「断路器」 turns on patch 15 for eligible data, in effect only where the relay granted tcc;
    - BBRv3 installs agile's controller.
  - `(*Tunnel).SetUplinkCC(cc)` switches the upload controller of the current HTTPS/3 carrier. It returns:
    - `ErrUplinkCCUnsupported` on TCP/UDP;
    - the fork's 10 s error;
    - `ErrBreakerNotGranted` for 「断路器」 on a carrier whose relay did not grant tcc (asked for only when the carrier connects with 「断路器」; 自动 should choose it at the connection, not mid-connection). The carrier then sends with NewReno, the safe default: a BBRv3 in place is replaced, and the status reports Requested 断路器, InEffect NewReno, Err `ErrBreakerNotGranted`. Only if patch 19 refuses that change (10 s rule) does BBRv3 stay, reported as in effect with that error.
    - A refused change (other than `ErrBreakerNotGranted`, which comes after the fall to NewReno) leaves the controller and the bypass as they were. The next carrier follows the config again.
  - `(*Tunnel).UplinkCC()` returns the requested controller, the one in effect, `BBR3Unavailable`, `CCFallbacks` and `Err` (why the last change did not take effect), for the stats row. In effect is what actually sends: NewReno after a fallback, and 「断路器」 only while the bypass is on.
  - A client that reads the relay's answer before confirming the handshake retries the BBRv3 install until it is confirmed.

## REL-1b 快速恢复连接 (replay-safe 0-RTT resume): plan (hs, DESIGN19 §2.6, owner Q2 「不允许落后」)

实验性, off by default, 标准 only (never 高安全, 智能, or stage B), HTTPS/3 carrier only. Tickets live in memory only: every start after the extension is killed is cold.

**Protocol (v2, 2026-12-03; v1 saved no round trip: its probe waited for the handshake).** Agreed with edge for the relay side.
1. The client resumes with a ticket from its in-memory per-profile cache (`wg/caches.go`) and dials with `DialEarly`. It offers 0-RTT only if the ticket allows early data, so nothing changes until a relay runs with `-early-data` (R1).
2. With 0-RTT keys, phase 1 returns at once. Phase 2 sends the CONNECT-UDP request and the probe capsule as 0-RTT data, using the relay's SETTINGS remembered in memory (quic-go patch 21, c743b98). No datagram is early data. On a network where this relay was reached before (since the process started), the handshake must complete within the race's head start: max(300 ms, 3 × the smoothed RTT last measured to the relay on that network; samples are kept per (relay, network), netpath.Hint.Key). On a network without a sample the bound is the race's head start (`m.headStart()`, as a dial without 0-RTT would wait before TCP; R3: no bound there made a new network with UDP blocked wait for QUIC's own 3 s timeout), so a new network within the head start resumes with 0-RTT, and a slower one loses 0-RTT once (TestHTTPS3FastResumeNewNetwork, TestFastResumeNewNetworkUDPBlocked). This bound is the only mechanism: the race ends as soon as the 0-RTT leg's phase 1 returns and phase 2 has no bound of its own, so without it (R3's mutant: the no-sample bound set to an hour after the head-start assignment) the blocked-UDP case connects over TCP only after about 3.1 s and both tests fail. The cold rerun never dials early (`withoutEarly`), so it cannot recurse. When the bound is missed the connection is closed, the relay's remembered SETTINGS and RTT are forgotten, and the race runs again cold: a 1-RTT QUIC dial, with TCP after the head start, exactly as with the switch off. A slower network than last time (a network change, a lost Initial) costs one attempt (up to the bound) and is never marked QUIC-impaired for it (`errEarlyLate`, TestHTTPS3FastResumeLateForgets; app's review).
3. Early authorization (`cuventransport/connect_udp.go`): `Authorization: Bearer <base64url(nonce ‖ tag)>`, 48 bytes; nonce = 16 fresh random bytes; tag = HMAC-SHA256(K, "cuven/connect-udp-early" ‖ nonce ‖ len32 ‖ Cuven-Client value), K = HKDF-SHA256(relay key, info "cuven/https3-early-authorization"). The 1-RTT form (32 bytes, exporter-bound) is unchanged and tells itself apart by length. There is no early exporter (Go's TLS exposes none, and it would add no replay protection).
4. Early codec: until the handshake completes, the early session's envelopes (the probe and its acknowledgment) use key = HKDF-SHA256(relay key, salt nonce ‖ stream ID, info "cuven/wireguard-envelope/https3-early") (`NewHTTPS3EarlyCodec`), bound to the nonce, which the relay accepts once. **Once the handshake completes, both sides move to the exporter-bound codec** (`NewHTTPS3CodecSession`, as on the 1-RTT path) with `Codec.Upgrade`: the client before it opens anything, the relay when its handshake completes. The early key is opened in a direction only until the peer's first envelope under the session key, and refused after it, so the session is bound to the TLS session for the rest of its life (TestEarlySessionUpgrades, TestHTTPS3EarlyCodecUpgrade).
5. The relay (R1–R3; a 425 leaves the connection's one CONNECT-UDP slot free, so the 1-RTT redo gets 200, TestEarlyNonceOnce; `cuventransport/early_relay.go` by hs for edge, Hooks at the call sites):
   - takes the early form only on a connection whose 0-RTT was accepted (`Used0RTT`); a missing `Used0RTT` or a bad bearer is the decoy, like a wrong key;
   - ticket keys: random, in memory, rotated hourly (also on an idle relay), the previous one dropped after two intervals; never persisted or shared between relay instances (the stamps are monotonic times of this process); a ticket allows early data once and only within 10 minutes of issue (checked when it is unwrapped; a refused ticket still resumes without 0-RTT);
   - the nonce must be fresh (a bounded freshness cache shared by every connection; entries kept 20 min, twice the ticket window, so a ticket young enough for early data is always still remembered; tickets and ticket IDs likewise). A seen nonce or a full cache answers **425 Too Early**, and the client redoes the request in 1-RTT on the same connection;
   - then today's path (claim, join, 200, runSession) with the early codec, so the probe is acknowledged at 0.5-RTT. The admission slot is promoted without waiting for the handshake (`promoteEarly`: the relay key and the single-use nonce stand in for the handshake's address validation); a 1-RTT request still waits as before. No downlink controller is granted to an early session in v1. Before the handshake completes only the first envelope is read, and only if it is the probe (answered by the relay itself; a first envelope of another kind waits too, TestEarlyGateFirstEnvelopeData); later ones wait for the handshake, so nothing that arrived as 0-RTT data reaches WireGuard (TestEarlyHoldsUntilHandshake). A session whose handshake never completes is torn down by the QUIC handshake timeout, releasing its lease, join and slot. carrier_sessions counts it at handshake completion.
6. A rejected 0-RTT (`quic.Err0RTTRejected`) is redone on `Conn.NextConnection` with a new HTTP/3 client and today's 1-RTT authorization and codec.
7. Honest limits:
   - **0-RTT data has no forward secrecy**: its keys come from the resumption secret, so whoever later learns the relay's ticket key (in memory, rotated hourly, lost at restart) could read the early request and probe. Everything after the handshake is as today. The row's ⓘ (app, TestFastResumeClaims) says, and this handoff says the same: 「握手完成前发出的连接请求没有前向保密（不含网页或应用数据）。」 Only the CONNECT-UDP request and the probe capsule are early data; no datagram is.
   - **Coalescing (REL-1a) and 0-RTT**: the client's 0-RTT flight carries only the request and the probe, never a coalesced WireGuard initiation (coalescing is not wired into the HTTPS/3 request flight yet; the opening scheduler's `planFor(kind, relay, zeroRTT)` never returns an initiation for a 0-RTT flight, TestOpeningNeverCoalescesInto0RTT, and agile wires it with that flag). If it ever were early data, a replayed flight would still forward nothing (the nonce cache and single-use tickets; TestEarlyReplayCell's recorded flight carries an initiation for this reason), and WireGuard's TAI64N check refuses a replayed initiation unless its timestamp is newer than the last seen one.
   - After the switch to the exporter-bound codec, the early key is still opened for at most 10 s (room for a 0-RTT probe retransmitted in 1-RTT after PTO backoff on a lossy 300 ms path), and only until the peer's first envelope under the session key. The relay switches the moment it can (on its handshake's completion, or when the first session-key envelope arrives), so the client's first packets are not dropped.
   - With -early-data, any other request (speed test, routes, enrollment, decoy) that arrives on a connection still in its handshake waits for the handshake to complete before it is served, so no handler but the early session acts on replayable 0-RTT data.
   - Replay protection rests entirely on the relay: single-use tickets for early data and the nonce cache. The early bearer itself (nonce + HMAC under a relay-key-derived key, no exporter) protects nothing against replay.
   - An on-path attacker whose copy of a first flight arrives before the original wins the race: its copy gets the session (the original then gets 425 or a rejected 0-RTT and redoes the request in 1-RTT). It can make the relay start that early session before any handshake, which the handshake timeout ends; this is a denial of service an on-path attacker has anyway. Accepted.
   - The single-use ticket set is defence in depth: replay protection rests on the nonce cache, which only key holders can fill (the bearer is verified first). A ticket ID is burnt only for a ClientHello that offers early data (each connection gets its own TLS configuration, which knows its hello); a full set admits the ticket rather than turning 0-RTT off for everyone, and counts it (`earlyTicketCacheFull`; edge's review). The cost: a flight replayed while the set is full can draw an encrypted 425 the replayer cannot read, and replays are then refused by the nonce cache alone (edge's note).
   - promoteEarly marks the slot's address validated before the handshake has (a race-ahead replay from a spoofed address holds per-IP and validated slots until the handshake timeout, 5–10 s, and may evict an unauthorized connection in that bucket). Accepted for 实验性 (edge's review, low).
   - Counters (edge's counters.go, not on dev yet): count an early session's carrier_sessions at handshake completion, and the 425 as carrier_refused. `earlySessions` also counts a race-ahead replay's session.
   - Fingerprint: with `-early-data` the relay's NewSessionTicket carries `max_early_data`, which a relay without it does not (the open fingerprint cell).
   - Ticket ages are monotonic durations since the relay process started (a wall-clock step cannot make an old ticket young).
8. App wording (agreed with app):
   - 「被重放的请求不会转发任何数据」, not "不会建立会话": a replay that arrives before the original is admitted (7, race-ahead).
   - 「距上次连接同一服务器开始不到 10 分钟时」 (earlyWindow).
   - On a missed bound (only on a network where this relay was reached before, and slower than then): the connect is redone the ordinary way, and the network is not marked as TCP-first (TestFastResumeMissReconnectsOverQUIC). The lead lets app drop the 「可能比现在更慢」 caveat.
9. Fail closed: with the persona on (TLS drivers never give 0-RTT keys, patches 7/16), with stage B, with the switch off, or in 高安全 or 智能 (the row's exclusions), the dial is today's.

**Parts.**
| Part | What | Owner |
|---|---|---|
| C1 | quic-go fork patch 21: early extended CONNECT (remembered SETTINGS; a rejected stream is redone in 1-RTT; landed c743b98) | hs |
| C2 | client 0-RTT dial (`wg/https3_early.go`, landed dcb11cb): the switch is `wg.SetFastResume(on bool)` (process-wide, in memory, off). Not with the persona: the row is unavailable with 「QUIC 握手伪装」 on and the ⓘ should say so (TLS drivers never give 0-RTT keys) | hs |
| C3 | early authorization (nonce + HMAC, no exporter) and the early codec (landed e74fbca, 37c8700) | hs (client), edge (relay check) |
| C4 | wg option / 实验性 row 「快速恢复连接」, gated to 标准 | hs (wg), app/decide (row) |
| R1–R3 | relay (`cuventransport/early_relay.go` + call sites, `-early-data`; Hooks 2350c53, edd08b5, edge reviews) | hs for edge |
| M | `core/pqpsk/model/rel1b-early.pv` + 4 mutants (Hook ec097a1; check-models.sh Hook 8cb4a9d), all pass with ProVerif 2.05 | hs for wire |
| G | replay cell: `cuventransport/early_relay_test.go` TestEarlyReplayCell (0 sessions, 0 packets forwarded; same and another address; before and after a restart; shown non-vacuous by disabling both defences). Fingerprint cell with early data: open (needs a Chromium 0-RTT resumption capture; with the persona off the QUIC hello is Go's anyway). Warm connect against TUIC: wire's DESIGN18 fieldlab (W7) | hs, wire |

## HTTPS/3 throughput: capsule loss, items A and B (hs)

Root cause (lead, measured): during PMTUD, and always on a path below 1426/1446 bytes, full-size envelopes go as
DATAGRAM capsules. A slow-start burst of downstream capsules overflowed the client's 64 KiB stream window, and
`SendConnectUDP` silently dropped each capsule that got `ErrWouldBlock`.

- **A, client.** The transport parameters keep advertising today's 64 KiB stream and 256 KiB connection windows,
  or the QUIC persona's own values, so nothing a prober sees changes. At authorization, the CONNECT-UDP stream is
  granted 2 MiB (stream) and 2.5 MiB (connection) at once with quic-go patch 22's `RaiseReceiveWindow`. Auto-tuning
  can then grow them to 4 MiB and 5 MiB. The 2 MiB covers a 2 MiB bandwidth-delay product (200 Mbit/s at 80 ms).
  The maximum covers the device's CPU ceiling (BENCH7: 36 µs per packet, about 280 Mbit/s at 1280 bytes) at about
  115 ms.
- **A, counters.** `cuventransport.SendConnectUDPPath` reports `SentDatagram`, `SentCapsule` or `DroppedCapsule`;
  `SendConnectUDP` is unchanged. The client counts `netpath.Counters.CapsulesSent` and `CapsuleDrops` (via
  Tunnel.Counters), cumulative across carrier swaps.
- **A, memory.** The capsule reader never stalls: it drops when its queue is full. So buffered capsule data is only
  what is held behind a lost packet: about the relay's congestion window (0.2–0.4 MiB at 20 Mbit/s and 80 ms).
  The theoretical worst case per carrier is the connection maximum, 5 MiB (was 1 MiB). With two HTTPS/3 carriers
  overlapping, that is 10 MiB (was 2 MiB): +8 MiB against R4's 11.5 MiB worst-case overlap, so 19.5 MiB in theory.
  REGISTRY §11 is lead-owned; this figure is for the lead to record.
- **A, latency risk.** A capsule that finds window room now waits in the sender's stream buffer instead of being
  dropped. A loss-based inner TCP could queue up to the window before it sees loss (2 MiB at 20 Mbit/s is 0.84 s).
  This needs measuring: RTT under load in shape's cell. A sender-side backlog bound would be a follow-up.
- **A, scope (R3).** A fixes the **download** direction (the client's receive window). Uploads still lose capsules at
  the relay's 64 KiB window until edge's relay raise lands (claude/r16-edge); then `TestHTTPS3CapsuleBurst`'s upload
  half is tightened to 0 drops.
- **A, backlog bound.** Only data never sent counts toward the unsent backlog (`UnsentBytes`, lead decision (i)).
  Lost data waiting for retransmission does not: counted, it turned the outer loss of a PMTUD-phase slow start into a
  burst of 600–950 capsule drops and the tunnel's TCP collapsed (blackhole-1400 upload stuck at about 3 Mbit/s).
- **A, persona.** Because the window is granted after the handshake, it holds with the QUIC persona on too
  (`TestHTTPS3CapsuleBurst` runs both), with no fingerprint change.
- **B, client.** `datagramLimiter.maxEnvelope` uses the connection's live limit (patch 20 `MaxDatagramPayload`) less
  the prefix. It falls back to the learned limit only without one. Padding never pushes an envelope over the room.
- **Edge (relay):**
  - the relay's QUIC receive windows (upstream capsules): the client's `TestHTTPS3CapsuleBurst` logs about 14 of 60
    upstream capsules dropped at today's 64 KiB. Edge raises them with patch 22 before its 200, keeping the advertised
    values;
  - `limitedDatagramWriter` sizing from `MaxDatagramPayload`;
  - relay counters through `SendConnectUDPPath`.
- **App:** `mobile.Stats` can show `CapsuleDrops` (诊断).
- **Tests:**
  - `TestHTTPS3CapsuleBurst`: a loopback relay behind a forwarder that drops UDP payloads over 1300 bytes, with
    20 ms each way. 60 full-size downstream packets arrive whole; on dev, 47 of 60 arrive.
  - `TestHTTPS3PaddingFitsRoom`: at 强, 50 padded 1000-byte round trips send no capsule; on dev, the first one goes
    as a capsule.
  - `TestConnectUDPReportsPath`.

## HTTPS/3 throughput: option C, Split envelopes (hs, DESIGN19; envelope by wire, kind Split 10, NEG `spl` 18)

What it does: on an HTTPS/3 carrier, a Data message too large for the current QUIC DATAGRAM room goes as two Split
envelopes, one DATAGRAM each, instead of a DATAGRAM capsule on the reliable request stream. A loss stays one plain
loss: no head-of-line delay behind it and no stream flow control. Shape (b): piece 0 fills the room and piece 1
holds the rest; both are padded by policy.

- **Negotiation.** The client asks for `spl` on HTTPS/3 unless the lab shape is `SplitOff`. The relay grants it only
  with `-split-envelopes` (default **on** since batch 9; `-split-envelopes=false` turns it off), only on QUIC, and never beside `fec`. The client uses it only on an
  HTTPS/3 carrier whose relay granted `spl` without `fec`. Older relays and clients ignore the bit, so the capsule
  path stays as before (backward compatible).
- **Sender and reassembler** (`cuventransport/split_session.go`). Both are per carrier session (per relay session at
  the relay), so the ids are sequential. Reassembler (R1/R3):
  - a 1024-id window in serial arithmetic, and a far piece costs only itself;
  - candidate confirmation before the window moves: 1 piece ahead, or 8 back plus 1 s of silence;
  - a ring of the 8 most recent completed ids;
  - expiry of min(max(2·srtt, 200 ms), 1 s), at most 32 pending, and len(piece 0) ≥ len(piece 1).

  Replay protection is QUIC's packet numbers; there is no envelope replay window.
- **Relay sizing.** `h3EnvelopeConn.maxEnvelope` takes the live room (`MaxDatagramPayload` less the prefix), never
  above what a refusal taught the writer. Without it, downstream envelopes went as capsules until the first refusal,
  and again every 30 s. The same as item B on the client.
- **Accounting.**
  - A pair's framing (two envelopes, two Split headers, `splitFraming`) is not padding.
  - Received padding is counted per piece.
  - The 混淆 layer is told the wire bytes of every piece since the last completed message.
  - Counters: `SplitPiecesSent`, `SplitPiecesReceived` and `SplitIncomplete` in `netpath.Counters` / `mobile.Stats`
    (app: 诊断).
- **Lab switch.** `wg.SetSplitShape` / `cuventransport.SetSplitShape`: `SplitRoom` (default), `SplitOff` (the capsule
  path) or `SplitEqual` (equal halves). For decide's classifier arms; the app never sets it.
- **Flip (done).** `-split-envelopes` is on by default (README/help; the installer needs no flag; the VPS suite asserts
  the relay offers it by default).
- **Tests:**
  - `TestHTTPS3SplitEnvelopes`: 1300-byte path, 60 full-size packets each way, as Split pairs only, no capsules, no
    incomplete; arms room, room with 混淆 off, equal and off.
  - `TestCarrierSplitGrant`: the grant rules, including a TCP carrier and `SplitOff`.
  - `TestSplitPaddingAccounting`.
  - The reassembler tests and `FuzzSplitReassembler` (60 s).
- **Not run here:** device and field (VPS) runs; the post-wiring fieldlab measurement follows the READY.

## Fork patch 25: unauthenticated closes (owner plan A8, R1 OK)

`quic.Config.IgnoreUnauthenticatedClose`, set by `wg`'s HTTPS/3 client: Version Negotiation packets and Initial-level
CONNECTION_CLOSE frames no longer abort a dial. This raises the bar from one injected packet to a whole injected
handshake; an injector that wins the ServerHello race still aborts it. A genuine Initial-level refusal (a foreign
server, a full queue) now costs `quicHandshakeIdle` instead of failing fast. With the carrier race, TCP starts after
max(300 ms, 3·SRTT), so nothing changes there; a 仅 HTTPS/3 profile waits the full timeout. Cuven's relay never sends
one: it stays silent before the handshake and refuses only after it, authenticated.

## TCP-TERM client (hs, DECISIONS #7, 实验性, off by default; R1 round 1)

- **Mode gate.** `wg.Config.TCPTermination` with `Config.Mode == ModeStandard` only. `Tunnel.SetMode` leaving 标准
  stops splitting at once and resets terminated connections.
- **Routing.** A new TCP connection's SYN goes to a `core/tunnel` netstack (DialFirst); every later segment of that
  flow follows it.
  - A flow whose CONNECT stream is open never expires. Its 2 min linger starts when the stream ends or falls back
    (R1).
  - TCP to port 53 always stays on WireGuard, for every destination: DNS over TCP keeps the tunnel's path. This is
    broader than the design's "not the tunnel's DNS address" and deliberate.
- **Statuses.** 200 splices. 503 re-injects the SYN into WireGuard (`tunnel.ErrFallback`). 403, 502 and anything
  else reset the app's connection.
- **Not in slice 1.** The TCP carrier (HTTP/2) CONNECT.
- **Loss-tolerant outer controller (lead decision).** With `trm` granted in 标准, the HTTPS/3 carrier uploads with
  BBRv3 where it installs, else BBRv1. It is pinned while `trm` lasts. Leaving 标准 returns to NewReno and the
  requested controller, retried past patch 19's 10 s rule.
  - Re-entering 标准 mid-session applies it again only at the next carrier connection (R1 nit).
  - **Persona (R1, not blocking).** BBR's pacing, ProbeBW's ±25 % gain cycle and ProbeRTT every ~10 s are a
    recognizable traffic signature. It appears only while `trm` is granted; the classifier cell gets a `trm`-granted
    arm later.
