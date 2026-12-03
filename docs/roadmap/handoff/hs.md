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
    - A refused change leaves the controller and the bypass as they were. The next carrier follows the config again.
  - `(*Tunnel).UplinkCC()` returns the requested controller, the one in effect, `BBR3Unavailable`, `CCFallbacks` and `Err` (why the last change did not take effect), for the stats row. In effect is what actually sends: NewReno after a fallback, and 「断路器」 only while the bypass is on.
  - A client that reads the relay's answer before confirming the handshake retries the BBRv3 install until it is confirmed.

## REL-1b 快速恢复连接 (replay-safe 0-RTT resume): plan (hs, DESIGN19 §2.6, owner Q2 「不允许落后」)

实验性, off by default, 标准 only (never 高安全, 智能, or stage B), HTTPS/3 carrier only. Tickets live in memory only: every start after the extension is killed is cold.

**Protocol (v1, 2026-12-03).**
1. The client resumes with a ticket from its in-memory per-profile cache (`wg/caches.go`, already there for 1-RTT resumption) and dials with `DialEarly`. It offers 0-RTT only if the ticket allows early data, so nothing changes until the relay enables it (R1).
2. It sends the CONNECT-UDP request as 0-RTT data, using the relay's SETTINGS remembered in memory from the last connection (quic-go patch 21, landed c743b98). Only the request headers are early data: no datagram and no capsule (no early probe).
3. Early authorization (`cuventransport/connect_udp.go`): `Authorization: Bearer <base64url(nonce ‖ tag)>`, 48 bytes, where the nonce is 16 fresh random bytes and tag = HMAC-SHA256(K, "cuven/connect-udp-early" ‖ nonce ‖ len ‖ Cuven-Client value), K = HKDF-SHA256(relay key, info "cuven/https3-early-authorization"). The 1-RTT form (32 bytes, bound to the TLS exporter) is unchanged and tells itself apart by length. There is no early exporter: Go's TLS stack exposes none, and it would add no replay protection. The session binding comes after the handshake, from the codec (step 5).
4. The relay accepts the early form only on a connection that used 0-RTT, and only:
   - under a ticket key it holds in memory (rotated, never persisted, so every ticket dies with a restart);
   - for a ticket not used for early data before (single-use, checked when the ticket is unwrapped; a reused ticket still resumes, without 0-RTT);
   - for a ticket issued at most 10 minutes earlier (the early-data window);
   - for a nonce not seen before (a freshness cache shared across connections, entries kept for the early-data window, insert-if-absent);
   - within an early-data cap of 16 KiB.
   A failed check is a rejection like a wrong key (no hint that 0-RTT was the reason).
5. The relay may answer 200 at once (0.5-RTT), but an early request creates nothing (no session registration, no takeover of the client's live session, nothing forwarded; at most a discardable upstream socket) until the QUIC handshake completes. Then both sides build the codec from the 1-RTT exporter exactly as today (`NewHTTPS3CodecSession`), so every envelope proves the TLS session. A connection that never completes the handshake (a replayed flight cannot) is dropped with everything it held.
6. The client builds its codec only once its handshake is complete. A rejected 0-RTT (`quic.Err0RTTRejected`) is redone on `Conn.NextConnection` with a new HTTP/3 client connection and the 1-RTT authorization (today's flow, one round trip later).
7. Fail closed: with the persona on (TLS drivers never give 0-RTT keys, patches 7/16), in 高安全 or 智能, with stage B, or with the switch off, the dial is today's.

**Parts.**
| Part | What | Owner |
|---|---|---|
| C1 | quic-go fork patch 21: early extended CONNECT (remembered SETTINGS; a rejected stream is redone in 1-RTT) | hs |
| C2 | client 0-RTT dial: the in-memory ticket cache per profile; uTLS persona driver early data (Chromium sends 0-RTT on QUIC resumption; if uTLS cannot, REL-1b is unavailable with the persona until it can) | hs |
| C3 | early authorization (early exporter) and the probe nonce header | hs (client), edge (relay check) |
| C4 | wg option / 实验性 row 「快速恢复连接」, gated to 标准 | hs (wg), app/decide (row) |
| R1–R3 | relay: Allow0RTT with in-memory ticket keys, the single-use ticket and nonce freshness caches, early data cap, early session with a discardable upstream socket | edge (Hooks or edge commits) |
| M | ProVerif model extended to early data: a replayed ClientHello+early data creates no session and forwards nothing; injective agreement on forwarding after Finished | wire (Hook) |
| G | cells: replay (0 sessions, 0 packets forwarded; same and another address; before and after a relay restart), fingerprint with early data, warm connect against TUIC with its 0-RTT on and off | hs (replay, fingerprint), wire's lab (TUIC) |
