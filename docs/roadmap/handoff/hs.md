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
  - Footer: 「让 HTTPS/3 通道的 QUIC 握手按浏览器的样子发出。目前的参数还未与真实浏览器的采集比对，只用于测试；未在真实审查或限速网络上验证。若握手失败会自动改用 TCP 通道。」
- 对比测试 (WP-APP): arm A = off, arm B = on, per ROADMAP16 §4 ("Persona QUIC vs stock QUIC").
- 诊断's key-exchange line: `Tunnel.KeyExchange()` is the group the carrier's ServerHello selected, also with the
  switch on (the persona driver reads it from the ServerHello, since uTLS does not report it). When it is 0 (no TLS
  carrier yet, or a group that could not be read), show 「未知」, never 「后量子」 or the previous carrier's value.

## 2. 模型 › 指纹 card (W4, after the `fingerprint` module registers)

The module `fingerprint` (order 60, kind params, site both) appears in ModulesList like the others once registered in W4.
Card title 「握手指纹参数」; notes as in `core/modules/kind_fingerprint.go`. No new fields.

## 3. Not needed

No new persistent storage: the persona session caches are per profile and in memory only.
