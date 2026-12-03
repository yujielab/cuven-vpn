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
