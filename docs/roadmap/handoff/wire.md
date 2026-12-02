# Handoff from the wire track (WP-NEG, WP-PQ, WP-OPS, WP-CHAIN, WP-BULLETIN)

UI needs for the app track. Every switch here lives on 设置 › 通用 › 实验性功能 (D-05), off by default.

## 后量子前向安全（实验性） — WP-PQ

- Go API: `wg.Config.RawUDPPostQuantum` (raw UDP profiles, DESIGN15 I12a, landed). The HTTPS half (I12b,
  WireGuard PSK rotation) will add its own field; the one switch sets both.
- Behaviour: with the switch on, a raw UDP profile sends nothing but the key exchange until it succeeds; against a
  relay without support the connection fails with `wg.ErrPostQuantumUnavailable`.
- Copy (switch footnote): 「每次连接时与服务器用标准 ML-KEM-768 和 X25519 协商新的信封密钥。开启后，在协商完成之前不放行流量；
  服务器不支持时无法连接。WireGuard 本身的预共享密钥轮换（HTTPS 连接）尚在开发中。」
- Error text for `ErrPostQuantumUnavailable`: 「服务器未完成后量子密钥协商。请关闭「后量子前向安全」或更新服务器。」
- Honest-claims limit: on raw UDP this protects the envelope layer against a later leak of the relay key (passive
  recording only); the inner WireGuard stays classical until I12b. Do not write "quantum-proof".
- 诊断 › PQ status per layer (TLS · 信封 · WireGuard): 信封 = 后量子（会话密钥） when the raw UDP carrier's codec is a PQ
  session (`Tunnel` will expose it with I12b; ask wire for the getter when the card is built).

## Negotiation (WP-NEG)

- `Tunnel.RelayGranted()` returns the positions the relay granted (`cuventransport.NegSet`, names via `String()`).
  Useful for a 诊断 row 「服务器支持」; items show 「未授予」 when a relay does not grant them.
