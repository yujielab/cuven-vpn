# Handoff from the wire track (WP-NEG, WP-PQ, WP-OPS, WP-CHAIN, WP-BULLETIN)

UI needs for the app track. Every switch here lives on 设置 › 通用 › 实验性功能 (D-05), off by default.

## 后量子前向安全（实验性） — WP-PQ

- Go API: one switch sets both fields: `wg.Config.RawUDPPostQuantum` (raw UDP profiles, I12a) and
  `wg.Config.PQPresharedKeyRotation` (HTTPS profiles, I12b: WireGuard pre-shared key rotated with ML-KEM-768 before
  the first handshake and every 2 h; needs a relay started with `-pq-psk-rotation`, installer `--pq-psk`).
- Behaviour: with the switch on, a raw UDP profile sends nothing but the key exchange until it succeeds; against a
  relay without support the connection fails with `wg.ErrPostQuantumUnavailable`.
- Copy (switch footnote, DESIGN15 §9): 「每次连接和每两小时为 WireGuard 更换一次预共享密钥（标准 ML-KEM-768）。开启后，在完成
  更换之前不放行流量。需要服务器支持。」
- Error text for `ErrPostQuantumUnavailable`: 「服务器未完成后量子密钥协商。请关闭「后量子前向安全」或更新服务器。」
- Honest-claims limit: forward secrecy against a recorder who later learns the QR, keychain or server keys, under
  one assumption (ML-KEM-768). Not against an active attacker who already holds those keys. Never "quantum-proof".
- Known gap (REGISTRY §1, `pqr`): each rotation is a separate, unpadded TCP connection on the carrier's path and
  ClientHello, not yet inside a cover episode (waits on WP-OPEN). The relay side is off by default and the installer
  refuses `--pq-psk` until the formal model and fault-injection gates are green in CI.
- 诊断 › PQ status per layer (TLS · 信封 · WireGuard): 信封 = 后量子（会话密钥） when the raw UDP carrier's codec is a PQ
  session (`Tunnel` will expose it with I12b; ask wire for the getter when the card is built).

## Negotiation (WP-NEG)

- `Tunnel.RelayGranted()` returns the positions the relay granted (`cuventransport.NegSet`, names via `String()`).
  Useful for a 诊断 row 「服务器支持」; items show 「未授予」 when a relay does not grant them.

## 下行整形（实验性，需服务器支持） — WP-NEG client half of D12-U6

- Go API: `wg.Config.DownstreamShaping bool` asks HTTPS relays for NEG bit `shp`. A relay started with `-shape`
  grants it and sizes that session's downstream envelopes with the provable channel; a relay without it, or an old
  relay, grants nothing and the tunnel works as before (TestIntegrationDownstreamShaping). Raw UDP profiles ignore it.
- Switch: its own row on 设置 › 通用 › 实验性功能, 「下行整形」, off by default (ROADMAP16 lists it apart from
  「报文与时序整形」). It takes effect at the next connect.
- Copy (DESIGN12 §9): 「服务器开启后，下行封装按同样的方法加长。旧服务器不支持时显示“未授予”，流量照常。」
- 诊断 row 「下行整形：已授予 / 未授予」 from `Tunnel.RelayGranted().Has(cuventransport.NegShp)`; hide the row while the
  switch is off.

## 失联时获取新地址（实验性） — WP-BULLETIN

- Go API: `bulletin.Watcher{Enabled, FailedFor, Interval, Base: bulletin.BaseURL(ModulesSourceDefault),
  Resolver: <DoH preset>, Verifier: bulletin.NewVerifier(relayKey, trustedKeys)}`; `Endpoints(...)` returns the new
  endpoints. With today's GitHub module source `BaseURL` is empty, so the row should show 「模块源为 GitHub 时不可用」.
- Copy (DESIGN15 §9): 「所有地址都失败若干分钟后，经内置 HTTPS DNS 从所有者的存储（R2）获取签名的新地址。该存储会看到你的 IP。
  默认关闭。」 Privacy page: the R2 host is listed while the switch is on.
- Not wired yet: the endpoint source hook in `wg/carriers_race.go` (WP-HOP) and the DoH resolver (dns track).

## 链路模式 — WP-CHAIN

- Server-side only; the app shows 「经过 2 个中继」 in 诊断 when `RelayFeatures.X.Hops == 2` (granted `ch`).
- Copy (server README, DESIGN15 §9): 「双供应商链路：入口服务器只知道你的 IP，出口服务器只知道访问目标。两家供应商合谋或同时观察
  两端时仍可关联，单个用户没有匿名集。」
