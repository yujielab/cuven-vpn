# agile → other tracks: UI needs and hook lines

Track **agile** (WP-CMR, WP-HOP, WP-OPEN, WP-KINDS, WP-SEARCH, WP-SELFCHECK plumbing, WP-CC). Everything listed here
is off or 实验性 until its hook lands; nothing below changes today's behaviour by itself.

## UI (app track)

| Where | Copy (Chinese) | Data | Go API |
|---|---|---|---|
| 设置 › 隐私与流量 › 混淆强度, hint line | 「额外流量：上行 x %，下行 y %（其中保活 a %，掩护 b %，填充 c %）」 | per-source bytes and payload per direction | `wg.Tunnel.DataReport()` (`Up`/`Down` by `cover.Source`, `PayloadUp`/`PayloadDown`) |
| 实验性功能 › 新掩护机器 | 「用模块提供的掩护机器代替内置机器（实验性）。预算、上限和延迟仍由固定引擎控制；低数据模式下自动改回内置机器。」 | switch, default off; the module's version | `wg.EnableCoverMachines(bool)`; the module is `cover-machine` (registered after its signed v1 package) |
| 实验性功能 › 端点跳跃 | 「在服务器的 IPv6 地址段或端口段之间切换，应对按端口或按流限速。不能应对整个 IP 被封锁。跳跃地址只保存在内存中。」 (DESIGN15 §9) | switch, default off; shown only when the relay advertises hops | arbiter switch (`arbiter.hopping`), to be exported with the Relay-X hook |
| 诊断 › 限速方式推断（估计） | 「按连接限速 / 按端口限速 / 按地址限速 / 只限速 QUIC / 换端口、换地址和 TCP 都无效 / 未知」 + 「本机估计」 | one label per network, memory only | `mechanism.label()` (exported with the hop hook) |
| 实验性功能 › 握手合并 | 「把 WireGuard 握手和连接请求一起发送，少一个往返。只对已确认支持的服务器使用。」 | switch, default off | `newOpeningScheduler(coalesce, …)` (tunnel hook below) |

## Hook lines needed (owner → lines)

- **wire** `wg/tunnel.go`: create `newOpeningScheduler(cfg.Coalesce, nil)`, set `bind.opening`; when coalescing, run
  `configurePeer` before `connectAny` so the initiation exists before the request flight; pass the scheduler to the
  carrier dials. `cuventransport/features.go`: bits `cw` (2), `cmr` (3), `hop` (7); `cm=` = `cover.Set.Digest()` of
  the set in use, zeros for the built-ins; Relay-X `hs` (hop secret, `netpath.HopSecret`), `he`, `v6p`, `hr`.
- **hs** `wg/https3.go`: after the early probe capsule, `codec.Seal(Data, plan.Initiation)` as one more capsule when
  the plan carries one; `https3Carrier.hop(ctx, hint, target)` calling `netpath.QUICConn.Hop`; patch 15 (I14) after 12.
- **edge** `wg/tcp_carrier.go`: the initiation as the first Data envelope of the request body; relay
  `https3_relay.go`, `h2_relay.go`: after authorize, if the first Data envelope `IsCoalescedInitiation`, forward it,
  then `HoldFlight(ctx, ready)` before writing the 200.
- **app** `core/mobile/experimental.go`: the three switches above.
