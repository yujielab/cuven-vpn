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

## quic-go patch 15 (D15-I14, tunnel congestion control): the interface agile needs from hs

Off unless both ends negotiated `tcc` (NEG bit 8) and the 隧道拥塞控制（实验性） switch is on; NewReno stays the
default, BBR the comparator.

1. **Marking.** A DATAGRAM is *bypass-eligible* when the sender says so per datagram; quic-go cannot see the
   envelope kind (it is encrypted). API: `(*quic.Conn).SendDatagramBypass(b []byte) error`, same limits and errors
   as `SendDatagram`. agile's carrier writer calls it only for inner WireGuard **Data** envelopes (the `sendq` data
   queue); cover, keepers, probes, capsules and every stream frame keep using the normal path.
2. **Which packets skip cwnd.** A packet skips the congestion window only if every frame in it is a bypass DATAGRAM
   (ACK frames may ride along). A packet with any other frame stays under cwnd. Bypass packets are sent Not-ECT and
   are still counted in bytes in flight for loss detection and RTT, but do not block on cwnd.
3. **Pacer.** Bypass packets stay paced, by quic-go's pacer, at `max(1.25 × delivery rate, 2 Mbit/s)`, where the
   delivery rate is bytes acknowledged over the last smoothed RTT (EWMA, gain 1/8). Never a fixed or configured rate
   (no Brutal).
4. **Circuit breaker (RFC 8085 §3.1.10).** Every 1 s interval the patch computes the loss ratio of bypass packets.
   When it is ≥ 10 % for 3 consecutive intervals, bypass is turned off for that connection for 30 s (everything goes
   back under cwnd); after that it may resume, and a second trip within 10 minutes turns it off for the rest of the
   connection. Parameters as exported constants so tests can shorten them.
5. **Observability.** `ConnectionStats` gains `BypassPackets`, `BypassLost`, `BreakerTrips` (counters only).
6. **Config.** `quic.Config.DatagramCCBypass bool` enables the API on a connection; both client and relay set it only
   after negotiation; with it false `SendDatagramBypass` behaves exactly like `SendDatagram`.
7. **Oracle (agile runs it):** BENCH7 goodput and probe delay; Jain fairness against one CUBIC flow ≥ bare WireGuard
   over UDP; an unresponsive inner flood trips the breaker; the throttle controller makes no more false TCP
   switches or migrations in the thr7-exp cells.

### Patch 15 spec additions (after hs's first delivery and the lead's review, 2026-12-03)

- **Separate bypass queue:** bypass DATAGRAMs have their own queue; a cwnd-blocked non-bypass datagram at the head
  of the FIFO never holds them back.
- **Stream and control frames first:** when cwnd allows a non-bypass packet and stream or control frames wait, it
  goes before the next bypass packet; hard bound: no such frame waits longer than one PTO because of bypass traffic.
- **Rate:** 1.0× delivery rate while the path shows queueing (srtt ≥ minRTT + max(minRTT/4, 20 ms)), 1.25× otherwise.
- **Breaker:** also trips on queueing delay ≥ 250 ms for 3 consecutive intervals, and when acknowledgements stop
  (no ACK for bypass packets for 3 intervals counts as 100 % loss). An interval with no bypass datagram sent or
  waiting is clean; one in which bypass datagrams waited while no acknowledgement arrived is lossy (below).
- **Path changes:** the delivery-rate estimate and the breaker's intervals restart on every path migration or hop.
- **Stopped feedback (RFC 8084):** an interval in which bypass datagrams waited while no acknowledgement arrived
  counts as lossy; an interval with no bypass datagram sent or waiting is clean.
- **Eligibility (agile's rule, for the hook on `wg/carriers.go`):** an envelope may take the bypass only if it is a
  `Data` envelope whose WireGuard message is transport data with content (type 4, longer than 32 bytes). WireGuard
  keepalives (type 4, 32 bytes), handshake messages (types 1–3), Probe, Cover and every other kind stay under cwnd.
  The mark is computed where the envelope is sealed and carried into `sendq` with it; the carrier calls
  `SendDatagramBypass` only for marked envelopes, and only while the per-connection WP-CC flag is set.
