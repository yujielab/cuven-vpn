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
| 实验性功能 › 握手合并 | as shipped in `core/mobile/experimental_coalesce.go` (see 「握手合并 as built」 below) | switch, default off; refused in 高安全模式 | `wg.EnableCoalescing(bool)` |

## Hook lines needed (owner → lines)

- **wire** `cuventransport/features.go`: bits `cmr` (3), `hop` (7); `cm=` = `cover.Set.Digest()` of the set in use,
  zeros for the built-ins; Relay-X `hs` (hop secret, `netpath.HopSecret`), `he`, `v6p`, `hr`. (`cw` landed with
  REL-1a, below.)
- **hs** `wg/https3.go`: `https3Carrier.hop(ctx, hint, target)` calling `netpath.QUICConn.Hop`.
- **app** `core/mobile/experimental.go`: the switches above that are not yet wired.

## 握手合并 as built (D15-I2b, DESIGN19 REL-1a)

- **What it does.** With the switch on, the WireGuard handshake initiation rides in the carrier's request flight:
  on HTTPS/3 as one more capsule after the early probe, on the TCP carrier as the first Data envelope of the request
  body. The relay reads it only after the exporter-bound HMAC check (no forwarding before authorization), so a
  replay without 0-RTT achieves nothing. One round trip is saved on both carriers.
- **First contact coalesces too.** No "confirmed servers only" gate: the old-relay matrix (`wg/oldrelay_test.go`,
  tag `oldrelay`) showed relays from before negotiation handle it as today: caa0d38, c18e88d, and the released
  v0.2.0 (c98f880) and v0.1.1 (e6f2f1d, HTTP/3 only, it has no TCP carrier).
- **No relay code change.** The relay only offers NEG `cw` (2), by default (`cmd/cuven-wg-relay`
  `-coalesced-handshake`); the client asks for it while the switch is on (`core/REGISTRY.md`).
- **Memory.** Relays seen granting `cw`: at most 16, keyed by `sha256(relay key)[:8]` + the endpoint address,
  process memory only; one held initiation at most 4 s. Nothing persisted.
- **Exclusions.** Not with the post-quantum PSK rotation (`pqr`; enforced in `wg/tunnel.go`). Not in 高安全模式
  (`Excludes` high, enforced by `ExperimentalSet`): the first flight gains a capsule of about 200 bytes and leaves a
  round trip earlier, and the opening classifier cell has not measured that. 智能模式 allows it; 高安全 can be
  reconsidered once wire's opening cell shows no extra separability.
- **Figures (loopback with a delay proxy, not field).** Old-relay matrix, 100 ms RTT, median of 3 opens per arm,
  open to handshake: HTTPS/3 318→218 ms and TCP 419→308 ms on caa0d38 and c18e88d; on the releases HTTPS/3 takes
  one round trip more either way (v0.2.0 420→322 ms, v0.1.1 423→321 ms) and TCP matches (v0.2.0 421→310 ms). Perf cell
  (`TestPerfCoalescingConnectTime`, `CUVEN_PERF=1`), 80 ms RTT, median of 10: HTTPS/3 259→179 ms, TCP 339→248 ms.
- **Possible follow-up, not built (lead, 2026-12-03): relay `HoldFlight`.** Holding the relay's 200 until the
  WireGuard response (≤ 5 ms) could merge them into one flight. The round trip is already saved without it, and it
  would restructure edge's session read path, so it is not in this release.

## 闲置时减少心跳 (idle keepers, DESIGN19 COST-5a follow-up): gate status

- Built: wg.EnableIdleKeepers (off by default). Once the tunnel is idle, the keepers' silences widen over a
  randomized 30–120 s ramp to 18–26 s. Then the WireGuard keepalive is the single keeper and the health probe rides
  it. Only inner transport data ends the ramp (a rekey does not).
- Byte gate PASSED at c01a152c. tlab ran n=3 interleaved; Solomon HTTPS/3, 平衡; 600 s idle window; medians:
  - wakes: 534 → 180 per hour
  - idle bytes: 2.36 → 1.27 KB/min
  - radio-on time: 447 → 151 s per 600 s
  - no rekey burst in either arm
- Ships as a listed 实验性 switch, default off (DECISIONS #3): mobile/experimental_idlekeepers.go, refused in 高安全模式.
  Stats.IdleKeeperRamps counts the ramps.
- Default on waits for a device reading: whether NAT bindings survive the 18–26 s keepers on cellular.
- Decision (b), shipped in batch 9: WireGuard handshakes and keepalives do not raise EvIdleEnd. decide's cell found
  no cost from it: both arms scored 1.000 against Chromium idle; with vs without the rekey episode scored 0.983,
  against a null of 0.571. Without the rekey episode, idle records fell by 60 %.

## Reconnect storm guard (R4's hostile-relay audit)

- A recovery after a young carrier death (lived < max(1 s, 4 × SRTT), or no inner data: neither an inner packet the
  client sent nor one wireguard-go authenticated) continues the previous backoff (250 ms … 4 s); anything else, or
  10 s without a recovery, starts at the immediate first attempt. The outage budget counts only time without a
  carrier within one recovery, so neither a storm nor a flaky link fails the tunnel. hy2 does the same (young: lived
  < max(1 s, 4 × SRTT) or nothing proxied for the user).
- Bounds (R4): with no traffic a storm gets one handshake per ~4 s; with the user's traffic flowing, a relay killing
  each carrier after ~1.2 s gets about 0.8 handshakes/s, indistinguishable from a flaky link.
- R4's note: a relay operator who also holds the WireGuard server's keys (the installer runs both on one host) can
  make inner receipts real; the 1 s floor still bounds that to about one handshake per second.

## BBRv3 (D17 E3): gate status

- `bbr3.GatePassed` is false. The relay never grants `bb3`, and the client installs BBRv3 for upload only once it
  is true (`wg/cc_bbr3.go`); until then 「BBRv3（实验性）」 stays listed, uploads with NewReno and reports
  `UplinkCCStatus.BBR3Unavailable`. The E6 lab installs it directly.
- Last E6 run (df99ab7), Mbit/s down/up, NewReno in brackets: clean 80 ms 31.5/31.2 (33.6/32.5) ✗; the lossy cells
  beat NewReno ✓; policer 6.2/5.4 ✗; jitter down 1.7 ✗; Jain up 0.919 below bare 0.931 ✗; **FOCI unresponsive
  (0.78/0.87) ✗**.
- With patch 19's app-limited signal (`OnAppLimited`, now used instead of the adapter's heuristic), one E6 run:
  clean 80 ms down 26.3 (39.9) ✗, up 30.2 (30.5); lossy cells beat NewReno ✓; policer 4.7/5.1 (9.0/10.4) ✗; jitter
  up 4.8 (6.4) ✗; Jain down 0.998 ✓, up 0.912 (NewReno 0.988) ✗; **FOCI down responsive (0.64) ✓, up unresponsive
  (0.74) ✗**. Open: the upload's loss response, the policer, clean 80 ms down.
- GatePassed flips only in a reviewed commit with the full table. Once E6's short cells run in CI, the bbr3 FOCI
  bound is pinned as an expected failure so a fix is noticed.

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
