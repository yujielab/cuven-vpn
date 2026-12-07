# Handoff from track app (to the lead: text and docs the app track does not own)

## H-APP-1 实验性功能 and 对比测试 (WP-APP, W2)

**README** (lead):
- `README.md:26`: 隐私与流量 no longer lists 报文大小整形; 通用 gains 实验性功能:
  「隐私与流量（[混淆强度](#流量混淆)、[例外网络](#例外网络)、通知）和通用（外观、实验性功能、隐私说明、开源许可、版本）」.
- `README.md:394`: 「可在「设置 › 隐私与流量」开启「报文大小整形」」 → 「可在「设置 › 通用 › 实验性功能」开启「报文大小整形」」.
- New paragraph (section 实验性功能, suggested after 实验性报文大小整形):
  「「设置 › 通用 › 实验性功能」列出尚在验证的功能，默认全部关闭，效果尚未在实际网络中验证；每项的 ⓘ 说明它的代价、做不到什么，
  以及它在内存里保留什么。其中「对比测试」在你从应用发起连接时轮流使用现状（A）和所选功能（B），两次切换至少间隔 10 分钟，
  按两组分别统计连接、失败、中断、握手时间、TCP 切换和到中继的测速。结果不会上传，需要时点「拷贝结果」自行发送。」

**隐私说明 / 本机保存** (lead owns `PrivacyView.swift`), one sentence:
「对比测试进行时，应用在本机保存一份不进入备份的统计：所测功能的编号、两组的次数、时长与测速结果，以及每组最近一天的、没有本机钥匙串里的随机密钥就无法还原的标记（不含日期）；不含服务器、地址、网站、密钥或时间。结束对比、删除配置或「删除配置和密钥」时连同该密钥一起删除。」

**ROADMAP16 §4** (field A/B protocol): replace 「keeps a per-arm table in memory only」 with 「keeps a per-arm table of
aggregates only (feature id, counts, at most 64 handshake and 64 relay-speed values, day count and a keyed day token, never a date), in one backup-excluded
file with complete file protection, deleted on 结束对比, a deleted configuration and 删除配置和密钥 (lead, 2026-12-02)」.

**StorageManifest** row (H12): lands from the app track once `StorageManifest.swift` (W1 HARDEN-UI) is merged:
Application Support/Comparison.json (FileArea, complete protection, excluded from backup), 「对比测试的统计」,
and its day-token key (KeychainService `dev.cuven.vpn.comparison`, account `day.<bundle id>`, the app's private
group `<team>.<bundle id>`, whenUnlockedThisDeviceOnly — a new accessibility case for StorageInventoryReader), both
removed on 结束对比 / 删除配置和密钥. Also `DefaultsKey(name: "moduleSeqFloor", site: .tunnel, title: "模块索引序号（扩展）",
holds: .setting)` once StorageManifest is on dev (the floor is written only by the extension wiring, which lands
after it).

Device-only check (not run): the day key is stored in `<team>.<bundle id>`, not in the shared group, and a second
copy of the app under another bundle id neither sees nor deletes it.

## H-APP-2 Module seq floor and 对比测试 storage (lead-owned text)

- `README.md:110` (本机只保存…) and `PrivacyView.swift:48`, add: 「隧道扩展另在它自己的偏好设置里保存它用过的最新模块索引序号
  （只是一个数字，用来拒绝旧的模块数据，保留到卸载应用）。」
- `README.md:97` and `PrivacyView.swift:40`, replace the clause that the extension keeps nothing (「这一项被改动，扩展也只会使用
  曾由所有者签名…的版本（可能是已撤销…的旧版本）」) with: 「扩展记住它用过的最新索引序号，比它旧的模块数据整体改用内置版本；
  这一项被改动，扩展也只会使用曾由所有者签名、且不旧于该序号的版本，或者内置版本。」
- H-APP-1's StorageManifest note: the 对比测试 area lists `Comparison.json` and its write file `Comparison.json.tmp`.
- decide.md's N8a line "cleared by 删除配置和密钥" should read "kept until the app is uninstalled".

## Extension wiring still to come (D13-EXT, after W1's provider work merges)

- DONE: `PacketTunnelProvider.begin` calls `MobileExperimentalSet` with `ExperimentalStart.coreArguments` (the arm
  option only on app starts); `experimentsReachExtension = true`.
- 诊断: the extension reports the ids `ExperimentalSet` returned in `TunnelStats` (new optional field), so 密钥交换
  shows 「未知」 while QUIC 握手伪装 is on (hs §1); the U10 meter and U1 channel lines (`LengthMeterText`) read the
  stats fields N8 adds.
- decide's throttle shadow (Stats `ThrottleRuleAgree`, `ThrottleRuleDiffer`): 诊断 lines for agree and differ; the
  「候选…提前识别 n 次」 line (`ThrottleCandidateEarlier`) is held until decide fixes it always reading 0 (lead, 12-03).
- `ErrPostQuantumUnavailable` → 「服务器未完成后量子密钥协商。请关闭「后量子前向安全」或更新服务器。」
- DONE: N8a floor via `MobileModulesImportWithFloor` and `ModuleSeqFloor`; StorageManifest row 「模块索引序号（扩展）」.
  It is kept until the app is uninstalled: the app cannot reach the extension's container and iOS never starts an
  extension whose configuration was removed (decide.md's "cleared by 删除配置和密钥" should read so too).
- 对比测试 accuracy (open): with automatic fallback to Hysteria 2 an arm-B connection runs without a WireGuard-only
  feature yet counts as B. Fix with the TunnelStats field that reports the ids ExperimentalSet returned and the
  carrier used; count B only when the id was active.
- KTX: switch the app's writer and the extension's reader to `ModuleTransfer` together, on tlab's Go API once merged.

## Commits to merge only with their Go side

| Commit(s) | Needs |
|---|---|
| seams in `experimental_{quicpersona,ackthin,pqforward}.go` (one line each, in the file's comment) | hs chrometls; edge ackthin; wire `RawUDPPostQuantum` + `PQPresharedKeyRotation` engine hook. Wiring pq-forward must also feed `KeyExchangeRows.rows(pqEnvelope:pskRotated:)` (MonitorCards), or 监控's 信封 and WireGuard rows understate it: `pqEnvelope` when the raw-UDP envelope exchange (I12a) ran; `pskRotated` only once a PSK rotation (I12b) ran, i.e. an HTTPS/3 profile with the relay's pqr grant, not the switch alone (a raw-UDP-only profile gets I12a but no rotation). The WireGuard text says 「预共享密钥每次连接及每 2 小时以 ML-KEM-768 更换」: the rotation also runs before each connection's first handshake. The row's ⓘ must then cover both carriers (lead, R2 truth audit): 「HTTP/3 通道：每次连接和每两小时为 WireGuard 更换一次预共享密钥（标准 ML-KEM-768）。UDP 通道：每次连接为封装层做一次 X25519 + ML-KEM-768 混合密钥交换。开启后，在完成之前不放行流量。需要服务器支持。」 |
| cherry-pick `1cab213` (报文大小整形 copy as U1) | shape U1 integration |
| cherry-pick `97d3aaf`, `33dbbf1` (例外网络 risk) | shape U2 `mobileexempt.Risk` |
| `CoreFeatures.trackerShield = true` with the provider wiring of shield §1 and `VPNProfile.trackerBlocking` (staged switch; default on, off in profiles without 防止应用绕过 VPN, D-11). `TrackerShield.swift` already follows shield's handoff (6db6f04) | shield merged |
| (done after merge 64500c83, lead: BBRv3 gated) flip `tunnelCCInEngine = true` | hs's upload side (patch 19, `SetUplinkCC`) and the tunnel's `TunnelCC()` report: until then only the downlink request moves and the ⓘ's upload sentence is false |
| `git revert e8ca407f` (Stats.SplitPiecesSent/SplitPiecesReceived/SplitIncomplete: hooks 3b15ada2 stats.go + 740fc8ca stats_test.go, verified on hs af3ff1cd); release with b361279a below | hs's option C (af3ff1cd) on dev |
| `git revert b361279a` (re-cut e3540cdd on today's SessionStatistics.swift: the extension reads MobileStats.splitPiecesSent/splitPiecesReceived/splitIncomplete after capsuleDrops; 诊断's 拆分 parts show. The older 298e600f/969b532a pair is net zero: do not revert 969b532a) | hs's option C commit with SplitPiecesSent/SplitPiecesReceived/SplitIncomplete in netpath.Counters, and my stats.go hook for mobile.Stats |
| `git revert 3b85e641` (唤醒后立即重连's ⓘ: 「唤醒时没有可用网络，则在网络恢复后立即更换通道。」) | agile's pending-wake-redial fix (TestWakeRedialWaitsForNetwork) on dev |
| `git revert fca89c3a` (41ccbc4e, wake(): `verifies = engine.wake() ? true : checkConnection()`; the getter pair 75b87a55/96b0dc8a is net zero, do not revert 96b0dc8a) | agile's 6e0ab16a (Engine.Wake returns "the core asked for a wake redial") on dev; NEVER before: with the old return value it skips every Cuven Solomon probe |
| `git revert b53061a4` (cf2d7493, 握手合并's ⓘ 「…之后（隧道扩展重新启动前）连接该服务器不再合并；第一次连接仍会合并…」 and Memory 「已确认支持或不接受的服务器（最多 16 个）」; dbdeb78f/002df8ca is net zero, do not revert 002df8ca; RelayBit stays none while wg.CoalescesWithoutGrant() is true) | agile's 988fe81d on dev; the lead mirrors the sentence in README:440 |
| `git revert d31f3cf6` (f3c10b9d: the tunnel saves and imports Cuven Solomon's TLS session tickets, DECISIONS.md #7; the Go hooks 986c8999..2a7f7f61 and the keychain item, manifest row and removal 2b4bf45e ship now and are inert without it) | the lead's README:123 and PrivacyView:20 text: replace 「，扩展进程结束时清除，不写入存储。」 with 「；其中 Cuven Solomon 的 TLS 会话票据另在钥匙串中保存一份（只存于本机、不同步，只对应当前服务器和密钥），供扩展重启后的首次连接恢复会话，高安全模式不保存，「删除配置和密钥」时删除；其余在扩展进程结束时清除，不写入存储。」 |
| `git revert 5f87820a` (e6559d2a: SessionStatistics reads `stats.serverIPLikelyBlocked`; 59e8fbd2 (诊断 row, connection card strip, snapshot field) and the stub 49b89e0d ship now and stay inert) | decide's hook 81fe2a1d (core/mobile/stats.go Stats.ServerIPLikelyBlocked) on dev; NEVER before: the gomobile build lacks the property. The README:123 / PrivacyView:20 list of what a stats reply holds gains 「服务器 IP 是否可能被封锁的标记」 (lead's text) |
| (released in 96298531, lead) `git revert 61f1a2e0` (d2b2eacb: the extension writes the 「上次结束」 record; d74ef99b (record, keychain item dev.cuven.vpn.last-stop, StorageManifest row, 诊断 row, removal by 删除配置和密钥) ships now and stays inert) | the lead's privacy review and README/PrivacyView text: 本机保存 gains 「隧道最近一次启动或停止的结果（事件、代码和时间，精确到分钟），供诊断显示；删除配置和密钥时删除」 |
| `git revert 4ed3478e` (d7285182: CorePanic.read calls MobileLastPanic; bc41fbc2 (「上次结束」 shows 「内部错误（已自动重连）· where · time」, frames only in 复制诊断信息) and the stub 8dfffad3 ship now and stay inert. 9ad7c93a/1befc8ea are an obsolete net-zero pair: do NOT revert 1befc8ea) | hs's 0e550bca (MobileLastPanic) on dev; NEVER before: the gomobile build lacks it. The stats-reply contents list (README:123 / PrivacyView:20) gains 「隧道核心最近一次捕获的内部错误报告（不含地址）」 |

## H-APP-3 DESIGN17: 隧道拥塞控制, TCP 分段适配, A7d (W5)

**隧道拥塞控制 (E7, slot 15 `tunnel-cc`).** One picker row in 实验性功能 › 连接
(`core/mobile/experimental_tunnelcc.go`): 「NewReno（默认）」 · 「断路器（实验性）」 · 「BBRv3（实验性）」 ·
「自动（实验性）」. Requires Cuven Solomon on HTTPS/3; excluded in 高安全模式 (locked: 「高安全模式下不可用：始终使用默认算法。」). The configuration saves the choice like a switch id: none for NewReno, otherwise `tunnel-cc-breaker`,
`tunnel-cc-bbr3`, `tunnel-cc-auto`; the core turns on at most one (two saved → NewReno) and holds 对比测试's arm to the
usual rule. The extension maps `ExperimentalSet`'s result to the engine mode (`ExperimentalStart.tunnelCCMode`) and
calls `engine.setTunnelCC(mode)` before every Cuven Solomon start; an error there keeps NewReno and never fails the
connection.

What decide provides (built against it with stubs in `tools/swiftcheck/harness/stubs/CuvenCore.swift`):
- `func (e *Engine) SetTunnelCC(mode int64) error` (int64 like `SetTransportPreference`; gomobile maps `int` to Swift
  `Int`, which the provider's `Int64` would not match): 0 NewReno, 1 断路器, 2 BBRv3, 3 自动; for the next start; ignored
  off HTTPS/3 (decide may also refuse 1–3 in 高安全; the core already never asks there).
- In the same commit: `tunnelCCInEngine = true` in `core/mobile/experimental_tunnelcc.go` (one line, a hook; until
  then the picker is not listed, so the page never offers a choice that changes nothing).
- The 监控 line shows what the engine reports, so 「BBRv3」 before `bbr3.GatePassed` / bbr3 lands must report the
  controller actually in effect (`newreno`), never the choice. 自动's per-network memory must live in the engine or
  session (memory only, never written); the ⓘ says 「不写入存储」.
- `Stats` fields as decide documents them (handoff/decide.md): `TunnelCCUpload`, `TunnelCCDownload` (`"none"` →
  「服务器未启用」, `""` unknown → 「—」), `TunnelCCAutoSwitches`, `TunnelCCFallbacks`. The stub and `CoreStatsValues` use
  these names (cd694c5 reverted).

监控 › 连接 shows 「拥塞控制」 only while the session runs a choice other than NewReno: 「上传 BBRv3 · 下载 服务器未启用」
(「—」 while unknown), footnote 「已选自动 · 切换 2 次 · 回退 0 次」; off HTTPS/3 「仅用于 HTTP/3 通道」.

**TCP 分段适配 (D17-A5).** A switch row (`core/mobile/experimental_segmentfit.go`), 标准 only: requires Cuven Solomon on
HTTPS/3, excluded in 高安全 and 智能 with 「高安全模式和智能模式下不可用：网站可能从分段大小看出你的网络特征，并可能看出你在使用本功能。」. The row's
detail is shortened to one line (「HTTP/3 放不下完整数据报时，新 TCP 连接用较小分段」); the ⓘ starts with the design's
sentence word for word. Comparable (D-31 asks for one field A/B before promotion).
- decide (or edge) fills the seam `setSegmentFit func(on bool)` when the `synedit` slot is wired; the row is listed
  from then on.
- Lead (privacy page, PrivacyView.swift / README): while the switch is on, say 「TCP 分段适配开启时，网站可能看出你的网络允许的
  包长较小（只有一个固定值，不学习也不保存）。」

**A7d (field A/B of the picker).** 对比测试 offers each non-default choice as its own candidate
(「隧道拥塞控制：BBRv3（实验性）」), only while the saved configuration runs NewReno, so arm A is today's behaviour. A run
of a feature that needs HTTPS/3 (the picker's choices, TCP 分段适配) counts a connection (its period, day and handshake)
only once a `cuven.stats.v1` reading shows it on `https3`, and keeps a 中转测速 result only while the connection is on
`https3` (the recorder asks the extension for one reading when the connection comes up and before it keeps a result);
a connection that came up and was never seen on HTTP/3 leaves the table. Days are the existing HMAC(day) tokens.
**No new persisted field:** `Comparison.json` keeps the record of 2026-12-02 (the feature id is a choice id), so no
storage approval is needed. The report says 「只计入在 HTTP/3 通道上的连接」.
- Lead: ROADMAP16 §4's table gains 「隧道拥塞控制」 (arms: NewReno vs one choice; HTTP/3 only; decides promotion),
  replacing DESIGN17's 「TCP 加速」 row, which the owner dropped with A1.

## H-APP-4 追踪器拦截 wired (shield handoff §1–§3); remembered 放行 pinned to the service name

**Extension** (`PacketTunnelProvider`):
- When the saved profile's `trackerBlocking` is on, `begin` makes one `MobileNewShield` per session.
  - Mode: `strict` in 高安全, `smart` in 智能, else `standard`. `dnsInPlace` and `cname` only in 标准 (§1).
  - `sessionHosts`: the servers' addresses and TLS names, the DoH host, the module source host and
    `speed.cloudflare.com` (`ShieldStart`).
  - It applies the saved configuration's `Trackers` pairs as its first control.
- The shield is attached:
  - to every engine before it starts (`setShield`);
  - to the 例外网络 layer (`Bypass.setShield`).
- Its `readBatch` loop starts with the bypass reader, once the routes are installed. It decodes up to the shield's
  queue (256 packets), drops a batch that does not decode, and ends only when `readBatch` throws or the session ends.
- `cuven.stats.v1` carries its report as `privacy` (`TunnelStatsSnapshot.privacy`, counts and catalogue ids only;
  the mailbox seals the same reply, as D-09 allows).
- `cuven.privacy.v1 <control>` applies a control and answers `{"applied","recent","services","revision",
  "pauseSeconds"}`. That is the provider message only; names never go over the 统计中转.
- On stop: detach from the engine and the layer, then `close`.
- If `MobileNewShield` fails, the session runs without blocking, and the report reads `fault`
  (「出现故障，已全部放行」).
- A failed start detaches and closes the shield as stop does.

**App**:
- The `追踪器拦截` row in 设置 › 隐私与流量 is a staged draft field. It defaults per D-11, and carries a 实验 badge
  without 防止应用绕过 VPN.
- `CoreFeatures.trackerShield = true`.
- 监控 has a 隐私报告 card with 「暂停 10 分钟」 and the report page as a sheet.
  - 放行 there is remembered as `{id, name}`, using the name the running shield's catalogue gives the id (from the
    reply's `services`). An id it does not name cannot be remembered.
  - In 高安全模式, 放行 lasts this connection only (`session`) and is cleared when the tunnel goes down.
- `TrackerSettings.allowed` are `{"id","name"}` pairs; nameless or bare-id entries are dropped.
  - `PrivacyControl.allowed` sends the pairs; shield's `Apply` lets a service through only while its catalogue
    names that id the same. That is the enforcement.
  - `reconciled(names:)` only keeps the app's list in step.
- Every control has a revision above every one the shield saw (pause and this connection's 放行 included). The
  model learns the shield's revision from the first reply after a launch or connect. When the tunnel connects (and
  when 监控 shows the card), `refresh` sends the app's state with a fresh revision, so the shield holds what the app
  shows. A 放行 change keeps a running pause.
- Remembered 放行 also survive every settings save: `writeConfiguration` writes `Trackers`.
- The draft's switch follows D-11 (on where 防止应用绕过 VPN is in force) until the user sets the row.

**Tested pure parts** (Tests/TrackerShieldTests.swift): the reader's step (`ShieldReading`: 256 packets delivered,
garbage skipped, stop only on close or another session), what a save carries (`ConfigurationCarry`: Trackers kept),
the connect-time push decision (`PrivacyShieldModel.refreshes`), the reply's revision and pause. **Untested glue**
(device only): the provider's queue hops around `ShieldReading.step`, `writeConfiguration`'s merge of
`ConfigurationCarry.values`, and the `.connected` branch calling `refresh`.

**Order:** C8 steering follows the resolver attached to each engine in either order (shield e1141a4); call
`engine.setShield(shield)` on every engine before it starts.

**Storage (approved by the lead, 2026-12-03):** the app keeps the remembered 放行 in UserDefaults `TrackerSettings` (app
only, `StorageManifest` row 「追踪器放行」: catalogue service ids and names, no site, address or traffic). It is written
into the saved configuration's `Trackers` only while the tunnel is down, as 例外网络's settings are. It is removed
with 「删除配置和密钥」.
- README/隐私说明 (lead): 「你放行的追踪服务（追踪器列表中的编号和名称）保存在本机，供下次连接使用；删除配置时一并删除。」

**Not run:** device gates G1–G4/G9 (handoff/shield.md §5); the report UI on a device.

## H-APP-5 连接前先确认目标 (D17-A2b)

Row `dial-first` (`core/mobile/experimental_dialfirst.go`), 实验性功能 › 连接, off by default, requires the new
condition `hy2` (the saved profile is Hysteria 2; the app sends it with the others). Not excluded in 高安全模式: it
only makes connect() stricter (handoff/dns.md §7). It is an engine switch (no seam): the extension reads it from
`ExperimentalSet`'s result, calls `engine.setDialFirst` before every Hysteria 2 start and sets `"dialFirst"` in
`NewBypass`'s JSON. Comparable. In a smart pair whose primary is Cuven Solomon, the Hysteria 2 alternate runs without
it (the row follows the saved profile's transport).
- Lead: the README sentences in handoff/dns.md §7.

## H-APP-6 DESIGN19 Phase B: device-only glue (not run on Linux)

The decisions are pure and tested (`StartPipeline`, `WakeCheck`, `ExtensionResources`, `KeyExchangeRows`,
`DiagnosticsFacts.ServerName`). The provider code around them compiles in check_main but runs only on a device:

REL-5 提前安装隧道设置 (`early-settings`):
- the preinstall call site in `connect()` after `resolve()` (`StartPipeline.preinstalls`: first attempt of a fixed
  profile, routes not installed);
- `preinstallSettings`' completion: acts only while `earlySettings == .pending`; on failure marks `.failed`, and a
  fail-closed start waiting on it (`failClosedAwaitingSettings`) goes on to install as today;
- both 8 s timers (`StartPipeline.settingsWait`): the connection's `.wait` (guarded by `self.session === session`,
  `session.engine === engine`, `session.awaitingSettings === engine`) and the fail-closed `.awaitEarly` (guarded by
  `self.session === session`, `failClosedAwaitingSettings`). After either fires, a late answer of the early install
  is ignored and the system applies the same settings again;
- `settingsReady` (activates the connection once the early settings are current, instead of installing again);
- `finishFailClosed` (始终开启's fail-closed start using or awaiting the early install);
- `values[automaticFallbackKey]` into `ExperimentalStart.coreArguments(…, fallback:)`, which locks the row with a
  second profile.
Device gate (not run): 20 cold starts per network type; the "during start" leak row.

REL-B 唤醒后立即重连 (`wake-redial`, owned by the core since batch 6): `engine.setWakeRedial` at each Cuven Solomon
engine start, `sleep()`'s `engine.sleep()` before its completion, `wake()`'s `engine.wake()` before today's probe (also
before the session is ready), and the Solomon-wake counter in `SessionStatistics`. The core's `Stats.Wakes` and
`Stats.WakeRedials` (agile, next batch) are to replace that counter and fill 对比测试's 「唤醒后重连」 row.
Device gate (not run): wake-to-first-byte (Solomon only).

COST-A 扩展资源: 「空闲时发出的包」, 「Go 垃圾回收」 and 「CPU 时间」 read on a device only (the hold on
`Stats.IdlePacketsSent` was released with agile's counter in batch 6).

## Re-sign field fix (mirror v2): README and PrivacyView text for the lead

README line 124, replace the whole bullet with:
- 为兼容重签名，钥匙串中另存一份 VPN 配置（服务器地址、端口、证书指纹和开关、通知与追踪器放行设置、例外规则、统计中转密钥，以及凭据的引用），删除配置和密钥时删除。隧道扩展只在 iOS 交给它的配置缺少服务器设置时读取这份副本（App 和隧道扩展被签成同一个 App ID 时会发生），且只在连接开始时读取一次。若签名使用带通配符的钥匙串组，用同一证书签名的其他应用能读到这份副本，包括例外规则中的域名和统计中转密钥（和连接凭据一样）；它们改动过的副本会被拒绝，因为 VPN 配置中记录了整份副本的摘要，隧道不会使用。此模式下 iOS 拒收应用与隧道扩展之间的消息：监控、当前协议和通知确认经统计中转，例外规则和通知设置的改动在重新连接后生效。

PrivacyView, the sentence 「为兼容重签名，钥匙串中另存一份 VPN 配置（…），删除配置和密钥时删除；若签名使用带通配符的钥匙串组，用同一证书签名的其他应用也能读到这份副本（和连接凭据一样）。」 becomes:
「为兼容重签名，钥匙串中另存一份 VPN 配置（服务器地址、端口、证书指纹和开关、通知与追踪器放行设置、例外规则、统计中转密钥，以及凭据的引用），删除配置和密钥时删除；若签名使用带通配符的钥匙串组，用同一证书签名的其他应用能读到这份副本，包括例外规则中的域名（和连接凭据一样），改动过的副本会被拒绝；此模式下例外规则和通知设置的改动在重新连接后生效。」
And in the same paragraph, 「例外网络的规则保存在应用的偏好设置、系统 VPN 配置和隧道扩展的缓存中」 → 「例外网络的规则保存在应用的偏好设置、系统 VPN 配置（重签名时另在上述钥匙串副本中）和隧道扩展的缓存中」.
