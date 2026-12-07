# Handoff from track decide to app

## N8a: the extension's module seq floor (W2)

**Go API** (`core/mobile/modules.go`, CuvenCore):

```go
// floor: the value returned at the previous tunnel start, 0 the first time. Returns the floor to keep (never lower).
func ModulesImportWithFloor(blob []byte, floor int64) (int64, error)
```

**What the extension does** (`PacketTunnelProvider`, where it calls `MobileModulesImport` today):

1. Read the stored floor (an `Int64`, default 0).
2. Call `MobileModulesImportWithFloor(blob, floor)` instead of `MobileModulesImport(blob)`.
3. Store the returned value, whether or not an error came back (it never decreases; on a refused blob it is the old
   floor). Errors are handled exactly as today's import errors: the tunnel starts with the modules that passed.

**Where it is stored.** In the extension's own `UserDefaults.standard` (the extension's container), key
`moduleSeqFloor`. Never in the keychain item the blob travels in (`TunnelConfiguration.moduleService`): the floor
must survive a rewrite of that item. It is one number (the seq of the module index the app last accepted): no
site, address, key or traffic content.

- `StorageManifest.swift` (D13-HARDEN): register it as 「模块索引序号（扩展）」, kind number, cleared by
  「删除配置和密钥」 (clearing is safe: the next import sets it again from the blob).

**What the user sees.** Nothing new in the extension's UI: the extension's module statuses do not travel back to
the app, so a refusal there (a stale or replayed item, reason `rollback`) is not shown in 诊断与安全 › 模型. What the
app does show: a version that a newer accepted index no longer lists stays 「已启用」 but gets the notice
「新的更新索引已撤回 vN：连接时改用内置 v1，请恢复内置版本或启用新版本」 and reason `notInIndex`, because the
extension refuses it and uses the built-in version.

No other UI changes from N8a. `ModulesList` JSON is unchanged for today's modules.

## N8a contract for KTX (tlab): `Registry.AdmitWithFloor`

Every transfer format admits packages through one function in `core/modules/export.go`:

```go
type SignedIndex struct{ Index, Sig []byte }          // an index and its detached signature
type ImportPackage struct{ Index SignedIndex; Data []byte } // a package and the signed index that lists it
func (r *Registry) AdmitWithFloor(head *SignedIndex, packages []ImportPackage, floor uint64) (uint64, error)
```

- `head` is the app's last accepted index (KTX: carry it signed in CVMX2). With a head it must verify, no package's
  index may be newer, every package must be listed in it (else that module falls back, `notInIndex`), and a head
  below `floor` refuses everything (`rollback`).
- No head: admitted only when `floor` is 0, and the floor stays 0; with `floor` > 0 and any package, everything is
  refused (`rollback`). The floor comes only from a verified head, never from a manifest or header seq.
- Packages are verified as in v1 (signature, hash, structure, bounds, proofs re-run after authentication, the
  extension's required cases only: app-site cases skipped), within the 4 MiB inflated total; caps per module come
  from `Package.check` (the canonical path: `ParsePackage` refuses an over-cap package).
- Returns the floor to keep (never lower). No packages: built-ins everywhere, the floor rises to a valid head's seq.
- It sets the head the registry re-exports. `ImportWithFloor` (v1 blob) decodes and calls it; KTX's commit should do
  the same and take the floor (`ModulesImportCommitWithFloor`).

## U3(d): throttle shadow lines in 诊断 (W3, ON, display only)

**Go API.** `Stats` (CuvenCore, `Engine.Stats()`) gains three `int64` fields, -1 when the session has no throttle
controller (HY2, raw UDP), 0 before Start:

- `ThrottleRuleAgree`: TCP A/Bs the throttle rule started that found TCP faster;
- `ThrottleRuleDiffer`: those that found TCP not faster;
- `ThrottleCandidateEarlier`: of the agreeing A/Bs, those where the candidate rule (TR1, never acts) suspected the
  throttling at least one window (10 s) earlier.

**UI** (诊断, the 「本次连接」 card or the throttle row; shown only when `agree + differ > 0`):

- 「判别与实测一致 {agree}/{agree + differ}」
- 「候选规则（未启用）：提前识别 {earlier} 次」
- Footnote (small, secondary): 「只统计本次连接中自动比较 QUIC 和 TCP 的结果，只在内存中，断开即清除。」

DESIGN12 calls the second line 「候选模型」; until the U3 classifier ships (W4) the candidate is a re-tuned rule, so
say 规则. Values cross IPC in the existing stats payload; nothing new is stored.

## U4: start prior (W3 code, off; W4 on after D-07)

**Go API** (CuvenCore):

```go
// Before StartWireGuard: true means the first network of the next HTTPS/3 start begins on TCP for two minutes
// (自动 only). state: the stored string, "" the first time.
func CarrierPriorApply(state string) bool
// After Stop: returns the new state to store (six decayed counts per interface class, no names, addresses or times).
func (e *Engine) CarrierPriorRecord(state string) string
```

**Extension.** Only when the setting below is on: read the state (extension `UserDefaults.standard`, key
`carrierPrior`), call `CarrierPriorApply` before `StartWireGuard`, call `CarrierPriorRecord` after `Stop` and store
the result. When the setting is off, call neither, and delete the key.

**Setting** (实验性功能 or 设置 › 通用, app track's choice, after W4 enables it): 「按网络类型选择起步通道」, off by
default. Detail: 「本机按网络类型（无线局域网、蜂窝、有线）记录 6 个逐渐淡化的计数，用来判断某类网络是否经常限速
QUIC，是的话下次先用 TCP 两分钟。不记录网络名称、地址或时间。这是计数，不是神经网络。」

**StorageManifest** (D13-HARDEN): 「起步通道计数」, extension, cleared by turning the setting off and by
「删除配置和密钥」.

## 报文大小整形 mode 1: the provable channel (DESIGN12 U1 stage 1)

`StartWireGuard(…, shaping: 1)` now runs `shaping.Provable` (the default bucket draw post-processed by the provable
channel; the active shaper module's v2 tables, else the built-in ones). It stays 实验性 and fails closed: if its tables
cannot be loaded, `StartWireGuard` returns an error and nothing opens; it never falls back to bucket padding. Mode 0 is unchanged.

**Stats fields** (all for this connection, memory only; the "off" values when shaping is 0 and for HY2):

| Field | Meaning | Off |
| --- | --- | --- |
| `ShaperModel` | `"builtin"` or `"module"`; there is no fallback (fail closed) | `""` |
| `ChannelVersion` | 「内置 v2 · 1721a449」 (the current built-in tables) or 「模块 v2 · …」 (first 8 hex digits of the tables' SHA-256) | `""` |
| `ChannelDraws`, `ChannelLengthened`, `ChannelBudgetEmpty` | upstream choices that reached a table, were lengthened, found the budget empty | -1 |
| `LengthEnvelopes` | envelopes the U10 meter counted (upstream) | -1 |
| `LengthWireLow/High`, `LengthDefaultLow/High` | bits of remaining length uncertainty, with the channel and for default padding | -1 |
| `LengthPadding`, `LengthDefaultPadding` | padding bytes over unpadded bytes, sent and default | -1 |
| `LengthShown` | false below 10,000 envelopes: show 「统计中（已计 N 个封装）」 instead of bits | false |

Before Start, and after a start that failed, every one of these is 0, "" or false: show the rows only while
`ShaperModel != ""`.

`ShaperFallbacks` (asked for in shape's handoff) is not added: a fallback cannot happen. `LengthMeterReading` and
`ShaperChannelStatus` in `LengthMeter.swift` map one to one (`model` is never `"fallback"`). DESIGN12's 「12 级长度」 is the meter's 12 true-length classes, a constant, not
a Stats field; `LengthMeterReading.levels` documents "distinct wire lengths", which is not what the line means, so
show 「· 12 级长度」 or drop it. The example digest in `LengthMeter.swift` should read 1721a449.

**Low Data Mode and expensive paths.** The shaper follows the path's cost: Low Data Mode gives exactly default
padding, an expensive path halves the rate at which the padding budget earns (β/2). NetworkChanged carries the cost
(flags 1 expensive, 2 constrained). For a change the app sees while the tunnel connects or reconnects, or with no other
change of path, call the new `Engine.PathCostChanged(flags int64)` with `NWPath.isExpensive` → 1 and
`NWPath.isConstrained` → 2 (other bits ignored). It applies at once to the running connection and to the next start;
it never blocks. The last cost survives a "no path" report. Only the size shaper follows `PathCostChanged`: cover
traffic and the carrier read the cost from `NetworkChanged`, so keep calling it for every path change as today.

**Module.** The shaper module is renamed 「报文大小整形表」. Its notes state the unmet gate. Only a v2 package's
`channel.cvch` changes what the connection does; while a v1 package is active the built-in tables run. The published v1
index entry keeps its signed title until the v2 publication.

**Copy for `experimental.go` (app's file).** Proposed `Detail` 「按预先算好的随机表加长部分报文；整形表无法加载时连接失败」;
`Info`: shape's switch text, ending with 「在合成负载上，按大小猜中真实长度的最佳命中率为 0.463，未达到 0.43 的目标，所以仍是实验性功能。
整形表无法加载时连接失败。」; `Memory` 「不保留任何数据：只读取内置或已启用的整形表；本次连接的长度统计只在内存中，断开即清除。」

## DESIGN17 E7: 隧道拥塞控制 Engine API (E5 自动 in `core/mobile/ccauto.go`)

**Go API.** `func (e *Engine) SetTunnelCC(mode int64) error`, before `StartWireGuard` (like `SetTransportPreference`):
0 NewReno (default), 1 断路器, 2 BBRv3, 3 自动. Other values and calls after start return an error. HTTPS/3 only.

**Stats fields:**

| Field | Meaning |
| --- | --- |
| `TunnelCCUpload` | the controller sending to the server now: `"newreno"`, `"breaker"`, `"bbr3"`; `""` when unknown (another carrier, no selectable controller yet, before start) |
| `TunnelCCDownload` | the controller the server granted for its direction; `"none"` → show 「服务器未启用」; `""` unknown |
| `TunnelCCAutoSwitches` | 自动's changes this connection; -1 unless 自动 runs (chosen, started, not 高安全) |
| `TunnelCCFallbacks` | connections that fell back to NewReno after a controller broke an invariant; -1 unknown, 0 before start |

**高安全模式.** `StartWireGuard(highSecurity: true)` always runs NewReno and asks the relay for nothing, whatever
`SetTunnelCC` chose; the picker may show the row locked there.

**Status.** Wired end to end. `StartWireGuard` puts the choice in `wg.Config.TunnelCC`/`CCChooser` (wire): the NEG
bits ask the relay for the download controller at each HTTPS/3 connection, and the carrier's own upload controller
starts with it (hs, patch 19). 自动's feed reads agile's `ThrottleView` each second (`Closed` and `Recent` give the new
windows, which no remedy clears; each window is keyed by the network it was measured on; an A/B or TCP-better verdict
brings 自动 to NewReno at once) and keeps the upload controller on 自动's choice for the current network with
`SetUplinkCC`. A 断路器 upload needs the relay's tcc grant on that connection, so it starts at the next connection
the arbiter makes. Stats read the carrier's `UplinkCC` and `RelayGranted`; on TCP or raw UDP the cc fields are ""
and -1. BBRv3 uploads with NewReno until agile's bbr3 controller is registered (`UplinkCCStatus.BBR3Unavailable`).

**自动's key.** The chooser keys 自动's per-network state by the bound path's salted gateway digest,
`ccNetworkKey()` = `currentHint().Network` (the latest NetworkChanged's), not `currentNetwork()` (a SetNetworkIdentity no
path report has taken up yet). The window feed uses the same key. Until they land, the fields read `""`/-1 and 自动 stays NewReno.

**自动 rule.** Fixed, per network (salted gateway digest), memory only:
- Policer signal → NewReno at once.
- Two of the last three windows lossy (≥ 2 %, ≥ 10 lost, either direction) and SRTT ≥ 80 ms → L (断路器 until wire's E6
  table sets it).
- Six clean windows in a row → NewReno.
- At most one change per 10 minutes per network, except the move to NewReno under a policer.

The policer signal (lead, binding): an A/B trial running on the network, a TCP-better verdict in force on it, or the
promoted U3 classifier's policed class. A bare loss suspicion is not one. Wiring follows the agreed interface: wire's
`wg.TunnelCC` and `Config.TunnelCC`/`CCChooser`, hs's `(*Tunnel).SetUplinkCC`; ccauto supplies the chooser.

## Retry discipline (C1/C3/I11)

- `wg.Config.SequentialCarriers` is an UNUSED SWITCH: off by default and set by nothing until a region policy
  exists. When on, the second carrier starts only after the first failed, and AddressRace is ignored.
- At most 6 failed carrier races start in any minute (attemptLimiter in connectAny). A race that connects gives its
  slot back.
- No fingerprint rotation on failures (a single process-wide persona). TCP goes first after QUIC was blocked on the
  network (carrierMemory.impaired), so there is no second store.
