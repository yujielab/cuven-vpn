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

**What the user sees.** Nothing new. If a stale or replayed module item is refused, the modules it carries show
「已回落」 with reason `rollback` in 诊断与安全 › 模型, as other refusals do. Suggested notice text, already produced
by Go: 「更新索引比已接受的版本旧：模块数据比扩展已用过的旧」.

No other UI changes from N8a. `ModulesList` JSON is unchanged for today's modules.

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
