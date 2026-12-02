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
