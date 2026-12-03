# Cuven registry

One place for every number, name and budget that more than one lane depends on: wire values, labels, module slots,
matrix rows and the extension's ledgers (ROADMAP16 §1.4 and §1.7, landed in W0). An assignment here is binding. A
lane that needs a new value asks the lead, who adds it here and, where the value lives in code, as a reserved constant
in its owning file, before the lane branches. A value moves from *reserved* to *landed* in the commit that first uses
it on the wire or in a release.

`core/internal/registry` (TestRegistryUnique) parses the tables marked `<!-- table:… -->` below and checks them
against the code: keys and names are unique, the constants in the owning files say the same, today's values exist,
and every `"cuven/…"` or `"EXPORTER-Cuven-…"` string literal in the Go and Swift sources is registered. Edit a table
and its constant in the same commit.

Statuses: **landed** (in use today), **reserved** (assigned, not used yet), **free** (never assigned; ask first).

## 1. Negotiation (WP-NEG; constants: `cuventransport/features.go`, `NegBit`)

Header items. `Cuven-Relay` is frozen as of stage 11: `v`, `tcp`, `takeover`, `cover`, `speed`. `Cuven-Client`
keeps one length per client version (< 256 B): today `v`, `sid`, `cover`; reserved, fixed width, always sent by new
clients: `x=<16 hex>` (the bits below), `cm=<16 hex>` (cover-machine digest, zeros = built-in), `pqe=<8 hex>` (PSK
epoch). Relay items go only in `Cuven-Relay-X` (≤ 512 B, tested with every key at maximum width): `x` (granted bits,
same positions), `hs`, `he`, `v6p`, `hr`, `hops`, `cg`, `tw` (twin address). DESIGN14 P5c's random-length response
header is `Cuven-Relay-P`, outside the 512 B budget. Anything sent before a relay header is seen ships only after the
compatibility matrix proves today's relays unaffected, else only to relays remembered in memory (ROADMAP16 §1.3).

<!-- table:neg -->
| Bit | Name | Item | Owner | Status |
|---|---|---|---|---|
| 0 | — | never assigned: DESIGN15's `pad` was dropped, padding is `shp` or `wsh` | — | reserved |
| 1 | `morph` | D15-I2a morphed first flight | WP-OPEN | reserved |
| 2 | `cw` | D15-I2b WireGuard initiation coalesced with the carrier request | WP-OPEN | reserved |
| 3 | `cmr` | D15 cover-machine runtime (`cm=` stays the digest) | WP-CMR | reserved |
| 4 | `pqr` | D15-I12 post-quantum PSK ratchet | WP-PQ | reserved |
| 5 | `boot` | D14-R1 (D15-I4) QUIC handshake hiding bootstrap | X11 | reserved |
| 6 | `ch` | D15-I13 chain mode | WP-CHAIN | reserved |
| 7 | `hop` | D15-I8 endpoint hopping | WP-HOP | reserved |
| 8 | `tcc` | D15-I14 tunnel congestion control | WP-CC | reserved |
| 9 | `wsh` | D14-P5a relay pads downstream QUIC packets | X6 | reserved |
| 10 | `rot` | D14-P6 rotation-aware takeover ledger | X7 | reserved |
| 11 | `shp` | D12-U6 relay downstream size shaping | N10 | reserved |
| 12 | `prs` | D12-U3c relay-reported path statistics (DataReport envelopes) | N10 | reserved |
| 13 | `rel` | D12-U7 relay half of the release scheduler | N11 | reserved |
| 14 | `bb3` | D17-E4 downlink BBRv3 for this session (relay grants it only once `bbr3.GatePassed`) | WP-CC | reserved |
| 15–63 | — | — | — | free |

## 2. Envelope kinds (constants: `cuventransport/codec.go`, Cover in `cover_codec.go`)

`validPayload` holds the rules per kind and direction; reserved kinds are refused until their lane lands. Version 3
semantics are otherwise unchanged.

<!-- table:kinds -->
| Kind | Name | Directions | Owner | Status |
|---|---|---|---|---|
| 1 | `Data` | both | — | landed |
| 2 | `Probe` | client → relay | — | landed |
| 3 | `ProbeAck` | relay → client | — | landed |
| 4 | `Cover` | both, version 3 only | WP-CMR | landed |
| 5 | `PQInit` | client → relay; split from PQAck so each fits a 1232 B path | WP-PQ | reserved |
| 6 | `PQAck` | relay → client | WP-PQ | reserved |
| 7 | `DataReport` | both: a Data envelope whose padding holds one TLV, only after `prs` (replaces D12-U3c's flag in padding) | N10 | reserved |

DataReport TLVs (constants: `cuventransport/path_report.go`): type 1 is the 27-byte big-endian path report of D12-U3c
(N10, reserved until `prs` is granted). New TLV types are added here before first use.

## 3. Cover body flags (constants: `cover/request.go`)

No new Mix value: DESIGN14 P8 is a built-in CMR machine, and old relays simply never answer a fragment.

<!-- table:coverflags -->
| Flag | Name | Meaning | Owner | Status |
|---|---|---|---|---|
| 0x01 | `FlagRequest` | downstream cover request (9-byte body) | WP-CMR | landed |
| 0x02 | `FlagMachineFragment` | cover-machine definition fragment: seq/total header, ≤ 4 KiB reassembled | WP-CMR | reserved |

## 4. Capsule types

The TCP carrier carries the same capsule format on its stream (X3). Flight-template and bootstrap capsules get their
values from X2 here before first use.

<!-- table:capsules -->
| Type | Name | Owner | Status |
|---|---|---|---|
| 0x00 | `DATAGRAM` (RFC 9297) | — | landed |

## 5. quic-go patches (`third_party/quic-go/CUVEN.md`; owner X2)

Each landed patch has its row in CUVEN.md under the same number and is marked `// Cuven:` in the source.

<!-- table:quicpatches -->
| # | Patch | Owner | Status |
|---|---|---|---|
| 1 | receive queue 1024 DATAGRAM frames | — | landed |
| 2 | per-stream datagram queue 1024 | — | landed |
| 3 | send queue 8 DATAGRAM frames | — | landed |
| 4 | BBRv1 congestion control (`CongestionControlBBR`) | — | landed |
| 5 | `PacketsMissing` | — | landed |
| 6 | path-migration data race | — | landed |
| 7 | client TLS driver | X2 | landed |
| 8 | transport-parameter program (`active_connection_id_limit` allows hop churn) | X2 | landed |
| 9 | CID and Initial shape (its empty-SCID test includes hopping) | X2 | landed |
| 10 | server CRYPTO tap | X2 | reserved |
| 11 | PacketSizePolicy | X2 | landed |
| 12 | careful resume | X2 | reserved |
| 13 | choreography (was "9b") | X2 | landed |
| 14 | monotime pin (tag `sim` only) | X2 | landed |
| 15 | congestion-control bypass (D15-I14; lands after 12) | WP-CC | reserved |
| 16 | server TLS driver for cuventls | X1 | reserved |
| 17 | fork log silence (`SilenceLogs`) | lead | landed |
| 18 | stream-window hook (`AllowStreamWindowIncrease`; stage 11, numbered 7 before W0) | — | landed |
| 19 | congestion-controller interface, `Conn.SetCongestionControl` (D17-E1) | X2 | reserved |
| 20 | `Conn.MaxDatagramPayload` (D17-E2) | X2 | reserved |
| 21–99 | — | — | free |

## 6. Labels: HKDF, HMAC, signature contexts, cache keys and TLS exporters

Every `"cuven/…"` and `"EXPORTER-Cuven-…"` string literal in Go and Swift is one of these, character for character.
A label is never reused for a second purpose (the two enrollment uses of `cuven/enroll/v1 proof` predate this rule
and stay, since saved codes depend on them). DESIGN12 U6's shared trajectory (`cuven/shape`) runs only on HTTPS
carriers: raw UDP has no exporter.

<!-- table:labels -->
| Label | Use | Owner file | Status |
|---|---|---|---|
| `cuven/carrier-session/v1` | HMAC label of the carrier session id | `wg/tunnel.go` | landed |
| `cuven/wireguard-envelope/v1/` | HKDF info prefix, + `client-to-server` / `server-to-client` | `cuventransport/codec.go` | landed |
| `cuven/wireguard-envelope/v2/` | the same, version 2 | `cuventransport/codec.go` | landed |
| `cuven/wireguard-envelope/v3/` | the same, version 3 | `cuventransport/codec.go` | landed |
| `cuven/wireguard-envelope/https3` | HKDF info of the HTTP/3 carrier key | `cuventransport/connect_udp.go` | landed |
| `cuven/wireguard-envelope/h2` | HKDF info of the HTTP/2 carrier key | `cuventransport/h2_carrier.go` | landed |
| `cuven/connect-udp-path` | HMAC label of the CONNECT-UDP path | `cuventransport/connect_udp.go` | landed |
| `cuven/h2-stream-path` | HMAC label of the HTTP/2 stream path | `cuventransport/h2_carrier.go` | landed |
| `cuven/speed-path` | HMAC label of the speed-test path | `cuventransport/speed.go` | landed |
| `cuven/enroll/v1` | HKDF salt of a code's derived values | `cuvenenroll/derive.go`, `DeviceRegistration.swift` | landed |
| `cuven/enroll-kid` | HMAC label of a code's key id | `cuvenenroll/derive.go` | landed |
| `cuven/enroll-path` | HMAC label of the enrollment path | `cuvenenroll/derive.go` | landed |
| `cuven/enroll/v1 proof` | HKDF info of the proof key, and the proof's signed context | `cuvenenroll/derive.go`, `DeviceRegistration.swift` | landed |
| `cuven/enroll/v1 seal` | HKDF info of the seal key | `cuvenenroll/derive.go`, `DeviceRegistration.swift` | landed |
| `cuven/enroll/v1 response` | HKDF info of the response key | `cuvenenroll/derive.go` | landed |
| `cuven/enroll/v1 sealed` | context of the sealed response | `cuvenenroll/derive.go` | landed |
| `cuven/hy2` | session-cache key label, Hysteria 2 profiles | `mobile/engine.go` | landed |
| `cuven/wg/udp` | session-cache key label, WireGuard raw UDP | `mobile/engine.go` | landed |
| `cuven/wg/https3` | session-cache key label, WireGuard HTTPS carriers | `mobile/engine.go` | landed |
| `EXPORTER-Cuven-HTTP3-Authorization` | TLS exporter of the HTTP/3 carrier's authorization | `cuventransport/connect_udp.go` | landed |
| `EXPORTER-Cuven-HTTP3-WireGuard` | TLS exporter of the HTTP/3 carrier key | `cuventransport/connect_udp.go` | landed |
| `EXPORTER-Cuven-H2-Authorization` | TLS exporter of the HTTP/2 carrier's authorization | `cuventransport/h2_carrier.go` | landed |
| `EXPORTER-Cuven-H2-WireGuard` | TLS exporter of the HTTP/2 carrier key | `cuventransport/h2_carrier.go` | landed |
| `EXPORTER-Cuven-Enroll-Authorization` | TLS exporter of enrollment authorization | `cuvenenroll/derive.go` | landed |
| `EXPORTER-Cuven-Enroll-Hello` | TLS exporter of the enrollment hello | `cuvenenroll/derive.go` | landed |
| `EXPORTER-Cuven-Enroll-Proof` | TLS exporter of the enrollment proof | `cuvenenroll/derive.go` | landed |
| `EXPORTER-Cuven-Test` | tests only | `chrometls/chrometls_test.go` | landed |
| `cuven/shape` | HKDF info of D12-U6's shared trajectory seed (HTTPS carriers only) | N5, N10 | reserved |
| `cuven/mirage/v1` | HKDF info of D14-P3's `k_dev` | `mirage/token.go` | landed |
| `cuven/flight` | HMAC label varying D15-I2a's flight per relay (key pin ‖ host) | `wg/opening_morph.go` | landed |
| `cuven/hop` | HKDF info prefix of D15-I8's daily hop secret (+ UTC `YYYYMMDD`) | `netpath/hop.go` | landed |
| `cuven/bulletin` | HKDF info of the endpoint bulletin key (D-27) | WP-BULLETIN | reserved |
| `cuven/bulletin-name` | HMAC label of a bulletin's object name | WP-BULLETIN | reserved |
| `cuven/bulletin-sig/v1` | signature context of bulletins, with their own key id | WP-BULLETIN | reserved |
| `cuven/v4` | HKDF info of D15-I12a's raw UDP post-quantum key | WP-PQ | reserved |
| `cuven/pq-psk` | HKDF info of D15-I12b's PSK' | WP-PQ | reserved |
| `cuven/dns-probe` | HKDF info of D13-C6's probe key `Kp` | `resolver/probe.go` | landed |
| `cuven/tracker-core` | id of the tracker catalogue's licence notice (D13 §10.2) | lead (docs), N4 | reserved |

## 7. Modules (constants: `modules/definitions.go`, `slots`)

Kinds self-register from their kind file's `init` under these slots; only N8 edits the slot table, the order and the
fixed components. The order key orders ModulesList and the exports. Site says where the payload is used. Caps are KiB
of inflated payload in the extension, enforced from W2 at `ModulesActivate` and at import; the extension's total is
≤ 2 MiB compressed and ≤ 4 MiB inflated (KTX). New payload formats need `minCore` 2; BoundsVersion becomes per module
in the manifest (W2).

<!-- table:modules -->
| Order | ID | Kind | Site | Cap KiB | Owner | Status |
|---|---|---|---|---|---|---|
| 10 | `shaper` | model | ext | 56 | N5, N8 | landed |
| 20 | `domain-risk` | model | app | 0 | N6, N8 | landed |
| 30 | `exemption-guard` | ruleset | both | 64 | N8 | landed |
| 40 | `throttle` | params | ext | 32 | N7, N8 | landed |
| 50 | `tracker-core` | ruleset | both | 1024 | D13-MODULE | reserved |
| 60 | `fingerprint` | params | both | 64 | X10 | reserved |
| 70 | `cover-machine` | params | ext | 64 | WP-KINDS | reserved |
| 80 | `flight-profile` | params | ext | 16 | WP-KINDS | reserved |
| 90 | `selfcheck` | model | ext | 64 | WP-KINDS | reserved |
| 100 | `release` | model | ext | 8 | N11 | reserved |
| 110 | `trackerflow` | model | ext | 128 | N12 | reserved |

## 8. Module status reasons (`ListEntry.Reason`; constants: `modules/registry.go`, codes in `modules/errors.go`)

Statuses stay `builtin`, `active` and `fallback`. The optional `reason` says in one stable word why a module does not
use the version it would otherwise use; it is absent when there is nothing to explain. A fallback's reason is the code
of the refusal that caused it.

<!-- table:reasons -->
| Reason | Meaning | Status |
|---|---|---|
| `notInitialized` | refusal code | landed |
| `unknownModule` | refusal code | landed |
| `tooLarge` | refusal code | landed |
| `format` | refusal code | landed |
| `unknownKey` | refusal code: signed by a key the app does not trust | landed |
| `signature` | refusal code | landed |
| `expired` | refusal code | landed |
| `rollback` | refusal code | landed |
| `noIndex` | refusal code | landed |
| `notInIndex` | refusal code | landed |
| `incompatible` | refusal code: needs a newer core | landed |
| `hash` | refusal code: bytes differ from the signed entry | landed |
| `bounds` | refusal code | landed |
| `requiredCase` | refusal code | landed |
| `notStaged` | refusal code | landed |
| `builtin` | refusal code: at or below the built-in version | landed |
| `storage` | refusal code | landed |
| `verify` | verification failed with an error that has no code | landed |
| `locked` | the extension started before the first unlock and uses built-ins (KTX) | reserved |
| `transfer` | the module data did not reach the extension intact (KTX) | reserved |

## 9. Security matrix rows (constants: `modules/definitions.go`, `fixedComponents` and `reservedRows`; N8)

One Go list. The registered modules follow as module rows (§7: `cover-machine` joins when it registers). A reserved
row joins `fixedComponents`, with its group and notes, in the release where its component ships; ModulesList never
shows a row for something that does not exist.

<!-- table:rows -->
| Order | ID | Title | Owner | Status |
|---|---|---|---|---|
| 1 | `certificate-pinning` | 证书固定 | — | landed |
| 2 | `envelope-v3` | v3 信封加密 | — | landed |
| 3 | `post-quantum` | 后量子加密 | — | landed |
| 4 | `fail-closed` | 断开时阻止流量 | — | landed |
| 5 | `always-blocked` | 始终阻止的地址 | — | landed |
| 6 | `prevent-bypass` | 防止应用绕过 VPN | — | landed |
| 7 | `lan-blocking` | 阻止局域网访问 | — | landed |
| 8 | `cover-traffic` | 掩护流量 (the fixed cover engine) | WP-CMR | landed |
| 9 | `local-hardening` | 本机加固 | D13-HARDEN | reserved |
| 10 | `tracker-shield` | 追踪器拦截 | D13-GATE | reserved |
| 11 | `encrypted-resolver` | 加密解析 | D13-RESOLVE | reserved |
| 12 | `mirage` | Mirage | X4 | reserved |
| 13 | `pq-forward-secrecy` | 后量子前向安全 | WP-PQ | reserved |
| 14 | `chain-mode` | 链路模式 | WP-CHAIN | reserved |
| 15 | `tunnel-cc` | 隧道拥塞控制 (NewReno · 断路器 · BBRv3 · 自动; D17-E7) | WP-CC | reserved |

## 10. Engine slots (`mobile/engine.go`, ROADMAP16 decision 7; N8)

Fixed by the W0 SEAM commit; every slot exists, empty slots pass every packet (TestOutboundSlotOrder,
TestInboundSlotOrder).

- **Device → tunnel** (`writeFrom`): shield `Intercept` → packet policy (drops the resolver's addresses, DESIGN13 I7)
  → shield `Outbound` → `synedit` (D17-A5, reserved) → connection tracking (`recordOutbound`) → flow detector (`flows.outbound`) → ACK thinning (X8)
  → `tunnel.WritePacket`. The core's own client stack (`writeCore`) skips `Intercept` and `Outbound`.
- **Tunnel → device** (`deliver`): inbound filter (`admit`) → shield `Divert` (the core stack's replies) → `synedit`
  (D17-A5, reserved) → flow detector (`flows.inbound`) → shield `Inbound` → exemption rewrite (`rewriteInbound`).
- Fillers: D13-CORE-INT (the shield's four hooks and the resolver addresses), X8 (`*ackthin.Thinner`, landed: off by default, 实验性), N5 (policy lines of
  the shaper, if any), D17-A5 (`*synedit.Editor`, `core/internal/synedit`, built; decide wires the slot). WriteBatch
  stays allocation-free (TestWriteBatchDoesNotAllocate).
- D17-A5's pinned constants (`internal/synedit`): `MSSLow4` = 1112 and `MSSLow6` = 1092, the clamped MSS of a device
  SYN or an inbound SYN-ACK (a full-size segment, padded to 16 by WireGuard, fits one DATAGRAM on a 1280-byte QUIC
  path: envelope 1231 ≤ 1238; TestConstantsFit derives them); `FullEnvelope` = 1359 (1280 + 32 + 47), below which a
  direction's limit engages it.
  Changing a value is a new row, never an edit (a site may learn which constant a client uses).

## 11. Ledgers (lead-owned)

The extension's budgets per design, above the baseline B0. B0 is measured first, on the oldest supported iPhone with
诊断 › 扩展资源 (device gate B0, §4 of ROADMAP16); every lane fills its own line with a measurement and a benchmark
against its allotment. Memory in MiB only.

### 11.1 Memory (MiB above B0)

<!-- table:memory -->
| Line | Allotment | Measured | Gate |
|---|---|---|---|
| DESIGN13 | 2.0 | — | fails at 2.0; D13-G4 is this ledger's device check |
| DESIGN12 | 0.5 | — | — |
| DESIGN14 | 0.75 | — | — |
| DESIGN15 | 0.75 | — | — |
| total steady | 4.0 | — | — |
| peak | 8.0 | — | KTX import, P6 overlap, two-stack transitions |
| W0 contracts | 0 | 0 (no new state: empty slots, constants) | — |
| W1 safety | 0 | 0 steady (no new state); `ReadMemory` 56 B in 2 allocations per 监控 reply, garbage at once | — |

Ceilings: `phys_footprint` p99 ≤ 40 MiB; live Go heap ≤ 24 MiB (the core's soft limit is 32 MiB). Rules: no P6
rotation while the capsule fallback is active; utls or cuventls and x/net or h2lite are never both instantiated for
one connection; hop sockets keep default socket buffers until measured. B0: not measured yet (needs a device); since W1
it is read on the device in 诊断 › 扩展资源 (footprint, ledger peak, headroom to the system limit, live Go heap), whose
拷贝 text the owner sends back.

### 11.2 CPU (µs per packet at 平衡, against BENCH7's 36 µs)

<!-- table:cpu -->
| Line | Allotment | Measured | Note |
|---|---|---|---|
| DESIGN13 | 0.5 | — | fast path, U9b counting inside |
| DESIGN12 | 0.3 | — | U1 0.15, U10 0.02 |
| DESIGN14 | 0.5 | — | patch 11, wire policy, ackthin |
| DESIGN15 | 0.4 | — | CMR events |
| reserve | 0.1 | — | — |
| total | 1.8 | — | 5 % of 36 µs |
| W0 contracts | 0 | ≤ 0.003 | empty slots and `quiet()`: BenchmarkEngineWriteBatch/ReadBatch within one standard deviation of 9827cba |
| W1 floor | 0 | 0 | the interim floor costs what the v1 network did (2.1–2.5 µs per upstream envelope, 0 allocs, BenchmarkNeuralTargetSize), only under the opt-in EXP switch; replaced by U1 in W3 |

### 11.3 Data (per direction; `cover/budget.go`, WP-CMR)

One report tags every non-payload byte by source: U1, U5, U6, morph, CMR, P5, P8; the 混淆强度 hint shows its total.
Caps over today: 关闭 0, 平衡 ≤ +4 %, 强 ≤ +12 %. U1 keeps its own β budget (theorem precondition P1), sized inside
the cap. Low Data Mode turns off U1/U5/U6 identity, morph, new machines, P6, P8 and hop probing.

<!-- table:data -->
| Level | Cap over today | Measured |
|---|---|---|
| 关闭 | 0 % | — |
| 平衡 | 4 % | — |
| 强 | 12 % | — |
