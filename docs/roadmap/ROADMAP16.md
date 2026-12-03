# ROADMAP16 — one implementation roadmap for DESIGN12–15 v2 on top of stage 11

Program lead, 2026-12-02. Inputs: PRINCIPLES, SPEC11, DESIGN12–15 v2, the consistency audit and the dependency graph.
Base: `caa0d38` + stage 11 (`wf11/app` 51446c6), merged to main as **S11.APP** before W0. Where a design and this
roadmap disagree, this roadmap wins (§1). Nothing in any design has run on a device yet.

## 摘要（给所有者）

1. 这是 DESIGN12–15 v2 在第 11 阶段之上的唯一实施路线图。四份设计合计约 200 人周，加上 v1 基础部分、去掉重复工作后约 230 人周；
   原生 QUIC 通道 (P9) 若决定做，另加 8–12 人周。
2. §1 的决定优先于各设计：编号统一加文档前缀（D12-U1、D13-C4、D14-P3、D15-I8）；每个共享文件只有一个负责人；一套协商位；
   一个对抗实验室；一个整数神经网络运行时；一张 quic-go 补丁表；一张模块登记表。
3. 隧道扩展内存：常驻新增合计 ≤ 4 MiB（DESIGN13 2.0、DESIGN12 0.5、DESIGN14 0.75、DESIGN15 0.75），峰值 ≤ +8 MiB，
   总占用 p99 ≤ 40 MiB。先在最旧的受支持 iPhone 上测出今天的基线。
4. 七个阶段，每个阶段结束时应用都可发布、CI 全绿，未过关的功能一律关闭或标为实验性：
   - W0 契约：登记表、共享文件负责人、按模块计的内置版本、隐私接缝。用户无感。
   - W1 安全与诚实：报文大小整形不再发出未填充的报文；README 的 0.68 改为实际部署的数字；本机加固 H1–H5、H8–H10、H12；
     日志静默；中继未配置伪装网站时提示；诊断页显示扩展内存。
   - W2 共享基础设施：协商、对抗实验室、模块分块传递 (KTX)、整数运行时、quic-go 补丁计划、实验性功能页和「对比测试」。
     用户可见：下载时上行包更少（ACK 精简）。
   - W3 第一批大功能：追踪器拦截（连接层）、隐私报告、开启例外网络时 DNS 改为加密、例外网络风险提示、TCP 握手与 Chrome
     一致、连接少一个往返、可证明的报文大小整形（实验性）。
   - W4 第二批大功能：QUIC 握手与 Chrome 一致（最大的抗识别收益）、自研 HTTP/2、普通和智能模式的加密 DNS、仿冒域名防护、
     限速判别模型（实验性）。
   - W5 研究一（全部实验性）：Mirage 探测防护、包与时序整形、连接轮换、端点跳跃、掩护机器、后量子前向安全、拥塞控制。
   - W6 研究二与转正：自研 TLS、Origin Twin、双供应商链路、失联时获取新地址、高安全模式加密 DNS；按你的实地对比结果转正。
5. 需要你决定或提供的事项见 §3（31 项决定、14 项资源）；不回答时一律取安全默认值（关闭或实验性）。最急的三件：W0 前把模块
   私钥离线保存；W1 前提供实验室电脑和测试 iPhone；W2 前确认实验性功能页的位置和内存分配。
6. 只能在真机或实地完成的检查见 §4，每项几步操作；内存数字直接在「诊断 › 扩展资源」读取，个别项需要一台装 Xcode 的 Mac。
7. 底线不变：失败即阻断；高安全模式绝不变弱；旧中继、旧客户端和已保存的二维码继续可用；无遥测；不新增持久保存的网站、
   地址、密钥或流量内容；只有测量过的结论才写进 README。

## 0. How work moves

- **Lanes.** One AI agent per lane, each in its own git worktree (`wf16/<wave>-<lane>`); lanes in a wave own disjoint files.
  Background lanes touch only new directories behind build tags (`advlab`, `sim`, `trackerlab`) and merge when their own
  gate passes, at the latest in the wave named.
- **Lane → merge.** `gofmt -l`, `go vet`, `go test -race -count=1` (touched packages, once `./...`), 60 s fuzzing of new
  parsers, the Linux Swift harness and XCTests, the lane's oracle; the lead merges steward work, then hooks (§1.2), runs an
  adversarial review, and the next wave branches only from a head that is green on macOS CI (ios job, macos-14 arm64).
- **Standard gate (every wave).** The above, plus the compatibility matrix (new client × relays built from `caa0d38` and
  the last two release tags; old client × new relay; saved-QR enrollment; `wg/e2e_test.go`, `failover_test.go`,
  `enroll_e2e_test.go`), the privacy gate on the built IPA (from W1), scorecard no-regression (from W2), the ledgers (§1.7).
- **Shippable.** Each wave ends with a release candidate (IPA, plus a relay build when relay code changed). Anything not
  past its gate is compiled off or sits behind EXP, a mode, NEG or a module version. Field-only claims stay 实验性.

## 1. Binding decisions (override the designs where they conflict)

### 1.1 Names
1. Item ids carry their document: D12-U1…U10, D12-F1…F8; D13-C1…C11, D13-H1…H12, D13-I1…I8, D13-G1…G14, D13-D1…D12;
   D14-P0…P9, D14-R1; D15-I1…I14. Packages keep their names (N1–N13, X0–X11, WP-*, D13-SEAM …). Here D13's resolver
   stages are **RS1–RS5** and D12's re-tuned throttle rule is **TR1**. D12 §3.3's "DESIGN13 G4" means D13-G10.
2. D12's simulator is **Cuven Sim**: `core/internal/sim`, tag `sim`, `core/cmd/cuven-sim`, seam files `*_sim.go`.
   "Twin" means only D14-P3 shape T (= D15-I11, relay flag `-twin-origin`).
3. 「DNS 路径自检」 (D13-C6 probe) and 「流量特征自检」 (D15-I7) are separate items. "BoundsVersion 2" is the module
   schema; D13-D10's limits are "tracker-core limits v2".
4. Handed items follow DESIGN14: D15-I1 = P5b (X3), I3 = P1 (X1, X10), I4 = D14-R1 (X11), I10 = P4b (X5), I11 = P3
   shape T (X4). The Mirage/Twin authenticator is D14-P3's `client_random` token on both carriers; routing never
   depends on replay state; D15-I11's session-id scheme is void. DESIGN15 gets a v3 sync in W0 (audit R1).

### 1.2 Ownership
5. The steward table is the only ownership; there is no glob ownership (`ios/**`, `README.md`). A file not in the table
   is owned, for one wave, by the single lane that edits it; if two lanes need it, the lead names a steward before
   branching.
6. Hooks: the sender commits only the agreed lines, as a separate commit; the steward reviews; the lead merges steward
   work, then hooks in registry order. Until a steward's package starts, the interim steward acts for it.
7. `core/mobile/engine.go` order is fixed by the W0 SEAM commit: `Intercept → policy (drops r4/r6) → Shield.Outbound →
   recordOutbound → flows.outbound → ackthin → tunnel.WritePacket`; `ReadBatch`: `admit → divert core-stack replies →
   flows.inbound → Shield.Inbound → rewriteInbound`. The slots exist as no-ops from W0; X8, D13-CORE-INT and N5 fill them.
8. `core/modules`: kinds self-register in `init` with an order key from the registry; `builtinVersion` is per
   definition. Nobody else edits `definitions`, `moduleOrder` or `fixedComponents`. One `kind_throttle.go` (N8) with
   optional fields (D12 minLost/plan/classifier, D15 hop parameters); `kind_throttle2.go` is dropped; WP-MODKINDS
   becomes **WP-KINDS** (`kind_{covermachine,flight,selfcheck}.go`).

| Shared file or area | Steward | Interim |
|---|---|---|
| `core/mobile/{engine,stats,modules,network}.go`; `core/modules/**` (not the kind files below); `kind_guard.go`; `core/mobilemodules/**`; the PermissionMatrix row list | N8 | lead (W0–W1) |
| `core/mobile/quiet.go`; `core/shield/api.go`; `core/internal/tlshello/**` | SEAM (lead, W0), then D13-GATE (`api.go`), D13-NAMES (`tlshello`, X0 adds `extensions.go`) | — |
| `kind_tracker.go` · `kind_fingerprint.go` · `kind_{covermachine,flight,selfcheck}.go` · `export_v2.go`, `delta.go` | D13-MODULE · X10 · WP-KINDS · D13-KTX | — |
| `cuventransport/{features,features_test,routes}.go`; `cmd/cuven-wg-relay/flags.go` registry | WP-NEG | lead (W0–W1) |
| `cuventransport/{relay,relay_hub}.go` | WP-CHAIN | WP-NEG (W2–W5) |
| `cuventransport/{codec,envelope_v3,keyring}.go`; `wg/tunnel.go` | WP-PQ | lead (W0–W4) |
| `cuventransport/{decoy,https3_relay,https_relay,replay}.go` | X4 | X5 (W1–W4) |
| `cmd/cuven-wg-relay/{main,cert}.go` | X5 | — |
| `core/third_party/quic-go/**`, `CUVEN.md`, `wg/https3.go`, `connect_udp.go`, `enrollclient/dial.go`, dial lines of `core/speedtest/relay.go` | X2 | — |
| `core/chrometls/**`, `core/third_party/cuventls/**` | X1 | — |
| `core/h2lite/**`, `wg/tcp_carrier.go`, `cuventransport/{h2_carrier,h2_relay}.go`, `enrollclient/client.go` | X3 | — |
| `netpath/quic.go`, `wg/carriers_{throttle,supervise,race}.go` (the carrier-change arbiter) | WP-HOP | — |
| `wg/{carrier,carriers,caches,throttle_params}.go`, `core/startprior/**` | N7 | — |
| `core/cover/**` (incl. the data ledger), `wg/obfuscation.go`, `cuventransport/{cover_relay,cover_codec}.go` | WP-CMR | — |
| `wg/opening*.go` (the one opening scheduler), `wg/bind.go`, `cuventransport/flight.go` | WP-OPEN | — |
| `core/shaping/**` except `train`, `channel/solve`; `cuventransport/policy.go`; `hy2/dial.go` | N5 | — |
| `core/shaping/{train,channel/solve}/**`, `wg/perf_record_test.go`, `wg/memory_tun.go` | N2 | — |
| `wg/stats.go` | WP-SELFCHECK | lead (W0–W4) |
| `core/tinynn/**`, `core/internal/detmath` (moved from `shaping/internal`) | N1 | — |
| `core/internal/advlab/{trace,capture,classify,emulate,scorecard}` · `{fingerprint,probe}`, personas | WP-LAB · X0 | — |
| `core/internal/quicinitial/**` · `core/exempt/director.go` · `core/mobileexempt/**`, `core/exempt/clean/**` | D13-QUICINIT · D13-CORE-INT · N6 | — |
| `ios/Tunnel/{PacketTunnelProvider,StatsBoard,SessionStatistics,TunnelMailbox}.swift`; `ios/Shared/{TunnelStats,Mailbox,AppMessageRoute,TunnelConfiguration}.swift` | D13-EXT (lane opens in W1) | — |
| every existing `ios/App/**` file (Settings, Security, Monitor, Home, Panels, Modules) | **UIS**, the UI steward lane run by the lead | — |
| 实验性功能 page files, 对比测试, `core/mobile/experimental.go` · `ios/Shared/AdaptiveTransportSelector.swift` · `ios/Shared/StorageManifest.swift` | WP-APP · N9 · D13-HARDEN | — |
| `README.md`, `PrivacyView.swift`, `modules/README.md`, `dataNotices`, `OpenSourceLicenses.json` | lead (docs steward; lanes hand text) | — |
| `.github/workflows/ci.yml`, `scripts/build-core.sh`, `project.yml`, `core/go.mod`, `go.sum`, `core/vendor/**` (regenerated by the lead after each merge, never hand-edited) | lead | — |
| `scripts/vps/**` | WP-OPS | lead (W0–W4) |

### 1.3 One negotiation scheme (WP-NEG, W2)
9. `Cuven-Relay` is frozen as of wf11: `v, tcp, takeover, cover, speed`. `Cuven-Client` gains three fixed-width items,
   one length per client version, < 256 B: `x=<16 hex>` (bits), `cm=<16 hex>` (machine digest, zeros = built-in),
   `pqe=<8 hex>` (PSK epoch). Relay items go only in `Cuven-Relay-X` (≤ 512 B, tested with every key at maximum width):
   `x` (granted bits, same positions), `hs`, `he`, `v6p`, `hr`, `hops`, `cg`, `tw` (twin address). D14-P5c's
   random-length response header is `Cuven-Relay-P`, outside the 512 B budget.
10. Anything sent before a relay header is seen (D15-I2b coalescing, the D14-P3 token) ships only after the matrix proves
    relays from `caa0d38` and the last two tags behave exactly as today, else only to relays remembered in memory.

### 1.4 Wire and module registry (`core/REGISTRY.md` + constants in the owning files, landed in W0)

| Registry | Assignment |
|---|---|
| NEG bits | 0 reserved (D15 `pad` dropped: padding is `shp`/`wsh`), 1 morph, 2 cw, 3 cmr (bit; `cm=` stays the digest), 4 pqr, 5 boot, 6 ch, 7 hop, 8 tcc, 9 wsh, 10 rot, 11 shp, 12 prs, 13 rel; 14–63 reserved |
| Envelope kinds (`codec.go`) | 1 Data, 2 Probe, 3 ProbeAck, 4 Cover (today); 5 PQInit, 6 PQAck (WP-PQ; split so each fits a 1232 B path); 7 DataReport = a Data envelope whose padding holds one TLV, both directions, only after `prs` (replaces D12-U3c's "flag in padding"). `validPayload` rules per kind and direction; v3 semantics otherwise unchanged |
| Cover body flags | 0x01 request (today); 0x02 machine-definition fragment (seq/total header, ≤ 4 KiB reassembled; WP-CMR). No new Mix value: D14-P8 is a built-in CMR machine; old relays simply never answer |
| Capsule types | 0x00 DATAGRAM (today); flight-template and bootstrap capsules get values from X2 before first use; the TCP carrier carries the same capsule format on its stream (X3) |
| quic-go patches (`CUVEN.md`) | 1–6 today; 7 client TLS driver; 8 transport-parameter program; 9 CID and Initial shape (its empty-SCID test includes hopping; 8's `active_connection_id_limit` allows hop churn); 10 server CRYPTO tap; 11 PacketSizePolicy; 12 careful resume; 13 choreography (was "9b"); 14 monotime pin (tag `sim` only); 15 CC bypass (D15-I14, lands after 12); 16 server TLS driver for cuventls; 17 reserved for fork log silence |
| HKDF labels | `cuven/carrier-session/v1` (today); `cuven/shape`, `cuven/mirage/v1`, `cuven/flight`, `cuven/hop`, `cuven/bulletin`, `cuven/bulletin-name`, `cuven/v4`, `cuven/pq-psk`, `cuven/dns-probe`. Bulletin signatures: context `cuven/bulletin-sig/v1` and their own key id. D12-U6's shared trajectory runs only on HTTPS carriers (no exporter on raw UDP). A test fails on any unregistered `"cuven/…"` literal |
| Modules (id · kind · site · order) | shaper model ext 10 · domain-risk model app 20 · exemption-guard ruleset both 30 · throttle params ext 40 · tracker-core ruleset both 50 · fingerprint params both 60 · cover-machine params ext 70 · flight-profile params ext 80 · selfcheck model ext 90 · release model ext 100 · trackerflow model ext 110. New payload formats need `minCore` 2; BoundsVersion is per module in the manifest |
| Extension caps (KiB, inflated) | shaper 56 · throttle 32 · exemption-guard 64 · tracker-core 1024 · fingerprint 64 · cover-machine 64 · flight-profile 16 · selfcheck 64 · release 8 · trackerflow 128; extension total ≤ 2 MiB compressed / 4 MiB inflated (KTX). Enforced at `ModulesActivate` and at import |
| Matrix rows | one Go list (N8): today's eight (`cover-traffic` = the fixed cover engine) + 本机加固, 追踪器拦截, 加密解析, Mirage, 后量子前向安全, 链路模式, 隧道拥塞控制; module rows add `cover-machine` |

### 1.5 Contradictions settled
11. **Cover** is a fixed engine (client-only budget, yield under load, caps, 20 ms delay cap, CMR interpreter and
    validator); only machine definitions are a module. A client may send machines to the relay only as CMR data checked
    by the compiled validator; they name D12-U1/U6/U7 sources by built-in id and never carry tinynn files.
12. **Sizes** come at run time only from `shaper` (D12 channel tables for U1/U5/U6). D14 persona size tables are
    descriptive targets (selector training, P0 scores); the `fingerprint` bound gains "or a post-processing of the
    bucket draw of that unit"; D14-P5a stage 1 keeps the D12-U1 channel.
13. **Delay**: one decision in `cover/delay.go` (`ReleaseSource`, WP-CMR); source D12-U7 when on; ≤ 20 ms; 强 only.
14. **Carrier changes**: one arbiter in `wg/carriers_throttle.go` (WP-HOP). Inputs: the D12-U8 table (built-in =
    today's order), D15-I8e's estimate, D14-X7 rotation requests, D12-U3's cap (≤ 2 model-caused remedies per network per
    hour). Hard budget: the relay takeover damper (≤ 3 per minute); a hop and a rotation never share a minute.
15. **Openings**: one scheduler, `wg/opening.go`, for morph, coalescing, cover startup, D14-R1 bootstrap, the I12 KEM
    exchange and P5c first flights.
16. **Shaper default and failure** (audit B4, B5): DESIGN14 defers to DESIGN12. Until D-03/D-04 are answered SPEC11
    §3.2 stands: U1 is opt-in and a failed built-in fails the connection.
17. **Models and blocking** (B1), **on-device adversary score** (B2): owner decisions D-01, D-02. Until answered no
    model takes part in a block and D15-I7 is not built.
18. **`tracker.cvnn`**: one ship gate (D12 rule R plus D13 precision ≥ 0.995); the file lives only in `tracker-core`;
    `domain-risk` reads it through the registry; one byte-based featurizer (`core/internal/namefeat`, N6) for app and
    extension; no cross-module digest case. D12-N4 trains it, D13-LAB supplies labels.
19. **Cloak list**: D13's rule (`cloak.json` covers ≥ 90 % of AdGuard's 78 suffixes; AdGuard-derived entries only for
    gaps, MIT notice while any remains). **C8** refuses DoH hosts from its own list in `tracker-core`, not from
    `exemption-guard`. **Statuses** stay builtin|active|fallback with a new `reason` field (locked, transfer, bounds…).
20. **PQ demand**: only the new 「后量子前向安全（实验性）」 switch fails closed; 后量子加密 never fails against old relays.
21. **README:362** (the 0.68 sentence) belongs to D12 §9; D15 drops its rewrite. One docs steward: the lead.

### 1.6 One lab, one runtime, one sketch, one framer
22. **Lab**: `core/internal/advlab` (tag `advlab`, never linked into a framework). WP-LAB owns trace schema, capture,
    classify, emulate (the single impairment library for Sim, the path simulator and the perf harness) and the
    scorecard; X0 owns fingerprint/probe suites and personas and uses `classify`; N2's recorder writes the advlab trace
    schema; N11/N12 build D12's timing, keystroke, adaptive-attacker and base-rate rows. Capture policy: D14-P0's.
    D13's Tracker Lab (tag `trackerlab`) owns all tracker mining; D12-U9c tools are its plugins on its traces.
23. **Runtime**: `core/tinynn` and `core/tinynn/train` for every learned artifact (D12, D13 ranking and `tracker.cvnn`,
    D15-I6/I7); integer inference only in the extension; D15-I7 uses an integer sketch (site row ≤ 32 inputs, ≤ 2
    layers, ≤ 1 ms, ≤ 64 KiB). `TestShieldImports` allows `core/tinynn` (stdlib-only leaf with its own import test);
    names are normalized by a net-free package or at build time.
24. **Per-flow sketch**: one, in the extension, owned by D13-GATE; D12-U9b is the model on it, D13-C7(b) its rule
    baseline; one user count line. SEAM exposes a verdict-time hook handing over integer features and the keyed hash.
25. **HTTP/2**: `core/doh` uses x/net's Framer and hpack until X3's h2lite client is green, then h2lite's dial-free
    framer. **QUIC Initial**: one opener (D13-QUICINIT); X0 imports it. **Priors**: D12-U4 extends
    AdaptiveTransportSelector; D15-I8e is an input to the arbiter.
26. **cuventls** (X1 stage B) adds a buffer-zeroing option and a DoH-usable client config; patch 16 serves the relay;
    D13 claims "≤ 2 residual TLS records" until stage B ships. `core/speedtest/relay.go` dials through X2's persona dial
    so it carries the Mirage token. X4's QUIC token depends on patch 7.
27. **Bulletin**: `core/bulletin` owns its outside-tunnel transport over core/doh's dial-free framing; its URL derives
    from `ModulesSourceDefault`; the privacy page lists R2 while the switch is on.
28. **KTX**: same service constant `TunnelConfiguration.moduleService` (`dev.cuven.vpn.modules`) with new accounts
    `A.n`, `B.n`, `head`, so `removeAll` and 「删除配置和密钥」 cover both; account `active` stays readable as the v1
    fallback; streaming calls go in `core/mobile/modules.go` and `core/mobilemodules` (N8 hook); `debug.FreeOSMemory()`
    after import; KTX lands before any extension module grows past today's size. Seq anti-rollback in the extension is
    N8a's; the KTX manifest carries seq.
29. **Module cases** are tagged `app` or `both`. Heavy cases (D14 loopback handshake, D13 never-break suite, D12
    exhaustive isolation) run once in the app at activation and the signed hash binds the evaluated bytes; the extension
    checks signature, hash, structure, proof digests and cheap cases only. D13's Lab oracles are CI/release gates.
30. **UI**: live numbers go in one 「本次连接」 card in 监控, checks in 诊断; every EXP switch lives on 实验性功能 (D-05);
    D12-U5 and D14-P5a are one switch 「报文与时序整形」; D14-P9 is an 实验性功能 row, never a fourth 传输方式 option, and is
    never offered against a Mirage-strict relay. D12-U4's key registers in StorageManifest if approved.

### 1.7 Ledgers (lead-owned section of `REGISTRY.md`, MiB only)
31. **Memory.** Baseline B0 on the oldest supported iPhone first (§4). Steady allotments above baseline: D13 ≤ 2.0 (fail
    at 2.0), D12 ≤ 0.5, D14 ≤ 0.75, D15 ≤ 0.75; total ≤ 4.0. Peak ≤ +8 MiB (KTX import, P6 overlap, two-stack
    transitions). Ceilings: phys_footprint p99 ≤ 40 MiB, live Go heap ≤ 24 MiB. No P6 rotation while the capsule fallback
    is active; utls/cuventls and x/net/h2lite never both instantiated for one connection; hop sockets keep default socket
    buffers until measured. D13-G4 is this ledger's device check.
32. **CPU** at 平衡: ≤ 1.8 µs extra per packet (5 % of BENCH7's 36 µs): D13 ≤ 0.5 (fast path, U9b counting inside),
    D12 ≤ 0.3 (U1 0.15, U10 0.02), D14 ≤ 0.5 (patch 11, wire policy, ackthin), D15 ≤ 0.4 (CMR events), reserve 0.1. Each
    lane ships a benchmark against its line.
33. **Data.** One per-direction report in `cover/budget.go` tags every non-payload byte by source (U1, U5, U6, morph,
    CMR, P5, P8); the 混淆强度 hint shows its total. Caps over today: 关闭 0, 平衡 ≤ +4 %, 强 ≤ +12 %. U1 keeps its own β
    budget (theorem precondition P1), sized inside the cap. Low Data Mode: U1/U5/U6 identity, morph, new machines, P6, P8
    and hop probing off.

## 2. Waves

### W0 — Contracts (lead only; no behaviour change)
- **Goal.** One registry, one steward map and the seams every later lane hooks into.
- **Prerequisites.** S11.APP reviewed, merged, macOS CI green; R-01 (key offline); R-03 (main serves `modules/`).
- **Lane LEAD, in order:** (1) `core/REGISTRY.md`, ledgers, reserved constants in their owning files, `TestRegistryUnique`;
  (2) per-definition `builtinVersion`, kind self-registration, status `reason` (all values as today); (3) D13-SEAM:
  `tlshello` → `core/internal/tlshello`, `core/shield/api.go` (incl. verdict-time and flow-close hooks), the
  `engine.go` slots of decision 7 as no-ops, `quiet.go` over mobile, mobileenroll, mobileexempt, mobilespeed and
  mobilemodules (fork silenced with `log.SetOutput(io.Discard)`); (4) errata blocks in DESIGN12–15 (DESIGN15 v3 sync),
  file:line anchors re-based on wf11 (ServerSummaryCard, ServerSheet, CompareCard, `wg/tunnel.go:317`).
- **Gate.** Standard gate; `TestRegistryUnique`; `TestShieldImports`; `log.Writer() == io.Discard` after every exported
  entry; perf cells within noise; ModulesList JSON unchanged apart from the optional field.
- **User sees.** Nothing. **Effort.** ≈ 3 ew, one lane, 1–2 weeks.

### W1 — Safety and honesty
- **Goal.** Everything the app says is true and nothing it writes leaks; no new feature.
- **Prerequisites.** W0 green. D-19 and R-05/R-13 for the Lab lanes (they may wait without blocking W1).

| Lane | Packages | Owns | Hooks → steward |
|---|---|---|---|
| FLOOR | N5 interim floor | `core/shaping/neural.go` + test | case text in `kind_shaper.go` (N8 = lead) |
| DOCS | lead | README:362 → deployed figure (0.976–0.983, envelope level, our classifiers) and the floor sentence; privacy-page truth pass | — |
| EXT | D13-TRUTH + memory instrument | provider files; `TunnelStats` gains footprint, peak and Go heap | 诊断 › 扩展资源 row (UIS) |
| HARDEN-CORE | D13-H1 tests, H8, H10 | AST log test (first-party scope), `PrivacyInfo.xcprivacy`, `scripts/privacy-gate.sh` + fixtures | ci.yml job (lead) |
| HARDEN-UI | D13-H2–H5, H9, H12 | new `PrivacyCoverWindow.swift`, `Redaction.swift`, `StorageAudit.swift`, `StorageManifest.swift` | `AppDelegate`, `CuvenApp`, `RootView`, `QRScannerView`, `ServerSummaryCard`, `ServerSheet`, `CompareCard`, `CaptureReviewSheet`, `RuleEditorSheet`, `ModuleUpdater` (UIS) |
| RELAY | D14-P4a (X5) | decoy warning in `cmd/cuven-wg-relay/main.go`; frozen-header test | `features_test.go` (lead) |

- **FLOOR content.** The v1 network is asked with `minWire` replaced by its bucket floor and its output is clamped to ≥
  that floor (the rev16 construction): no envelope is ever sent unpadded, and the sizes reveal at most the deterministic
  bucket. It costs more padding than v1 (DESIGN12 §4 measured this construction at 59 % of unpadded bytes) and stays
  EXP; D12-U1 replaces it in W3 with the theorem. H6, H7 and H11 (sealed storage on the tunnel-start path) wait for W3:
  DESIGN13 forbids them before device gate G6 and they edit the provider file.
- **Background lanes (new directories only):** WP-LAB (trace and scorecard schema first, emulate), X0 (captures, oracle
  of the oracle), N1, N2 (solver, exact evaluator, tables, recorder), N3 (path simulator, TR1), N4, D13-LAB (evidence
  verifier first), N13 Sim spike, X1 stage-B fork mechanics, X3 h2lite codec.
- **Gate.** Standard gate; privacy gate on the built IPA with must-fail fixtures; FLOOR property test (no envelope below
  its floor over 10^7 draws) and exact leak ≤ deterministic bucket; device: B0, G14, HV, S11 (§4).
- **User sees.** Alerts and sheets covered in the app switcher; recording hides address, pin and domains; 拷贝 stays on
  the device and expires; third-party keyboards refused; 「本机保存的内容」; truthful README and 隐私说明; 报文大小整形
  never sends an unpadded envelope; 诊断 shows extension memory; the relay warns when no decoy site is set.
- **Effort.** ≈ 7 ew of product work (2–3 weeks); ≈ 25 ew of background lanes start here.

### W2 — Shared infrastructure
- **Goal.** Later work lands on one negotiation scheme, one lab, one module transport, one runtime and one fork plan.
- **Prerequisites.** W1 green; D-05, D-06 (or their defaults); R-05 for X0; R-12 for G10.

| Lane | Packages | Owns | Hooks → steward |
|---|---|---|---|
| NEG | WP-NEG | `features.go`, `routes.go`, flags registry; interim `relay.go`, `relay_hub.go` | — |
| MOD | N8a | `core/modules/**`, `core/mobilemodules/**`, `mobile/modules.go`: BoundsVersion 2 per module, the cap table, proof-digest checks, case tags (decision 29), seq anti-rollback, `kind_throttle` optional fields | — |
| KTX | D13-KTX | `export_v2.go`, `delta.go`, `ios/Shared/ModuleTransfer.swift` | `export.go`, streaming calls (N8); reader call (EXT); `removeAll` (UIS) |
| RUNTIME | N1 | `core/tinynn/**`, `cmd/cuven-nn`, `core/internal/detmath` | macos-14 step (lead); detmath imports (N5, N2) |
| LAB | WP-LAB, X0, N2 recorder | `advlab/**`, `cmd/{cuven-advlab,cuven-fpc,cuven-probe}`, personas, `tlshello/extensions.go`, `perf_record_test.go` | scorecard artifact (lead) |
| QUICINIT | D13-QUICINIT | `internal/quicinitial/**`, `shield/quic.go`, testdata | — |
| FORK | X2: TLSSession move, patch 11 hook (identity policy), patch 14 | `third_party/quic-go/**`, `CUVEN.md`, `wg/https3.go`, `connect_udp.go`, `enrollclient/dial.go` | vendor regeneration (lead) |
| SIM | N13 (W2–W3) | `internal/sim/**`, `cmd/cuven-sim`, `*_sim.go` | `netpath/quic.go` (WP-HOP), `https3.go` (X2), `https3_relay.go` (X5), `tcp_carrier.go` (X3), `tunnel.go` (lead) |
| CMR | WP-CMR | `core/cover/**` (interpreter, validator, built-in v1, data ledger), `obfuscation.go`, `cover_relay.go`, `cover_codec.go` | — |
| ARBITER | WP-HOP | `netpath/quic.go`, `carriers_{throttle,supervise,race}.go`: the arbiter with today's order | — |
| EXP-PAGE | WP-APP | 实验性功能 page, 对比测试 (in memory only), `mobile/experimental.go` | push row in 设置 › 通用 (UIS) |
| ACK | X8 (D14-P7) | `core/internal/ackthin/**` | `engine.go` slot (N8); memory-TUN perf path (N2) |
| KINDS-CODE | X10 | `kind_fingerprint.go`: grammar and validator, registered in W4 with the built-in | — |

- **Background:** N2/N3 tables and simulator rows, N4, D13-LAB, N12 tooling as a D13-LAB plugin, X1 stage A (on X0's
  captures), X3 h2lite codec, D13-GATE/NAMES/REPORT/DNS core files (not wired), X2 patches 7–9 and 13.
- **Gate.** Standard gate; scorecard baseline committed (today's figures are the regression floor; CI fails below it);
  X0 oracle of the oracle (stock quic-go vs Chrome AUC ≥ 0.99, Chrome halves ≤ 0.53); CMR golden traces byte for byte;
  arbiter decisions identical on the thr8/wf9 cells; KTX round trip, v1 blob import, inflation bomb, FuzzDelta, E2
  enumeration on `KeychainChunkStore`; Cuven-Client fixed length and Relay-X maximum width; X8 goodput ≥ −1 % and
  upstream packets −30 % in bulk download (gVisor, CUBIC, BBR); tinynn FuzzLoad 60 s, 0 allocs, `verify --rebuild` on
  amd64 and darwin/arm64; `go mod vendor` no diff; device: G10, LEDGER.
- **User sees.** Fewer upstream packets during downloads (ACK thinning, ON after its oracle); the 实验性功能 page with
  对比测试; module updates of any size reach the extension.
- **Effort.** ≈ 30 ew landing here (5–7 weeks); N13's Twin-scale work (8–10 ew) straddles W2–W3.

### W3 — First big wins: tracker shield, encrypted DNS fix, TCP parity, provable shaping
- **Goal.** The largest visible wins that need no new relay feature.
- **Prerequisites.** W2 green; D-08, D-09, D-11, D-12, D-17 (or defaults); R-04 (relay release for P4b, I2b's hold).

| Lane | Packages | Owns | Hooks → steward |
|---|---|---|---|
| SHIELD | D13-GATE, NAMES, DNS (in place, 标准), REPORT, DATA v1 | `core/shield/**` except `resolve`; `tlshello/into.go`; `shield/trackerdata/**` | — |
| RESOLVE | D13-RESOLVE RS1 (shadow) + RS3 (例外网络's plaintext forwarding → core DoH) | `shield/resolve/**`, `core/doh/**`, `tunnel/client.go`, `mobile/resolver.go` | `director.go` Upstream (CORE-INT); `networkSettings` (EXT) |
| CORE-INT | D13-CORE-INT | `mobile/{shield,bypass}.go`, `exempt/director.go`, integration tests | `engine.go` slots (N8); quiet lines (lead, N6) |
| EXT | D13-EXT | provider files, `PrivacyBoard.swift`, `TrackerSettings.swift`, privacy snapshot field | — |
| PRIVACY-UI | D13-UI part 1 + IA pass | `PrivacyReportCard/View`, `PrivacyReportModel`, `TrackerShieldRow` | 隐私与流量 row, 监控 card, 「本次连接」 card (UIS) |
| STORE | D13-H6, H7, H11 | `SealedStore.swift`, `KeychainCredential`, `DeviceRegistration`, `ExemptionSettings` | provider, `TunnelMailbox` (EXT); `VPNController` (UIS) |
| NAMES-APP | N4 + N6 (D12-U2 stage A) | `exempt/clean/**`, `mobileexempt/**`, `clean/data/**`, `internal/namefeat` | 例外网络 rows (UIS) |
| TCP-PERSONA | X1 stage A, P5b record line | `core/chrometls/**` | `tcp_carrier.go` (X3) |
| SERVER | X5 (P4b on QUIC, h2 pre-auth limits) | `persona.go`, `cert.go`, `main.go`, `flags_persona.go`; interim `decoy.go`, `https3_relay.go` | — |
| OPEN | WP-OPEN (I2b) | `wg/opening*.go`, `bind.go`, `flight.go` | `https3.go` (X2); `tcp_carrier.go`, `h2_relay.go` (X3); `https3_relay.go` (X5) |
| SHAPER | N5 (U1 stage 1, U10) + N8 (`kind_shaper` v2, stats) | `core/shaping/**`, `policy.go` | `https3.go:227` (X2); `tunnel.go` raw UDP (lead); `selectSizePolicy` (N8) |
| PATH | N7 + N3 (TR1, U3 a/d shadow lines, U4 code off) | `wg/{carrier,carriers,caches,throttle_*}.go`, `pathclass/**`, `startprior/**` | `assess`/`closeWindow` (WP-HOP); stats lines (X2); `kind_throttle` (N8) |
| D12-APP | N9 part 1 | new D12 诊断 files (长度不确定性, 判别与实测一致) | rows (UIS) |

- **Gate.** D13: `TestNoResolverEgress` (every mode, injected faults), `TestResolverNoDial`, `TestDialerOnlyInTunnel`,
  `TestNoResidualNames` (≤ 2 records), unchecked ≤ 2 % with 5 % reordering, the in-process relay never reads a complete
  listed ClientHello on either carrier, fast path ≤ 100 ns with 0 allocs, ≤ 4 µs per Initial, fidelity on 10,000
  answers, resolver heap ≤ 1 MiB, Lab oracles (i)–(iv) as release gates. D12: U1 exact gates at five limits over 30
  priors, isolation, cross-arch digests, ≤ 150 ns; U2 offline table; TR1 harness cells and SPEC8/SPEC9 guards; Sim F8.
  D14: X1 AUC ≤ 0.55 per group (upper bound ≤ 0.58, N ≥ 2000), deterministic fields equal; P4b JARM-equivalent equal,
  unauthenticated fill ≤ today. D15: I2b interop and one fewer RTT. Perf: no cell worse than 1 % with the shield on.
  Device: G1, G2/G2+, G3, G5, G6, G7, G8, G12/G12+, F1, F2, LOOPBACK (TCP), LEDGER; RS1 shadow figures start.
- **User sees.** 追踪器拦截 (connection layer in all modes; in-place DNS layer in 标准; labelled 实验 and off in profiles
  with 防止应用绕过 VPN off until G1); 隐私报告 with 「DNS 路径自检」; encrypted DNS whenever 例外网络 is on; 例外网络 warns
  about tracker subdomains and look-alikes; the TCP handshake matches captured Chrome (parity claim only); connecting
  takes one round trip less; 报文大小整形 becomes the provable channel (EXP) with 「长度不确定性」 in 诊断; 「判别与实测
  一致 x/y」; rules and credentials sealed in the keychain (after G6).
- **Effort.** ≈ 40 ew (6–8 weeks), then owner device sessions.

### W4 — Second big wins: QUIC parity, h2lite, DNS everywhere it is gated, throttle classifier
- **Goal.** The deepest detection-resistance gain (QUIC parity) and the rest of the DNS and throttle work.
- **Prerequisites.** W3 green; D-07, D-10, D-14, D-18; R-02 (signing session: tracker-core, fingerprint, shaper v2,
  throttle v2, domain-risk v2); RS1 figures and G2+ for RS2; G9 for RS4.

| Lane | Packages | Owns | Hooks → steward |
|---|---|---|---|
| QUIC-PERSONA | X2 P2 (patches 7, 8, 9, 13) + X1 QUIC template; speed-test dial | quic-go, `https3.go`, `connect_udp.go`, `enrollclient/dial.go`, `speedtest` dial lines | CID policy, demux in `netpath/quic.go` (WP-HOP) |
| FP-MODULE | X10 content: built-in fingerprint v1, both carriers | `kind_fingerprint.go`, `modules/packages/fingerprint-*` | index (lead, R-02) |
| H2LITE | X3 client (P5b) | `core/h2lite/**`, `tcp_carrier.go`, `h2_carrier.go`, `enrollclient/client.go` | `opening_h2.go` (WP-OPEN); doh framer switch (RESOLVE) |
| RESOLVE-2 | RS2, RS4 | `shield/resolve/**`, `core/doh/**` | `networkSettings` (EXT) |
| DNS-2 / SIGNALS | D13-DNS (C5 v2, rebinding count); D13-SIGNALS (C7 counts, C8 counts, C9(1) EXP) | `shield/{dns,cname,rebind}.go`; `shield/{suspect,lookalike,bypassdns}.go` | — |
| TRACKER-MODULE | D13-MODULE | `kind_tracker.go`, `modules/packages/tracker-core-*` | index (lead, R-02) |
| PATH-2 | N3 classifier (Sim labels), N7 (U3 classifier EXP, U8 table EXP, U4 if D-07) | `pathclass/**`, `throttle_*.go`, `startprior/**` | arbiter (WP-HOP); `kind_throttle` (N8b); selector (N9) |
| NAMES-MODELS | N6 (U2 models by rule R) | `exempt/clean/**` | `kind_domainrisk` (N8b) |
| MOD-2 | N8b | `kind_{shaper,throttle,domainrisk}.go` v2 entries | — |
| APP-2 | N9 part 2, D13-UI part 2, WP-APP rows | new 模型 cards, 实验性功能 rows | UIS |
| NATIVE-SPIKE | X9 spike | new `NativeQUIC*.swift`, `wg/native_h3.go`, `mobile/native.go` | dev-only carrier switch (EXT) |

- **Gate.** P2 AUC ≤ 0.55 per group under clean, 1 % loss and 200 ms RTT; SNI extraction within ±2 points of Chrome in
  both emulator modes; perf ≤ 2 %, handshake p50/p95 not worse; fail-closed tests (nil exporter, pin mismatch, stored
  leaf, driver error → TCP, never stock QUIC); P2 gates (i) datagram parameter and (ii) packet size settled. h2lite:
  new×old interop at both ends, first-flight parity, HPACK/CONTINUATION fuzzing, unauthenticated memory ≤ today,
  throughput ≥ x/net. RS2/RS4 oracles; C5 alias chains and "CDN families never match"; C9 3,508 spoofs caught, FP ≤
  0.25 %; classifier beats TR1 by ≥ 3 points of miss rate at equal false-suspect rate, macro-F1 ≥ 0.80, policer cells in
  time, bloat 0 migrations; U8 held-out scenarios. Device: LOOPBACK (QUIC), CAPSULE, G9/G9+, G13, F3, X9 go/no-go, LEDGER.
- **User sees.** The QUIC handshake matches captured Chrome (ON after oracle and loopback; parity claim only); the
  HTTP/2 first flight matches Chrome; encrypted DNS in 标准 with the switch on and in 智能模式; CNAME-cloak blocking where
  the resolver serves; 仿冒域名防护 (EXP, ON after G13); 追踪器名单 and 指纹 cards in 模型; 疑似未列名追踪 counts; throttle
  classifier and remedy planner on 实验性功能; start prior if approved.
- **Effort.** ≈ 35 ew (6–8 weeks). CP-1's first 15–16 ew (X0 → X1 A → X2 P2) end here.

### W5 — Research I: traffic analysis, endpoint agility, PQ (all EXP; relay release)
- **Goal.** Land every research item that has an offline oracle, off by default, and start the owner's field A/Bs.
- **Prerequisites.** W4 green; D-02, D-16, D-20, D-21, D-23, D-24, D-25, D-28; R-04, R-06, R-07, R-11.

| Lane | Packages | Owns | Hooks → steward |
|---|---|---|---|
| MIRAGE-S | X4 compat/strict (takes stewardship from X5), X2 patch 10, X5 P4c | `core/mirage/**`, `decoy.go`, `https3_relay.go`, `https_relay.go`, `replay.go`, `flags_mirage.go` | Relay-X (WP-NEG); `main.go` (X5); installer (WP-OPS) |
| WIRE | X6 + N5 (U5, HY2 upstream PADDING) | `wirepolicy.go`, `wireshape.go`; channel packet alphabet; `hy2/dial.go` | patch 11 (X2); `wsh` (WP-NEG) |
| LIFE | X7 + X2 patch 12 | `wg/rotate.go`, `rotate_ledger.go` | arbiter (WP-HOP); `carriers.go` (N7); single-use tickets (X1); `rot` (WP-NEG) |
| H2-RELAY | X3 relay server | `h2_relay.go`, h2lite server | `decoy.go` (X4) |
| HOP | WP-HOP (D15-I8) | `netpath/{hop,release}.go`, `flags_hop.go` | installer (WP-OPS) |
| MACHINES | WP-CMR new machines, D14-P8 (if the periodogram fires), WP-KINDS | `core/cover/**`, `kind_{covermachine,flight,selfcheck}.go` | — |
| RELEASE | N11 (U7) | `core/shaping/release/**` | `ReleaseSource` (WP-CMR); `kind_release` (N8); `rel` (WP-NEG) |
| RELAY-SHAPE | N10 (U6, U3c) | `relay_shape.go`, `path_report.go`, `flags_shape.go` | `relay.go`, `relay_hub.go` (WP-NEG); `https3_relay.go` (X4); `h2_relay.go` (X3); kind 7 (WP-PQ) |
| PQ | WP-PQ (I12a, I12b, formal model in CI) | `codec.go`, `envelope_v3.go`, `keyring.go`, `pq_raw.go`, `routes_pq.go`, `wg/tunnel.go`, `enroll_helper.go`, `cuvenenroll/store/*` | `relay.go`, `routes.go` (WP-NEG) |
| CC | WP-CC (I14) + patch 15 after 12 | `flags_cc.go` | patch (X2); option lines (X2, X4) |
| SEARCH / SELFCHECK | WP-SEARCH (I6); WP-SELFCHECK (I7, only if D-02 = yes) | `cmd/cuven-machine-train`; `wg/selfcheck.go`, `wg/stats.go` | — |
| MORPH | WP-OPEN (I2a) | `opening*.go`, `flight.go` | h2lite (X3) |
| TRACKERFLOW | N12 (U9b on the D13 sketch) | `core/trackerflow/**` | setter in `mobile/shield.go` (CORE-INT); `kind_trackerflow` (N8) |
| SHIELD-EXP | D13 C8 steering, C9(2) (D-16), C10 meter | `shield/{bypassdns,lookalike}.go` | — |
| OPS-1 | WP-OPS | `scripts/vps/**` | — |

- **Gate.** Each lane's offline oracle (Mirage checks 1–6 with 10^8 fuzz executions; U5 outer leak ≥ today per carrier
  and direction; rotate cell ≥ 97 % goodput; hop emulator ≥ 95/100 correct minimal remedy within 60 s, clean paths ≤ 5 %
  loss; new machines Pareto-dominate on held-out data with is-VPN never worse; U7 interactive-timing oracle and adaptive
  attacker; U6 theorem tests, relay CPU ≤ 3 % of a core per 100 Mbit/s; I12 combiner KATs, Tamarin/ProVerif model,
  1,000 chaos runs; I14 Jain fairness and the FOCI detector; U9b precision ≥ 0.99 and false counts per hour at real base
  rates). Scorecard: no row worse. Relay release: new client × old relay, old client × compat unchanged, old client ×
  strict → decoy (documented). Device: LEDGER with every EXP switch on, I7-WAKE, BATTERY, PQ-COST. Field A/Bs begin.
- **User sees.** On 实验性功能: 报文与时序整形, 连接轮换, 端点跳跃, 恒定速率掩护, 发送时机（强）, 下行整形, 后量子前向安全,
  隧道拥塞控制, 让应用的 DNS 也经过拦截, 个人仿冒防护, 疑似未列出的追踪连接, 流量特征自检 (if D-02); in 诊断: 限速方式推断,
  PQ status per layer. Relay operators: Mirage compat and strict (installer opt-in).
- **Effort.** ≈ 50 ew plus a relay release (8–10 weeks; the most lanes of any wave).

### W6 — Research II, promotions and documentation
- **Goal.** Finish the long research items, promote what the owner's field data supports, and write the final text.
- **Prerequisites.** W5 green; D-01, D-03, D-04, D-13, D-15, D-22, D-26, D-27, D-29, D-31; R-08, R-09, R-10, R-14.

| Lane | Packages | Owns | Hooks → steward |
|---|---|---|---|
| CUVENTLS | X1 stage B + patch 16 | `third_party/cuventls/**`, `chrometls/**` | zeroing (NAMES); ticket count (X5) |
| TWIN | X4 shape T | `core/mirage/**` | `tw` (WP-NEG) |
| BOOT | X11 (D14-R1; dropped unless its hard gate passes) | `wg/bootstrap_h3.go`, `bootstrap_relay.go` | opening scheduler (WP-OPEN) |
| NATIVE | X9 build (only if D-23 = yes) | `NativeQUIC*.swift`, `native_h3.go`, `mobile/native.go` | carrier switch (EXT) |
| CHAIN | WP-CHAIN (takes `relay.go`, `relay_hub.go` from WP-NEG) | `relay.go`, `relay_hub.go`, `chain.go`, `core/carrierdial`, `flags_chain.go` | installer (WP-OPS) |
| BULLETIN | WP-BULLETIN | `core/bulletin`, `keyring_bulletin.go`, `wg/endpoints.go` | `carriers_race.go` (WP-HOP) |
| RESOLVE-3 | RS5 (D-13), 分散解析, rebinding block EXP | `shield/resolve/**`, `shield/rebind.go` | `networkSettings` (EXT) |
| SHIELD-3 | C7 block EXP (D-01), C10 accept-and-discard EXP (D-15), tracker-core v2 deltas | `shield/{suspect,ack}.go`, trackerdata | — |
| COTRAIN | D12 co-training with I6 | trainer code only | — |
| OPS-2, DOCS, PROMOTE | WP-OPS final; D13-DOCS + every README section; the lead flips defaults the owner approved | `scripts/vps/**`; docs files; default constants | — |

- **Gate.** cuventls: full crypto/tls suite, BoGo-style interop, byte parity, a Go security-release check in CI; then utls
  removed; `TestNoResidualNames` = 0. Shape T probe-diff against the origin (timing KS p > 0.05). D14-R1 hard gate
  (encapsulated-handshake TPR ≤ today's TCP opening). Chain: netns pcap, A holds no WireGuard key, no enrollment
  retargeting, fails closed. Bulletin: netns block test, tampered/replayed/expired/unsigned/rolled-back rejected, no fetch
  while off. RS5 only after G1, G4, G9 and D-13. Device: final LEDGER, G11. Each promotion needs its field A/B report.
- **User sees.** Our own TLS on both carriers; Origin Twin on new domain QR codes; 双供应商链路 and 失联时获取新地址 (EXP);
  encrypted DNS in 高安全模式 (if approved); the promoted defaults (for example 尺寸整形 ON at 强 after D-04).
- **Effort.** ≈ 40 ew (8–10 weeks), plus 8–12 ew if X9 is built.

### Critical paths and totals
- **CP-1** X0 5 → X1 A 4 → X2 P2 6 → patch 10 1 → X4 S 8 → X4 T 3 (X1 B 6 in parallel): 26–29 ew in series, W1–W6.
  **CP-2** Sim 10–12 → classifier, U8, selector: 15–18 ew, W1–W4. **CP-3** SEAM → NAMES, GATE → RESOLVE → CORE-INT →
  EXT: 13–14 ew (W2–W4), then six device gates pace RS2–RS5. **CP-4** WP-LAB → WP-CMR → N11 → relay release: ~21 ew.
- **Total** ≈ 230 ew (±15 %) including the v1 bases, after removing ~10 ew of duplicates; plus 8–12 ew for X9. Owner
  device sessions, relay releases (W3, W5, W6) and field A/Bs (W5–W6) pace the programme: estimate 8–11 months.

## 3. Owner decisions and owner-provided resources

Default if unanswered is always the safe choice. "By" = the wave that needs the answer before it branches.

| ID | Question | Options → recommendation | By | If unanswered |
|---|---|---|---|---|
| D-01 | May a model help decide a block? | never / opt-in EXP needing model **and** traffic signal, never in 高安全 / default → **opt-in EXP** (D13-C7) | W6 | no model blocks; C7 block not offered |
| D-02 | Ship an on-device "how VPN-like is my traffic" score (D15-I7)? | drop, U10 only / EXP display-only with interval and disclaimer, never a gate → **EXP display-only** | W5 | I7 not built |
| D-03 | Once size shaping is default-on, should a failed built-in fall back to default padding instead of failing the connection? | SPEC11 rule / DESIGN12 split → **DESIGN12 split**, amend SPEC11 §3.2 | W6 | SPEC11 rule; U1 stays opt-in |
| D-04 | Turn provable size shaping on by default at 强 after F1 and a field A/B? | yes at 强, 平衡 later / keep EXP → **yes at 强** | W6 | EXP |
| D-05 | Where do experimental switches live? | 设置 › 通用 › 实验性功能 page + 追踪器拦截 row under 隐私与流量 / elsewhere → **as stated**, amend SPEC11 §2.2 | W2 | as stated, every switch off |
| D-06 | Accept the extension memory split and ceilings of §1.7? | as stated / other split → **as stated**, revisit after B0 | W2 | as stated, enforced as hard gates |
| D-07 | May the extension keep six decayed counts per network type to start on TCP (D12-U4)? | yes with README text / no → **yes** | W4 | off |
| D-08 | Strict modes get only the connection layer until RS4/RS5 pass (D13-D1)? | yes / no → **yes** | W3 | yes |
| D-09 | May catalogue service ids (never names) cross the 统计中转 (D13-D2)? | yes / no → **yes** | W3 | no, counts only |
| D-10 | Lock 追踪器拦截 on in 高安全模式 only after G1–G4 and G9 (D13-D3)? | yes / never lock → **yes** | W4 | not locked |
| D-11 | Before G1, default the switch off only in profiles with 防止应用绕过 VPN off, and include ad networks (D13-D4)? | footnote / off everywhere → **footnote, ad networks in** | W3 | off everywhere |
| D-12 | Keep a 10-minute in-memory ring of ≤ 32 recent blocks for the provider message (D13-D5)? | yes / no → **yes**, never via 统计中转 | W3 | no ring |
| D-13 | Use core DoH in 高安全模式 after G9 (D13-D6)? | yes / keep OS DoH → **yes** | W6 | OS DoH |
| D-14 | With the switch on, should 标准 resolve over DoH (D13-D7; D7b later also with it off)? | yes / no → **yes**; D7b after RS2 data | W4 | plain DNS inside the tunnel, as today |
| D-15 | Allow a fake 204 to Lab-verified SDK collectors, per entry, EXP (D13-D8)? | yes / no → **yes, EXP** | W6 | not offered |
| D-16 | Offer the personal look-alike shield (24 h hashed memory, opt-in) (D13-D9)? | yes / no → **yes** | W5 | not offered |
| D-17 | Raise tracker-core limits to v2 (16,384 suffixes) now that KTX exists (D13-D10)? | yes / no → **yes** | W3 | 4,096 suffixes |
| D-18 | Send look-alike brand ids over the 统计中转 (D13-D11)? | yes / no → **no** | W4 | no |
| D-19 | May the Tracker Lab build host apps with vendor SDKs where their terms permit evaluation? | yes / docs and CT only → **yes, terms-checked, test ad units, no clicks** | W1 | docs and CT only |
| D-20 | Offer Mirage strict as an installer opt-in once compat shows every key covered? | yes / compat only → **yes, never default** | W5 | compat only |
| D-21 | Put the decoy domain in the QR `sni` of a bare-IP code? | yes / no → **no**; installer choice with the trade-off | W5 | no |
| D-22 | Allow SNI-straddling layouts (q > 0)? | yes / no → **q = 0** unless field evidence | W6 | q = 0 |
| D-23 | Build the native Apple QUIC carrier (8–12 ew) after the spike? | build / stop → **decide on the go/no-go list** | W5 | not built |
| D-24 | Enable endpoint hopping on your server? | yes / no → **yes, EXP**, once R-07 exists | W5 | off |
| D-25 | Run the root PSK-rotation helper on your VPS (D15-I12b)? | yes / no → **yes, EXP**, after the formal model and chaos runs | W5 | off |
| D-26 | Deploy chain mode with a second provider, and allow a same-AS override? | deploy / not; override / not → **deploy with R-09, no override** | W6 | off |
| D-27 | Move the module source to R2 and use it for sealed endpoint bulletins? | yes / stay on GitHub → **yes once R-10 exists; bulletins opt-in** | W6 | GitHub; no bulletin |
| D-28 | Which public datasets may train the machine search? | only licences that allow it / also research-only → **only those that allow it** | W5 | lab traces only |
| D-29 | Bundle a third-party prefix-to-AS snapshot for chain mode's same-AS check? | yes / no → **yes**, offline, never an API | W6 | chain mode not offered |
| D-30 | Deploy Origin Twin (shape T) on a second address? | yes / no → **yes with R-08** | W6 | not deployed |
| D-31 | Promote each field-gated item (P5a, P5c, P6, P8, I2a, I8, I14, new machines, U3 classifier, U8, Mirage relay modes) to default-on? | per item → **decide from each A/B report** | W6 | EXP |
| R-01 | Take the module bootstrap private key (scratchpad `module-keys/`) offline now. | — | W0 | nothing is published; built-ins only |
| R-02 | One signing session per release batch (index seq + 1); re-sign before 2027-12-02. | — | W3 | 检查更新 offers nothing new |
| R-03 | Merge to main so `modules/` is served. | — | W0 | 「模块源暂不可用」 |
| R-04 | Deploy each relay release with its flags. | — | W1 | relay items show 「未授予」; clients unchanged |
| R-05 | A lab computer with direct internet and real Chrome; a lab iPhone; the oldest supported iPhone; lab domains. | — | W1 | parity items stay off |
| R-06 | An ACME domain and a decoy site on the relay. | — | W5 | bare IP; no strict, no morph |
| R-07 | A routed IPv6 /64 and/or an opened UDP port range on the VPS. | — | W5 | no hopping |
| R-08 | A second address, your own origin web server with a certificate, DNS records, new domain QR codes. | — | W6 | no shape T |
| R-09 | A second relay at another provider/AS. | — | W6 | no chain |
| R-10 | A Cloudflare R2 bucket and hostname. | — | W6 | GitHub source; no bulletin |
| R-11 | Compute for the machine search and co-training. | — | W5 | built-in machines only |
| R-12 | A Mac with Xcode for Instruments and on-device XCTests. | — | W2 | memory via the app only; no wake-up claims |
| R-13 | A network environment for Lab tooling (CT logs, evidence fetches, probes). | — | W1 | verifier runs on your computer |
| R-14 | Per-device bulletin objects: `cuvenctl endpoint add|rotate` on the VPS, sign on your computer, upload. | — | W6 | no bulletin |

## 4. Device-only and field-only gates (the owner runs them with the app)

Every gate runs on the candidate IPA (and relay build) of its wave. Readings come from 诊断 › 扩展资源 and 实验性功能 ›
对比测试; tap 拷贝 and send the text back. (Mac) marks the few that need R-12.

| Gate | Wave | What to do | Pass |
|---|---|---|---|
| B0 baseline | W1 | Oldest iPhone: connect, browse 10 min, run the speed test, again at 混淆强度 强; read 扩展资源 | numbers recorded; they set the ledger base |
| G14 log silence (Mac) | W1 | Console.app, select the iPhone, filter `Cuven` and `golang`; turn on every switch; use the phone 30 min | no line from the Go core; no address or domain |
| HV hardening | W1 | Open an alert, then the app switcher; start screen recording on 主屏幕 and a capture review; tap 拷贝 on the server address and try to paste on a Mac; type a rule with a third-party keyboard | covered; redacted; no paste on the Mac; keyboard refused |
| S11 leftovers | W1 | 模型: activate a module, tap 立即重新连接 | 已启用 shown, no fallback notice |
| G10 KTX (Mac) | W2 | Run the provided on-device XCTest (1 MiB module, 100 activate/rollback/connect cycles) | 0 mixed imports, ≤ 50 ms |
| LEDGER (D13-G4) | W2–W6 | Oldest iPhone, every EXP switch on, 30 min with a speed test and a Wi-Fi↔cellular change; read 扩展资源. (Mac) Instruments Energy Log with switches off | §1.7 limits; no new wake-ups |
| G6 storage | W3 | Install over the W2 build, connect; re-sign and install as you usually do, connect; reboot and let on-demand connect before unlocking | rules and credential intact; before unlock all traffic tunnelled |
| G1 retry outside (Mac) | W3 | Mac Internet Sharing over Wi-Fi, `sudo tcpdump -i bridge100 -w g1.pcap`; iOS 27, Connectivity Assist on; profiles with 防止应用绕过 VPN off, then on; open the 20 test hosts we send in Safari and 3 apps; walk from Wi-Fi to cellular and back; send the pcap | nothing to a listed name or port 53/853 outside the tunnel |
| G2/G2+ | W3 | 标准 with each preset, with and without an installed DNS profile; read 「系统 DNS 经本机解析」 and the DNS path line | values recorded (decide RS2 and the plain fallback) |
| G3, G5, G8 | W3 | Switch on; open 10 everyday apps; tap 放行 on one service and time it; use WeChat, Alipay, Taobao and your banks | no app hangs > 5 s; 放行 time noted; all sign-in and payment work |
| G7, G12/G12+ | W3 | Read what the 统计中转 shows; tap 「DNS 路径自检」 on Wi-Fi and cellular, with and without a DNS profile | counts and ids only; 通过 whenever the path is core-* |
| RS1 shadow | W3→W4 | Leave 标准 with the switch on for 3 days; read 诊断 › 解析对比 | agreement ≥ 99.9 %, warm p50 ≤ +5 ms, p95 ≤ +20 ms |
| F1 shaper (oldest iPhone) | W3 | 对比测试 › 整形计时 (20,000 draws) | ≤ budget; digest equals CI's |
| F2 names | W3 | 例外网络 capture while using ~20 common apps | ≤ 1 wrong 有风险 row |
| LOOPBACK | W3, W4 | 模型 › 指纹 › 启用 (runs the required handshake case) | ✓ |
| CAPSULE | W4 | Settings › Developer › Network Link Conditioner, 3 % loss; 对比测试 arm "capsule only"; 10 min download | within the ledger |
| G9/G9+ (Mac) | W4 | 智能模式 without 例外网络: 对比测试 › DNS 对比 (200 names), then 1 h idle with Instruments; once from China to your VPS from a cold start; router capture of trustd fetches | no leak; wake-ups and cold start recorded |
| G13 | W4 | 仿冒域名防护 on; open the 50-site list we send | no false block |
| F3 throttle | W4 | Two days each on a UDP-throttling carrier, a clean home line and a busy LTE cell; read 「判别与实测一致」 and 「候选模型」 daily | no added switch on the clean line; candidate never later than TR1 |
| X9 spike (Mac) | W4 | Run the NativeQUIC XCTest on the device | each go/no-go item answered |
| I7-WAKE, BATTERY, PQ-COST (Mac) | W5 | Instruments with 诊断与安全 closed; 1 h 恒定速率掩护 on vs off; 后量子前向安全 on through three rotations | 0 wake-ups; battery and memory recorded |
| G11 | W6 | Lab iPhone runs the SDK sample apps (scripted, 50 runs per flagged SDK) | no crash or visible error |

**Field A/B protocol (owner, any wave from W4).** 实验性功能 › 对比测试 › choose the item. The app alternates arm A (today)
and arm B (the item) at each connection, at most one change per 10 minutes, and keeps a per-arm table in memory only
(connections, failures, relay-segment speed, TCP switches, handshake time). After at least six alternations per arm on
two or more days on the named network, tap 拷贝 and send the table; nothing is uploaded.

| Field A/B | Network | Wave | Decides |
|---|---|---|---|
| Persona QUIC vs stock QUIC | your throttled network | W4 | persona choice; P2 stays ON on its offline oracle |
| U1 at 强 vs default padding | any, a week | W5 | D-04 |
| 报文与时序整形 (U5/P5a/P5c), 连接轮换 (P6), P8 | your throttled network | W5 | D-31 |
| 端点跳跃 (I8), 隧道拥塞控制 (I14), new machines, 首包整形 (I2a) | throttled network; 1 % loss line | W5 | D-31 |
| 隧道拥塞控制 picker (DESIGN17 E7): arm A NewReno vs one choice (断路器, BBRv3 or 自动); HTTP/3 connections only, offered only while the saved configuration runs NewReno. Replaces DESIGN17's 「TCP 加速」 row (A1 dropped by the owner) | throttled network; 1 % loss line; clean line | W5 | D-31: promotion of any choice |
| TCP 分段适配 (D17-A5), 连接前先确认目标 (D17-A2b, Hysteria 2) | your normal line; a page-heavy browse | W5 | D-31 |
| Mirage strict (operator side: compare decoy hits and failures) | a network known to probe | W5 | D-20, D-31 |
| Chain mode speed (I13) | your normal line | W6 | D-26 |
