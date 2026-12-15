# DESIGN19 — Dominance plan (draft for the owner)

Status: **draft; Q1, Q2, Q3 and Q6 answered by the owner (§6), the rest open**. Proposed file: `docs/roadmap/DESIGN19-dominance.md`. Written 2026-12-03 against HEAD 17b0422a (branch `claude/gifted-franklin-llf8cc`).

Basis: the factual brief of Solomon today, six per-axis designs and their adversarial critiques. File and line citations are carried over from those reviews and were not re-checked for this draft. **No competitor has been measured.** Every figure about a rival, and every gain stated for a proposal, is an expectation until a DESIGN18 cell replaces it.

Binding rules carried from DESIGN18 and earlier decisions:

- Claims come only from measured cells.
- Every new feature ships 实验性 and off, and turns on only after a field A/B and the owner's decision (D-31).
- 高安全模式 is never weaker.
- Nothing new is logged or persisted without an approved storage row.
- The Network Extension stays under ~50 MB, uses no JIT and must never crash.
- No relay TCP split.
- Competitors are never linked into the app.
- DESIGN18 §4 applies throughout: a gap gets build work only once a cell shows it.

---


**Lead's notes on this draft (2026-12-03):**
- Produced by a Fable workflow: a factual brief, then one designer and one adversarial critic per axis, then a synthesis. 14 agents ran; 33 proposals; 4 rejected (Appendix A).
- I've corrected two status lines against dev:
  - `TestRelayProbeParity` has been resolved since 08d83ea, where Core tests are green.
  - REGISTRY `tcc`/`bb3` were flipped to landed in 4849ad0. Patches 19/20 land with hs's merge, which is in review.
- Nothing here is approved. The owner's answers to §6 decide what goes ahead. Until then, the binding plan is DESIGN18 (measure first).

## 1. 给负责人的摘要

「全方位碾压」按您在 DESIGN18 中的解读执行：凡能用实测数据赢的维度都要赢；两个维度互相冲突时，取最佳折中并如实写明。目前**没有任何竞品被实测过**，所以本文所有“领先/落后”都只是预期。

六个维度共提出 33 项方案，评审否决 4 项，其余均按评审意见修正后保留。被否决的是：精简信封、按网络学习 MTU、借用第三方域名、静默待机断开连接。

主要判断：

- **弱网**：真正的瓶颈是隧道内层 TCP 直接承受丢包，而不只是外层 NewReno。核心方案是「隧道丢包修复」（纠删码加有限重传，不终结 TCP，不属于被否决的 TCP 分流）。
- **被动识别**：默认握手不带 SNI，且 iPhone 上用的是桌面 Chrome 指纹。先把安装器改为推荐域名，再用 iPhone 真实流量做基线。
- **主动探测**：把未认证连接直接转接到真实网站服务器（Mirage 直通），并修复默认安装暴露的 `CN=localhost` 证书和空 404。
- **隐私**：后量子轮换移入载体连接并填充；中继主机定期清除每个密钥的握手时间和流量计数；发布签名。
- **体验**：先完成握手合并（冷连接 3 个往返降到 2 个）。0-RTT 需要您明确推翻既有的「不使用 0-RTT」决定。
- **成本**：先做性能剖析再动代码。

**无法赢的项目会在对比表中如实公布**：

- 10% 丢包下的 Hysteria 2 Brutal；
- 干净线路和 CPU 上的内核 WireGuard；
- Chrome 桌面基线下的 NaiveProxy；
- 域名白名单下的 REALITY；
- 单台 VPS 的信任拆分；
- 第三方审计。

执行顺序：先完成 ROADMAP16/DESIGN17 收尾和 DESIGN18 W7 测量（本文扩充其方法），同时并行做少量不依赖测量的修缺陷项，其余一律先测量后建设。第 6 节列出 16 个只有您能决定的问题。

---

## 2. Per-axis plan

Conventions: **ew** = engineer-weeks after repairs; "gated" = build starts only if the named cell shows the gap. IDs are the designers'; items the critics added carry a letter suffix (e.g. LOSSY-A).

### 2.1 Lossy, long-RTT, bloated and policed paths

**Expected leaders (unmeasured)**

- Hysteria 2 at 3–10 % random loss. It is a proxy, so the application's TCP never sees path loss. Brutal holds a configured rate and raises it to compensate for loss; without a configured rate Hysteria 2 runs BBR. Both modes must be measured.
- Stream proxies generally at 1–3 % loss. TUIC v5 in sing-box defaults to CUBIC, with BBR optional.
- Bare WireGuard on clean long-RTT lines.
- No clear leader is expected in the bufferbloat and policer cells; these are the cells Solomon can lead outright.

**Solomon today**

- It is a layer-3 tunnel over unreliable DATAGRAMs, so the inner TCP sees every path loss and the outer NewReno also collapses.
- E6 lab (one run per cell, 2 s warm-up + 6 s window): NewReno download 0.4 Mbit/s at 1 %/200 ms, 0.3 at 3 %/200 ms, 9.7 of 20 Mbit/s under the policer, 4.1 of 50 on clean 200 ms.
- **Corrected diagnosis:** loss-blind BBRv1 reaches only 0.6–1.4 Mbit/s in the 3 % cells, so the inner TCP (gVisor Reno in the lab) is the binding limit there, not the outer controller. Loss repair ranks above every controller-only item.
- The cause of the clean-200 ms figure is undiagnosed. It may be slow start, or the inner/outer controller interaction with sendq CoDel drops.
- The 断路器, BBRv3 and 自动 rows are still pending, and the upload side (`SetUplinkCC`) is missing.

**Surviving proposals**

| ID | What (repairs applied) | ew | Track | Status |
|---|---|---|---|---|
| LOSSY-0 | Method section of W7 `fieldlab`, not a second harness. See the list below. | 3 | wire | First |
| LOSSY-C | Finish what is built: pending E6 rows, the E3 BBRv3 gate, `SetUplinkCC`. The breaker is the existing answer to clean long-RTT goodput. | in DESIGN17 | agile / wire | First |
| LOSSY-1 | **隧道丢包修复 (实验性)**: loss repair on the DATAGRAM path, both directions. See the list below. | 9–10 | wire | Gated on LOSSY-0 |
| LOSSY-E | Selective duplication: one spaced duplicate of flow-start packets (inner SYN, QUIC Initial, DNS, WireGuard handshake, burst tail), a few percent of bytes, inside the cover/data budget. Much cheaper than FEC for page-load p95 under loss. Shared with REL-4. | 1.5 | wire | Gated; may precede LOSSY-1 |
| LOSSY-2 | BBRv3 with an ambient-loss floor, **download (relay) only** in the first version, negotiated as a parameter of `bb3`. Adds a fourth learning test (a deliberate rate halving must leave the loss rate unchanged, repeated periodically). Cap and learning time come from the LOSSY-0 download baseline, not an assumed 0.12. Locked out of 高安全 and 智能. | 5 | agile | Gated: E3 passed and a cell where the outer controller binds with FEC on |
| LOSSY-3 | Policer model in the in-house controller. Thresholds come from our own sweep and Flach et al., with a provenance record signed by the clean-room review (the proposed constants equal Linux `tcp_bbr`'s). The outer sampler acts before the carrier arbiter's port change and TCP A/B. No 高安全 suggestion. | 3 | agile | Gated: build only if plain BBRv3 is under 85 % of the policed rate |
| LOSSY-4 | Flow-aware queue moved in front of WireGuard: an FQ-CoDel stage (RFC 8290) on plaintext IP packets between the tun reader and wireguard-go, released by carrier credit. Same total byte cap; flow hash keyed per process, never logged. No relay small-packet lane in the first version. | 4 | edge | Gated on the 30 s bloat cells (today's 6 s window never fills a 1 s FIFO) |
| LOSSY-D | ECN in place of drops: mark CE on ECT inner packets in the pre-encryption queue and bridge outer QUIC ECN feedback. DESIGN17 §4 lists this as "revisit with BBRv3". | 2 | edge | Gated, with LOSSY-4 |
| LOSSY-5 | Careful resume for BBRv3 and for the downlink. **Merged with REL-4 part 2 into one item** (see §2.6). The relay follows the IETF careful-resume phases. First evaluate the simpler variant, where the relay keeps the last downlink estimate per key in memory briefly with no wire change. If a hint is sent, it is a new DataReport TLV type agreed with N10. | 3 | hs / agile | Gated: diagnosis must show the outer, not inner, slow start binds |

LOSSY-0 method, in detail:

- Bulk cells run ≥ 30 s after ≥ 20 RTTs of warm-up; short-flow cells (1 MB and 10 MB, cold and resumed) are separate.
- FOCI episodes of 2, 10 and 30 s at 3 % and 10 % loss, scored against a locally run baseline population in the emulator: Chromium upload; nginx, Caddy or quiche download with CUBIC and BBR.
- Every loss cell runs with three inner senders (Reno, CUBIC, BBR).
- A **TCP-carrier row in every cell**. It is reliable, the relay port already runs kernel BBR, and it may already be the lossy-path download answer.
- Additional cells: Gilbert-Elliott bursty loss as a primary cell, 10 % loss, loss + policer, low MTU + loss.
- A diagnosis cell for clean 200 ms with counters for sendq drops, outer cwnd-limited time and inner retransmissions.
- n ≥ 10 with 95 % intervals.

LOSSY-1 repairs, in detail:

- Encode before sealing: the sequence number goes into the envelope plaintext at seal time.
- A systematic sliding-window code with r ≥ 2 repairs per window (Reed-Solomon or RLNC over GF(256), window ≤ 32), plus a **bounded tunnel-layer retransmission (hybrid ARQ)** within a deadline below the inner RTO. Target residual inner loss ≤ 0.01 % at 3 %.
- Never repair packets our own sendq dropped.
- Disabled, or counted by the breaker, whenever the patch 15 bypass is active.
- All repair bytes are charged to the outer window, and a FOCI cell must show total offered bytes do not rise under injected loss.
- The protected packet size is capped so a repair fits 1452 B; the goodput cost is stated.
- HTTPS/3 carrier only; off in 高安全 and 智能.
- A new NEG bit, envelope kind, TLV, data-ledger row and storage check are registered before first use.

**Cannot win, and what we offer**

- **Brutal at 10 % random loss.** Its lead comes from ignoring loss, which is itself a fingerprint. We publish the cell as a loss with Brutal's FOCI row beside it. LOSSY-1 + LOSSY-2 are expected to close most of the gap at 1–3 % and part of it at 10 %.
- **Upload on lossy paths.** A browser uploads with CUBIC, so the offer is loss repair in both directions but no loss-tolerant upload sender.
- **A censor holding a loss episode longer than LOSSY-2's learning time.** It sees the rate recover. We publish the 30 s FOCI result.
- **高安全 and 智能.** They stay on NewReno, the stated price of the mode, apart from whatever of LOSSY-1, 3 and 4 the owner later admits after classifier cells.
- **Hiding loss as completely as a proxy.** Ruled out with the TCP split. In exchange, real-time UDP gets repair a retransmitting proxy cannot give.
- **Long fades and blackouts.** No sender wins these.

### 2.2 Clean-line goodput, CPU per GB, memory, battery

**Expected leaders (unmeasured)**

- Kernel WireGuard on CPU per GB and clean-line goodput. It cannot run in an iOS extension, so the iPhone rival is wireguard-go.
- The designers' ranking "sing-box cores ≥ Solomon" is unsupported. Those cores terminate every TCP flow in a user-space stack inside the extension, while Solomon forwards IP, so Solomon may already win CPU and memory against them. Measure before spending effort.

**Solomon today**

- Three AEAD layers and several copies and allocations per packet; `packetBatchSize` 8; inner MTU 1280.
- `debug.SetMemoryLimit(32 MiB)` with default GOGC.
- `sleep()` is a no-op.
- The only CPU figure is the 36 µs/packet container reference, which nobody has profiled. Three AEAD passes are roughly 3–4 µs of it, so scheduling, quic-go and GC dominate.
- B0 is unmeasured, and there is no device figure of any kind.
- At 20–100 Mbit/s the limit is the outer controller, not CPU.

**Surviving proposals**

| ID | What (repairs applied) | ew | Track | Status |
|---|---|---|---|---|
| COST-0 | pprof CPU and allocation profile of client uplink and downlink (role labels as in A6a) in the W7 container. It sets the order of COST-1 and COST-3. | 1 | wire | First |
| COST-A | Device read-out: in-memory task CPU time, `phys_footprint`, Go heap, GC count and packets sent while idle, shown in 扩展资源 and stored nowhere. Without it no claim on this axis is possible. | 1.5 | app | First (needs the owner's phone to read) |
| COST-B | GC tuning arm: GOGC 200–400 with the 32 MiB soft limit as backstop and the 24 MiB live-heap ceiling as gate. | 0.5 | wire | Parallel; device reading before listing |
| COST-1 | Allocation-free path. See the list below. | 3 | wire | After COST-0 |
| COST-3 | Stage A is pure Go: `packetBatchSize` 64, sendq `PushDataBatch`, one wake per burst. Stage B (fork patch after 20, hs review) only if the profile still shows run-loop wakes. No GOMAXPROCS pinning. The Swift session-identity check stays on the `state` queue. Claims cover uplink and Go-internal gains only. | 1.5 + 1.5 | wire | After COST-0 |
| COST-5a | Local-only idle: on `sleep()` or after N s without inner packets, suspend timers that send nothing (5 s sampler, throttle windows, UI sampling). No wire change, all modes. | 1 | agile / app | Parallel |
| COST-6 | Folded into D17-A6a/A6b: the paced `TestPerfRelayCost` run first; A6b built only when its existing trigger fires. GSO-friendly padding is a separate relay item, built only if still a top cost, never for `shp` sessions, behind a NEG capability the client refuses in 高安全 and 智能. | per A6b | wire | Gated on trigger |
| COST-C | Measurement-only cells: static operator-chosen inner MTU (1280/1340/1373, plus a 1400 B path); outer QUIC ACK frequency on bulk downloads; Solomon-HY2 rows (gVisor is likely the largest memory and CPU consumer); Solomon at 关闭 / 平衡 / 强 as separate rows so padding cost is attributed to a chosen privacy feature. | in W7 | wire / decide | First |

COST-1 scope after repairs:

- `sync.Pool` or a bounded free list, not preallocated rings (rings would add ~1.5 MiB of steady memory).
- `SealAppend` into pooled buffers; the `pump` copy is removed.
- Go copies once out of the gomobile slice. No cgo pointer ABI and no `Data(bytesNoCopy:)`, which is a use-after-reuse hazard.
- **No keystream nonce.** `crypto/rand` is already user-space on Darwin and Linux, so it would change envelope crypto for almost no gain.
- The old path stays selectable as the A/B control arm.
- The 0-alloc `TestPerfAllocs` gate is CI-blocking before listing.
- Buffer ownership is fuzzed and race-tested.
- Expected effect: unknown until profiled.

**Rejected:** COST-2 (slim envelope) and COST-4 (learned per-network MTU). Reasons are in Appendix A. COST-5b (stretched wire beat during sleep) is not built; it needs a device reading first and would reopen "never per activity".

**Cannot win, and what we offer**

- **Kernel WireGuard on CPU per GB.** We publish the loss and compare on iPhone against wireguard-go.
- **wireguard-go on CPU and memory.** Solomon contains it and adds QUIC and an envelope. We offer a stated, measured ratio as the price of probe resistance, and memory that does not grow with rate.
- **System calls per packet on iOS.** There is no public `sendmmsg` or GSO. D-23 native Apple QUIC is the only route, and its go/no-go should include a cost cell.
- **Wire efficiency against bare WireGuard.** Padding is a detectability feature; we report it per 混淆强度 level.
- **Idle battery against WireGuard without keepalive.** Not available.
- **Battery in general.** It is reported from CPU seconds and radio packet counts on the owner's phone and labelled Solomon-only.

### 2.3 Passive classification and fingerprinting

**Expected leaders (unmeasured)**

- NaiveProxy on handshake fingerprint, against a Chrome-desktop baseline.
- VLESS+REALITY on SNI plausibility and TLS-in-TLS (Vision).
- Shadowsocks 2022 is expected to lose the fully-encrypted rule; AmneziaWG is expected to lose to flow classifiers.
- Corrections to carry:
  - Chrome-family hellos do exist on iPhone (cronet-ios in Google apps), so Naive's weakness there must be shown by capture.
  - REALITY's uTLS Safari presets are probably stale (unverified).
  - "One address all day" is shared by every rival in full-device mode.

**Solomon today (behind by default)**

- The default one-click deployment sends a Chrome-desktop hello **with no SNI** to a VPS address.
- The QUIC handshake is stock quic-go; the persona is off and unlisted.
- One carrier connection lives for hours. Rotation misses its gate (94.5 % and 73.5 % against 97 %).
- Opening morph and first-flight padding are off.
- Our own discriminators score 0.987–1.000 with shaping on.
- **Correction:** Solomon does not lack an encapsulated handshake. Every inner TLS handshake crosses the carrier as datagrams, and encapsulated-handshake detectors key on those bursts.
- The default QUIC carrier (HTTP/3 with extended CONNECT and mostly DATAGRAM frames) looks like MASQUE / Private Relay, not a page load.

**Surviving proposals**

| ID | What (repairs applied) | ew | Track | Status |
|---|---|---|---|---|
| FP-0 | Folded into DESIGN14 P0 and DESIGN18 §2.2. See the list below. | 2–3 | decide / hs | First (needs the owner's iPhone) |
| FP-3 | Never a no-SNI default, cut to the real delta: the installer prompts for `--domain` + decoy as the recommended path and prints a plain warning on the pin path; a 诊断 line on the client; the default-installer arm is measured honestly as a loss. No IP-certificate path here. No claim over REALITY. | 0.5 | edge | Parallel, after the parity fix |
| FP-1 | Device-coherent persona through the existing pipeline. See the list below. | 2–3 | hs | Gated on FP-0 data |
| FP-2 | Apple-native TLS under the TCP carrier, as a **stage-1 spike under D-23**, not a build. See the list below. | 2 (spike) | app | Blocked: Mac + iPhone |
| FP-4 | Rotation that passes its gate (finish D14-P6/X7). See the list below. | 2.5 | edge + hs | Gated; after FP-3 on that relay |
| FP-5 | Land WP-OPEN and grant `morph`. See the list below. | 3 | agile | Gated; needs WP-OPEN |
| FP-A | Per-inner-handshake padding (the real Vision analogue for a full tunnel): detect new inner flows by size and timing only in the shaper slot, and pad or briefly coalesce their first datagrams, charged to cover. | 3 (estimate) | agile | Gated on the TLS-in-TLS cell |
| FP-B | Measurement-first items. See the list below. | cells in W7 | decide / hs | First |

FP-0 scope:

- Three iOS baselines: safari-ios, URLSession/NWConnection apps, cronet-ios.
- Captured at the owner's VPS by tcpdump on the relay while the iPhone fetches the relay's own decoy; no Mac needed. TTL and MSS are recorded as path-altered.
- Also capture the SYN the extension's Go socket emits.
- Report the exact-match rate against observed JA4/SYN tuples per iOS release and TPR at 1 % FPR, with n in the hundreds; AUC is secondary.
- Rivals get measured columns only. The iOS column is "not run" unless their own iOS client runs on the owner's device. No modelled numbers.

FP-1 repairs:

- Build whichever of safari-ios or cronet-ios scores lowest; cronet-ios is far cheaper from the existing Chrome persona.
- safari-ios only on iOS releases whose Safari offers X25519MLKEM768; otherwise it is unavailable in 智能 and 高安全.
- The persona is disabled when the running iOS is newer than the newest persona.
- The h2 SETTINGS part is dropped until h2lite passes X3.
- The claim is "hello-level" only.

FP-2 go/no-go list (SPIKE-P9's plus):

- ALPN offered exactly as the reference population offers it, failing closed if not h2.
- SNI set explicitly.
- Resumption off unless shown memory-only.
- Hybrid group read from `sec_protocol_metadata`.
- Ring ≤ 256 KiB with a measured footprint delta.
- No silent fallback to uTLS within a network.
- The claim is "the OS's own TLS hello; behaviour above TLS is ours". **Decide FP-1 versus FP-2 for TCP; do not build both.**

FP-4 repairs:

- Rotation is server-initiated in browser-plausible form (GOAWAY, then the client opens the next connection), with drain ≤ 5 s and careful resume.
- Both sessions count in the per-key cap.
- No "two carriers up" overlap.
- The claim is limited to the single-flow-lifetime feature, and we publish that a per-destination aggregate classifier is unaffected.

FP-5 repairs:

- The template comes from the flight-profile module or sizes derived from the relay's static decoy files, stated as derived.
- No morph grant when the decoy is the built-in empty answer.
- Either specify the QUIC-carrier equivalent or state TCP-only.
- The "no nested TLS" claim is removed.
- Moving the PQ rotation in-carrier is PRIV-1.

FP-B items:

- A MASQUE / iCloud Private Relay baseline for the QUIC carrier, and per-network carrier choice as a fingerprint input to 自动.
- WireGuard rekey rhythm (jitter within the allowed window, or hide in cover bursts).
- A field A/B of the already-landed downstream `shp`.
- Aligning the maximum datagram size and bucket set with the chosen persona.
- A server-side fingerprint cell for `-server-persona`.
- Showing that 智能 never selects raw UDP.
- Weighting the HY2 Thompson sampler by fingerprint risk.

**Cannot win, and what we offer**

- **NaiveProxy in its own Chrome-desktop column.** A tie is the ceiling. A lead can be claimed only in an iPhone column, and only once measured; the README shows both columns.
- **Exact identity on the QUIC carrier.** That needs a native stack (D-23). The persona is stated as "closer, still distinguishable".
- **Upstream shape during downloads** (inner ACKs as payload). The fix is the ruled-out split; we publish the up/down ratio as a known loss.
- **Whole-device traffic to one address.** This is the price of the fail-closed lead.
- **SNI popularity against REALITY.** We will not borrow a third party's name. With an owned domain we tie Naive and Trojan and lead on probe consistency.
- **Targeted per-flow ML classifiers in steady state.** We aim to win the cheap, high-confidence features a censor deploys at scale, and say plainly that a targeted classifier can still tell the tunnel from browsing.
- **Field truth.** Every figure is a lab result against our own classifiers, and the README must say so.

### 2.4 Active probing and blocking

**Expected leaders (unmeasured)**

- REALITY on decoy parity (it splices to a real site) and on surviving a probe under an allow-listed name.
- TCP-native rivals under a UDP block.
- Proton on IP blocking, by pool size (documented only).
- Solomon is expected to lead already under QUIC throttling, since it has both carriers.
- Corrections to carry:
  - Hysteria 2, TUIC and Trojan clients also accept an arbitrary SNI with a pinned certificate.
  - sing-box and Xray have multi-server failover (urltest, balancer), so address-block cells must be equal-resource.

**Solomon today**

- Exporter-bound auth, replay cache, decoy handler, carrier race and throttle controller are shipped.
- Weak points:
  - The one-click default shows a self-signed `CN=localhost` and an empty 404 while advertising HTTP/3.
  - The decoy is an emulation with an open parity finding (`TestRelayProbeParity`).
  - Mirage is off, TCP-only, and routes a valid token to the relay "replayed or not".
  - Twin, chain mode, hopping and the bulletin are undeployed (R-07/R-08/R-09, GitHub module source).
  - Throttle-to-TCP takes roughly 45–60 s (expectation from the rule).
- **Correction:** the QR already carries `sni` + `pin` with a numeric host, so a name-only allow-list is passable today, at the cost of failing a probe under that name.
- The I12a raw-UDP PQ exchange is not sent on the HTTPS carriers. The real gap is I12b's separate unpadded TCP connection.

**Surviving proposals**

| ID | What (repairs applied) | ew | Track | Status |
|---|---|---|---|---|
| PROBE-2 | No naked relay, cut to hygiene. See the list below. | 1 | edge | Parallel |
| PROBE-A | One-shot Mirage token replay cache: a replayed token goes to the decoy or origin. Relay-only. | 0.5 | edge | Parallel |
| PROBE-6 | Blocking lab in `fieldlab`. See the list below. | 3 | edge | First (W7) |
| PROBE-1 | **Mirage 直通**, re-filed as an amendment to I11/D14-P3; it needs the owner to lift "separate endpoint only". See the list below. | ~4 (TCP) + QUIC later | edge | Owner decision; gated on PROBE-6 |
| PROBE-4 | **热备 TCP**, reduced. See the list below. | 3 | agile | Gated on Survival cells |
| PROBE-B | Hard-block handling: a failed or stalled QUIC handshake moves a known-hostile network to TCP-first at once via per-network memory; try HTTP/3 on an alternate UDP port before giving up; a cell for "QUIC Initial dropped, other UDP allowed". | 1.5 | agile | Gated |
| PROBE-C | QUIC handshake hiding (D14-R1 / D15-I4, NEG `boot`): bootstrap Initial and Handshake over the open TCP carrier and migrate, so only short-header packets appear on UDP. It is the already-designed answer to QUIC blocking by Initial decryption or SNI filtering. | per DESIGN15 | hs | Gated on the Initial-only block cell |
| PROBE-D | Admission and timeout parity: align probeable relay limits (per-IP 16, ~1 h hold, eviction, Retry under load) with the reference server's observable behaviour. Applies to bare-IP relays PROBE-1 cannot cover. | 1.5 | edge | Gated on the PROBE-6 suite |
| PROBE-5 | **入口池**. Blocked on R-09, R-07 and the bulletin-store decision; nothing is built before them. See the list below. | re-estimate | wire | Blocked on owner resources |
| PROBE-E | Operator-side evidence under D-31: in-memory relay counters (decoy hits, token misses, splice counts, no addresses) and a defined operator A/B procedure. Relay features cannot use the app's 对比测试 harness. | 1 | edge | Before any relay promotion |

PROBE-2 scope:

- Close the `TestRelayProbeParity` finding so the no-decoy answer equals the reference stock server's default (19-byte 404 with nosniff, no extra Vary/Etag).
- No bundled page set; identical bytes on every default relay would be a fleet-wide signature.
- New installs only: no `CN=localhost`, with certificate parameters verified against the advlab capture.
- Existing installs are never touched (pins).
- Warn, do not refuse to start.

PROBE-6 scope:

- Emulators: SNI allow-list (optional name-to-IP check), protocol whitelist, probe-then-block with a reference server per protocol, per-connection byte-budget block, QUIC-Initial-only block.
- Probe suite additions: second-address token replay, full-flight replay, slow-drip hello, hold duration, Retry and stateless reset.
- Rules published and reviewed under R1–R5.
- Solomon runs in three stated configurations: own domain, bare IP + pin, `sni` + pin.

PROBE-1 scope:

- Primary-address splice only on domain (WebPKI) relays where relay and origin serve the same ACME certificate. Bare-IP pin relays stay on shape S.
- Caddy is the installer's origin (same crypto/tls and quic-go stack, so ServerHello parity holds under token replay).
- Dial the origin at accept for every connection and discard it when the token verifies. No 43-byte prefilter trick.
- TCP first. The QUIC demultiplexer follows only after the QUIC persona is listed and compat covers every key on QUIC; it is fuzzed, bounded, and keys its NAT on DCID.
- Operator opt-in (D-20).

PROBE-4 scope:

- The warm standby opens in parallel with the port change and hop during the second suspect window.
- The A/B stays on real user traffic, shortened to about 5 s, using the standby and the 2 s takeover overlap. No speed-endpoint burst.
- The standby sends its authenticated request at once; opens are rate-limited by the verdict backoff.
- Stated expectation: about 25–30 s against 45–60 s today.
- `cw` is tracked under REL-1a / WP-OPEN.
- Shared mechanism with REL-2 (see §3).

PROBE-5 order, once unblocked:

- First the small part: a signed per-relay in-band entry list in `Cuven-Relay-X` (each key gets only a subset), extra dial targets in the race, and the bulletin endpoint hook.
- Equal-resource lab cell.
- No DNS TXT channel unless a cell shows the need.
- A persisted list only with an approved storage row.

**Rejected:** PROBE-3 借名模式 (borrowing a third party's name). Reasons in Appendix A.

**Cannot win, and what we offer**

- **Cold connect under a UDP block against TCP-native rivals.** About one round trip behind; no 0-RTT over TCP. We remove the head start on remembered networks and show the win under TCP throttling, where those rivals have no QUIC path. The metric is defined as time to first inner response byte.
- **A strict allow-list checking both name and address.** Nothing self-hosted passes, REALITY included; we publish a tie.
- **REALITY under a name-only allow-list with a probe under that name.** Without borrowing a site, `sni` + pin passes the list and fails the probe. Both results are printed side by side.
- **Whole-address blocking with one VPS.** No protocol recovers. The entry pool needs R-09 and adds a hop and a second operator who sees the client address and timing.
- **Default-install parity without a domain.** A bare IP cannot look like a public website. PROBE-2 limits the damage; the win requires a domain.
- **Long-lived high-volume flow to a small site.** This catches every self-hosted protocol; rotation is the lever and has a goodput cost.

### 2.5 Privacy and security

**Expected leaders (from documentation, unverified)**

- A Mullvad-style client. Its post-quantum exchange runs inside the established WireGuard tunnel, so it is not visible as a separate exchange. It is reported on by default with a second KEM assumption, with multihop, idle-peer scrubbing, signed releases and audits.
- Proton on trust split and audited no-logs.
- Proxy protocols are expected to trail, because leak control belongs to the wrapping client.
- **Honest position today:** Solomon trails on post-quantum in three ways. It is off, unlisted, and visible on the wire.

**Solomon today**

- Strong and shipped: no account or telemetry, fail-closed defaults, the AST no-log test, the IPA privacy gate, vendored and pinned builds, memory-only caches, core-dump hardening.
- Gaps:
  - The PQ rotation is a separate unpadded TCP connection.
  - Kernel WireGuard keeps per-peer last-handshake time and byte counters, and `cuvenctl status` prints them. The kernel endpoint is loopback, not the client address.
  - conntrack and the host resolver are likely the largest real residue on the VPS.
  - Relay releases are checked only against a `SHA256SUMS` from the same release, and first install is curl-pipe-bash.
  - No leak row has been measured on a device.
  - One VPS.

**Surviving proposals**

| ID | What (repairs applied) | ew | Track | Status |
|---|---|---|---|---|
| PRIV-4 | Signed relay releases. See the list below. | 2 | wire | Parallel (owner creates and holds the key) |
| PRIV-2 | Relay host amnesia, with the target restated as last-handshake time and transfer counters per key. See the list below. | 3 | wire | Parallel; claim only after the residue cell |
| PRIV-1 | PQ rotation inside the carrier connection, padded, with a required hybrid outer handshake. Presented as **closing the recorded I12b deviation**, not as a new feature. See the list below. | 4 | wire | Build can start; precondition for listing 后量子前向安全 |
| PRIV-A | Display row for the negotiated key-exchange group per layer (TLS / 信封 / WireGuard); the getter exists. Whether to prefer or require the hybrid outer group for Solomon carriers in 智能, as is already done for HY2, is an owner question. | 0.5 | app | Parallel |
| PRIV-3 | **泄漏自检**: user-run leak check witnessed by the user's own relay. See the list below. | 4 | app | After W7; needs the owner's iPhone |
| PRIV-5 | Folded into W7 as the method for §2.3; not counted as a way to win. See the list below. | 3 (in W7) | wire | First |
| PRIV-B | Candidates from review, each needing a cell before build. See the list below. | cells first | wire / app | Gated |

PRIV-4 scope:

- Sign `SHA256SUMS` with an offline Ed25519 key, reusing the module signature code.
- Two pinned keys for rotation; sequence rollback refused.
- Tests for tampered binary, sums, signature and sequence.
- A two-runner hash comparison and `scripts/repro-relay.sh`.
- **Honest threat model:** upgrades are protected by a key pinned at first install. First install is protected only if the user verifies the installer out of band, so we publish the key and installer hash outside the release account and document a two-command verify-then-run install.
- App and xcframework: hashes are published and reproducibility is marked "not verified".

PRIV-2 scope:

- `-peer-scrub`, off by default, as a new periodic job in the root helper, driven by the relay's "no live carrier session" signal.
- Proven never to race a rotation, a revert or an enrollment sync, and that code reading `LatestHandshakes` behaves with zeroed values.
- an idle established connection's conntrack entry expires sooner under a **separate** installer opt-in
  `--conntrack-timeout` (R21), off by default: it sets `net.netfilter.nf_conntrack_tcp_timeout_established = 7440`
  in `99-cuven.conf`, so an established TCP connection with no traffic stops being tracked after ~2 h instead of the
  ~5-day default (432000 s). It is its own flag, not peer-scrub's, because the sysctl is **host-wide** — it changes
  every program's TCP conntrack on the server, not only the relay — so it is the operator's call. The install summary
  names the host-wide sysctl when the flag is used; `--no-conntrack-timeout` is the default.
- `cuvenctl status` hides per-peer times and counters unless asked.
- `TestRelayResidue` covers disk, the whole journal, kernel WireGuard state, conntrack and the resolver cache/log. Process memory is reported as measured, with no pass line.
- Claim wording: "a test you can rerun on your own relay", never "audited" or "no logs" for the host.

PRIV-1 scope:

- The rotation rides the live carrier (an HTTP/3 request or HTTP/2 stream), with bodies padded to one size class each, placed in the existing connect cover burst. This does not wait for WP-OPEN.
- NEG bit `pqi` (position 15 is free).
- Uses the existing `KeyExchange` getter; the installer states the relay's minimum Go version.
- With the switch on in 智能 or 高安全, no silent fallback to the distinguishable `pqr` connection.
- It stays a user switch, never implied by a mode.
- Rival text is corrected: parity on hiding, with a possible lead only on "hybrid outer plus inner PSK", once measured.

PRIV-3 repairs:

- The witnessed probe is an ordinary authenticated carrier request sent on a socket bound to the physical interface. No new unauthenticated parsing; same limits as the speed test.
- DNS, IPv6 and LAN probes are judged locally: any answer on the bound socket is a leak.
- A tunnel-off positive control for every probe.
- Transitions are limited to reconnect under 始终开启 and Wi-Fi/cellular change.
- Before-unlock is a router-capture reading by the owner, or 「依据文档」.
- Results are on screen only.
- Wording: "no leak observed by this check".
- It is an evidence tool, not a published lead.

PRIV-5 scope:

- Residue, stable-identifier linker, rhythm and fail-closed-on-kill cells.
- Hundreds of connections across more than two clients, with a browser HTTP/3 baseline.
- Solomon's fail-closed and leak rows are device readings or 「依据文档」; the lab row compares Linux clients only.
- A documented server-side linkability row.

PRIV-B candidates:

- Device-side residue (system VPN configuration, container files, unified-log lines, backups).
- Periodic rotation of the device's WireGuard static key through the key-blind enrollment helper.
- Relay process hardening (systemd sandboxing, privilege separation, seccomp, ticket-key lifetime).
- A lab cell for what chain-mode hop A and hop B each see; it can run now without a second provider.

**Cannot win, and what we offer**

- **Trust split against multihop or Secure Core with one VPS.** Self-hosting makes the user the operator. We prove the host keeps nothing, and deploy chain mode when R-08/R-09 exist. Status: "not deployed, owner resource pending".
- **Audited no-logs.** We have no audit. The offer is open source plus rerunnable tests, described as self-verifiable.
- **Metadata the access network always sees.** We keep the README list as is.
- **Post-quantum authentication.** The claim stays "forward secrecy under ML-KEM-768", never "quantum-proof".
- **PQ on by default via a field A/B.** Fail-closed features are never an A/B arm. A substitute gate is needed (owner question 12); until then a rival shipping PQ on by default keeps that lead.
- **iOS limits.** No keys before first unlock, some system traffic outside any VPN, and an App Store binary that cannot be reproduced.
- **Unlinkability towards the relay.** The per-key path identifies the key by design.

### 2.6 Reliability and user-visible speed

**Expected leaders (unmeasured)**

- Warm connect: TUIC v5 with 0-RTT. sing-box leaves `zero_rtt_handshake` off by default, so the lead may not exist in a default-config cell; run it both ways.
- Cold connect: bare WireGuard and TUIC at about one round trip.
- Page load at high RTT: stream proxies, through accept-first connects. NaiveProxy also sends payload before the CONNECT answer.
- Roaming: bare WireGuard.
- Survival when the new network blocks UDP: Solomon is expected to lead.
- Unverified: whether Hysteria 2 and TUIC clients stall on NAT rebinding. Their quic-go sockets may simply keep working.

**Solomon today**

- Cold and warm connect are about three round trips on HTTPS/3. There is no 0-RTT; the coalescing scheduler (D15-I2b) is built but off, with `cw` reserved.
- With a path notification, migration is already about one RTT. The real sequential costs are (a) migration onto a network that blocks UDP and (b) the un-notified stall.
- **Correction:** at 平衡 and 强 the obfuscation owns the keepalives, so there are not four independent idle timers.
- `connectAny` tries candidate addresses in sequence.
- The extension installs tunnel settings only after the dial returns.
- There are no device figures.

**Surviving proposals**

| ID | What (repairs applied) | ew | Track | Status |
|---|---|---|---|---|
| REL-0 | In-memory connect-time breakdown (handshake, request, WireGuard, settings install) through the existing stats call, nothing stored. | 0.5 | wire / app | First |
| REL-5 | Extension start pipeline: install tunnel settings while the carrier dials. See the list below. | 1 | app | Parallel (device gate) |
| REL-1a | Finish D15-I2b on **both** carriers (HTTPS/3 and the TCP carrier's first HTTP/2 request), with `cw` granted, allowed in 高安全 and 智能. Cold connect 3 → 2 round trips (expectation). An approved item; no new decision needed. | 2 | agile / wire | Parallel (needs WP-OPEN) |
| REL-A | Staggered parallel address race (RFC 8305 style, 250 ms): IPv4/IPv6 and multiple addresses. Client-only. | 1 | wire | Parallel; pass line is no regression on a healthy network |
| REL-B | Wake handling: on wake after more than the idle timeout, skip probe-and-wait and redial at once. Wake-to-first-byte is measured as a Solomon-only device row. This is where connect-time work reaches the user on iOS. | 1 | agile / app | Parallel (device gate) |
| REL-2 | Parallel recovery ladder, reduced. See the list below. | 3 | wire | Gated on the path-change cells |
| REL-4 | First-page fast start, reduced. See the list below. | 3 (shared) | wire, agile / hs | Gated |
| REL-1b | **快速恢复连接**: replay-safe 0-RTT resume, a separate 实验性 row. See the list below. | 6 | wire | Owner decision + measured gap |
| REL-C | Measure-first candidates: DNS as part of page load (the landed core resolver: kept-warm DoH, serve-stale); in-memory per-network path MTU and NAT binding lifetime; relay restart and upgrade continuity (graceful drain, a "relay restart recovery time" cell). | cells first | dns / wire / edge | Gated |

REL-5 repairs:

- Pre-install only when the first transport is fixed or the settings are identical for both transports.
- Resolve the server name before installing settings.
- On a failed first attempt for a non-always-on profile, end the tunnel exactly as today.
- Published as a Solomon-only device figure.

REL-2 scope:

- Kept: the supervised race and pre-dial on suspicion.
- Speculative legs stop before the request (QUIC handshake only, TCP phase 1 only). Exactly one leg sends CONNECT, so a losing leg never creates or takes over a relay session; a test asserts this.
- One speculative TCP connection per 60 s per network, actively closed.
- The TCP leg races the path probe only when the interface changed or no QUIC success is remembered.
- Switch-before-validate and standby-interface are separate optional sub-items; the latter is device-gated, with its address-linking cost stated.
- **Dropped:** the shortened head start. It would dial and abandon TCP on nearly every connect.
- Restated expectation: no change when notified and UDP works; about 1–3 s saved onto a UDP-blocked network; about 0.25–1 s saved in the un-notified stall.

REL-4 scope:

- Part 1: flow-start packets are exempt from the drop law and overflow drop on the client queue. No relay-side size reordering. Plus the flow-start duplicate (LOSSY-E).
- Part 2 is **the same item as LOSSY-5**: relay-side careful resume through a new numbered fork patch. If a ticket carries state, it includes a keyed digest of the client's address prefix, and the jump is refused on a new prefix.
- Effect is stated as "first page after wake".

REL-1b conditions and repairs:

- It starts only after all three: a W7 cell shows a measured warm-connect gap against TUIC with its 0-RTT option on and off; the owner explicitly lifts DESIGN15's "No 0-RTT" for 标准 mode; and README:673 and PrivacyView change in the same release.
- The defence is a freshness cache shared across connections, with a single-use probe nonce first. The early exporter adds no replay protection.
- No early packet reaches WireGuard until the nonce passes; early sessions get a discardable upstream socket.
- Ticket keys in relay memory, single-use tickets, capped early data.
- A numbered fork patch for early extended CONNECT.
- A formal model and a replay cell.
- Never in 高安全 or 智能; never with stage B.

**Rejected:** REL-3 静默待机 (parking). Reasons in Appendix A.

**Cannot win, and what we offer**

- **Cold connect against bare WireGuard and TUIC.** Two round trips is the floor (REL-1a). Tickets are memory-only, so every start after the extension is killed is cold. We do not propose persisting tickets.
- **0-RTT in 高安全 and 智能.** Never. Those modes lose warm connect by one round trip, the stated price of the mode.
- **Page load against stream proxies on long paths.** The per-connection round trip is the ruled-out split. We remove only the delay Solomon adds on top. HTTP/3 sites lose nothing, and the relay never holds stream state.
- **Roaming against bare WireGuard.** QUIC must validate the path, so we come within about one round trip. The honest win is a new network that blocks or throttles UDP.
- **Idle battery while flows are open.** Not available.
- **Battery and tap-to-connected as cross-product claims.** Solomon-only device rows. The lab publishes wake-ups, idle packets and round trips as proxies.

---

## 3. Cross-axis conflicts and resolutions

| # | Conflict | Resolution under the owner's rule |
|---|---|---|
| 1 | **Loss tolerance vs detectability.** LOSSY-2 and LOSSY-1 raise lossy goodput; a loss-tolerant or loss-compensating sender moves away from the browser loss response (FOCI). | Download first, where real servers run BBR; no loss-tolerant upload sender. Repair bytes are charged to the outer window, and a FOCI cell must show offered bytes do not rise under injected loss. 高安全 and 智能 stay on NewReno for the upload. **Exception (lead, SGT 12/9, docs/research/solomon-loss2.md §1):** 高安全's download rides reliable carriage (rc) with plain BBRv1 at the relay, without loss compensation. Its FOCI response (ratio 1.00) is a BBR server's, inside the baseline population of nginx, Caddy and quiche servers, so the download looks like any BBR-served download; the upload keeps NewReno, as Chrome's CUBIC answers loss. We publish the 30 s FOCI row beside the goodput row, and Brutal's beside its win. |
| 2 | **Loss repair vs data, battery and cover budget.** FEC costs 10–33 % extra bytes while active. | Off below a measured loss threshold, so zero bytes on clean lines. It has its own data-ledger row. Repair yields before cover does not; the order is real data > repair > cover. |
| 3 | **FEC vs breaker.** Under patch 15 bypass the inner TCP is the only congestion responder, and FEC would hide congestive loss. | FEC is disabled, or its bytes counted by the breaker, whenever bypass is active. |
| 4 | **Rotation: passive lifetime and byte-budget survival vs goodput and handshake exposure.** Each rotation is a new handshake showing the no-SNI or parrot hello. | Rotation stays off until `TestPerfRotate` ≥ 97 % with zero inner RTOs **and** FP-3 (or FP-1/2) is in place on that relay. Claim only the single-flow-lifetime feature; publish that the per-destination aggregate is unchanged. |
| 5 | **Warm standby / parallel recovery vs passive signature and relay admission.** A second TLS connection appearing after QUIC degrades is a pattern and counts against the per-IP cap. | One mechanism shared by PROBE-4 and REL-2. At most one speculative TCP connection per 60 s per network. It authenticates at once or stops at phase 1 and is closed. No shortened head start. The opening-sequence classifier and a false-standby cell at 1–3 % random loss are hard gates. |
| 6 | **0-RTT (speed) vs replay safety, carrier forward secrecy, persona and a published README promise.** | Split. REL-1a (no early data) goes everywhere. REL-1b only in 标准, only on an explicit owner reversal of "No 0-RTT", with a formal model and replay cell, and only if the persona's browser emits early data the same way. |
| 7 | **Batching and GSO (CPU) vs burst-shape and size randomisation.** | COST-3 never waits to fill a batch and is gated on burst-regularity classifiers at 平衡 and 强. GSO-friendly padding is last, never on `shp` sessions, and the client can refuse it; it does refuse in 高安全 and 智能. |
| 8 | **Idle quieting (battery) vs "never per activity" cover (DESIGN12/15).** | Only local timers that send nothing are suspended (COST-5a). Any wire-rhythm change needs a device reading and an explicit owner reopening. Parking is rejected. |
| 9 | **Domain SNI (passive) vs name blocking, CT log and trust model.** | Operator's choice, recommended but never forced; bare IP + pin stays first-class and is measured honestly as a loss on the SNI feature. The pin-to-CA trust change is stated in the README. `sni` + pin together where the key is stable (owner question 5). |
| 10 | **Mirage splice (probe parity) vs saved pin QR codes, old apps and enrollment windows.** | Splice only on WebPKI domain relays, as an operator opt-in after compat shows every key covered. Bare-IP relays keep shape S plus PROBE-2, PROBE-A and PROBE-D. `fieldlab` reports the default install and the hardened layout, both labelled. |
| 11 | **Native TLS (FP-2) vs record-boundary control (FP-5 morph, P5b) and the PQ hybrid group in 智能.** | A spike only. Where the OS does not negotiate X25519MLKEM768, it is unavailable in 智能 and 高安全. On that path morph can pad only inside HTTP/2 frames. Choose FP-1 or FP-2 for TCP. |
| 12 | **PQ in-carrier (privacy) vs connect time.** | A connect-time cell (median and p95, switch on versus off) is part of PRIV-1's gate, with rotation placed in the existing connect burst. Synergy: this also removes a passive and whitelist tell. |
| 13 | **Careful resume (speed) vs first-flight volume pattern and fairness on a changed path.** | One merged item (LOSSY-5 = REL-4 part 2). The jump is validated, half-window, paced, and refused on a new address prefix. Opening classifier, policer and FOCI cells are gates. |
| 14 | **Flow queue and small-packet priority (latency) vs wire order statistics and memory.** | FQ sits in front of WireGuard on the client with the same total byte cap. No relay size-based lane unless a downstream bloat cell shows a gap and a classifier cell shows no new signal. |
| 15 | **Relay amnesia (privacy) vs operator diagnostics, the PQ revert rule and enrollment.** | Off by default, operator flag. "Last seen" is hidden by default and available with an explicit flag. Race tests come before listing. |
| 16 | **Entry pool (survival) vs enumeration and trust.** | A per-key subset of entries, signed and per relay. Stated plainly: the second operator sees client address and timing. Blocked on resources. |
| 17 | **Memory.** Many items add small amounts against a 4.0 MiB steady allotment with B0 unmeasured. | COST-A (device read-out) and B0 come first. Every item carries a REGISTRY §11.1 row before listing; nothing is listed on an estimated row. |
| 18 | **HY2 fallback (reachability and lossy goodput) vs fingerprint.** The Thompson sampler can silently move a user to the weaker-fingerprint protocol. | Measure Solomon-HY2 rows in W7, then an owner decision on sampler weighting (question 9). |

---

## 4. Prioritized sequence

Standing order from DESIGN18: W7 and W8 begin only after ROADMAP16 W0–W6 and DESIGN17 finish and the final IPA ships. This plan is the content of W8 plus method additions to W7. Whether the small hygiene items in Phase B may start earlier is owner question 1.

Gains are expectations. "Gain per ew" is a judgement from the reviews, not a measurement.

**Phase 0 — finish what is in flight (no new decision)**

- Pending E6 rows (断路器, BBRv3, 自动), the E3 gate, `SetUplinkCC`.
- The `TestRelayProbeParity` finding.
- The README / PrivacyView truth pass; the REGISTRY status catch-up (patches 19/20, `tcc`/`bb3`).
- The final IPA.

**Phase A — W7 measurement, with method additions (~12–14 ew across tracks)**

- wire: `fieldlab` + `versions.txt`; LOSSY-0; COST-0 profile; COST-C cells; PRIV-5 cells; REL-0.
- edge: PROBE-6 emulators and probe-suite additions.
- decide / hs: FP-0 (the owner's iPhone, captured at the relay); FP-B baselines (MASQUE, server-side).
- Output: the first measured matrix, losses included. This is the first point at which any ranking in §2 becomes a claim.

**Phase B — cheap builds in parallel with W7**

These fix known defects or are approved items; none depends on a rival's figure. All ship off or as operator options.

| Order | Item | ew | Track | Why now |
|---|---|---|---|---|
| 1 | FP-3 installer domain prompt + 诊断 line | 0.5 | edge | Removes a one-rule discriminator on the default path |
| 2 | PROBE-2 default-install hygiene + PROBE-A token replay cache | 1.5 | edge | The default install is expected to lose to every TLS rival in one probe |
| 3 | PRIV-4 signed releases | 2 | wire | Supply-chain hole independent of any rival |
| 4 | COST-A device read-out + COST-B GC arm + PRIV-A key-exchange row | 2.5 | app / wire | Without the read-out, three axes have no device rows |
| 5 | REL-1a coalesced handshake on both carriers | 2 | agile / wire | Approved D15-I2b; one round trip in every mode |
| 6 | REL-5, REL-A, REL-B | 3 | app / wire / agile | Small, client-only; REL-5 and REL-B need device gates |
| 7 | PRIV-2 relay scrub + residue test | 3 | wire | Removes state |
| 8 | PRIV-1 PQ in-carrier | 4 | wire | Closes a recorded deviation; precondition for listing 后量子前向安全 |
| 9 | COST-5a local idle timers; PROBE-E operator counters | 2 | agile / edge | Cheap; PROBE-E is needed before any relay promotion |

Subtotal about 20.5 ew, spread over wire (heaviest), edge, app and agile. Wire is the bottleneck track: it also owns `fieldlab`. If wire capacity is short, PRIV-1 and PRIV-2 move behind W7.

**Phase C — measure-gated builds (W8 proper), in order of expected gain per ew**

1. COST-1 / COST-3 stage A (3 + 1.5 ew), ordered by the COST-0 profile. They apply in every mode.
2. LOSSY-E flow-start duplication + REL-4 part 1 (about 2 ew). Cheap, and attacks page-load p95 under loss.
3. LOSSY-1 隧道丢包修复 (9–10 ew). The largest expected lossy-path gain and the largest single cost; starts only if LOSSY-0 confirms the inner flow is loss-limited and the TCP-carrier row does not already answer the cell.
4. PROBE-4 + REL-2 as one recovery mechanism (about 5 ew together), with PROBE-B.
5. FP-1 or FP-2 (2–3 ew), chosen by FP-0 data and Mac availability. Then FP-5 (3 ew), then FP-4 (2.5 ew).
6. PROBE-1 TCP splice (about 4 ew), if the owner lifts "separate endpoint only" and probe-then-block shows the gap. PROBE-D alongside.
7. LOSSY-5 / REL-4 part 2 careful resume (3 ew). LOSSY-4 + LOSSY-D (6 ew) if the 30 s bloat cells show a gap.
8. LOSSY-3 (3 ew) only if BBRv3 is under 85 % of the policed rate. LOSSY-2 (5 ew) only on top of LOSSY-1.
9. PRIV-3 泄漏自检 (4 ew); FP-A per-inner-handshake padding; PROBE-C `boot`; COST-3 stage B; A6b; REL-C and PRIV-B candidates by cell result.
10. REL-1b 0-RTT (6 ew). Last, and only on an owner reversal.

**Phase D — blocked on owner resources:** FP-2 spike and D-23 native QUIC (Mac + iPhone); PROBE-5 entry pool, chain mode, hopping (R-07/R-08/R-09 and a non-GitHub bulletin store); the PROBE-1 QUIC demultiplexer (QUIC persona listed first).

Rough total if everything in Phase C were built: about 60–70 ew. That will not all happen; the gates exist to cut it.

---

## 5. Cells and promotion evidence per proposal

"Lead" always means a 95 % interval that does not overlap the rival's, with n ≥ 10 for speed cells and hundreds of traces for classifier cells. Relay-only features cannot use the app's 对比测试 harness; they use the operator A/B defined by PROBE-E. Fail-closed features and anything in 高安全 are never an A/B arm.

| Proposal | DESIGN18 cells and pass lines | Evidence before default-on (D-31) |
|---|---|---|
| LOSSY-0, PROBE-6, PRIV-5, FP-0, COST-0/C | They are the cells. Controls must behave: Safari against Safari reads as non-separable, stock quic-go as separable; run-to-run spread under 10 % | None (lab only) |
| LOSSY-1 | §2.1 loss 1/3/10 % and Gilbert-Elliott at 80 and 200 ms, both directions, inner Reno/CUBIC/BBR. Pass lines are **against Hysteria 2 (both modes) and TUIC**, not against ourselves. Residual inner loss ≤ 0.01 % at 3 %; ≤ 1 % change and 0 extra bytes on clean cells; FOCI responsive with no rise in offered bytes; §2.2 classifiers not worse; CPU and memory rows measured | App A/B on goodput and stalls, 标准 mode; data-use row reviewed |
| LOSSY-E + REL-4.1 | §2.1 page load (50 hosts) at 1–3 % loss, 80 and 200 ms, with and without a bulk upload: p95 improves; extra bytes inside the budget; classifiers not worse | App A/B on page-load proxies |
| LOSSY-2 | Loss cells with FEC on, against Hysteria 2 and TUIC; ≥ plain BBRv3 everywhere; policer and token-bucket within 1 % of plain BBRv3; shared shallow-buffer cell Jain ≥ plain BBRv3; FOCI at 2/10/30 s inside the download baseline | Operator A/B + app A/B, download only |
| LOSSY-3 | Policer and token-bucket cells ≥ 85 % of the policed rate, both directions; zero pins in the Gilbert-Elliott and Wi-Fi-rate-change cells; no extra TCP switches in thr7-exp | App + operator A/B |
| LOSSY-4 / LOSSY-D | 30 s bufferbloat cells: RPM and page load under a background bulk flow against each rival; bulk goodput ≥ 95 %; clean cells unchanged; classifier not worse | App A/B; an owner question before any 高安全 use |
| LOSSY-5 = REL-4.2 | Short-flow cells (1 MB and 10 MB, resumed) at 80 and 200 ms; time to 80 % of line rate better by a stated factor; safe-retreat cell (capacity halved); jump refused on a new prefix; FOCI and Jain unchanged; opening classifier not worse. The gap to TUIC 0-RTT is published | App A/B on first page after wake |
| COST-1, COST-3 | §2.4 CPU per GB both directions, peak and steady memory, against wireguard-go and sing-box, in the same container; `TestPerfAllocs` = 0; §2.1 500 Mbit/s goodput not lower; RPM and p99 not worse; burst-regularity classifier at 平衡 and 强 not worse | App A/B with the old path as control, plus the owner's 扩展资源 reading |
| COST-B | Live heap ≤ 24 MiB; GC share of CPU down | Device reading against jetsam; A/B |
| COST-5a | §2.4 wake-ups per idle hour down; time to recover after idle not longer | Device reading |
| FP-3 | The "SNI present" feature stops being top-ranked for the domain arm; the default arm is published as a loss; probe parity green | Installer default wording is an owner decision (no A/B) |
| FP-1 / FP-2 | Exact-match rate and TPR at 1 % FPR against the iOS baseline of the same release; no BENCH7 TCP cell worse by more than 1 % (FP-1) or 10 % (FP-2); SPIKE-P9 gates for FP-2 | App A/B on connect success and speed (reachability only; undetectability is not field-provable) |
| FP-4 | `TestPerfRotate` ≥ 97 % on both carriers with zero inner RTOs; FOCI pass with careful resume; flow-lifetime feature weight down; aggregate classifier reported | App A/B at the level where it runs |
| FP-5 / FP-A | §2.2 TLS-in-TLS detector on real full-tunnel traces, both carriers, at the published FPR: TPR ≤ the best rival's for a lead claim; opening feature set against the decoy baseline; connect time not worse by more than 1 %; bytes inside the cover budget | App A/B; never an arm that removes padding in 高安全 |
| PROBE-2 / A / D | §2.2 active-probe suite against the relay as the installer deploys it: no unlisted difference from the reference server; token replay from a second address is indistinguishable | Operator A/B (PROBE-E counters) |
| PROBE-1 | The full suite against relay + origin versus origin alone: identical transcripts; first-byte timing KS p > 0.05; probe-then-block survival ≥ REALITY's | Operator opt-in; operator A/B on connect failures |
| PROBE-4 / REL-2 / PROBE-B | §2.2 Survival: time from throttle onset to 80 % of TCP-achievable goodput; UDP-block cold and warm time to first inner byte; path change onto a UDP-blocked network (Solomon recovers); 0 false migrations in thr7-exp and bloat; false-standby rate at 1–3 % random loss; relay session count never above today's | App A/B: PathMigrations, CarrierReconnects, reconnect time |
| PROBE-5 | "Address blocked" cell, equal-resource (rivals get the same two servers and their documented failover) | Blocked; operator procedure later |
| PRIV-1 | Rotation distinguishability by carrier (AUC with bootstrap interval, hundreds of traces); rotation succeeds with TCP 443 dropped; connect time on versus off; pq-chaos rerun; formal model extended | **Substitute gate** (question 12) |
| PRIV-2 | Residue cell at T+5 min: 0 hits on disk, journal, kernel and conntrack state; memory reported; race tests | Operator flag; operator decision |
| PRIV-3 | Positive controls arrive with the tunnel off; lab leak rows on Linux clients | The owner's device runs, 10 per transition per mode; a diagnostic, so no default-on |
| PRIV-4 | Supply-chain row: tampered binary, sums, signature and sequence all refused; two-runner hashes match | Process change; owner holds the key |
| REL-1a | §2.1 connect time, cold and warm, at 20/80/200 ms, both carriers: cold ≤ Hysteria 2; `TestOldRelaysReadNewClientHeader` green; opening classifier not worse | App A/B on connect time and failures |
| REL-1b | Warm connect against TUIC (0-RTT on and off); replay cell: 0 sessions created and 0 packets forwarded, from the same and another address, before and after relay restart; fingerprint cell with early data | Owner reversal first; app A/B in 标准 only |
| REL-5, REL-A, REL-B | Lab: address-race cell with one dead address. Device: 20 cold starts per network type; the "during start" leak row; wake-to-first-byte | Device gate; Solomon-only figures |

**Lead note, PROBE-1 timing (2026-12-03).** Edge's lab result (claude/r16-edge c057cd2b, 6307fbab):
- On loopback, relay + origin adds about 230 µs at the median over origin alone, and KS separates them at p ≈ 1e-55 (n = 300 each).
- No splice can meet "KS p > 0.05" on loopback: a bare pre-dialled TCP proxy adds about 90 µs, and the early dial is still in flight when the hello arrives.
- With Gaussian path jitter added per sample, KS separates them in about 70 % of trials at σ = 1 ms, about 25 % at 2 ms, and about 6 % (the false-positive floor) at 5 ms.

The line is applied as follows:
1. The KS line stays as written. It is the bar for **promotion only**, and it is measured from a prober on a real path to a real relay + origin, n = 300 each way. It is not measured on loopback. Until it is met, PROBE-1 stays 实验性 and off. The operator's flag text says that a nearby prober with sub-millisecond jitter can tell the splice by timing.
2. A parity row is added: relay + origin against REALITY (Xray built from source by tlab) + its target, both in the same lab path, measuring the median added first-byte delay. We win the row only if our added median is lower and the intervals do not overlap. REALITY also forwards unauthenticated connections to a real server, so this is the fair rival comparison.
3. The loopback test stays as a regression guard: it fails above a 2 ms median shift and logs the KS numbers. The handoff and the operator text recommend an origin on the same host, because the relay-to-origin round trip is added to every probe.

**Lead notes, 2026-12-03 (afternoon).**
- **REL-B has one owner, the core.** R5's review of agile's 813d861 found two independent wake redials:
  - the core's, which was unconditional;
  - app's 唤醒后立即重连, through connectionFailed(.wake).

  With the switch on, one wake would reconnect twice, and each reconnect is a relay takeover.

  Decision:
  - `Engine.SetWakeRedial(bool)` is off by default. The extension sets it from the switch and calls `engine.sleep()` and `engine.wake()`.
  - With the switch on, the core retires only the carrier: about 0.3 s, against about 1.8 s for an engine reconnect. It does this only when the sleep lasted over 30 s with no inner traffic and the path is usable. It skips the redial if a carrier was installed after the sleep began.
  - Without the switch, `Wake` only ends `Sleep` (COST-5a).
  - The app drops its own wake redial for Solomon.
- **Today's HTTPS/3 opening is quic-go-shaped, not browser-shaped.** decide's real-capture cell (preliminary, being re-run with method fixes) separates Solomon HTTPS/3 from Chromium HTTP/3 at AUC ≈ 1.0, with or without 握手合并 (REL-1a). A stock quic-go client separates just as well.
  - The QUIC persona is off on dev, and `experimental_quicpersona` is not wired.
  - So the passive-classifier loss on the opening sits with FP-1/FP-2, not with REL-1a.
  - REL-1a's coalescing saves one round trip on HTTPS/3 and two on TCP, with no extra classifier cost against the browser baseline in this cell. Coalesced and uncoalesced openings are separable from each other, which argues for one default for everyone.
  - Figures go in the table only after decide's re-run.
- **The first fieldlab table (shape a637903) is withdrawn.** R3 found that a failed WireGuard run (0.27 Mbit/s) was averaged in, which turned a clear WireGuard lead into a "tie". The method changes before re-issue:
  - an outlier policy in code;
  - paired, interleaved runs;
  - every row on dns's packet bridge;
  - the app's default 平衡 cover;
  - pinned versions.

  The clean-path gap stands: bare WireGuard about 18.2 Mbit/s against Solomon HTTPS/3 about 12.2 Mbit/s, at 20 Mbit/s and 80 ms. Goodput falls roughly with 1/RTT² at a fixed link rate. The lead is diagnosing it; the fix goes to the owning track with a failing test.
- **LOSSY-1 starts now (LOSSY-0's gate is met in the lab).** tlab's first cells (claude/r16-tlab@f3d114a, raw and still under review) ran on dns's packet-level bridge, n = 10, 30 s windows, with the inner sender on CUBIC.
  - At 3 % loss, 80 ms and 20 Mbit/s, every datagram tunnel carrying the user's own TCP collapses: direct 0.69, WireGuard 0.68 and Solomon HTTPS/3 0.59 Mbit/s.
  - The QUIC proxies terminate TCP at the client and keep about 19: Hysteria 2 Brutal 19.13, Hysteria 2 BBR 18.45, TUIC 18.47.
  - Solomon's TCP carrier sits between, at 9.49.

  So the inner flow is loss-limited, and the TCP-carrier row does not answer the cell, which are the two conditions in §4 Phase C item 3. The work is split so it does not wait on wire's queue:
  - **shield** builds the codec as a self-contained package (`core/internal/fec`): a systematic sliding-window code over GF(256), window ≤ 32 and r ≥ 2, with bounded memory. It also builds the lab harness for the loss cells (1/3/10 % and Gilbert-Elliott, at 80 and 200 ms, both directions).
  - **wire** then integrates it: the sequence number in the envelope plaintext, hybrid ARQ under the inner RTO, the NEG bit, the envelope kind, the TLV and the data-ledger row.
  - The pass lines stay as §5 states them, measured against Hysteria 2 and TUIC.
  - **Caveat from R5's method review of those cells.** The tunnel rows carried cubic across the loss. The TCP-based proxies crossed on the network namespace's default sender, which is BBR on that kernel, and the QUIC proxies on their own controllers (Brutal, BBR). So the 3 % cell partly compares cubic against loss-insensitive senders, not only "terminating TCP" against "carrying it". LOSSY-1's start stands, because cubic is the sender the iOS apps inside our tunnel actually use. The bridge now sets each run's sender for every TCP connection that crosses the path. The cells are rerun with both cubic and bbr inside, and the conclusion is stated per sender before anything feeds the README.
- **Clean-path gap on the bridge.** The same cells measure Solomon HTTPS/3 at 16.36 Mbit/s and the TCP carrier at 15.93, against WireGuard at 18.49 and the proxies at 18.7–19.2. That is 12–15 % behind, smaller than on the loopback proxy (MTU 1500 lets PMTU discovery fit more envelopes), but still behind. The capsule-reordering fix is the first answer; its rows are re-measured after it lands.

---

## 6. Open questions only the owner can decide

**Answered by the owner on 2026-12-03 (binding):**
- **Q1, start order: start now.** The Phase B items start in parallel with the rest of the integration. They do not wait for the final IPA. Each one still goes through READY, review and CI, and ships 实验性 and off, or as an operator option, like everything else. DESIGN18's W7 measurement still follows the final IPA.
- **Q2, 0-RTT: 「不允许落后」.** We may not trail. DESIGN15's "No 0-RTT" is lifted for 标准 mode so we don't lose the warm-connect row to TUIC, and REL-1b is built.
  - Safety gates still apply before it is listed: the formal model extended to early data, the replay cell (0 sessions created and 0 packets forwarded from the same and another address, before and after a relay restart), and the persona's browser emitting early data the same way.
  - It stays out of 高安全 and 智能 (Q8's default holds).
  - It ships 实验性 and off until its field A/B (D-31).
  - README:673's promise is rewritten in the same change that lists it.
- **Q3, Mirage on the primary address: allowed, operator opt-in.** I11's "separate endpoint only" is lifted for PROBE-1: domain (WebPKI) relays only, TCP first, off by default (D-20). PROBE-6 stays its measurement.
- **Q6, installer default: recommend a domain and decoy, with a plain warning on bare IP.** This is FP-3. Bare IP stays fully supported, and the comparison table shows its loss on the SNI and default-probe rows.
- Q4, Q5 and Q7–Q16 are still open.


1. **Start order.** May the Phase B hygiene items (FP-3, PROBE-2, PROBE-A, PRIV-4) start before the final IPA ships, or does DESIGN18's "W7/W8 only after W0–W6" hold for them too?
2. **0-RTT.** Do you lift DESIGN15's "No 0-RTT" (and README:673) for 标准 mode if a cell shows a measured warm-connect gap? Without that, REL-1b is not built and the loss to TUIC with 0-RTT is published.
3. **Mirage on the primary address.** Do you lift I11's "separate endpoint only", so unauthenticated connections on domain relays are spliced to the operator's own origin (PROBE-1)?
4. **Third-party names.** PROBE-3 is dropped under the standing "never a third party's site" rule. Please confirm, accepting a published loss to REALITY under name-only allow-lists with a probe.
5. **Pin format.** May the pin move from leaf-DER to public key (SPKI), or to CA + IP-SAN? That would allow `sni` + pin with ACME renewal and short-lived ACME certificates for bare IPs. It is a wire and QR change.
6. **Installer default.** Should the installer recommend domain + decoy first, with a plain warning on the bare-IP path? This states that the default one-click relay loses the SNI and default-probe cells.
7. **Resources.** Mac + iPhone for FP-2 / D-23 and all device rows; a second VPS at another provider (R-09), hop prefix (R-07) and a non-GitHub bulletin store for PROBE-5 and chain mode. Which, and when?
8. **高安全 and 智能 scope.** After classifier cells pass, may LOSSY-1 (repair), LOSSY-3 (policer model) and LOSSY-4 (flow queue) be admitted there, or do those modes stay exactly as today? Default answer in this plan: they stay.
9. **Hysteria 2 role.** Should 智能's sampler prefer HY2 on measured lossy paths (goodput) or be weighted against it (fingerprint)? Should we add a Brutal sender to the clean-room client at all? This plan assumes no Brutal.
10. **Loss-tolerant sender.** Do you accept LOSSY-2 for download in 标准 mode, knowing a censor who holds a loss episode longer than the learning time can see the rate recover?
11. **Hybrid outer group in 智能.** Prefer or require X25519MLKEM768 on the Solomon carriers in 智能, as is already done for HY2? Requiring it can fail on old relay builds.
12. **Substitute gate for fail-closed features.** These can never be an A/B arm. Do you approve one standing gate (chaos runs + formal model + your device run + connect-time cell) for promoting them, starting with 后量子前向安全?
13. **Release key.** Will you create and hold the offline Ed25519 release key, with a second pinned key for rotation?
14. **Idle wire rhythm.** Do you want "never per activity" reopened for a sleep-time beat (COST-5b), after a device reading? Default: no.
15. **Static inner MTU.** If the W7 cell shows a gain at 1340 or 1373, may the QR carry an operator-chosen MTU (default 1280)? It reveals a larger MSS to sites.
16. **Publication.** Do you confirm the README 「与其他协议对比」 table publishes every row, losses included, with 高安全/智能 and 标准 as separate columns, 关闭/平衡/强 as separate rows, and Solomon-only device figures labelled as such?

---

## Appendix A — Rejected proposals

| ID | Why dropped |
|---|---|
| COST-2 slim envelope | Saves an estimated 3–6 % CPU, and only in 标准 mode, for a NEG bit, a third codec mode and a formal-model update. Anything terminating the outer TLS (CDN, Twin, chain hop A) would see bare WireGuard framing. Reopen only if a profile shows the envelope AEAD above 10 % of client CPU. |
| COST-4 learned per-network MTU | Contradicts DESIGN12 (learned MTU rejected) and DESIGN17 A5 ("inner MTU stays 1280"). An MSS clamp does nothing for inner UDP/QUIC. It removes padding room at full size and creates a per-network fingerprint. The static-MTU cell (COST-C, question 15) is the allowed version. |
| PROBE-3 借名模式 | A recorded rejection in DESIGN14 and DESIGN15, enforced in `twin.go`. The client half (`sni` + pin) already exists. The only new part forwards prober traffic to a third party and is detectable by name-to-address mismatch. |
| REL-3 静默待机 (parking) | The premise is wrong at 平衡 (the obfuscation owns the keepalives). Parking would drop APNs pushes in the default mode and expose exact device activity times to an on-path observer. It also depends on 0-RTT, which is unavailable in the default mode. |
| Sub-items dropped inside kept proposals | Keystream nonce and cgo pointer ABI (COST-1); GOMAXPROCS pinning (COST-3); IP-certificate path as a passive fix (FP-3); two carriers kept up (FP-4); bundled decoy page set, "silence" on QUIC, refusal to start (PROBE-2); speed-endpoint burst A/B (PROBE-4); DNS TXT channel (PROBE-5); shortened race head start (REL-2); relay size-based reordering (REL-4). |

## Appendix B — Corrections to carry into DESIGN18 expectations and the README

- TUIC v5 in sing-box defaults to CUBIC with 0-RTT off. The "FOCI 1.00" and "4.4 of 20 Mbit/s under a policer" figures are Solomon's own BBRv1 option, not a rival's.
- The E6 loss cells are inner-limited (gVisor Reno); the clean-200 ms figure is undiagnosed.
- The relay's kernel peer endpoint is loopback. The PQ stale sweep is not periodic. The negotiated TLS group is already exposed. The relay build is already close to reproducible.
- The QR already supports `sni` + pin with a numeric host. I12a raw-UDP PQ is not sent on HTTPS carriers.
- At 平衡 and 强 the obfuscation owns the keepalives. With a path notification, migration is already about one RTT.
- A Mullvad-style PQ exchange runs inside the tunnel. Solomon today trails on post-quantum.
- Not verified in any review: the uTLS Safari preset age, rival default log levels, HY2/TUIC behaviour on NAT rebinding, the "four allocations" and "23 timer sites" counts, and whether `TestRelayProbeParity` is resolved at HEAD.
