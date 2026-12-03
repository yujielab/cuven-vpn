# DESIGN17: What Cuven learns from Proton VPN Accelerator

Lead transport design, revision 2, 2026-12-03. This design follows PRINCIPLES.md:
- build it ourselves;
- choose the better option even when it costs far more engineering;
- never weaken fail-closed behaviour, 高安全模式, backward compatibility, privacy, the Network Extension (NE) budget of
  about 50 MB, or honest claims.

**Inputs.**
- Four research sweeps:
  - Proton's own pages;
  - Proton's public client code;
  - the server-side and academic literature;
  - Proton's neighbouring speed features.
- Two mappings onto Cuven: today's code, and a design pass.
- A critic's review of revision 1.

Every sweep finding arrived marked "unchecked". §1 keeps only findings that were re-checked on 2026-12-03: by the critic, or by me for this revision. The re-checks were made against Proton's pages, Proton's client source at pinned commits, and the papers themselves. §1.7 lists what the re-checks corrected.

Cuven code is cited at `a8eb49b` on `claude/gifted-franklin-llf8cc`; paths are under `core/` unless noted. I read the repository and did not change it.

**Tags.**
- **NEG**: negotiated through the Cuven-Client `x` bits and Cuven-Relay-X.
- **MODE**: a user or relay setting.
- **EXP**: 实验性, off by default.
- **ON**: on by default once its oracle passes.
- **ew**: engineer-weeks.
- Item ids follow ROADMAP16 §1.1: D17-A1 … D17-A7.

**What changed since revision 1.**
- **A1's grant path.** The grant no longer runs through the enrollment helper, which writes a journal line for every request. A long-running gate now decides per session, from WireGuard's own endpoint state. No ipset, key file or store is read.
- **A1's outer controller.** A1 no longer needs the relay-wide `-bbr`. A new fork patch selects the controller per connection. A1's clean-path gate is now measured against today's default relay.
- **A4** sits outside U8 and the carrier arbiter, as a rule.
- **A5** is quantized, and it is not offered where sites would see it in 高安全 or 智能.
- **A7** builds on `advlab/emulate` (decision 22), and its field A/B alternates per connection (§4 protocol). The A7b lab no longer needs netem or kernel WireGuard in the container.
- **Ledger lines** fit the §1.7 totals.
- **Ownership** follows SESSIONS.md.

---

## Owner decisions (2026-12-03, binding; they override the rest of this document where they differ)

1. **Scope.** Everything adopted below ships in this release, off by default and 实验性.
2. **No split TCP.** The relay-side TCP split (D17-A1) is **not built**. Reason: the patent question in §5 Q9. The
   connect-first gate that only exists to serve the split (D17-A2a) is dropped with it, together with:
   - NEG bit 14 `acc`;
   - the DSCP `ACCEL` codepoint;
   - A1's `--accelerate` installer mode and its CI steps (A7c).
3. **A better in-house control engine instead.** Acceleration comes from the outer controller of the tunnel:
   - **D17-A3a.** Patch 19, per-connection controller selection after authorization.
   - **D17-A3b.** An in-house, clean-room BBRv3.
   - **The breaker of patch 15 (I14).**
   - **One picker, `tunnel-cc`, in 实验性功能:** NewReno / 断路器 / BBRv3.
   - **D17-A4 (redefined), 自动.** It picks the controller per connection from measured path conditions (loss, RTT, queueing), inside the carrier arbiter's rules. It is no longer a per-flow split.
4. **Kept unchanged:**
   - D17-A2b (Hysteria 2 dial-first);
   - D17-A5 (TCP segments fitted to the carrier; needs the `synedit` slot and patch 20);
   - D17-A1h (core-dump hardening);
   - D17-A6 (measure relay cost, then batch);
   - D17-A7 (A7a/b measure controllers instead of the split, A7d is the field A/B of the picker, A7e honest claims).

## The control engine (lead plan, 2026-12-03; implements owner decision 3, binding for the tracks)

Where this section and §3 differ, this section wins. Everything here is 实验性 and off by default.

**E1. Patch 19, the controller interface (hs, W4).**
- A public interface in the fork, `congestion.Controller`. It receives send, acknowledgement, loss, ECN CE and PTO events, carrying delivered bytes, the RTT sample and bytes in flight. It answers with the window, the pacing rate and whether it can send.
- Today's NewReno (with patch 12's careful resume) and patch 4's BBRv1 become implementations of it.
- Conformance is bit-identical against the pre-patch senders on recorded traces.
- `Conn.SetCongestionControl(Controller) error`:
  - allowed once the handshake is confirmed;
  - carries the smoothed and minimum RTT and the bytes in flight over;
  - may be called again, at most once per 10 s per connection (the client's 自动, E4).
- Patch 15's datagram bypass and breaker stay a separate mode on top. 「断路器」 means NewReno plus patch 15.
- **Invariant guard.** If an implementation reports negative bytes in flight, a zero window, a NaN rate, or panics, the connection falls back to NewReno and `ccFallbacks` increments.

**E2. Patch 20 (hs, W4).** `Conn.MaxDatagramPayload() int`: the largest DATAGRAM payload the connection can send now. A5 and the capsule decision read it.

**E3. BBRv3 (agile, W4–W5).**
- Package `core/internal/cc/bbr3`, written clean-room from the draft's text, as in §3 A3b. It implements E1's interface.
- Gates: A3b's gate list, plus every lab cell in E6.
- The relay grants BBRv3 to a session only after `bbr3.GatePassed` is flipped. That is a constant agile sets in the commit whose lab run meets the gate, like `PQ_PSK_GATE`. Until then the client's BBRv3 choice affects upload only.
- **Lead decision, 2026-12-03 (supersedes the last sentence above):** the client gates upload on `bbr3.GatePassed` too. E6 on df99ab7 measured the adapter's
  uplink as unresponsive to loss in FOCI (0.78 down, 0.87 up). That is a loss-blind sender, which is a fingerprint (DESIGN19 §3, conflict 1) and unfair to the user's other traffic.
  - Until the gate passes, 「BBRv3（实验性）」 stays listed in the picker, as the owner asked. It runs NewReno with `BBR3Unavailable`, and both its ⓘ and 监控 say so.
  - The lab keeps running bbr3 through its own hook. patch 19's `OnAppLimited` signal (hs) is expected to restore the loss response.
  - Follow-up (R2's review of the listed picker). The picker stays listed. Each choice's ⓘ says what runs today: 断路器 needs a relay that offers it, which none does yet, so it runs NewReno; 自动 picks only BBRv3 or 断路器, so it equals NewReno for now. A choice that cannot take effect is not armable in 对比测试: the core's `ExperimentalSet` refuses it, so a no-op arm can never be reported as a measured "no difference".

**E4. Downlink choice, negotiated per session (wire for NEG, agile for the relay flag, edge for the hook).**
- The download direction is the relay's sender. Download is what users feel most, so the client may ask for its downlink controller. It does this with two NEG bits; there is no new header item.
  - `tcc` (bit 8, existing) asks for 断路器.
  - New bit 14, `bb3`, asks for BBRv3.
- A request with both bits set gets neither.
- The relay grants per `-tunnel-cc-allow none|breaker|bbr3|breaker,bbr3`. The default is `breaker,bbr3`; `bb3` is subject to E3's gate.
- edge's hook in `https3_relay.go` calls patch 19 for the granted controller right after authorization.
- Sessions that ask for nothing keep the relay-wide `-quic-cc newreno|bbr1|bbr3`. The default is NewReno, and `-bbr` stays an alias for `bbr1`.
- Old clients and 高安全 users never change.
- **Only HTTPS/3.** The TCP carrier rides the kernel's controller, and raw UDP has no outer controller.

**E5. 自动 (decide, W5).** Per-connection choice of the controller from measured path conditions. It replaces §3 A4's per-flow split.
- **File.** A fixed rule in `core/mobile/ccauto.go`. It is not a U8 action, so the `plan.json` and `throttle` formats are unchanged.
- **Inputs.** The throttle controller's window assessments, through a read-only accessor (an agile hook in `wg/carriers_throttle.go`). Per closed window it gives:
  - loss and lost counts per direction;
  - SRTT;
  - suspicion;
  - whether a trial is running;
  - whether a verdict is in force.
- **State.** Kept per network, in memory only, keyed by the salted gateway digest.
- **Lossy and long.** Two of the last three windows have loss ≥ 2 % (≥ 10 lost) in either direction and SRTT ≥ 80 ms. The rule then picks `L`, a constant set from E6's lab table: BBRv3 or 断路器, whichever wins the lossy-long cells.
- **Clean.** After six consecutive clean windows, it picks NewReno.
- **Policed.** "Policed" means a policer signal from the controller, not a bare loss suspicion. Any one of these counts:
  - an A/B trial is running on this network;
  - a TCP-better verdict is in force on this network;
  - once promoted, the U3 classifier's policed class.

  Under that signal the rule picks NewReno at once, exempt from the 10-minute limit, so the limit can never hold 断路器 or BBRv3 against a policer. A lossy, long path whose A/B found TCP no better gets `L`. (Loss ≥ 2 % with ≥ 10 lost is exactly R1/TR1's loss suspicion, so a bare suspicion would block `L` on every lossy, long path.)
- **Upload.** The switch goes through patch 19 at a window boundary, at most one change per 10 minutes per network.
- **Download.** The choice is asked for in the NEG bits at the next carrier connection the arbiter makes for its own reasons. 自动 never starts a reconnect, a migration or a carrier change (decision 14).
- **Without the accessor,** 自动 behaves as NewReno.
- **Gate.**
  - ≥ 90 % of the best fixed choice's goodput on lossy-long cells;
  - ≤ 1 % loss against NewReno on clean, policed and jitter cells;
  - decisions identical across seeds;
  - no action on app-limited cells.

**E6. The controller lab (wire, A7a/A7b; W5).**
- **Cells.** advlab/emulate cells for every controller (NewReno, BBRv1, 断路器, BBRv3, 自动) in both directions, over:
  - clean paths at 20, 80 and 200 ms;
  - random loss of 1 % and 3 %;
  - a 1.5 % policer and a token bucket;
  - bloat, jitter and app-limited traffic.
- **Measured.** Goodput, probe p99, Jain fairness against a CUBIC flow, and the FOCI loss-response detector.
- **Output.** A table in `docs/roadmap/handoff/wire.md`, from which E5's `L` is set.
- **CI.** One step runs the short cells.

**E7. The picker (app; decide for the Engine API; hs for the wg option, W5).**
- **Row.** Slot 15 `tunnel-cc`, 隧道拥塞控制, one picker in 实验性功能: 「NewReno（默认）」 · 「断路器（实验性）」 · 「BBRv3（实验性）」 · 「自动（实验性）」.
- **Engine API.** `SetTunnelCC(mode)`, where mode is 0 NewReno, 1 断路器, 2 BBRv3, 3 自动.
- **Stats.** The upload controller in effect, the granted download controller (or 「服务器未启用」), the number of 自动 switches, and `ccFallbacks`.
- **wg interface** (agreed by wire, hs and decide):
  - **Type.** wire's `wg/tunnel_cc.go` defines `type TunnelCC uint8` (`TunnelCCNewReno` 0, `TunnelCCBreaker` 1, `TunnelCCBBR3` 2, `TunnelCCAuto` 3).
  - **Config.** It adds `wg.Config.TunnelCC` and `wg.Config.CCChooser func() TunnelCC`. CCChooser is used only for Auto; nil means NewReno.
  - **NEG bits.** wire maps the value to the NEG bits (`tcc`, `bb3`).
  - **Carrier connect.** At each carrier connect, hs resolves Auto through CCChooser into `QUICOptions.CC` and applies the upload controller after authorization.
  - **Mid-connection.** hs adds `(*Tunnel).SetUplinkCC(TunnelCC) error` for 自动's switches mid-connection.
  - **decide's part.** decide's `ccauto` supplies CCChooser and calls SetUplinkCC; `Engine.SetTunnelCC` maps to `Config.TunnelCC`.
  - **Before bbr3 lands.** BBR3 falls back to NewReno, and a stat says so.
- **Field A/B (A7d).** The picker is compared per connection day, keyed by HMAC(day) like 对比测试.
- **ⓘ copy.** It says it applies only to HTTP/3 and is untested in the field.

**E8. Unchanged from §3:**
- A2b (dns, W4);
- A5 (edge `core/internal/synedit`, W4). Its engine slot sits after shield `Outbound` on the way out and after shield `Divert` on the way in; decide adds it, the lead registers it;
- A1h (wire, W4);
- A6a (wire), then A6b if its gate fires;
- A7e (lead): honest claims.

## 0. Summary and decisions

### 0.1 What Accelerator is

- **The toggle.** In Proton's Android, Windows and Linux code, the user's toggle is one per-connection boolean that the
  client sends to the server as `split-tcp`. A Linux code comment calls it a "performance enhanced proxy".
- **Server-side engineering** (claims, §1.3):
  - several OpenVPN processes;
  - companion processes;
  - a kernel fast path;
  - bare metal;
  - BBR on each segment of a split path.
- **Speed figures.** Every figure is a Proton claim with no published method: "up to 400 %", "400 % or more", "over 400 %". Since 2025 Proton also writes "up to 400 % faster than other VPN services", which changes the baseline.
- **Outside observation.** One third-party packet test (January 2022) found that Proton's server answered TCP handshakes for ports that were closed at the origin. The behaviour stopped when the toggle was turned off in the Windows client.

### 0.2 Where Cuven stands

- **Inner TCP** runs end to end between the iPhone and the origin. Nothing terminates it.
- **The outer controller.** On the HTTPS/3 carrier, the outer QUIC controller (NewReno by default) limits inner TCP on long lossy paths. In the BENCH7 emulator it was the binding limit (DESIGN15 §3.8). A split at the relay therefore gains little unless the outer controller also changes. With today's BBRv1, the outer controller is slower on clean paths (README:160, BENCH7 emulator).
- **Connect semantics.** WireGuard mode tells the truth about connect() today. Hysteria 2 mode already answers the device's handshake early, as Proton did.

### 0.3 What we adopt

| Id | Item | Learned from | Default | Tags | Track | Wave | ew |
|---|---|---|---|---|---|---|---|
| D17-A1 | 「TCP 加速」: split TCP at the relay exit (`cuven-accel`) | `split-tcp` | off; not offered in 高安全 or 智能 | NEG · relay MODE `--accelerate` · EXP | wire (+ decide, edge, app) | W5* | 5.5 |
| D17-A2 | Connect-first: the split never answers before the origin does (A2a); Hysteria 2 mode fixed (A2b) | Proton's local SYN-ACK | A2a dropped with A1; A2b ships 实验性, off by default (owner decision 1) | — | wire (A2a), dns (A2b) | W5*, W4 | 2.5 |
| D17-A3 | One controller per segment: per-connection controller selection (A3a); an in-house BBRv3 (A3b) | "BBR on each segment" | A3a ships with A1; BBRv3 EXP | EXP | hs, wire (A3a); agile (A3b) | W5, W6 | 4.5 |
| D17-A4 | 自动: acceleration as a measured per-flow remedy | "detects conditions and reconfigures" (2025) | off | EXP | decide | W6 | 1 |
| D17-A5 | TCP segments fitted to the carrier (MSS) | fixed-MTU handling (iOS 1280) | off; 标准 only | EXP | edge (+ hs, decide) | W4 | 1.25 |
| D17-A6 | Relay forwarding cost: measure, then batch | multi-process OpenVPN, kernel fast path | measurement only | — | wire, owner | W5, W6 | 0.5 (+1.5) |
| D17-A7 | Two-segment oracle, field A/B, honest claims | Proton publishes no method | developer only | — | wire, lead, app | W5 | 3 |

\* A1 and A2a are W5 work for wire, whose W5 load is already the largest of any track. If that load does not allow it,
the lead moves them to W6's relay release. A1's row is offered only after the controller it is paired with passes its
gate (I14 in W5, or A3b in W6; see A1's gate).

Smaller items:
- D17-A1h, 0.25 ew, wire, W4: core-dump hardening of the existing relay and helper units.
- The registry and ledger work (lead).

**What we do not adopt** (§4):
- acceleration on by default, or forced on for some users;
- percentage claims;
- a SYN-ACK from the split before the origin has answered;
- a separate in-tunnel control socket;
- features carried in certificates, username suffixes or QR codes;
- client-side stream mode;
- an NE-side TCP terminator (deferred);
- forcing HTTP/3 back onto TCP;
- striping one device's traffic over several carriers;
- relay TCP Fast Open;
- process sharding or a kernel fast path before measurement;
- Proton-style ping probes and fleet-level fallbacks;
- ECN bridging.

### 0.4 Order and totals

| Wave | Items | ew |
|---|---|---|
| W4 | A2b, A5, A1h. All client-only or installer-only, and independent of A1 | 2 |
| W5 | A7 first, so A1 is measurable from its first build; then A1, A2a, A3a, A6a with W5's relay release | 12 |
| W6 | A3b, A4; A6b only if its gate fires | 4.5 (+1.5) |
| **Total** | | **18.5 (+1.5)** |

W5's share is about a quarter of W5's ≈ 50 ew, and about 10 ew of it falls on wire. That is why A1 and A2a may move to W6.

### 0.5 Decisions for the lead before branching

These are registry entries (ROADMAP16 §1.4) and §1 amendments.
1. **NEG bit 14 `acc`** for D17-A1. Cuven-Relay-X gains no new item: the grant is bit 14 in its `x` set.
2. **A new REGISTRY table "DSCP codepoints"** with one entry, `ACCEL` = 47 (`101111`, RFC 2474 pool 2, `xxxx11`,
   experimental or local use).
3. **quic-go fork patches** (owner X2, track hs):
   - 19: a public congestion-control interface and per-connection selection after authorization (A3a);
   - 20: an accessor for the connection's current maximum datagram payload (A5).
4. **Decision 7 amended: a new engine slot `synedit`.** It serves A1's mark and A5's clamp.
   - Outbound, after ackthin. It never touches packets of origin `originCore`.
   - Inbound, after shield `Divert`, so the core stack's replies are never clamped.
   - Update REGISTRY §10, `TestOutboundSlotOrder` and `TestInboundSlotOrder`.
5. **Decision 14 amended.** Per-flow actions that never change a carrier (D17-A4) sit outside the carrier arbiter and
   outside U8's fixed action set. They have their own rate limit (A4), and they count toward D12-U3's cap of 2 model-caused remedies per network per hour only when a model drives them.
6. **Decision 30 applied.**
   - The existing 隧道拥塞控制 row (`tunnel-cc`) becomes one picker: NewReno / 断路器 (I14) / BBRv3 (A3b), not a second row.
   - New matrix row 「TCP 加速」 (`tcp-accel`) for A1.
7. **Ledgers (decisions 31 and 32).**
   - NE steady memory: DESIGN17 adds ≤ 8 KiB (A3b's 2 KiB per connection, A4's 4 KiB). Funded inside DESIGN15's 0.75 MiB line, since A1 pairs with I14 and A3b is I14's comparator, so the 4.0 MiB total is unchanged.
   - NE CPU: `synedit`'s 0.02 µs per packet comes from the 0.1 µs reserve, which leaves 0.08. A3b's 0.05 µs per ACK event above NewReno counts in DESIGN15's 0.4 µs line.
   - A new **relay ledger** in REGISTRY §11 (VPS memory and CPU; lines in A1, A2a, A6).
8. **File claims.**
   - wire: `core/accel/**`, `cmd/cuven-wg-relay/flags_accel.go`, `core/internal/advlab/accel/**`, `wg/accel_perf_test.go`.
   - edge: `core/internal/synedit/**`.
   - decide: `core/mobile/accel.go`.
   - agile: `core/internal/cc/bbr3/**`.
   - dns: `core/tunnel/relay.go`, and `core/tunnel/tunnel.go` if A2b raises the forwarder cap.
   - Hooks: `cmd/cuven-wg-relay/main.go` and `cuventransport/https3_relay.go` (edge); `wg/https3.go` and the fork (hs); `wg/carriers_throttle.go` (agile, for A4); `core/internal/nolog` (lead).
9. **A no-log AST rule for the relay side.** A separate rule scoped to `core/accel/**`, in lead-owned `core/internal/nolog`. Today's rule covers only the iOS frameworks' import closure (`nolog/doc.go`).
10. **Storage approval** for two new per-arm fields in `ComparisonRecord`, which persists in `Comparison.json` (A7d). This needs a `StorageManifest` row and a privacy-gate pass.
11. **CI.**
    - New `vps-e2e` steps for `--accelerate` (A7c).
    - One new job on ubuntu-24.04 that runs A7b with kernel WireGuard. Today `ackthinlab` is not in CI.
12. **DESIGN12 line 455.** The lead confirms the reading that A5 is not a "learned MTU": A5 chooses between two fixed constants, using a measurement quic-go already makes for the current connection, and keeps nothing.
13. **ROADMAP16 §4 field A/B table** gains the row 「TCP 加速」 (A7d). *Done differently (lead, 2026-12-03): A1 is dropped, so the row added is 「隧道拥塞控制」 (the E7 picker, NewReno vs one choice), with TCP 分段适配 and 连接前先确认目标 on their own row.*

### 0.6 Decisions for the owner

- When to run `--accelerate` and the field A/B on the VPS. The default stays off.
- Whether to get a legal opinion on split-TCP-over-VPN patents before any promotion beyond EXP (§5 Q9).
- The promotion of each D17 item after its field A/B, added to D-31's list.

---

## 1. What Proton does

**Method.**
- Proton's official pages were fetched on 2026-12-03.
- Proton's code was read at these commits (full hashes in §6):

  | Repository | Commit |
  |---|---|
  | android-app | `ebc6b75` |
  | ios-mac-app | `d851e0f` |
  | win-app | `52b9967` |
  | python-proton-vpn-api-core | `b8550de` |
  | go-vpn-lib | `9440653` |
  | protun | `1829b00` |

- Labels:
  - **claim**: Proton says it and publishes no measurement;
  - **code**: Proton's own client source shows it;
  - **measured**: someone outside Proton observed it;
  - **inference**: my reading, marked as such.

Nothing in this section measures Proton's speed.

### 1.1 The toggle is a server-side TCP split (code)
- **The name.**
  - Android sends the setting as `split-tcp` (`VpnBackend.kt:439, 640`).
  - Windows sends it as `split-tcp` (`FeaturesContract.cs:32`). An end-to-end UI test checks the service log for `"split-tcp": true` and `false` after the toggle changes (`MiscTests.cs:43-45`).
  - Linux's Rust agent carries a `split_tcp` feature (`agent_features.rs`).
  - Apple's enum is documented "Also known as `split-tcp`" (`VPNAccelerator.swift:21`). Apple passes the value to its closed ProTUN core, so the wire name there is not visible.
- **The description.** Linux's agent documents the flag as "Is the performance enhanced proxy enabled for this
  session?" (`agent_features.rs:62`).
  - *Inference:* together with the name, this is a split-connection performance-enhancing proxy (PEP, RFC 3135) at
    the VPN server. The server terminates inner TCP and opens its own connection towards the destination. The server code is not public.
- **Server policy.** ProTUN handles the server errors `SplitTcpPolicyRefused` and `ConflictBouncingVsSplitTcp`
  (`local_agent_handler.rs:321, 344`), so the server can refuse the flag by policy.
  - *Inference:* the refusal is per user or plan, and the split conflicts with some choices of exit address ("bouncing").

### 1.2 How the flag reaches the server (code)
- **Local Agent.** The live channel is a TLS session inside the tunnel, from the client to `10.2.0.1:65432`
  (Android `Constants.kt:177-186`; Linux `agent_connector.rs:39`).
  - **Authentication** is mutual TLS. The client presents its Proton-issued certificate and checks the server against Proton's CAs, with TLS 1.2 as the minimum (Go `socket.go:103-106`).
  - **Framing** is a 4-byte big-endian length, then JSON (`socket.go:160`).
  - **Updates.** Go clients (Android, Windows) wait for the server's first status, then send only the features that differ (`client.go:416, 491`). Changes are pushed while connected, without a reconnect.
- **Certificate.** A `SplitTCP` field in the certificate request (`fetcher.py:47`), and a certificate extension under
  OID `1.3.6.1.4.1.56809.1` with sub-id `0.1.6` (`certificates.py:211, 219`).
- **Username suffix `nst`.** It is sent only when the accelerator is off, so the logic is inverted.
  - On Apple it is part of the IKEv2 username ("Legacy encoding uses inverted logic", `WireguardConfigurator.swift:444-445`).
  - The Linux library builds the same flag for OpenVPN usernames (`vpnconnection.py`, `_get_feature_flags`), but only when `apply_feature_flags` is set, and it defaults to `False`.
- **Free users.** The Linux client sends no features for Free users. Its comment says the server raises an error even
  for default values (`localagent_mixin.py:126-128`).

### 1.3 What Proton says it does (claims)
- **Techniques** (blog post by Andy Yen, 21 July 2021):
  - several OpenVPN processes per server, with sessions spread across them;
  - "companion" processes that take over inter-process communication for OpenVPN and IKEv2;
  - a modified Linux network stack that bypasses normal processing for "known traffic";
  - bare-metal servers;
  - shorter path segments with BBR on each.
- **Where the split sits.** The pages differ, and none is precise.
  - The blog's only example breaks a ~600 ms Switzerland–New Zealand–US path into shorter ones.
  - The feature page says it "splits the path between the VPN server and the destination".
  - The high-speed page says it works "by creating multiple simultaneous connections to work around obstacles".
- **Scale.** "More than 100,000 packets per second" per server; total capacity "exceeds 1 terabit per second".
- **Speed, with two baselines.**
  - Against no accelerator:
    - "up to 400 %" "in certain situations", and "400 % or more" to distant servers (blog);
    - "over 400 %" (support page);
    - "up to 400 %" when connecting to distant servers (high-speed page).
  - Against competitors: "up to 400 % faster than other VPN services" (high-speed page; 2025 roadmap).
  - Proton also says that under ideal conditions it "may not make any improvement", and that there are "no real downsides". It publishes no method, baseline or dataset.
- **2025.** Proton's roadmap post (8 July 2025) announces a "major improvement" that "now detects these conditions and
  configurations" and will "automatically reconfigure the connection". It does not say what is reconfigured.
- **Protocols.**
  - 2021: OpenVPN TCP and UDP, WireGuard, IKEv2.
  - Feature page today: also WireGuard TCP and Stealth.
- **Advice and stability.** The feature page tells users to pick the closest server for the best speed, and claims "a more stable, reliable VPN connection".

### 1.4 Defaults and plans
- **Pages (claim).** They disagree:
  - the 2021 post says it is on by default "for everyone with a paid Proton VPN plan";
  - the support page says it is "free on all plans and turned on by default in all our apps".
- **Code.** On by default, checked on three platforms:
  - Apple: on for every tier, and `canUse(.off)` fails with `requiresUpgrade` for free users, "can only be turned off by paying users post-free rescope" (`VPNAccelerator.swift:36-47`);
  - Android: `vpnAccelerator: Boolean = true` (`LocalUserSettings.kt:108`), and `effectiveVpnAccelerator = !isUserPlusOrAbove || settings.vpnAccelerator` (`EffectiveCurrentUserSettings.kt:101`);
  - Linux: `vpn_accelerator = Setting[bool](default=True)` (`features.py:45`).

  On Apple and Android, Free users cannot turn it off. Windows was not re-checked.
- **Unknown.** Client code does not show whether servers honour the flag for Free users.

### 1.5 Measured by others
- **Local SYN-ACK.** remyhax, 8 January 2022, Windows and Linux clients. With Proton connected:
  - a TCP connect to a port that was closed at the origin succeeded, and was then reset;
  - an nmap SYN scan listed closed ports as open, and finished in 8.44 s against 22.77 s without the VPN;
  - turning VPN Accelerator off in the Windows client stopped this; on Linux the toggle did not.

  This fits a proxy that completes the client's handshake before, or regardless of, the origin's. Whether Proton still does this is unknown.
- **Throughput.** No controlled, independent on/off study was found. The reviews the sweeps found disagree widely (from
  a few percent to large factors), use uncontrolled setups and were not re-checked. They are not cited.

### 1.6 What the general literature supports
- **RFC 3135** (Informational):
  - split-connection PEPs share fate with the PEP (§4.1.2);
  - TCP acknowledgements lose their end-to-end meaning (§4.1.3);
  - the end user should be able to "choose end-to-end IP at all times" (§1, §4.1.2).
- **Yuan, Rossman and Winstein, USENIX ATC 2025** (emulation):
  - BBRv1 "didn't benefit markedly from connection-splitting". BBRv2 and BBRv3 do, because their added loss sensitivity costs them end-to-end utilisation on lossy paths.
  - Their Figure 1 shows three classes of path: a lossy last mile with asymmetric delay; asymmetric delay with loss on both segments; symmetric delay with loss on both segments. Split BBRv3 reaches high utilisation in all three. Split CUBIC gains only in the lossy-last-mile class, and BBRv1 is near full utilisation end to end in all three.
  - A heuristic predicts the throughput of a split connection as the minimum of the measured throughputs of its two segments.
  - The parameter space is 10–50 Mbit/s, 1–100 ms and 0–4 % loss. The tests used a single flow, and the authors note that split flows "may also make them unfair".
  - QUIC cannot be split by a transparent proxy.
- **Qadi, Karsten and Al-Kiswany** (University of Waterloo; the PDF's file name indicates CCECE 2026). A 50 ms, 1 Gbit/s path with a proxy 1 ms from the client:
  - with 0.5 % loss on the short segment, splitting raised throughput from 9.3 to 475.1 Mbit/s, and to 622.9 Mbit/s with maximum buffers;
  - with no loss but 10 ms delay spikes on 0.5 % and 1 % of the short segment's packets, splitting cut throughput by 33.7 % and 58.1 %;
  - Linux BBR gained nothing from splitting there.
- **RFC 9438 §3.3.** CUBIC's window growth is "independent of RTTs outside the Reno-friendly region".
  - *Inference:* shortening a CUBIC sender's RTT helps it less than the Mathis model suggests (roughly RTT^-1/4 instead of RTT^-1).

### 1.7 Corrections to the research sweeps
- **Yuan et al.** The sweeps said "BBRv3 and CUBIC gain a lot". Figure 1 shows CUBIC gaining only in the lossy-last-mile class. The ±14 % accuracy figure the sweeps quote for the heuristic was not re-read, and is not used here.
- **Plans.** "Paid plans" and "free on all plans" are both Proton statements, from different dates. Neither is confirmed as current server policy.
- **`nst` for OpenVPN.** The sweeps attributed OpenVPN's `nst` to an Apple file that is IKEv2 only. The OpenVPN case is in the Linux library, and it is off by default.
- **"Every client sends `split-tcp`".** Apple's wire name is inside closed code.
- **"Client certificate checked against Proton's CA".** It is mutual TLS. The CA check is the client checking the server.
- **Proton's Smart Protocol UDP probe** is not a fixed datagram. It is `fe 01`, a little-endian timestamp and an HMAC-SHA256 over the server key and the timestamp, and it expects `fe 01 01` within 5 s (`ServerPing.kt`).
- **The 2025 "detects and reconfigures" claim** is confirmed on Proton's roadmap post. That post's 400 % baseline is "other VPN services".

### 1.8 Unknown
- **Split location.** Where the split terminates (the exit server only, or further relays), and which hop splits under Secure Core.
- **UDP and QUIC.** What happens to them. *Inference:* the split does nothing for them (RFC 9312; Yuan et al.).
- **Server parameters.** The BBR version and kernel; buffer sizes, per-flow caps and timeouts; ECN, TFO and MSS
  handling on each segment.
- **Handshakes today.** Whether servers still answer SYNs themselves, and how origin failures reach the client.
- **"Known traffic".** How it is fast-pathed, and whether the fast path covers WireGuard.
- **The 2025 change.** What it reconfigures (MTU, protocol, path?), and on which platforms.
- **Figures and plans.** The method behind any percentage, and which plans the server actually accelerates.
- **Closed code.** The server code. ProTUN's core crates (`pvpnclient`, `muon`) come from Proton's private Cargo
  registry (`protun/Cargo.toml:20, 50`).

---

## 2. What Cuven has

| Proton technique | Cuven today | Consequence |
|---|---|---|
| Split TCP at the exit | None. The relay forwards envelopes to kernel WireGuard over one loopback UDP socket per session, dialled at the session's first WireGuard frame (`cuventransport/relay_hub.go:241-271`). Inner packets leave through the FORWARD chain and MASQUERADE (`scripts/vps/cuvenctl` `firewall_family`). No design plans a split. NEG bits 14–63 are free | On downloads, the origin's congestion controller drives the long segment over the full RTT |
| BBR on each segment | The relay's TCP-carrier listener sets kernel BBR (`cmd/cuven-wg-relay/tcp_linux.go`). The installer allows `bbr` and sets `fq`, but leaves the system default unchanged (`cuven-install.sh` `setup_sysctl`). quic-go patch 4 is BBRv1, relay-wide, only with `-bbr` (EXP; `https3_relay.go:105-111, 218`). The client's QUIC always uses NewReno (`wg/https3.go:126-137`) | BENCH7 emulator: relay BBRv1 cut probe p99 at 1 % loss and 200 ms (343 → 105 ms) but slowed a clean 40 ms path (67.8 → 38.9 Mbit/s) (README:160). No BBRv2 or v3 anywhere |
| (Proton's WireGuard over UDP has none) Outer controller | HTTPS/3 sends envelopes as DATAGRAMs under quic-go's controller. D15-I14 (a circuit-breaker bypass) is designed; patch 15 and bit 8 `tcc` are reserved | DESIGN15 §3.8 quotes the BENCH7 emulator: "6.6-17 Mbit/s vs 350-710 inner; 1.47 s probe p99 at 1 % loss / 200 ms". The outer-BBR arm's goodput in that cell is not recorded in the repository; A7a re-measures it |
| Per-connection negotiation with applied status | WP-NEG's `x=` sets and Cuven-Relay-X are defined, but "Nothing sends or reads the sets yet" (`cuventransport/features.go`, `NegBit`). The experiments catalogue models `RelayBit` and `FailsClosed` (`mobile/experimental.go`) | The channel exists on paper only (W2) |
| Live toggle | Experiments apply per connection (`mobile/experimental.go`) | A per-flow mark (A1) switches live without a control socket |
| Productisation | 实验性 features are off by default. 对比测试 alternates arms per connection, at most one change per 10 minutes, and keeps per-arm aggregates in `Comparison.json` (lead-approved, `26fb1c2`; `ios/App/Experimental/ComparisonFileStore.swift`) | No end-to-end goodput metric. 中转测速 ends at the relay |
| CPU spreading, companion processes | One Go relay using every core; kernel WireGuard. A privilege-separated, socket-activated root enrollment helper (`CAP_NET_ADMIN`, `CAP_CHOWN`, `RuntimeMaxSec=20`, one journal line per request: `enroll_helper.go:113`). The relay holds only `CAP_NET_BIND_SERVICE` | Nothing measured on the owner's VPS. No unit sets `LimitCORE` |
| Kernel fast path | iptables conntrack and MASQUERADE; no flowtable or XDP. The installer drives iptables, ufw and firewalld | Unmeasured |
| Bare metal | One owner VPS | No claim |
| Detect conditions and reconfigure | The throttle controller marks a window suspect at 2 % loss, or when SRTT ≥ max(2·MinRTT, MinRTT + 100 ms); its remedies are a source-port change, then a TCP A/B kept only at ≥ 1.5× (`wg/carriers_throttle.go:40-52`). The runtime rule is `pathclass.Rule.Assess` (`pathclass.go:57`); the U3 classifier is EXP (W4) | Nothing helps loss-limited TCP on a long path |
| Connect semantics | WireGuard mode is end to end, so connect() results are truthful. Hysteria 2 mode completes the device's handshake (`CreateEndpoint`) before it opens the remote stream (`tunnel/relay.go:62-77`) | Hysteria 2 mode behaves as Proton did in 2022 |
| What sites see | TCP options pass end to end. Origins see the iPhone's SYN (MSS 1240, tunnel MTU 1280, `ios/Shared/VPNProfile.swift:29`) from the VPS address | A split changes this (A1, Privacy) |
| MTU | The inner MTU is 1280 at both ends. quic-go starts at 1280-byte packets (`InitialPacketSize`). Envelopes that do not fit take the reliable capsule fallback; a learned limit expires after 30 s (`wg/https3.go:34, 441-479`; relay `https3_relay.go:870-898`) | Full-size inner packets ride the stream until PMTUD raises the limit, and for good on low-MTU paths (A5) |
| UDP and QUIC | End to end inside WireGuard | Cannot be split. Only the outer controller (I14, A3) can help |
| Measurement | In-process perf harness with inner gVisor CUBIC or Reno (`wg/perf_test.go`); a root netns lab with userspace pipes (`internal/ackthin/lab_linux_test.go`, not in CI); CI `vps-e2e` with kernel WireGuard. `advlab/emulate` (WP-LAB) is planned, not landed | No far segment, no split arm |
| Neighbours: Smart Protocol, Stealth, reconnection, server choice, Guest Hole | The QUIC/TCP race (`wg/carriers_race.go`); the per-network selector; I8 hopping and I9 bulletins (designed); the pinned TCP carrier with its decoy; QUIC migration, the stall watchdog and make-before-break recovery | Nothing to borrow (§4) |

Three facts shape every design below:
1. **The outer controller.** On HTTPS/3, every inner flow is controlled twice on the long segment. A split pays off only
   once the outer controller stops being the limit. With today's BBRv1, the clean-path cost of the outer controller is
   large (README:160).
2. **Modes.** 智能模式 is the default for new Cuven Solomon codes, and it contains every restriction of 高安全模式.
   Anything kept out of 高安全 is out of reach for most new users until it is promoted. The README says so.
3. **One VPS.** Its RAM and CPU are the hard budget on the relay side, and lanes cannot run anything on it. Readings
   taken on the VPS are owner gates.

---

## 3. Designs

Rules common to A1–A7:
- every EXP switch lives on 实验性功能 (D-05);
- every relay change is an installer opt-in;
- nothing new is persisted on the device or the VPS, except the two approved aggregate fields of A7d;
- every claim comes from A7;
- every gate includes the ROADMAP16 §0 standard gate, including scorecard no-regression;
- device-only gates are listed as not run.

### D17-A1 — 「TCP 加速」: split TCP at the relay exit · NEW · NEG + relay MODE + EXP · wire · 5.5 ew

**Mechanism on the relay.** `cuven-install.sh --accelerate` or `cuvenctl accel on` turns it on.
- The rules live in cuvenctl's `firewall_family`, for iptables and ip6tables, so `firewall-up` restores them at boot together with everything else.
- They need no ipset.

The pipeline, in packet order:
1. **Queue candidate SYNs** (mangle PREROUTING, chain `CUVEN-ACCEL`). A packet matches when:
   - it is a TCP SYN arriving on `wg-cuven`;
   - it carries DSCP 47;
   - its destination port is 80 or 443;
   - its destination is not:
     - a local address (`addrtype`),
     - in the tunnel subnets,
     - in 169.254.0.0/16 (for IPv6: fe80::/10),
     - multicast.

   Matching SYNs go to `NFQUEUE --queue-num Q --queue-bypass`. Only SYNs are queued; conntrack carries the rest of each flow.
2. **The gate decides** (`cuven-accel-gate`, A2a). Its verdict is:
   - accept with mark ACCEL;
   - accept with mark RST or UNREACH (with a type);
   - drop;
   - accept unmarked: PLAIN.
3. **Apply the verdict:**
   - ACCEL: nat PREROUTING `-m mark --mark ACCEL -j REDIRECT --to-ports P`;
   - RST and UNREACH: rules at the head of `CUVEN-FORWARD` `REJECT` with a TCP reset or the matching ICMP or ICMPv6 error;
   - PLAIN: no rule matches, so the packet takes today's FORWARD and MASQUERADE path.
4. **Protect the listener.** `CUVEN-INPUT` accepts port P only with `-i wg-cuven -m conntrack --ctstate DNAT`, and drops every other packet to P. The installer opens P the same way under ufw and firewalld. The listener is never an open proxy.
5. **Keep the mark inside the VPS.** mangle POSTROUTING sets DSCP 47 to 0 on everything leaving the egress interface.
6. **Splice the flow** (`cuven-accel`). The listener is socket-activated on `10.66.66.1:P` and `[fd66:66::1]:P` (`FreeBind=yes`). On accept, cuven-accel:
   - reads the original destination (`SO_ORIGINAL_DST`, or `IP6T_SO_ORIGINAL_DST`);
   - takes the outbound socket the gate already had it connect for this 4-tuple (A2a);
   - sets `TCP_CONGESTION=bbr` and `TCP_NOTSENT_LOWAT` = 64 KiB on the tunnel-facing socket, which sends the downloads;
   - sets `SO_LINGER{on, 0}` on both sockets;
   - pumps data in both directions with an in-house `splice(2)` loop (socket to pipe to socket, `golang.org/x/sys/unix`), so the payload never enters user memory and the pipes can be handed over at a restart;
   - passes a half-close on with `shutdown(SHUT_WR)`, and an RST as an RST.

**Which sessions may be accelerated.** No per-device file or store is read, and the enrollment helper is not involved.
- **The relay.** It knows each session's loopback socket towards kernel WireGuard. Kernel WireGuard records the source of the latest authenticated packet as the peer's endpoint, so a session's local port is that peer's endpoint while the session carries it.
  - When the relay grants `acc` to a session and dials its upstream socket, it sends the gate `grant <port>`; when the session ends, it sends `end <port>`.
  - These are unix datagrams to `/run/cuven-accel-gate.sock`. They never block: on `EAGAIN` the relay simply does not grant.
- **The gate.** For each queued SYN it:
  - maps the source tunnel address to its peer, and the peer's current endpoint, through WireGuard's generic netlink interface (cached for at most 2 s);
  - returns ACCEL only when that endpoint's port is granted.

  The kernel's reply also carries the interface's keys. The parser skips those attributes and clears the receive buffer after each parse. The gate gains no capability by seeing them, because its `CAP_NET_ADMIN` already allows setting them.
- **Consequences:**
  - a session that never negotiated `acc` is never accelerated, even if an app on that device sets DSCP 47;
  - nothing about devices is stored;
  - the grant writes no journal line.

**Units.** One binary, three systemd units.

| Unit | Mode | Identity and capabilities | Restrictions |
|---|---|---|---|
| `cuven-accel.service` | `cuven-wg-relay -accel` | user `cuven-accel`, no capabilities | `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`; `IPAddressDeny=` covering 169.254.0.0/16 and fe80::/10, a second layer behind its own checks; no writable paths; `LimitNOFILE=65536` |
| `cuven-accel.socket` | the listener on port P | — | — |
| `cuven-accel-gate.service` | `cuven-wg-relay -accel-gate` | `CAP_NET_ADMIN` only | `AF_NETLINK` and `AF_UNIX` only; `IPAddressDeny=any` |

Both services:
- run long, are not socket-activated per request, and have no `RuntimeMaxSec`;
- set `LimitCORE=0` and call `prctl(PR_SET_DUMPABLE, 0)` at start, so a crash cannot write addresses to disk;
- write only fixed lines (start, stop, the reason for a failure), with no address or port. The no-log AST rule enforces this (§0.5, item 9).

**Client.** The `synedit` engine slot (edge's package, shared with A5) rewrites the DSCP of device SYNs.
- **Set.** It sets 47 when `core/mobile/accel.go` (decide) chooses the flow. A flow is chosen when all of these hold:
  - the profile is Cuven Solomon;
  - the mode is 标准;
  - the current carrier's Cuven-Relay-X grants bit `acc`;
  - the switch is 开, or A4's 自动 says yes;
  - the destination port is 80 or 443;
  - when 对比测试 runs, the connection is in arm B (A7d).
- **Clear.** It sets DSCP 47 to 0 on every other device SYN, so an app cannot opt itself in. It never touches `originCore` packets.
- **Header handling.** The IPv4 checksum is updated incrementally (RFC 1624); for IPv6 the traffic class is rewritten. ECN bits are kept.
- **Per flow.** The decision is taken at the SYN. A switch change applies to the next new flow, and a flow never moves between paths.

**Negotiation and compatibility.**
- **Ask and grant.** The client sends `x` bit `acc` (proposed 14) on every carrier request. The relay grants it at the same position only when all of these hold:
  1. `-accel-gate` is configured;
  2. the gate answered a ping within the last 10 s and reported cuven-accel healthy and not under its memory guard;
  3. on HTTPS/3 sessions, the session's QUIC controller is BBR (A3a's per-connection selection, or the operator's relay-wide `-bbr`), or I14's `tcc` is granted. The TCP and raw UDP carriers have no such condition.
- **No waiting.** The grant reads a cached value and never waits on the gate.
- **Dependency.** WP-NEG must be wired first (W2).

| Pairing | Behaviour |
|---|---|
| New client × old relay | No grant: the client never marks, and clears DSCP 47. Today's behaviour |
| Old client × relay with `--accelerate` | The client never asks, so its sessions' ports are never granted: plain NAT, even if an app marks DSCP 47 |
| New client × new relay without `--accelerate` | No grant: today's behaviour |
| Saved QR codes | Unchanged: no new QR field |
| Hysteria 2 profiles | Not applicable (third-party server) |
| Chain mode (D15-I13, not built) | cuven-accel would run on relay B, where WireGuard ends |

**Privacy.**
- **The relay process** still sees only envelopes. It sends the gate port numbers only.
- **The gate** sees SYN headers, in memory.
- **cuven-accel** sees each flow's 5-tuple (the same information conntrack already holds) and byte counts, in memory. The payload stays in kernel pipes.
- **`cuvenctl accel status`** prints counts only: active flows, and verdicts by kind since start.
- **The device** stores nothing. The grant and each decision live in memory.
- **What sites see.** The origin sees the VPS's Linux SYN (MSS 1460, Linux option layout) instead of the iPhone's. The privacy page says so. We claim neither better nor worse until A7b and advlab measure it from the destination side (§5 Q6).
- **Existing gap.** The relay and the enrollment helper units also lack `LimitCORE=0` today. D17-A1h adds it to both, and sets `PR_SET_DUMPABLE` 0 in the relay.

**高安全模式.** A1 is not offered in 高安全模式, and so not in 智能模式, which contains it. The row shows as locked.
- **Why.** The tunnel's cryptography is unchanged. But a userspace process now sits in the path of decrypted flows, and a TCP acknowledgement no longer means delivery (RFC 3135 §4.1.3).
- **What promotion would need:**
  - A2's reachability grid identical to NAT;
  - the splice-only proof: an AST test that `core/accel`'s pump never reads flow sockets into user memory, plus a runtime counter showing that the splice path ran;
  - the no-log rule;
  - a security review of `core/accel` and the gate;
  - the owner's field A/B.

  Even after promotion it stays opt-in in those modes.

**Budget.**

| Where | Memory | CPU |
|---|---|---|
| NE | 0 MiB: no per-flow state; the grant is one bit | ≤ 0.02 µs per packet (one test of protocol and flags, shared with A5; from the reserve); ≤ 0.2 µs per rewritten SYN |
| cuven-accel, user space | ≤ 8 MiB RSS + ≤ 4 KiB per flow | ≤ 3 % of one core per 100 Mbit/s above plain forwarding (the D12-U6 line), measured in A7b and on the VPS by the owner (A6a) |
| cuven-accel, kernel | per active bulk flow: about one tunnel-segment BDP in the send buffer (3.75 MB at 100 Mbit/s and 300 ms), a short-RTT receive buffer and two pipes | splice copies in the kernel |
| Gate | ≤ 2 MiB RSS (A2a) | one netlink round trip per queued SYN; one WireGuard dump per cache miss |
| Caps | 64 accelerated flows per peer and 1024 in total (4 descriptors each, under `LimitNOFILE` 65536). Memory guard: no new accelerated flows while MemAvailable < 20 % or the kernel reports TCP memory pressure | — |
| cuven-wg-relay | no change on the data path | one datagram per grant and per session end; one ping every 5 s |

**Failure modes.** Fail closed: never a leak, never a hang.

| Condition | Behaviour |
|---|---|
| Gate not running | `--queue-bypass`: the SYN goes on unmarked and is forwarded PLAIN, under today's FORWARD policy |
| Gate's queue full | The gate sets `NFQA_CFG_F_FAIL_OPEN`, so the kernel accepts the SYN unmarked: PLAIN. `--accelerate` refuses on kernels without fail-open support |
| Retransmitted or duplicate SYN | The gate keeps each 4-tuple's verdict for 30 s. A duplicate of a held SYN joins it and gets the same verdict; there is never a second origin dial |
| cuven-accel down or not answering | The gate returns PLAIN; the relay withdraws the grant at its next ping |
| cuven-accel crashes | Its flows end with an RST (`SO_LINGER` 0), never a FIN, so the device never mistakes a truncated stream for a clean end |
| Planned restart or upgrade | `cuvenctl accel reload` (also used by the installer) sends SIGUSR2. cuven-accel stops accepting and clears close-on-exec on the listener and on every flow's sockets and pipes. It writes a manifest of descriptors and 4-tuples (no payload) to a memfd, notifies `RELOADING=1`, and execs the new image in place: same PID, so systemd sees no stop. If the exec fails, the old image continues. Nothing relies on systemd's descriptor store |
| Caps or memory guard reached | New flows are PLAIN; existing flows continue |
| Origin refuses, is unreachable or is silent | RST, ICMP error or no answer (A2a) |
| Blocked destinations | Excluded by the rule, so they meet today's paths. cuven-accel refuses them again (RST); `IPAddressDeny` is a third layer |
| Operator FORWARD rules | Accelerated flows leave through OUTPUT, so operator rules in FORWARD do not apply to them. `cuvenctl accel on` lists every FORWARD rule that is not Cuven's and refuses unless the operator passes `--forward-rules-ok` |
| `accel on` fails part-way | Rules go in in order: INPUT and POSTROUTING, the FORWARD rejects, nat, and the queue rule last. Any failure rolls back to off |
| `accel off` or `firewall down` | The queue rule goes first, so new SYNs are PLAIN. Then the daemon stops and accelerated flows in progress end with RST. Unmarked flows are never affected |
| Reboot | `firewall-up` restores the rules; the units start. `cuvenctl accel status` reports 关闭 honestly whenever a rule, a unit or the gate's binding is missing, and the relay does not grant |
| Kernel lacks NFQUEUE, IPv6 NAT, `addrtype`, DSCP match or target, or mark | `--accelerate` refuses with a message; the relay never grants |
| The tunnel drops on the device | The device's kill switch is unchanged |

**Expected effect** (a lab expectation, not a claim):
- **Downloads from a loss-based origin over a long, lossy tunnel segment,** when the outer controller is not the limit:
  - the sender on that segment changes from the origin's controller over the full RTT to the relay's kernel BBR;
  - throughput should move from the loss-limited rate towards the tunnel segment's BBR rate;
  - Yuan et al.'s heuristic (the minimum of the segment throughputs) is the model A7 checks against.
- **Little or nothing** on clean paths, and for origins already on BBR (*inference*).
- **CUBIC origins** gain less than the Mathis model suggests (RFC 9438 §3.3, *inference*).
- **Uploads** gain only the RTT ratio of the two segments.
- **QUIC and UDP** gain nothing, and concurrent accelerated bulk flows may raise their queueing (measured, below).
- **Delay spikes on the short origin segment** can make a split slower (Qadi et al.); measured, below.

**Gate before the EXP row may be offered.** A7b cells, against today's default relay (NewReno, no `--accelerate`, client not asking).
- **Clean paths.** No cell worse than −2 % goodput. This includes the cost of the controller A1 is paired with.
  - With BBRv1 this is expected to fail (README:160: 67.8 → 38.9 Mbit/s on a clean 40 ms path).
  - So the row is offered only once I14 (`tcc`) or A3b's BBRv3 passes its own gate and A1 passes this one paired with it.
- **Lossy long path.** At 1 % loss and 200 ms on HTTPS/3 with the paired controller: ≥ 3× the plain arm, or ≥ 80 % of the link rate, whichever is lower. TCP-carrier and raw-UDP cells are reported.
- **Realtime.** Four accelerated bulk flows plus one paced UDP probe at 50 packets/s. The probe's p99 delay may be at most 5 ms or 10 % above the plain arm, whichever is larger; its loss must be no worse.
- **Latency.** Latency-probe p99 no worse than plain.
- **Delay spikes.** 10 ms spikes on 0.5 % and 1 % of the origin segment's packets, and separately on the tunnel segment: no cell worse than −5 % against plain.
- **Fairness.** The Jain index of an A1 flow and a plain CUBIC flow is at least the plain pair's index minus 0.05.
- **ackthin.** ackthin on × A1 is no worse than ackthin off × A1 (thinned ACKs now drive the relay's BBR, not the origin's sender).
- **Restarts.** Zero resets and byte-exact streams across 100 planned restarts under load.
- **Also:**
  - the A2 grid;
  - the no-log rule;
  - 60 s of fuzzing on the gate's queue parser and its WireGuard netlink parser;
  - A7c in CI;
  - the compatibility matrix;
  - the advlab scorecard with no row worse, with the relay in A1's configuration (`--accelerate` plus the paired controller).
- **Not run here:** LEDGER with the switch on (device).
- **Promotion** beyond EXP needs the owner's field A/B (A7d, D-31).

**Owner and wave.**
- **Owner:** wire. That covers:
  - `core/accel/**`, `flags_accel.go`;
  - the grant in `features.go`;
  - the `grant`/`end` datagrams in `relay_hub.go`;
  - `scripts/vps/**`.
- **Hooks:**
  - edge: the `-accel` and `-accel-gate` entries in `cmd/cuven-wg-relay/main.go`; `synedit`;
  - decide: the engine slot, `core/mobile/accel.go`;
  - app: the row, the grant status, 对比测试;
  - lead: registry, ledgers, README, privacy page, nolog rule, CI.
- **Wave:** W5 (or W6's relay release; see §0.3).
- **Depends on:** WP-NEG wiring, A7a/A7b, and I14 or A3b for the row.

**UI copy.**
- Row (实验性功能 › 连接): 「TCP 加速」 — 「由服务器代为收发网页的 TCP 连接，在远距离、丢包多的线路上可能加快下载。」
- ⓘ: 「开启后，对 80 和 443 端口的 TCP 连接，服务器代替网站与 iPhone 收发数据，用 BBR 拥塞控制跨越你和服务器之间的线路；只有
  网站接受连接后，服务器才回应你的设备。预计在远距离、丢包多的线路上，从部分网站下载会更快；在干净的线路上、对已使用 BBR 的
  网站，预计作用不大；上传基本不变。HTTP/3（QUIC）、通话和游戏等 UDP 流量不会被加速，同时进行的加速下载对它们延迟的影响见
  发布说明中的实测。网站看到的 TCP 特征来自服务器（Linux），而不是 iPhone。需要服务器用 --accelerate 开启。尚未经过实地测试。」
- Memory: 「iPhone 不保存任何内容。服务器上的加速进程只在内存中保留加速中连接的地址和端口（与系统的连接跟踪相同），不写日志，
  不保存到磁盘。」
- Status: 「中继已开启」 · 「中继未开启、暂不可用或未满足加速条件」 · 「中继版本不支持」.
- Locked: 「高安全模式和智能模式下不可用：TCP 加速改变了 TCP 的端到端语义，尚未通过安全评审。」
- Installer: `--accelerate` 「实验性：在服务器上启用 TCP 加速（cuven-accel），默认关闭。需要 NFQUEUE 和 IPv6 NAT 支持。」
- cuvenctl: `cuvenctl accel on|off|status|reload`; `status` prints 「加速中的连接数和各类结果的次数」.

### D17-A2 — Connect-first: the split never answers for an origin that has not answered · NEW · wire (A2a), dns (A2b) · 2.5 ew

**The problem.** Linux answers a listening socket's SYN at once. REDIRECT on its own would reproduce Proton's 2022
behaviour (§1.5):
- closed ports look open;
- connect() succeeds, then resets;
- half-open scans and "first successful connect wins" failover are misled.

Cuven's Hysteria 2 mode behaves this way today.

**A2a — the relay gate** (step 2 of A1's pipeline):
- **Queue.** `cuven-accel-gate` binds NFQUEUE Q with in-house netlink code (`golang.org/x/sys/unix`). It uses neither libnetfilter_queue nor a third-party Go binding, and parses only IP and TCP headers of SYNs.
- **Check, then prepare.** For each queued SYN, the gate first checks the session grant (A1). It then asks cuven-accel, over a unix socket, to prepare (source, destination). cuven-accel:
  - applies its policy: blocked ranges, caps, memory guard;
  - dials the destination with the same address family, bounded at 10 s, with `IP_RECVERR` or `IPV6_RECVERR` set, so an ICMP error's type and code are read from the socket's error queue.
- **Verdicts:**

  | Outcome of the dial | Verdict |
  |---|---|
  | Connected | ACCEL. The accept is paired with the prepared socket by 4-tuple. A prepared socket whose SYN never arrives is reset after 10 s |
  | Refused (RST) | RST |
  | ICMP unreachable | UNREACH, mapped to the closest `REJECT` type (net, host, port, protocol, or administratively prohibited; for IPv6 no-route, address, port, or administratively prohibited) |
  | Silent (no answer within 10 s) | DROP, so the device's own SYN timer runs, as with a silent origin today |
  | Policy or capacity | PLAIN |

- **Timing.** The device's connect() completes after the relay-to-origin handshake. That is the same tunnel RTT plus origin RTT as without A1; we claim no local-SYN-ACK speed-up.
- **Not identical to NAT.**
  - The ICMP error now comes from the VPS, not from the router that sent it.
  - `REJECT` offers a fixed set of types.
  - So "identical to NAT" is defined below as the same connect() outcome class and timing, not the same packets.

**A2b — Hysteria 2 mode** (`core/tunnel/relay.go`, `forwardTCP`):
- Open the HY2 stream (`openTCP`) before `request.CreateEndpoint`.
- On failure, `request.Complete(true)` sends an RST before any handshake.
- On success, create the endpoint and pump as today.
- **What the device sees.** HY2's answer carries one status byte, success or failure (`hy2/wire.go`). So every failure becomes an RST, including origins that today time out or answer with ICMP unreachable. The README says so.
- **The forwarder cap.** Pending requests hold a forwarder slot longer: a tunnel RTT plus the origin RTT.
  - The harness cell found that the old cap of 32 already lost SYNs on today's code: 50 hosts at once gave 1 s connects.
  - The cap is therefore tcpFlowLimit (96) unconditionally, whether the switch is on or off.
  - A pending connect holds ≤ 7 KiB; that is ≤ 0.65 MiB at the cap (dns b9217bb, reviewer R3).
- **As shipped.** The A2b part is behind `tunnel.Options.DialFirst`, which is off by default: 实验性 row 「连接前先确认目标」 (`Engine.SetDialFirst`). With it off, forwardTCP keeps dev's order.

**Negotiation and compatibility.** A2a has none of its own: it exists only inside A1. A2b is client-only, so Hysteria 2
servers and old clients are unaffected.

**Privacy.** The gate holds SYN headers in memory only and writes no per-flow line (no-log rule). A2b adds nothing.

**高安全模式.** When the user turns A2b on, it applies in every mode: it makes connect() stricter, never weaker. A2a is not built.

**Budget.**

| Part | Memory | CPU |
|---|---|---|
| Gate | ≤ 2 MiB RSS; ≤ 64 B per verdict in the 30 s 4-tuple cache, capped at 16,384 entries (PLAIN when full) | one netlink and one unix-socket round trip per accelerated SYN |
| NE (A2b) | 0 MiB new: a pending request holds its forwarder slot no longer than today's open timeout | — |

**Failure modes.**

| Condition | Behaviour |
|---|---|
| Gate down | PLAIN (queue bypass) |
| Queue full | PLAIN (fail open) |
| Malformed queued packet | PLAIN |
| cuven-accel unreachable | PLAIN |
| Duplicate SYN | Joins the held one; never a second dial |
| HY2 open fails | RST before the handshake |
| HY2 open times out | RST at the open timeout (today's abort, earlier in the flow) |

**Gate.**
- **Reachability grid** (in A7b): IPv4 and IPv6; ports open, closed, filtered, and answering ICMP unreachable; the origin behind emulated delay. The device-side connect() outcome class and its time must match plain NAT within 1 ms at the median.
- **SYN-scan prober** (in-house, Go): it reproduces the 2022 observation against a control build that answers SYNs locally, and finds no difference from NAT against A1.
- **Fuzzing:** 60 s on the queue-message parser.
- **A2b:**
  - a closed-port test in `tunnel/tunneltest` that fails before the change and passes after it;
  - time to first byte unchanged in the harness;
  - no page-load cell reaches the forwarder cap.

**Owner and wave.**

| Part | Owner | Wave | ew |
|---|---|---|---|
| A2a | wire (`core/accel/gate`) | W5, with A1 | 2 |
| A2b | dns (claims `core/tunnel/relay.go`, and `tunnel.go` if the cap moves; the lead confirms) | W4 | 0.5 |

**UI copy.** README, Hysteria 2 section: 「Hysteria 2 模式下，只有目标接受连接后，设备上的连接才算建立。目标拒绝、不可达或无应答时，
连接都会以重置失败，因为 Hysteria 2 只告诉客户端成功或失败。」

### D17-A3 — One controller per segment, and an in-house BBRv3 · UPGRADED · EXP · hs, wire (A3a), agile (A3b) · 4.5 ew

Proton runs "BBR" on each segment (a claim; the version is unknown). For Cuven the question is which controller owns
each segment, in which mode, and for which connections.

**A3a — per-connection controller selection and the pairing policy (W5).**
- **Patch 19** (hs, fork steward):
  - a public congestion-control interface for the fork: sent, acknowledged and lost events, with delivered bytes and the RTT sample; the congestion window; the pacing rate;
  - today's NewReno and patch 4's BBRv1 become implementations behind it;
  - `Conn.SetCongestionControl`, callable once after authorization, carrying over smoothed RTT and bytes in flight.
- **Relay.**
  - An edge hook in `https3_relay.go` calls it for sessions granted `acc`, with `-accel-cc bbr1|bbr3` (`bbr1` until A3b passes).
  - Every other connection keeps NewReno, so old clients and 高安全 users never change.
  - Until patch 19 lands, `acc` is granted only with `tcc` or the operator's relay-wide `-bbr`.
- **The pairing rule** sits in the relay's grant (wire, `flags_accel.go`/`features.go`). The relay knows its own configuration, so the field A/B never measures A1 under a controller that hides its effect.

| Segment and direction | Sender today | Sender with A1 | Rule |
|---|---|---|---|
| Tunnel, download, HTTPS/3 | the origin's TCP, inside outer QUIC (NewReno; BBRv1 with `-bbr`) | the relay's kernel BBR, inside outer QUIC | Grant `acc` only when the connection runs BBR (patch 19 or `-bbr`) or `tcc` is granted |
| Tunnel, download, TCP carrier | the origin's TCP inside the relay's kernel BBR (TCP over TCP) | BBR inside BBR | Allowed; an A7b cell checks for oscillation |
| Tunnel, download, raw UDP | the origin's TCP, with no outer controller | the relay's kernel BBR | Allowed: this is Proton's own case |
| Tunnel, upload | iOS TCP (inside the client's outer NewReno on HTTPS/3) | unchanged | Only the client's 隧道拥塞控制 option (A3b) changes the outer loop |
| Origin segment, both directions | the origin's TCP over the full RTT | a short RTT; the VPS default on origin-facing sockets | Keep the system default |

- **Honesty.** With BBRv1 as the paired controller, A1's clean-path gate is expected to fail (§2, README:160). A1 is therefore offered with I14 or BBRv3, whichever passes first.

**A3b — an in-house BBRv3 (W6).**
- **Source.** Written clean-room from **draft-ietf-ccwg-bbr-07** (2 November 2026): the text, not Linux's GPL code or Google's v3 branch. The revision is pinned in the package doc and in the differential test.
- **Where.** `core/internal/cc/bbr3` (agile), a package outside the fork, plugged in through patch 19. hs stays the only editor of the fork.
- **Switches.**
  - Relay: `-quic-cc newreno|bbr1|bbr3` (relay-wide; `-bbr` stays an alias for `bbr1`) and `-accel-cc`.
  - Client: the BBRv3 choice in the existing 隧道拥塞控制 picker, which affects the uplink only.
  - It also serves as I14's comparator.
- **Kernel segments.** cuven-accel's sockets keep mainline kernel BBR (v1). Cuven will not replace the kernel on its only VPS.
- **Why, and what it is not.**
  - BBRv3 here is the outer controller for all traffic on the tunnel segment, not a split segment. Yuan et al.'s result on splitting therefore does not argue for it directly.
  - The case for it: BBRv1 measured slower than NewReno on clean paths here (README:160). The draft's loss and inflight bounds are meant to share fairly with loss-based flows.
  - The same loss sensitivity costs it end-to-end utilisation on lossy paths (Yuan et al., Finding 1). So **BBRv3 is expected to fall below BBRv1 in the 3 % loss cells**, and its gate does not ask it to beat v1 there.

**Negotiation and compatibility.** None needed: congestion control is the sender's choice and is not on the wire. A3a's
selection rides A1's `acc`. Old peers are unaffected.

**Privacy.** No effect.

**高安全模式.** No effect: congestion control never touches keys or filters. A1 sessions do not exist in 高安全, so A3a
changes nothing there. The client's BBRv3 option stays EXP.

**Budget.**

| Where | Memory | CPU |
|---|---|---|
| NE | ≤ 2 KiB per QUIC connection (inside DESIGN15's line) | ≤ 0.05 µs per ACK event above NewReno (benchmark; DESIGN15's line) |
| Relay | the same per connection | the same |

**Failure modes.**
- If an internal invariant fails (for example, negative bytes in flight), that connection falls back to NewReno and a counter increments.
- I14's circuit breaker is untouched.
- Never a fixed rate (DESIGN15 §4).
- Patch 19's switch is one-way, once per connection. A failed switch leaves NewReno, and then the relay does not grant `acc`.

**Gate.**
- **A3a:**
  - patch 19 unit tests: an interface conformance test of NewReno and BBRv1 against their pre-patch behaviour on recorded traces, bit-identical;
  - a switch-after-authorization test;
  - A1's gate run for each row of the table above.
- **A3b:**
  - perf matrix: clean cells ≥ NewReno −2 %; lossy cells ≥ NewReno, with v1 reported beside them; probe p99 ≤ NewReno's;
  - fairness: Jain index against a CUBIC flow ≥ bare WireGuard's;
  - detection: the FOCI loss-response detector labels the tunnel responsive;
  - throttle controller: no more false TCP switches or migrations on the thr7-exp cells;
  - correctness: a differential test against the draft-07 state machine on recorded ACK traces, and 60 s of fuzzing on the ACK-event input;
  - scorecard: no row worse.
- **Not run here** (device): BATTERY (client-side pacing in the NE) and LEDGER with the option on.

**Owner and wave.**

| Part | Owner | Wave | ew |
|---|---|---|---|
| A3a | hs (patch 19, `CUVEN.md` row); edge hook (`https3_relay.go`); wire (the grant rule) | W5 | 1 |
| A3b | agile (`core/internal/cc/bbr3`, its oracle, WP-CC); hs (the client option line in `wg/https3.go`); edge (relay option); wire (installer `--quic-cc`) | W6 | 3.5 |

**UI copy.** The existing 隧道拥塞控制 row becomes one picker: 「NewReno（默认）」 · 「断路器（实验性）」 · 「BBRv3（实验性）」.
- BBRv3 ⓘ: 「iPhone 经 HTTP/3 通道发往服务器的数据改用自研 BBRv3。丢包时可能更稳定，在干净的线路上可能更慢，丢包很多时可能不如
  旧版 BBR。只影响上传方向。尚未经过实地测试。」
- Installer: `--quic-cc bbr3` 「实验性」.

### D17-A4 — 自动: acceleration as a measured per-flow remedy · NEW · EXP · decide · 1 ew

**What we learn from.** Proton says that since 2025 it detects network conditions and reconfigures connections, without saying how. Cuven
already measures path windows, but nothing acts on a long, lossy path.

**Mechanism.**
- **A rule, not a model.** A fixed rule in `core/mobile/accel.go`. It is not a U8 action, so `plan.json`, the `throttle` format and `minCore` are unchanged.
- **Input.** It reads the throttle controller's window assessments through a read-only accessor (an agile hook in `wg/carriers_throttle.go`).
- **Trigger.** Two of the last three windows meet:
  - loss ≥ 2 % in either direction with at least 10 lost packets (R1's threshold with TR1's `MinLost`);
  - SRTT ≥ 80 ms.
- **Release.** After six consecutive clean windows.
- **Rate limit.** At most one on→off→on cycle per network per 10 minutes. The state lives in memory, keyed like the controller's verdicts (salted gateway digest).
- **What it changes.** Only whether new eligible TCP flows are marked (A1). It never changes a carrier, so it sits outside the carrier arbiter and its budgets (decision 14 amended, §0.5).
- **A policed path.** The rule cannot tell a policer from random loss. Accelerating on a policed path only changes which sender meets the policer; its gate covers policed cells.
- **Later.** When the U3 classifier is promoted, its `lossy` class may replace the loss test. Its actions then count toward D12-U3's cap of 2 model-caused remedies per network per hour.
- **The switch** becomes three-state: 关 · 开 · 自动.
- **Authority** is one-sided: it can only add acceleration for new flows.

**Negotiation and compatibility.** Nothing beyond A1's grant. Without the grant, 自动 does nothing.

**Privacy.** Per-network state in memory only, as the controller keeps today. Nothing is persisted.

**高安全模式.** Not offered where A1 is not offered.

**Budget.** NE ≤ 4 KiB (inside the DESIGN15 line, §0.5). CPU only at window ends: at most one evaluation per window.

**Failure modes.**
- A wrong verdict only turns acceleration on or off for new flows, so the worst cases equal 开 or 关.
- A censor that forces it on changes TCP semantics only within A1's bounds.
- Without the accessor (for example, an old throttle module), 自动 behaves as 关.

**Gate.**
- Scenarios in Cuven Sim and on `advlab/emulate` cells: lossy-long, clean, policed, bloat, time-varying, jitter and app-limited.
- 自动 reaches ≥ 90 % of 开's goodput gain on lossy-long cells.
- It loses ≤ 1 % against 关 on clean, policed and jitter cells.
- Its decisions are identical across seeds.
- It takes no action on app-limited cells.
- Then the owner's A/B of 自动 against 关.

**Owner and wave.** decide (`core/mobile/accel.go`); agile (the accessor hook); app (the three-state row). W6, after A1's
first field data. The lead records the decision-14 amendment.

**UI copy.** 「自动（实验性）」 — 「检测到丢包多、延迟高的线路时，只为新的连接开启 TCP 加速；线路恢复后自动停止。」

### D17-A5 — TCP segments fitted to the carrier · NEW · EXP, 标准 only · edge · 1.25 ew

**What we learn from.** Proton fixes the tunnel MTU per platform.
- iOS ProTUN uses 1280, with the comment "Path MTU information is unreliable on cellular networks, stick with 1280 … until we have MTU probing support ready" (`Settings.swift:30-32`).
- Android ProTUN uses `mtu = 1420` (`ConnectionParamsProTun.kt`).
- The closed ProTUN core was not inspected.

Cuven also fixes 1280. Comparing the two exposed a cost specific to Cuven:
- a full-size inner packet (1280 B) needs a 1359-byte envelope: 1280 + 32 (WireGuard) + 47 (envelope v3);
- quic-go starts at 1280-byte packets, which cannot carry a DATAGRAM that large;
- so until PMTUD raises the limit, and for good on paths below about 1,400 bytes, full-size inner packets take the capsule fallback (`wg/https3.go:441-479`);
- inner TCP then rides a reliable stream, with head-of-line blocking.

**Mechanism.**
- **Two fixed values only.** The `synedit` slot rewrites the MSS option of device SYNs, and of inbound SYN-ACKs to the device, from today's value to a single fixed lower value:
  - `MSSLow4`, pinned in REGISTRY;
  - `MSSLow6`, pinned in REGISTRY.

  Each value comes from the budget of quic-go's 1280-byte packet: the longest connection ID (20 B), the DATAGRAM and context prefix, the envelope (47 B), WireGuard (32 B), WireGuard's padding of the inner packet to a multiple of 16 bytes, and the IP and TCP headers.
  - The values are 1112 for IPv4 and 1092 for IPv6. The inner packet is then 1152 B, already a multiple of 16, and the envelope 1231 B fits the fork's 1239-byte DATAGRAM bound at 1280 (review R1). The first draft's 1114 and 1094 forgot the padding and would have overflowed.
  - A test derives both values from the codec constants.
  - The clamp covers paths of at least 1280 B. If quic-go falls back to 1200-byte packets, it cannot help.
  - There is no learned value. Still, the clamped MSS is product-specific, so a site that sees the SYN can learn "a Cuven client with this switch on", which identifies the client and not only the path.
- **Which direction uses which limit.**
  - A device SYN's MSS governs what the other end sends, so downloads: it uses the downstream limit.
  - An inbound SYN-ACK's MSS governs what the device sends, so uploads: it uses the upstream limit.
  - Limits come from quic-go's current maximum datagram payload (patch 20's accessor, hs), not from the limiter's 30-second value, which the uplink's small ACKs may never refresh during a download.
  - Until the relay reports its downstream limit (a future `prs` TLV from shape/N10), the client's own current value stands in for it. This is a stated assumption: paths are often, but not always, symmetric.
- **When.** Only on HTTPS/3, and only when, 10 s after the carrier connected, the limit in that direction still cannot carry a 1359-byte envelope. PMTUD has had time by then, and flows opened in the first seconds on a normal path are not shrunk for life.
- **Safety.** The rewrite never raises an MSS, never touches a non-SYN packet, keeps every other option, and updates checksums incrementally (RFC 1624).
- **Not changed.** The inner MTU stays 1280. *Inference, not measured:* with bucket padding, a larger inner MTU gains little and risks black holes. A harness cell could test this; it is not planned.
- **DESIGN12 line 455.** That line rejects a learned MTU. A5 learns and keeps nothing: it chooses between two constants from a measurement quic-go already makes for the current connection. The lead confirms this reading (§0.5).

**Negotiation and compatibility.** Client-only: relays, old clients and QR codes are unaffected. The TCP and raw UDP
carriers never engage the clamp.

**Privacy.**
- **When sites see it.** A clamped SYN reaches the site unless the relay terminates the flow (A1). Bulk upload segment sizes also show the clamp. So a site can learn one more bit: "this user's path is below about 1,400 bytes".
- **When they do not.** For A1 flows, the device's SYN ends at the relay's kernel, and sites see nothing.
- **Disclosure.** The privacy page says this while the switch is on.

**高安全模式.** Not offered in 高安全 or 智能, because sites would learn one more bit there. A5 is an EXP row in 标准 only.

**Budget.** NE 0 MiB. It shares A1's per-packet test (≤ 0.02 µs) and costs ≤ 0.2 µs per rewritten SYN.

**Failure modes.**
- A malformed SYN is left untouched.
- A missing or unknown limit means no clamp.
- A bug can only lower an MSS (property test).
- No crypto or filter changes.

**Gate.**
- **perf harness**, with `DatagramTooLarge` injected at 1250, 1300 and 1350 B in either direction:
  - TCP-caused capsule fallbacks ≈ 0 with the clamp;
  - goodput ≥ unclamped in every cell;
  - 1500-byte cells bit-identical.
- **A download-only cell** proving the downstream path engages without upstream errors.
- **A netns cell** on emulated links with a real MTU and kernel TCP.
- **Fuzzing and properties:** 60 s of fuzzing; IPv4 and IPv6 checksum property tests.
- **Scorecard:** no row worse with the switch on.
- **Not run here:** LEDGER with the switch on (device).
- **Promotion** to ON in 标准 after one field A/B with no regression in failures or drops (D-31).

**Owner and wave.**
- edge: `core/internal/synedit`.
- hs: patch 20 and the accessor in `wg/https3.go`.
- decide: the engine slot, and an accessor in `wg/carriers.go` for the current limits and the connection's age.
- app: the row.
- Wave: W4.

**UI copy.**
- Row: 「TCP 分段适配」 — 「当前网络放不下完整的 HTTP/3 数据报时，新 TCP 连接改用较小的固定分段。网站可能因此看出你的网络允许的包长较小。」
- Locked: 「高安全模式和智能模式下不可用：网站可能从分段大小看出你的网络特征。」

### D17-A6 — Relay forwarding cost: measure, then batch · NEW · wire, owner · 0.5 ew (+ 1.5 ew if its gate fires)

**What we learn from.** Proton's multi-process OpenVPN, companion processes and kernel fast path all target forwarding CPU (claims).
Cuven runs no OpenVPN. Its likely costs are:
- per-packet loopback UDP system calls between the relay and kernel WireGuard (`relay_hub.go:241-271`);
- three crypto layers per packet;
- with A1, new kernel TCP work.

Nothing has been measured on the owner's VPS.

**A6a — measure (W5).**
- **Harness (wire).** CPU per Mbit/s and per packet, per carrier, from role-labelled profiles.
- **VPS (owner gate).** `cuvenctl perf` runs during the 测速 relay segment. It samples the CPU of the relay, cuven-accel, the gate and softirq from `/proc`, prints numbers only and stores nothing. The owner sends the text back.
- **Use.** The results fill the relay ledger.

**A6b — batch (W6), only if relay CPU binds.**
- **Trigger** (absolute), either of:
  - relay plus softirq ≥ 50 % of one core during the owner's 测速 relay segment at line rate;
  - in any A7b cell, relay CPU saturates before the emulated link does.
- **Then:** opportunistic `recvmmsg`/`sendmmsg` and UDP GSO/GRO on the loopback upstream, where the kernel supports them. It batches only what is already queued and never waits.

**Negotiation, privacy and 高安全模式.** No effect on any of them.

**Budget.** NE 0. Relay ≤ 64 KiB of batch buffers per session.

**Failure modes.** A kernel without batching or GSO keeps today's per-packet path. Order is preserved within each session.

**Gate (A6b).**
- a property test that order and content are preserved;
- per-packet latency p99 unchanged;
- CPU per Mbit/s −30 % in the harness;
- the same on the VPS (owner gate).

**Owner.** wire (`relay_hub.go`, WP-OPS); the owner for the VPS readings.

### D17-A7 — Two-segment oracle, field A/B and honest claims · NEW · developer only · wire, lead, app · 3 ew

**What we learn from.** Proton publishes figures with no method, baseline or dataset. The only outside observation we could confirm
concerns correctness, not speed. Cuven's harness emulates only the client-to-relay segment, so today it cannot show the
effect of a split at all. Decision 22 makes `advlab/emulate` the single impairment library, so everything here builds on it.

**A7a — harness** (wire; new `wg/accel_perf_test.go`, on `advlab/emulate`).
- **Setup.**
  - A second emulated segment from the relay's egress to an origin stack.
  - A split arm that terminates inner TCP after the in-process wireguard-go server.
- **Metrics:**
  - goodput;
  - latency-probe p99;
  - inner retransmissions;
  - wire bytes per payload byte;
  - CPU per byte;
  - the share of inner bytes carried on the capsule fallback against DATAGRAMs, so "the outer controller is binding" can be told apart from capsule fallback.
- **Model checks:**
  - a Mathis cell (CUBIC, 1 % loss, 200 ms) within the model's band;
  - Yuan et al.'s heuristic: split goodput against the minimum of the two segments' goodput, reported per cell;
  - the BENCH7 baseline cells, including the outer-BBR arm at 1 %/200 ms, which the repository does not record today.
- **Limit.** The inner senders are gVisor CUBIC or Reno (gVisor has no BBR). The split arm therefore isolates the split itself for loss-based senders. **It cannot predict A1's gain**, which comes mainly from kernel BBR on the tunnel segment. Only A7b measures A1.

**A7b — accel lab** (wire; `core/internal/advlab/accel`, tag `advlab`, root; patterned on `internal/ackthin/lab_linux_test.go`).
- **Namespaces** joined by TUN devices, with `advlab/emulate` pipes on both segments (no netem):
  - device: the Go client on a TUN, with Linux kernel TCP as the device's TCP;
  - relay: wireguard-go on a TUN named `wg-cuven` (this container's kernel has no WireGuard), cuven-wg-relay, the real cuvenctl rules with `--accelerate`, cuven-accel and the gate;
  - origin: an in-house Go load generator that sets `TCP_CONGESTION` per socket (no iperf3).
- **Cells** (every combination):

  | Axis | Values |
  |---|---|
  | RTT | 50, 200, 300 ms |
  | Loss | 0, 0.5, 1, 3 % |
  | Carrier | https3 NewReno, https3 with A1's paired controller, tcp, udp |
  | Origin congestion control | cubic, bbr |
  | Direction | download, upload |

- **Extra cells:**
  - delay spikes on either segment;
  - the realtime-probe cell;
  - ackthin on × A1;
  - A2's reachability grid;
  - planned restarts;
  - two-flow fairness;
  - relay RSS and kernel TCP memory;
  - the TCP fingerprint the destination sees.
- **Kernel WireGuard variant.** The same lab with kernel WireGuard runs in a new lead-owned CI job on ubuntu-24.04 (root, kernel WireGuard, `nfnetlink_queue`). Today `ackthinlab` runs in no CI job.
- **Limits.** Linux TCP is not iPhone TCP, and emulated loss is random rather than bursty. Lab numbers stay lab numbers.

**A7c — CI `vps-e2e` steps (lead).** Install with `--accelerate`, then check:
- the grant is observed;
- a marked flow reaches an origin namespace with the relay's SYN (MSS 1460), and an unmarked flow with the device's (MSS 1240);
- a flow from a session that was not granted, but marked by hand, stays PLAIN;
- blocked targets are refused;
- DSCP 47 is cleared on egress;
- `firewall-down` and `firewall-up` restore the rules;
- uninstall removes the rules and units.

**A7d — field A/B (app, with decide for the arm flag).**
- **The ROADMAP16 §4 protocol.** The app alternates arm A (no marking) and arm B (A1 marks eligible flows) per connection, at most one change per 10 minutes, and keeps per-arm aggregates.
- **New metric.** Per arm, the median download and upload of the full 测速 through the tunnel (Cloudflare, as SPEC10). A1 acts on that test's TCP connections and on the tunnel segment, where its gain is expected.
  - Only samples whose URLSession task metrics report `h2` or `http/1.1` are kept. HTTP/3 samples are dropped, because A1 cannot act on them.
  - 中转测速 cannot measure A1: it ends at the relay.
- **Why not per flow.** A per-flow coin would let arm-B BBR flows take bandwidth from concurrent arm-A flows and overstate the gain. It would also break the §4 protocol, so it is not used.
- **Storage.** The two new fields persist in `Comparison.json` with the record's other aggregates. They need:
  - a `StorageManifest` row;
  - a privacy-gate pass;
  - the lead's storage approval (the approval of 2026-12-02 covers only today's fields).
- **§4 table row:** 「TCP 加速」 · network: the owner's usual line and one long lossy path · W5 · decides D-31.

**A7e — claims.**
- Emulator numbers stay labelled as emulator numbers.
- The README states the conditions: long, lossy paths; loss-based servers; TCP only; downloads.
- It says that clean paths gain nothing.
- It never says "up to x %".

**Privacy.**
- Lab inputs are synthetic, with fixed seeds; there are no captures of anyone's traffic.
- The field table holds counts and medians only: no addresses, sites or times.

**高安全模式.** Not applicable: the A/B runs only where A1 is offered.

**Budget.** NE 0: the arm is a per-connection flag, and the 测速 runs in the app. App: two arrays of at most 64 samples.

**Failure modes.** An A/B with too few TCP samples shows 「样本不足」 and never blocks traffic.

**Gate (validating the oracle).**
- the harness's NAT arm reproduces BENCH7's baseline cells within ±10 %;
- the Mathis cell falls within the model's band;
- lab cells repeat within ±5 % across three runs;
- the kernel-WireGuard CI variant agrees with the wireguard-go lab within ±10 %.

**Owner and wave.**
- wire: A7a, A7b.
- lead: A7c, the CI job, the README and privacy page.
- app and decide: A7d, after the storage approval.
- Wave: W5, before A1's READY.

**README draft** (figures filled from A7 at release):
- 「TCP 加速（实验性，默认关闭）：服务器用 --accelerate 开启后，可在「实验性功能」中打开。服务器代替网站与 iPhone 收发 80 和 443 端口
  的 TCP 连接，用 BBR 跨越 iPhone 与服务器之间的线路，只在网站接受连接后才回应设备。在模拟的远距离、丢包多的线路上，从使用传统
  拥塞控制的网站下载时（数字在发布时填入）；在干净的线路上没有提升；上传变化很小；HTTP/3、通话、游戏等 UDP 流量不会被加速，
  同时进行的加速下载对它们延迟的影响（数字在发布时填入）。高安全模式和智能模式下不可用。」
- Privacy page: 「开启 TCP 加速后，网站看到的 TCP 连接特征来自服务器的 Linux 系统，而不是 iPhone。服务器上的加速进程只在内存中
  保留连接的地址和端口，与系统的连接跟踪相同，不写日志，不保存到磁盘。开启「TCP 分段适配」后，网站可能看出你的网络允许的包长较小。」

---

## 4. What we deliberately do not adopt

| Not adopted | Why |
|---|---|
| **Acceleration on by default, or forced on for some users** (Proton: on by default; Free users cannot turn it off in Apple's and Android's code) | A PEP changes what TCP means end to end. RFC 3135 asks that users can always choose end-to-end operation, and PRINCIPLES §4 keeps unproven work 实验性. A1 is off by default, chosen per flow, with a live off switch |
| **Percentage claims** ("up to 400 %", against no accelerator or against "other VPN services") | No published method or baseline, so no claim (A7e) |
| **Answering the handshake before the origin** (Proton in 2022; Cuven's Hysteria 2 mode today) | Fixed by A2 |
| **A separate in-tunnel control socket** (Local Agent, `10.2.0.1:65432`) | It adds a listener on the relay's tunnel address, a second authentication path and a long-lived connection. WP-NEG headers, the grant (which tracks the daemon's health) and the per-flow mark already give negotiation, an applied state and live switching |
| **Features in client certificates, username suffixes or the QR code** | The QR parser rejects unknown keys (`cuvenpayload/payload.go:464`), so saved codes would break. Negotiation stays in headers |
| **Client-side stream mode**: terminate device TCP in the NE and carry byte streams on QUIC or HTTP/2 streams | Either the internet-facing relay process would see decrypted TCP, or we would add our own record layer to hide it, which is the "own WireGuard replacement" DESIGN15 §4 rejects. TCP would also leave WireGuard and its PSK layer, including 后量子加密's PSK and I12b's rotation. It could never enter 高安全 or 智能, and it moves BDP-sized buffers into the NE |
| **An NE-side TCP terminator that keeps WireGuard** (a BBR sender in the extension, for uploads) | Deferred, not built. It moves reassembly buffers of BDP size (3.75 MB per flow at 100 Mbit/s and 300 ms) from iOS's kernel into the ~50 MB extension, needs a gVisor fork (gVisor offers only Reno and CUBIC), and helps uploads only. Revisit only if A7d shows that upload-bound long lossy paths matter to the owner |
| **Forcing HTTP/3 back onto TCP** (a local ICMP error for UDP/443, so that A1 applies) | It changes which protocol apps use to make our feature look effective. It adds TCP and TLS round trips on the long path, and breaks features that need HTTP/3. UDP and QUIC are helped only by the outer controller (I14, A3) |
| **Striping one device's traffic over several carrier connections** (Proton: "creating multiple simultaneous connections", high-speed page) | In packet mode it reorders inner TCP and adds a multi-connection pattern. I8 and the source-port remedy already address per-flow policers |
| **TCP Fast Open from the relay to origins** | It turns on kernel TFO for the whole VPS, keeps per-destination cookies in shared kernel state, and fails on paths that drop SYNs carrying data (RFC 7413). The gain is one short relay-to-origin round trip |
| **Multi-process sharding, companion processes, bare metal** | No OpenVPN or IKEv2 control sockets to offload; the Go relay already uses every core; one VPS. The privilege-separation pattern is reused (A1, A2) |
| **A kernel fast path now** (nftables flowtable, XDP) | The installer drives iptables, ufw and firewalld, not nftables. With A1, accelerated flows become local sockets, so a flowtable would help only forwarded UDP. Measure first (A6) |
| **Proton-style reachability probes** (Android sends a fixed-format UDP ping: `fe 01`, a timestamp and an HMAC, and expects `fe 01 01`; `ServerPing.kt`) | A fixed-format probe can be fingerprinted, and it proves less than Cuven's race of real, authenticated handshakes |
| **Fleet-level fallbacks** (Guest Hole: a temporary WireGuard-over-TLS connection to built-in servers, 10 s per server and 50 s overall, `GuestHole.kt`; choosing among many servers) | Cuven has one owner relay and no vendor API. I8 and I9 cover endpoint agility |
| **ECN and L4S bridging at the split** | Few origins use it, and mainline BBR ignores ECN. Revisit with BBRv3 (A3b) |

---

## 5. Open questions

1. **The owner's path.** Does A1 help on the owner's real path and carriers? Only A7d can answer this.
2. **The paired controller.** Will I14 or A3b's BBRv3 pass its own gate, and A1's clean-path gate paired with it? If
   neither does, A1 stays unbuilt beyond the lab.
3. **Origins.** Which of the owner's usual origins run loss-based congestion control? That large CDNs already run BBR
   is an inference, not a measurement.
4. **VPS headroom.** How much RAM and CPU does the VPS have for BDP-sized buffers? A6a measures it (owner gate).
5. **BBR inside BBR.** On the TCP carrier, does BBR inside BBR oscillate? An A7b cell will show.
6. **Fingerprint.** Is an iOS browser over a Linux TCP stack a weaker or stronger VPN tell than iOS TCP with MSS 1240 from a datacenter address? This needs advlab, measuring from the destination side.
7. **Fairness.** How fair is a BBRv1 tunnel segment to the household's other traffic, and to other flows at shared
   bottlenecks? The A7b fairness cell measures one case only.
8. **The VPS's kernel.** Do NFQUEUE fail-open, IPv6 NAT and WireGuard generic netlink all work on the VPS? The
   installer checks them and refuses `--accelerate` if one is missing.
9. **Patent.** A patent family on splitting TCP at a VPN concentrator exists: US 12,413,447, "Multi-part TCP connection
   over VPN", per Google Patents. Its claims were not read. **Owner decision:** whether to get a legal opinion before any
   promotion beyond EXP.
10. **Silent origins.** Should the gate's verdict for a silent origin be DROP (the device retries) or an ICMP error? The
    lab compares the connect-time distributions.
11. **The 测速's HTTP version.** Which HTTP version do the 测速 requests use after Cloudflare's Alt-Svc? If they are mostly HTTP/3, A7d keeps few samples, and the app track needs another TCP measurement that stays within §4's protocol.
12. **Patch 19's switch.** Is a one-way, after-authorization controller switch safe in quic-go under migration and path probing? hs answers this before W5.
13. **Proton's unknowns** (§1.8), especially whether its servers still answer SYNs themselves. Nothing in Cuven depends
    on the answer, and no Proton account is planned.

---

## 6. Sources

**Proton, official** (fetched 2026-12-03)
- https://protonvpn.com/blog/vpn-accelerator — Andy Yen, 21 July 2021: the techniques, the 600 ms example, the speed
  claims, paid plans, the protocols.
- https://protonvpn.com/features/vpn-accelerator — where the split sits, BBR, the protocols, the closest-server advice,
  stability.
- https://protonvpn.com/features/high-speed — "up to 400 % faster than other VPN services"; "up to 400 % when
  connecting to distant servers"; "creating multiple simultaneous connections".
- https://protonvpn.com/blog/vpn-roadmap-summer-2025 — 8 July 2025: the "major improvement" that detects conditions and
  reconfigures the connection; the 400 % baseline against other VPN services.
- https://protonvpn.com/support/increase-vpn-speeds — "free on all plans", on by default, "over 400 %".

**Proton, client code** (pinned)
- Android:
  - https://github.com/ProtonVPN/android-app/blob/ebc6b75397e387145ba2b107c0acf844aa319d2a/app/src/main/java/com/protonvpn/android/vpn/VpnBackend.kt
  - https://github.com/ProtonVPN/android-app/blob/ebc6b75397e387145ba2b107c0acf844aa319d2a/app/src/main/java/com/protonvpn/android/utils/Constants.kt
  - https://github.com/ProtonVPN/android-app/blob/ebc6b75397e387145ba2b107c0acf844aa319d2a/app/src/main/java/com/protonvpn/android/settings/data/EffectiveCurrentUserSettings.kt
  - https://github.com/ProtonVPN/android-app/blob/ebc6b75397e387145ba2b107c0acf844aa319d2a/app/src/main/java/com/protonvpn/android/settings/data/LocalUserSettings.kt
  - https://github.com/ProtonVPN/android-app/blob/ebc6b75397e387145ba2b107c0acf844aa319d2a/app/src/main/java/com/protonvpn/android/vpn/protun/ConnectionParamsProTun.kt
  - https://github.com/ProtonVPN/android-app/blob/ebc6b75397e387145ba2b107c0acf844aa319d2a/app/src/main/java/com/protonvpn/android/vpn/ServerPing.kt
  - https://github.com/ProtonVPN/android-app/blob/ebc6b75397e387145ba2b107c0acf844aa319d2a/app/src/main/java/com/protonvpn/android/api/GuestHole.kt
- Windows:
  - https://github.com/ProtonVPN/win-app/blob/52b9967ae9b196117adce7a52774dc148672b72c/src/ProtonVPN.Vpn/LocalAgent/Contracts/FeaturesContract.cs
  - https://github.com/ProtonVPN/win-app/blob/52b9967ae9b196117adce7a52774dc148672b72c/src/Tests/ProtonVPN.UI.Tests/Suites/E2E/MiscTests.cs
- Apple:
  - https://github.com/ProtonVPN/ios-mac-app/blob/d851e0fd1bad01a103d65bf816f2acc99115ff35/libraries/Foundations/Domain/Sources/Domain/Features/AppFeatures/VPNAccelerator.swift
  - https://github.com/ProtonVPN/ios-mac-app/blob/d851e0fd1bad01a103d65bf816f2acc99115ff35/libraries/Shared/Connection/Sources/ExtensionManager/Dependencies/WireguardConfigurator.swift
  - https://github.com/ProtonVPN/ios-mac-app/blob/d851e0fd1bad01a103d65bf816f2acc99115ff35/libraries/Core/NEProviders/Sources/ProTUNExtension/Settings.swift
- Linux:
  - https://github.com/ProtonVPN/python-proton-vpn-api-core/blob/b8550de39ffb75cc403b625365972912440f5657/src/local_agent/agent_features.rs
  - https://github.com/ProtonVPN/python-proton-vpn-api-core/blob/b8550de39ffb75cc403b625365972912440f5657/src/local_agent/agent_connector.rs
  - https://github.com/ProtonVPN/python-proton-vpn-api-core/blob/b8550de39ffb75cc403b625365972912440f5657/proton/vpn/session/fetcher.py
  - https://github.com/ProtonVPN/python-proton-vpn-api-core/blob/b8550de39ffb75cc403b625365972912440f5657/proton/vpn/session/certificates.py
  - https://github.com/ProtonVPN/python-proton-vpn-api-core/blob/b8550de39ffb75cc403b625365972912440f5657/proton/vpn/backend/networkmanager/core/localagent_mixin.py
  - https://github.com/ProtonVPN/python-proton-vpn-api-core/blob/b8550de39ffb75cc403b625365972912440f5657/proton/vpn/connection/vpnconnection.py
  - https://github.com/ProtonVPN/python-proton-vpn-api-core/blob/b8550de39ffb75cc403b625365972912440f5657/proton/vpn/core/settings/features.py
- Go library:
  - https://github.com/ProtonVPN/go-vpn-lib/blob/9440653831b00dbc4711f59e8a23a06af1999405/localAgent/client.go
  - https://github.com/ProtonVPN/go-vpn-lib/blob/9440653831b00dbc4711f59e8a23a06af1999405/localAgent/socket.go
- ProTUN:
  - https://github.com/ProtonVPN/protun/blob/1829b00a27071ae3a3ad3f6c791add88c5c6eaec/src/connection/local_agent_handler.rs
  - https://github.com/ProtonVPN/protun/blob/1829b00a27071ae3a3ad3f6c791add88c5c6eaec/Cargo.toml

**Measured by a third party**
- https://remyhax.xyz/posts/protonvpn-tcp-hacks/ — 8 January 2022: SYN-ACKs for closed ports, nmap timings, the
  toggle's effect on Windows and Linux.

**Standards and papers**
- RFC 3135, PEPs (§1, §2.4, §4.1.2, §4.1.3): https://www.rfc-editor.org/rfc/rfc3135.html
- RFC 2474, DSCP pools (§6): https://www.rfc-editor.org/rfc/rfc2474.html
- RFC 1624, incremental checksum update: https://www.rfc-editor.org/rfc/rfc1624.html
- RFC 7413, TCP Fast Open: https://www.rfc-editor.org/rfc/rfc7413.html
- RFC 9312, QUIC manageability and the wire image: https://www.rfc-editor.org/rfc/rfc9312.html
- RFC 9438, CUBIC (§3.3, §5, Appendix B): https://www.rfc-editor.org/rfc/rfc9438.html
- Yuan, Rossman and Winstein, "Internet Connection Splitting: What's Old is New Again", USENIX ATC 2025 (Finding 1,
  Figure 1, the split-throughput heuristic, §3.3 limitations): https://www.usenix.org/conference/atc25/presentation/yuan ·
  https://www.usenix.org/system/files/atc25-yuan.pdf
- Qadi, Karsten and Al-Kiswany, "Leveraging the MEC to Accelerate TCP in 5G Networks" (University of Waterloo; CCECE 2026
  per the file name; §IV-A, §IV-B, §IV-C): https://cs.uwaterloo.ca/~alkiswan/papers/MECStudy_CCECE26.pdf
- IETF CCWG, BBR congestion control, draft-ietf-ccwg-bbr-07 (2 November 2026):
  https://datatracker.ietf.org/doc/draft-ietf-ccwg-bbr/
- Mathis, Semke, Mahdavi and Ott, "The Macroscopic Behavior of the TCP Congestion Avoidance Algorithm", CCR 1997.
- US 12,413,447 (claims not read; §5 Q9): https://patents.google.com/patent/US12413447

**Cuven** (at `a8eb49b`)
- Relay:
  - `core/cuventransport/relay_hub.go`;
  - `core/cuventransport/features.go`;
  - `core/cuventransport/https3_relay.go`;
  - `core/cmd/cuven-wg-relay/{main,tcp_linux,enroll_helper}.go`.
- Installer and firewall:
  - `scripts/vps/cuven-install.sh` (`setup_sysctl`, `setup_wireguard`, `write_unit`, `write_enroll_units`);
  - `scripts/vps/cuvenctl` (`firewall_family`).
- Client data path:
  - `core/wg/https3.go`;
  - `core/wg/carriers_throttle.go`;
  - `core/pathclass/pathclass.go`;
  - `core/tunnel/{relay,tunnel}.go`;
  - `core/hy2/wire.go`;
  - `core/mobile/{engine,experimental}.go`;
  - `core/cuvenpayload/payload.go`;
  - `core/third_party/quic-go/internal/protocol/params.go`.
- Tests and labs:
  - `core/internal/ackthin/lab_linux_test.go`;
  - `core/internal/nolog/doc.go`;
  - `core/wg/perf_test.go`;
  - `.github/workflows/ci.yml` (`vps-e2e`).
- App:
  - `ios/App/Experimental/{ComparisonRun,ComparisonFileStore}.swift`;
  - `ios/Shared/VPNProfile.swift`.
- Roadmap documents:
  - `docs/roadmap/{PRINCIPLES,DECISIONS,ROADMAP16,SESSIONS,DESIGN12-neural,DESIGN15-protocols,SPEC10-speedtest}.md`;
  - `core/REGISTRY.md`;
  - `README.md:160`.
