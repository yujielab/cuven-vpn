# Owner decisions for ROADMAP16 (2026-12-02)

Answers given by the owner through the question dialog. They are binding for every wave.

1. **Scope.** Execute **all waves W0–W6**. The "final IPA" is the build after W6; notify the owner only then (file +
   push notification). Interim builds get no push notification.
2. **Decisions D-01 … D-31.** **Accept every recommendation in ROADMAP16 §3.** Field-gated items stay experimental
   until the owner's field A/B, per the recommendations.
3. **Resources the owner will provide:**
   - **VPS network adjustments:**
     - R-06: an ACME domain and a decoy site on the relay;
     - R-07: a routed IPv6 /64 and/or an opened UDP port range.
   - **Cloudflare R2** (R-10): a bucket and a hostname.

   **Not provided** (for now):
   - R-05: lab computer + test iPhones;
   - R-12: Mac with Xcode;
   - R-08: second address + own origin;
   - R-09: second relay at another provider.

   Consequences:
   - **Device gates (G\*) cannot be run by a lab device.** Every item gated on them ships **off or experimental**.
     - The Linux container's pre-installed Chromium (Playwright, `/opt/pw-browsers/chromium`) may be used for local
       fingerprint captures against loopback test servers. It is Chromium, not branded Chrome, so say so in every
       claim.
   - **Origin Twin (D-30) and chain mode (D-26) are not deployed.** Build them only behind experimental flags, with
     in-process multi-relay tests. Otherwise defer them; the W6 planner decides, and says so in the report.
   - The installer gains the switches for R-06, R-07 and R-10. The owner runs them when ready; the defaults stay safe.
4. **Merge to main.** The owner will merge PR #3 to `main` once stage 11's CI is green (R-03). After that, waves continue
   on the development branch, `claude/gifted-franklin-llf8cc`.
5. **Module source, for now** (owner, 2026-12-02: 「目前先从GitHub中拉取模块更新」).
   - Module updates come from GitHub: `https://raw.githubusercontent.com/yujielab/cuven-vpn/main/modules/`.
   - R2 (R-10) is prepared, but the app's source constant stays on GitHub until the owner says to switch. That includes
     the endpoint bulletins of D-27: build the R2 path, but do not make it the default.
6. **R-01.** The bootstrap module signing key is
   `scratchpad/module-keys/cuven-module-6b9d4cb2d0b9e093.key`. Hand it to the owner after stage 11 merges, with
   instructions to keep it offline. The key is never committed.
7. **Owner decisions on the improvement plan** (「Solomon 协议：改进方案、想法与预测 完整合集」 §1.5, 2026-12-07).
   - **TCP termination: allowed in 标准模式 only.** In standard mode the relay may terminate TCP per connection (the
     QUIC proxies' model), to match Hysteria 2 / TUIC under loss. Every other mode keeps the rule that the relay does
     not terminate TCP. This replaces DESIGN19's "不终结 TCP" for standard mode only; the loss repair (LOSSY-1) stays
     for every mode.
   - **0-RTT session tickets: allowed.** Session tickets may be stored in the device keychain (this device only, never
     synced) for 0-RTT cold connects, and are erased with 删除配置和密钥.
   - **Smart mode preferring Hysteria 2 on lossy paths: deferred** until LOSSY-1's 1 % / 3 % lab numbers are in.
8. **Client protocols** (owner, 2026-12-07: 「客户端只支持Rome和Solomon协议」, with 「兼容cuven rome协议」).
   - The iOS client supports exactly two protocols: Cuven Solomon and Cuven Rome (DESIGN20, `docs/protocol/ROME-v1.md`,
     on `claude/dazzling-cannon-a8slgc` until merged). Hysteria 2 leaves the app in the Rome version; existing HY2
     profiles get a notice to rescan and are removed. The relay keeps no HY2 server (it never had one).
   - The Rome client is built by the lead's tracks (this replaces DESIGN20 §0.6 "the owner builds the client").
   - Re-sign compatibility (Plan B): the tunnel reads a keychain copy of its configuration when iOS hands it one
     without ours; the owner accepted that the re-signer's wildcard keychain group exposes it like the credential.
