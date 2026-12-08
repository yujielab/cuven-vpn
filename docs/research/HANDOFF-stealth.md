# HANDOFF — R18 fable stealth (paused for the weekly quota, SGT 12/8)

Branch `claude/r18-fable-stealth`. Baseline dev 314acd61 (Cuven 0.2.1 build 327).
Lead session_01GV2vmLUzCQXmAc3C5UbsNH. Independent re-check + landing DEFERRED to RESUME (wave 2, IP-block).

## State
Honest net verdict unchanged: the one large lead is IP-block recovery (§2b of docs/research/R18-stealth.md).
Everything below is committed + pushed; all prototypes are DEFAULT-OFF and backward-compatible.

## Measured results (same lab, loopback; blocks are real nftables packet drops — no tc/netem here)
- (a) Rival sing-box urltest under a real blackhole of the in-use server (fixed harness, packet-level): recovery
  **median ≈97s, bound ≈187s** (=180s interval + ~6.7s probe timeout; n=5 blackhole all at near-worst 187s).
  syn-drop (established survives) ~100ms n=3; RST ~100–200ms n=5. No CI — the regime is deterministic/tight.
- (b) Solomon REL-A address race (default-on; race off = 6.01s): numeric primary + 1 pinned alternate
  **2.4s, 5/5** (TestIPBlockPinnedAlternateRecovery); relay-hostname variant **2.4s, 12/12**. Grid-limited ~2.1–2.4s.
  Net lead ~40× (rival median) to ~78× (rival bound).
- (c) DNS hardening: resolveAndMerge merges resolved+pinned+last-known-good, bounded 5s. TestResolveAndMergeDNSHardening (4 cases) pass.
- (d) Container: only `nft` (no ip/tc). Real nft drop/reject/syn-drop verified on loopback.
- (e) Multi-homed relay reply-source: TestMultiHomedRelayReplySource{QUIC,TCP} pass (quic-go IP_PKTINFO; TCP inherent).
- (f) mihomo: cited (interval default 300s, lazy on, possible dial-failure recheck), NOT independently measured.
- wg regression suite (connectAnyOn resolve→merge refactor): `go test ./wg -run 'AddressRace|Reconnect|Carrier|IPBlock|ResolveAndMerge|Failover'` → ok, 0 fail, 179.6s, exit 0.

## Prototype (what realizes the lead; default behaviour unchanged when no `ha`/`--extra-address`)
code `ha` field (cuvenpayload) → core Config.AlternateEndpoints→REL-A → mobile Engine.SetAlternateEndpoints →
Swift resolve seam → relay `-payload-alt-host`/`-alt-host` + cuven-install.sh `--extra-address` + cuvenctl.

## 4 risks
1. **Swift is UNBUILT** (no Xcode here) — needs a real iOS build + on-device/simulator failover test before landing.
2. Old apps REJECT a code carrying `ha` (unknown key, like Rome `r`) — issue `ha` codes only to updated clients.
3. Still gated on the owner landing it + an operator deploying a 2nd relay endpoint and reissuing codes.
4. QR density: `ha` + a 2-in-1 (Rome) code — check at the densest config (normal codes are well under 2048B).

## Next 3 steps (RESUME)
1. Lead's independent re-check of the 2.4s + the rewritten rival numbers; landing decision.
2. Build the iOS app and run an on-device/simulator failover test of the Swift seam (the only unverified surface).
3. tlab's retrained-classifier AUC on this sha (confirms the passive ceiling, §1).

## Resume commands (from repo root; relay rivals prebuilt in ~/.cache/cuven-fieldlab/bin)
- Solomon core: `cd core && go test ./wg -run '^TestIPBlockPinnedAlternateRecovery$' -count=1 -v -timeout 10m`
- Rival (needs CAP_NET_ADMIN / nft): `cd core && FIELDLAB_BIN=~/.cache/cuven-fieldlab/bin go test -tags 'fieldlab advlab' ./internal/fieldlab/probe -run '^TestRivalUrltestIPBlock$' -count=1 -v -timeout 60m`
- DNS + reply-source: `cd core && go test ./wg -run ResolveAndMergeDNSHardening -count=1 && go test ./cuventransport -run MultiHomedRelayReplySource -count=1`
- Payload + encoder + installer: `cd core && go test ./cuvenpayload ./cmd/cuven-wg-relay -count=1 && bash scripts/vps/test/run.sh`
- Rival binaries (if cache empty): `bash scripts/lab/build-rivals.sh`

## sha
Handoff written against aeed9f8e (the last code/results sha); this doc adds one commit on top.
