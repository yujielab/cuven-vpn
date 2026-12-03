# Lead resume note (pause at 2026-12-03 04:05 SGT, resume 06:35 SGT)

At the owner's request, work paused at 04:05 Singapore time and resumes at 06:35. Before the pause, every track
was told to push its state and send a status line. This note lists what was in flight. If a workflow cannot be
resumed (for example because the container was replaced), re-queue its items with `tools/lead/wf-queue.js`.

## Development branch

- `claude/gifted-franklin-llf8cc` at the commit that adds this note.
- Merged today: hs 6430451 and ea11bf4, shape 435a00a, and edge aa6d65a (X8 ACK thinning).
- CI:
  - The ProVerif job is green on a58f707 (no model in the tree yet).
  - 62289cf: Core tests and VPS e2e are green; iOS was cancelled by the next push.
  - a58f707: the other jobs were still running when work paused.

## Reviews in flight (workflow run ids; resume with `resumeFromRunId`, or re-queue)

| Run | Items |
|---|---|
| wf_6326e9de-801 | agile.behaviour and agile.scope 5bdf95f; hs.quic and hs.tls 463565c; shield 6db6f04; decide 6732289; shape 7e148b9 (light); wire.lab 5c51b2d (light) |
| wf_f09a05dd-5fc | app ba37c17 |
| wf_0eb76ada-b07 | dns.fixes and dns.new fad05f9 |
| wf_c36489a6-43d | the Proton VPN Accelerator research, which writes DESIGN17 (script: tools/lead/wf-proton-accelerator.js) |
| wf_873c4fa4-30a | the W1 wave (its integrator was on "verification and commit" in the worktree wf16/w1) |

## Received but not yet queued (review the delta after the item above)

- hs 066e08a: patch 16, cuventls stage B, Chromium 158 persona and captures. Review the delta after 463565c.
- shield 9ba8e10: the documented-names format, tlab's batch 1, Singular and mParticle. Review the delta after 6db6f04.
  Two items are routed but not done yet: tlab batch 2 and the Adobe zone-evidence rule.
- app fe98003: the shield REPORT wiring. Review the delta after ba37c17.
- tlab e43ad93: the chain since 56a8f44 (065a4c4, 33ac1ed, 8aca7ea, batch patches). This chain is squash-merged, and
  only after decide merges and the KTX adaptation to AdmitWithFloor lands.

## Waiting on tracks (CHANGES sent)

- wire 5929003 (installer hop firewall) and 3430ca9:
  - PQ-off lockout, chain session cap, D-25 gate.
  - The model must rename `proof` and add mutants, plus a chaos script for vps-e2e.
  - PQInit must be split to fit 1232 B.
- edge 665f02b: the persona findings.
- tlab KTX: waits for MERGED decide.

## Decisions made today (recorded in the track messages; collected here)

- Captures: hs owns X0 and records them from the container's Chromium only. X6 and X7 also go to hs.
- Chromium 158 persona: approved as experimental; switching the built-in persona is a W4 decision.
- U2 name model:
  - It does not ship (rule R).
  - There will be no second look at the same test split.
  - A future round needs a fresh split and a pre-registered threshold rule.
- DNS: the UDP answer limit is 1232 bytes, with TC=1 and a retry over TCP.
- 对比测试: it stores HMAC(day) under a device-only keychain key, never a date.
- PQInit is split into two envelopes. ROADMAP16's 1232-byte rule stands.
- Tracker catalogue:
  - Tiers are verified (blocks) or documented (counts only).
  - A verified service may carry `documented` names.
  - Vendor-declared `*.zone` evidence verifies the zone.
  - The never-block list only grows.
- tlab's branch is squash-merged.
- ProVerif is approved by the owner. CI builds 2.05 from the pinned upstream tarball (scripts/check-models.sh).

## Track status at the pause (all pushed, trees clean)

- shield dc3318f: batch 2, the zone-wildcard rule, the 。 fix.
- agile 5bdf95f.
- dns fad05f9.
- app ae94a04: READY through fe98003; ae94a04 only regenerates xct/main.swift.
- shape 29f6097.
- wire 5cb2a57: READY 97919a6 (5929003 fixes, PQInit split, shp grant hook, WP-LAB complete); 5cb2a57 renames `proof`.
  - Not started: every 3430ca9 CHANGES item, the chaos script, the mutants, and the revert-path model.
  - CI request: `go test -tags advlab ./internal/advlab/... ./cmd/cuven-advlab`, without -race.
- decide 3c381ab, a new READY on top of 6732289:
  - F8: the real stack in the Sim bubble.
  - Hooks: 4e1b157 (netpath/quic.go → agile), 8a7f298 (https{,3}_relay.go → edge), 3f579a7 (relay_hub.go → wire).
  - TR1 stays shadow-only, because 3 of 129 clean windows were flagged.
- decide 9102ac7 (paused late):
  - 3c381ab, bf863f7 and 9102ac7 (the U3 classifier on tinynn, experimental and shadow only) are pushed but NOT READY. decide's own adversarial review of them was stopped for the pause; it reruns that review and then sends READY.
  - The review in flight covers 6732289 only.
- tlab is paused at d37545f.
- hs: paused at 4cd25d2, clean. It read the pause message 45 min late.
  - Done since 463565c, not yet READY:
    - the ea11bf4 follow-ups, with Hooks on wg/caches.go fa3daf9, wg/tunnel.go b099a20 and REGISTRY b6dd273;
    - the X0 suite: 60 Chromium 158 QUIC captures, the oracle of the oracle, P2 at N=60 (the persona is still separable, so it stays off), cuven-fpc, and the probe suite with cuven-probe;
    - patch 9 InitialPacketNumber;
    - X6 stage 1, off by default.
  - Its own reviews are partly run. It sends READY after fixing their findings and rerunning the full gate.
  - Claim to confirm: core/internal/tlshello/extensions.go is in DESIGN14 X0 but not in SESSIONS' hs list.
  - Patch 15 needs agile's interface: how data datagrams are marked, which pacer applies, and the circuit-breaker parameters. Ask agile on resume.
  - Mid-run review results (wf_6326e9de-801) were for 463565c; patch 12 CHANGES still apply.
- edge: paused at 0731c6a, clean.
  - Its pause messages arrived late. After 2b72d05 it pushed the h2lite relay server (-h2lite-relay), the control-frame cap, the X4 shape T Origin Twin and handoff flags; all are experimental.
  - Its own reviews of these were stopped for the pause.
  - Its plan after resume: merge dev, then the 665f02b CHANGES, the ackthin minors and the review fixes, then one fresh READY.

## Results that arrived just before the pause (send them on resume; the tracks were paused)

- app ba37c17 is CHANGES.
  - IMPORTANT: ComparisonDayKeychain stores the HMAC key in the default (first) access group, dev.cuven.vpn.shared, which the tunnel and other copies share. Fix: set kSecAttrAccessGroup to `<prefix>.<bundle id>`, using the prefix probe of KeychainCredential.defaultAccessGroup, and put the bundle id in the account. Mark it a device check.
  - Minors:
    - The app-process arm bypasses the core's arm rule. Fix: a hook ExperimentalSet(saved, arm, conditions) in mobilemodules.
    - A failed startVPNTunnel leaves arm switches on. Fix: reapply the saved profile in the catch.
    - The handoff 隐私说明 sentence has a duplicated tail and overstates 「不可还原」.
  - Merge notes with W1:
    - privacy-gate src-defaults fails on ModuleSeqFloor's UserDefaults key `moduleSeqFloor`. It must be added to StorageManifest, or the key parked.
    - The StorageManifest additions needed are: Comparison.json FileArea, keychain service dev.cuven.vpn.comparison, and a whenUnlockedThisDeviceOnly accessibility case.
    - swiftcheck harness conflicts are expected in the Security.swift stubs.
    - edge's ackThinning seam can land now: `setACKThinning = ackThinning.Store`.

- dns fad05f9 is CHANGES (2 lenses; run wf_0eb76ada-b07, full text in its journal).
  - IMPORTANT, mobile/resolver.go:517: the new Close order closes DoH before the core resolver. In 标准, in-flight queries then fall back to plain DNS after Close; the probe showed leaks in 4 of 15 rounds. Fix: close res and shadow right after cancel and before the DoH clients, keep stack.Close and Detach last, and add the probe as a test.
  - IMPORTANT, mobile/resolver.go:590: after RFC 9462 discovery upgrades the upstream, 标准 loses its plain fallback. A DoH failure becomes SERVFAIL, which contradicts the comment and DESIGN13. Fix: keep the fallback in the upstream slot and add a test.
  - IMPORTANT, resolver.go:492: the rebind guard and the C8 steering feed have no test. The commit claims a TestRebindGuard that does not exist. Fix: add the tests and correct the claim.
  - Minors:
    - The memory bound is about 2 MiB against the 1 MiB line. Fix: one shared DoH budget per resolver, plus a real-DoH flood test.
    - Tests are missing for Close/linger, ReadBatch drop and the tcpterm panic paths, and the tcpDevice helper wraps at 65535.
    - DDR hints are unfiltered. Fix: keep global unicast only, at most 4 per family, and reject IP-literal targets.
    - C10 tombs are uncapped.
    - The tomb ACK carries no TCP timestamps.
    - A failing spread shard falls back to the primary provider in plain.
    - The handoff's rebindBlock wording is wrong.
  - Lead decision for the shield/dns composition: one model, composerOf(e). shield's SetShield goes through composerOf(e).setInner, and shield.SetResolver is dropped. The Steerer/Steering signatures need an adapter in core/mobile. Keep both director.go fields at merge.

- decide bf863f7 (new READY): N8 kind_shaper v2, channel.cvch at bounds 2.
  - Its question: which shaping mode returns shaping.NewProvable()?
  - Lead answer, to send on resume:
    - Replace mode 1, as DESIGN12 U1 stage 1 says ('replaces the v1 network inside 报文大小整形（实验性）'). The tables carry a proof that the v1 network lacks.
    - The mode stays 实验性, with the unmet best-guess gate (0.463 > 0.43) stated in the copy.
    - Wire it after W1's FLOOR merges, and fail the connection if even the built-in tables fail.

- edge 2b72d05 (new READY): h2lite (X3), Mirage TCP (X4), P4c, P5c and the P6 rotation core. All are off; the rotation oracle fails until patch 12.
  - The 665f02b CHANGES were re-sent at the pause; the first send had used a wrong session id.
  - Review 2b72d05 together with those fixes after resume.
  - X7 stays with edge (SESSIONS corrected).
  - Forward edge's Mirage note to hs: the client hook order, and always send a key share for the relay's first group, so that an HRR cannot let a replayer finish TLS.
  - CI note: the BENCH7 200 ms/20 Mbit TCP cell is bimodal on x/net and h2lite alike.

## Partial results of run wf_6326e9de-801, stopped at the pause (3 of 8 done; the full text is in its journal)

- agile 5bdf95f, both lenses, is CHANGES.
  - BLOCKER: the v0 cover API (AGF, NewAGF, Offsets, PlanEpisode, Events, PlanBlunt, BluntClass, FlowLimiter, EpisodeClass) moved into a _test.go file. shape's core/shaping/train/cover.go (WithCover, on dev) still calls it, so the merge breaks the build. agile must keep the API, or shape must move to the machine API first.
  - IMPORTANT, netpath/release.go:29: retired-socket release is live with hopping off. Every Migrate closes the old socket after 3 s, and only open sockets count toward MaxPaths. That changes the shipping behaviour.
  - IMPORTANT, cover/validate.go:82: machine bounds don't stop a near-spin. Gap fillers bypass MinTimer (Base down to 100 µs, an infinity bin of 0).
  - IMPORTANT, cover/machine_test.go:120: the golden traces and the equivalence test never reach blunt-v1's per-second cap (OpRate/FlowLimiter).
- hs.quic 463565c is CHANGES.
  - IMPORTANT, patch 12: the safe retreat can leave the window at the full jumped size after a loss, twice the draft's limit.
  - IMPORTANT, patch 12: it still jumps after congestion seen during the handshake.
  - Not yet known: the hs.tls, shield, decide, shape and wire.lab results; re-queue them if the run can't be resumed.
- CI on 0f09f03: Core tests failed on the TestHandshakeSizePolicy flake, from hs's patch 13 test merged in ea11bf4. hs's fix is in 463565c/565aa27, under review. A PR comment explains it.
  - Check in review that hs's change from `d.size != target` to `d.size < target` is not a loosening; a padded Handshake datagram may legitimately be larger.

## Not in git

- The W1 integration is the local branch wf16/w1 at 4f65357. It is not pushed: only this branch may be pushed. Its
  review had started (the app and security lenses were running) and was stopped. If the container was replaced, W1
  has to be rebuilt with tools/lead/wf-wave.js.
- The Proton research (run wf_c36489a6-43d) had finished all four sweeps and one fact-check; resume it, or re-run it.

The module signing key was sent to the owner. The scratchpad copy is lost if the container is replaced.
