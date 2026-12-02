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

## Not in git

The module signing key was sent to the owner. The scratchpad copy is lost if the container is replaced.
