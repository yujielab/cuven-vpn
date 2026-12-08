# Resume plan: weekly-quota pause of 2026-12-08 (SGT ~14:00)

The owner paused every session because the weekly quota was about to run out. On resume, **the owner wants no sudden
large usage.** This file says what to do first, in what order, and the rules that keep usage flat. The scoreboard is in `SCOREBOARD.md`. The status
of every track is in `STATUS-2026-12-08.md` next to this file. The rival data index is in `RIVAL-DATA.md`; the
bars for the positioning copy are in `COPY-BAR.md`.

## Rules that keep usage flat

1. **Wake sessions in waves, never all at once.** At most 2 sessions active at the same time in wave 1, and at most 4 after.
2. **Prefer a fresh session over resuming an old one.**
   - After a week the prompt cache is cold.
   - The first turn of a resumed session re-reads its whole context at full price. The R18 Fable tracks hold long contexts.
   - Start a new session whose prompt is: the track's `HANDOFF-<track>.md`, plus `COPY-BAR.md`, plus `RIVAL-DATA.md`.
   - Resume an old session only when its handoff says the context is needed.
3. **No multi-agent workflows by default.**
   - Reviews use one reviewer agent, or one workflow of at most 3 agents, and only before a merge to dev.
   - Turn ultracode off for the resume week unless the owner turns it on.
4. **Use the cheapest model tier that fits.**
   - Reports, summaries, ledgers and handoffs: the small model tier.
   - Mechanical edits, test fixes, docs and copy: the mid model tier.
   - Protocol and transport design, hard debugging: the top model tier.
5. **Lab runs poll slowly.**
   - Use one background until-loop per run, checking every ≥20 min.
   - Send one report at the end, not per chunk.
   - No `send_later` check-ins shorter than 2 h.
6. **Reuse rival data** (`RIVAL-DATA.md`). Never re-measure a rival cell that already exists and is valid.
7. **Reports to the lead are ≤10 lines:** numbers with n and CI, plus a path. The lead reads files only when a
   decision needs them.
8. **The lead session** reads only this file, `STATUS-2026-12-08.md` and new replies. It does not re-read old
   designs or ledgers unless a decision needs one.

## Disabled during the pause (re-enable only if still needed)

- `trig_01Aaad8nTigVeBnjVX1JwhdY`: R18 robustness interim.
- `trig_016TbazNoACMbgV3W47iurZD`: R18 robustness final. The dates have passed, so set new ones.
- `trig_015k4JfxpNBekrPpw3UgjgEP`: udp-throttle interim.

## Wave 1: small, high value, ships something

1. **Relay v0.2.2 hotfix**, on dev at `2e3c95df`. CI run 47995637513 is all green.
   - Done: TCP-TERM on 0-RTT sessions (pending bearer); client fallback on trmRefused; 128 streams at the TCP-TERM grant.
   - Before release, the latency track (fresh session) adds the per-session share of the global TCP-TERM cap,
     plus the two small P2s:
     - `setAuthorization("")` on bearer error;
     - the 503 comment.
   - Then the owner decides on v0.2.2. Only the owner can push the tag or publish the release.
   - Until then, servers keep the v0.2.1 install with `--no-early-data`.
2. **Client fix for the 68 s page stall** (latency BUG #3, `0e4b288` on `claude/r18-fable-latency`).
   - Cause: in all netstack modes, the gVisor tunnel netstack keeps closed connections in TIME_WAIT for 60 s. A
     new SYN on the same 4-tuple is dropped behind `tcp.Forwarder`, because no endpoint is listening.
   - Fix: `TCPTimeWaitTimeoutOption(0)`. The test `TestTCPSameTupleAfterRemoteClose` fails on 314acd61 and passes
     with the fix.
   - Next: one independent reviewer (is TIME_WAIT 0 safe against stale segments across the TUN?), then cherry-pick
     to dev, then ship in the next IPA together with c8d3e2b1.
   - Clean page load is already at the path floor: 标准 0.946 s vs TUIC 0.951 s, n=5. This fix repairs p95.
3. **Two cheap fixes to shipped 标准**, each a small commit with tests:
   - TCP-TERM streams don't arm the stall watchdog, and throttle rule R1 never moves a window to TCP. Robustness measured both at n=10; fix switches exist on its branch.
   - The client's bb1 request overrides the relay's losstol on downlink. This causes the heavy-loss download gap of 1.9 vs 17.1 at 30 % loss (throughput).
4. **Matrix and DNS lab completion** (r17 matrix, R16 dns).
   - These are compute-bound with few tokens: resume the same sessions with their HANDOFF commands.
   - Poll every 30 min and send one final report each.

## Wave 2: the copy bars, one area at a time

Order, by lead gained per token:

1. **Reconnect.** Solomon 1052 ms vs TUIC 93. Rome reconnect is 3.4–4.5 s. Rome recovery already shows 1642→83 ms
   (n=3, emulated) on `claude/r18-fable-rome`.
2. **Clean in-tunnel h3.** Solomon is −14 to −18 %. Fixes: FEC self-loss, and the first datagram after a new carrier.
3. **Cold connect.** 278 vs 231 ms. The latency track has the speculative first flight under test.
4. **Loss in 高安全 / 优先TCP:** 0.7 vs 18.5. Robustness tcp-stripe.
5. **Idle wake-ups.** 486/h vs HY2 354. Needs tlab's idle-tell measurement before shipping.
6. **IP-block.** Single endpoint today. Robustness ipblock.

## Wave 3: verification and copy

- Full h3-down rerun (n=20, all paths, Gilbert-Elliott, shipped row). It was stopped at 17 min with no data.
  Run it once, after the wave 2 fixes land, not before.
- An independent check of each lead claim: one verifier per claim.
- Change the copy (ProtocolChoice.swift, ProtocolPickerView.swift, README) only when the bars in `COPY-BAR.md` are met
  and checked.
- Next IPA: client trmRefused defence (c8d3e2b1) plus anything from wave 2 that is CI-green.

## Waiting on the owner

- v0.2.2 relay release (after the fair-share fix).
- Module key: confirm it is saved, then the lead deletes the scratchpad copy. The key is never in the repo.
- The pending `r17 romelab` session never started (created 12/07, still PENDING). Archive it or leave it.
- PR #3 merge.
