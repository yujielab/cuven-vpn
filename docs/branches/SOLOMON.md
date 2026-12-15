# Solomon: scope of the `solomon` branch

## Owner target (SGT 12/9): every cell leads

This replaces the 12/8 bar below, where a tie counted as met.

- **Every cell must lead, or lead by a wide margin.** No cell may tie or be behind.
- **Five cells cannot lead, because both sides are already at a physical limit.** Each of them counts as met when two
  things hold:
  - Solomon reaches the theoretical limit.
  - Solomon leads on a secondary metric, and the copy says which metric that is.

  The five cells and their secondary metrics:
  - Warm connect: both sides take 1 RTT. Secondary: recovery after an outage.
  - Clean page load: both sides are at the floor of about 0.93 s. Secondary: page load on lossy and high-RTT paths.
  - Clean bulk TCP: both sides are link-bound. Secondary: queueing delay and CPU at the same throughput.
  - 3 % loss upload: both sides are at the (1−p) limit. Secondary: queueing delay and wasted wire bytes.
  - Upload CPU against WireGuard: WireGuard has no obfuscation. Secondary: CPU against the obfuscated rivals.
- **No cell is dropped or measured differently.**

How the other cells get to a lead. "Now" is the sessions' development measurement (in-process, simulation or
emulation, few runs). The single final run decides every cell.

| Cell | At the pause | Now (SGT 12/9 08:15) | Next |
|---|---|---|---|
| In-tunnel h3, 10 % loss | lead (10.36 vs 0.36) | unchanged | keep; the 10 % crash is with loss |
| Real-time UDP loss | lead (0 % vs 18.8 %) | unchanged | keep |
| CPU vs HY2 | lead (0.64–0.81×) | unchanged | cost cell in the final run |
| Cold connect | behind (278 vs 231 ms) | 177 vs 225 ms (archive n=10), speculative first flight; the 5 s tails at 3 % loss fixed by -handshake-replay (5.26 s → 0.26 s) | connect, final row |
| Warm connect (capped) | tie (82 vs 82 ms) | 81.7 vs 81.3 ms at the 1 RTT limit | secondary: reconnect |
| Reconnect after an outage | behind (1052 vs 93 ms) | 82 ms (in-process n=3; same method gave 1040 before), probe ceiling 200 ms; R20: the reactive probe is built in (patch 58: one extra probe on a packet heard or on the client's OS path event, at most one per PTO interval, the probe timer not restarted), the ceiling stays off. Tell, not measured: an observer who drops one direction only sees the blocked end probe at once, and a path event on a path that is still dead sends one packet quic-go would not | reconnect, final row; a running-transfer outage cell is still missing |
| Idle wake-ups | behind (486 vs 354/h) | keepers 216/h; hibernation ported (resume 3 ms) | final-idle.sh in the final run |
| Relay IP blocked | behind (single endpoint) | 2.42 s (all) / 3.08 s (alt alone) vs urltest ≈97 s (in-process n=10, two loopback addresses; rival reused); **on by default (r20-stealth)**: installer auto-detects a 2nd host address → relay `-alternate-endpoint`, client experiment `alt-relay` `DefaultOn`; reconnect re-resolve now merges (never drops a working endpoint on a poisoned/empty/hanging lookup). Alternates stay out of codes (M6) | final-ipblock.sh; operator has a 2nd address, else degrades to single-endpoint |
| Working latency, bloated upload | tie (517 vs 535 RPM) | 674 RPM (sim, limit 750), solcc drain+confirm; R20: the drain is bounded (drainmax=2), same queue alone, 0.67–0.80 of the link beside CUBIC on 1 BDP vs 0.37–0.41 (sim) | cc, final row |
| Survives a QUIC or TCP block | tie (both survive) | time to recover ≈0.4 s vs ≈97 s (earlier measurement) | final-block.sh or the udpblock path |
| Clean in-tunnel h3 | behind (−14 to −18 %) | 17.51–17.62 vs lab HY2 16.90 (+3.6 %; emulation n=3–5); both ceilings ≈17.8 on a 1500 path; TUN 1376 adds +0.9 % | a lead of 5 % or more needs UDP termination in 标准: owner's decision |
| 高安全/优先TCP under loss | behind (0.7 vs 18.5) | 8.3–9.7 (rc, in-process n=3) | larger inner MTU (goodput's plumbing) and proactive repair; uncertain |
| Clean bulk TCP (capped) | tie (link-bound) | 19.24 = ceiling 19.23 | secondary: queue 8.7–9.0 vs 50.7 ms |
| 3 % loss upload (capped) | tie | at the limit in sim, queue 7 vs 79 ms | secondary: queue and wasted bytes |
| Passive/active stealth | tie (AUC at ceiling) | every arm, rivals included, at the whole-trace ceiling (1.000) | browser-template opening and a Reality arm in final-tell.sh; if not ahead of Reality, disclosed as capped (secondary: active-probe resistance) |

R20 (SGT 12/15, r18 latency's branch, unit tests only):

- TCP 加速's early stream window is built in (wg builtin "early-window", `mobile.SetTCPTermEarlyWindow`): a response
  over 64 KiB waits one round trip less. No lab figure of its own. An ordinary open is on an authorized carrier; a
  speculative open raises the window on a connection whose carrier request is still unanswered (pin-authenticated
  server, relay key not yet shown).
- solcc takes `qcap` / `qcap=N` (the queue cap). Not built in: over drain+confirm the simulator shows no gain and a
  slightly longer queue with ACK bursts (docs/research/SOLOMON-CC.md). The final run can compare the two rows.
- The speculative first flight is built in at both ends. The app keeps the relay's grant per server (ServerHints,
  445bc03) and app-next 51e7020 adds the `SetSpeculativeFirstFlight(true)` call that was missing (lead, 12/15;
  neither commit is on 79cf13a6, whose ios/ tree has no such call).

R21 (SGT 12/15, r18 latency's branch, unit and in-process tests only):

- Page load at 300 ms: wg TestPageLoadRoundTrips (-tags sim) bounds a page at 2 RTT + transfer and the relay's
  stream peak at 49 (`carrier_tcp_session_peak`). In process 1.22–1.62 s at 300 ms; with the old 16 streams
  2.53–2.75 s, the lab's 2.83 s. Expect a tie with TUIC there, not a lead.
- The speculative opening's shape is built in (`spec-shape`, wg/flight_slot.go, quic-go patch 60): a staged
  connection's window raise and CONNECT HEADERS leave with its first bytes, or in the GET-sized datagram, instead of
  in datagrams of their own. In process the flight after the handshake is `1250, hello`; the classifier has not
  seen it.

The usage rules and the single final lab run apply as for Rome.

## Copy bar (12/8, superseded above)

The owner set this bar in SGT 12/8. The copy is 「大幅领先市面上的协议并提供多种尖端安全和最大化隐私保障的私有协议」.

- Every cell must be met, and none may be significantly behind the best rival.
- A cell is met by a lead or a tie. A tie is a result within 5 %, or a paired CI that includes zero.
- The copy must point to the real leads.
- Rivals: HY2 (bbr and brutal), TUIC v5, WireGuard, VLESS-Reality-Vision, NaiveProxy and plain H3.
- Sources: docs/roadmap/handoff/2026-12-08/COPY-BAR.md, SCOREBOARD.md and RIVAL-DATA.md. RIVAL-DATA.md also holds the
  rule to reuse rival data before measuring.

## Code

- **Relay and transport:** core/cuventransport. It holds the HTTP/3 and TCP carriers, TCP-TERM, the envelopes, the
  persona and the decoy. Its rome_*.go files are Rome's server.
- **Client data plane:** core/wg. It holds the carriers, failover, the TCP-TERM client and the downlink controller
  requests.
- **Shared with Rome:** core/mobile (the gomobile binding) and core/tunnel (the netstack).
- **Other packages:** core/cuvenpayload, core/cuvenenroll, core/shield, core/shaping, core/cover, core/mirage,
  core/pqpsk, core/h2lite, core/netpath and core/pathclass.
- **Relay binary and installer:** core/cmd/cuven-wg-relay, and scripts/vps (installer and releases).
- **Lab:** core/internal/fieldlab and scripts/lab (the matrix).
- **Specs:** docs/roadmap/DESIGN19-dominance.md, ENVELOPE-V4.md, TCP-TERM.md, FQ-TUNNEL.md, DECISIONS.md, and
  core/REGISTRY.md (the NEG bits and labels).

## Tests

```sh
cd core && go test ./cuventransport/... ./wg/... ./tunnel/... ./cmd/cuven-wg-relay   # add -race before a merge
```

## State at the 2026-12-08 pause

10 of the 17 cells are met: 3 leads and 7 ties. Seven are behind:

| Cell | Solomon | Best rival |
|---|---|---|
| Reconnect after an outage | 1052 ms | TUIC 93 ms |
| Clean in-tunnel h3 | 14–18 % slower | HY2-bbr |
| Cold connect | 278 ms | TUIC 231 ms |
| 高安全/优先TCP under loss | 0.7 Mbit/s | 18.5 Mbit/s |
| Idle wake-ups | 486 per hour | HY2 354 per hour |
| Relay IP blocked | one endpoint, no fallback | urltest |
| Upload CPU | 2.6× WireGuard | WireGuard |

The tracks found three more problems:

- Download under heavy loss: at 30 % loss, 1.9 Mbit/s against 17.1.
- Page load at 300 ms RTT: 2.83 s against 1.56 s.
- A 68 s page stall. Its fix has not landed.

STATUS-2026-12-08.md, next to SCOREBOARD.md, has each track's state, its prototype leads and their tells.

## Resume plan, wave 1

The plan is RESUME-PLAN.md, in the same folder.

1. **Relay v0.2.2.** The per-session share of TCP-TERM's stream cap and the two P2 fixes are done (744d50d6, on
   main). The owner decides on the release.
2. **68 s page stall.** The client fix is 0e4b288, inside the archived latency head. It needs one independent review,
   then it goes into the next IPA with c8d3e2b1.
3. **Two fixes to shipped 标准:**
   - TCP-TERM streams didn't arm the stall watchdog or throttle rule R1. Both are now built in and on by default:
     the watchdog as `term-watch`, and R1's windows as `throttle-arm` (r20-robustness; `CUVEN_LAB_OFF` names turn
     them off in the lab). Unit-tested only: the lab cell that showed the bug (UDP policed to 1 Mbit/s mid-download,
     no move to TCP in 120 s, n=10) has not been re-run with the fix.
   - A faster path to the TCP A/B on a policer signature (`wg.EnableFastThrottle`) is built in and on by default
     since the R20 integration (owner SGT 12/15; lab kill-switch name `throttle-fast`). Its guard against random loss
     is unit-tested (3, 5 and 10 % never make a signature); it has not been lab-run. A signature only starts the fast
     path's 6 s TCP A/B, which returns to HTTP/3 unless TCP is clearly faster; the move to TCP resets TCP 加速's
     connections, so both rules need loss across the whole 3 s horizon (one 1.5 s burst is not a signature), and a
     move whose TCP dial fails holds the fast path off on that network (from switchDwell, doubling to 10 min).
   - The client's bb1 request overrides the relay's losstol downlink.
4. **Lab runs.** Finish the matrix (r17) and DNS-B (r16) runs. 智能's gated reliable carriage (NEG `rcg`, r21-robustness) is HELD, off by
   default (lab opt-in `CUVEN_R18_SMART_RCG=1`), unit-tested and simulated only: its lossy cells (bulk at 1–10 % loss, and a real-time flow
   beside a bulk transfer) need an n≥10 run before any gain is claimed.

## Archived track work

Fetch it with `git fetch origin archive`, then read a file with `git show <head>:<path>`.

| Track | Head | Handoff |
|---|---|---|
| throughput | 3b7385d04f | docs/research/HANDOFF-throughput.md |
| efficiency | faf0ecbf24 | docs/research/HANDOFF-efficiency.md |
| stealth | 6555775702 | docs/research/HANDOFF-stealth.md |
| latency | 65aeeec9c9 | docs/research/HANDOFF-latency.md |
| robustness | 1f0f76480b | docs/research/HANDOFF-robustness.md |
| matrix (r17) | 80b7b41596 | core/internal/fieldlab/results/matrix-final/HANDOFF.md |
| dns-B (r16) | 532df4897e | core/internal/fieldlab/results/matrix-final/b-solomon/HANDOFF.md |
| tlab (r16) | fe3e2b23f4 | docs/research/HANDOFF-tlab.md |

The latency track has three sub-branches: cold 7c8b467dc5, lab A 9b24c48c43 and lab B 8f194d3138.
