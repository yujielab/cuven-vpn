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

How the other cells get to a lead:

| Cell | At the pause | Path to a lead |
|---|---|---|
| In-tunnel h3, 10 % loss | lead (10.36 vs 0.36) | keep |
| Real-time UDP loss | lead (0 % vs 18.8 %) | keep |
| CPU vs HY2 | lead (0.64–0.81×) | keep; the netstack work in Rome's CPU session helps both protocols |
| Cold connect | behind (278 vs 231 ms) | speculative first flight (177 vs 225 ms, latency track) |
| Reconnect after an outage | behind (1052 vs 93 ms) | reuse Rome's recovery (recover-keep reaches about 1 RTT) and the outage-exit prototype |
| Idle wake-ups | behind (486 vs 354/h) | keepers (216) or hibernation (0), after tlab's tell check |
| Relay IP blocked | behind (single endpoint) | multi-endpoint alternate, 2.4 s vs urltest ≈97 s. Needs a second relay address from the owner |
| Working latency, bloated upload | tie (517 vs 535 RPM) | low-queue BBRv1 (704 RPM), or Rome's cc-drain |
| Survives a QUIC or TCP block | tie (both survive) | count time to recover: ≈0.4 s vs ≈97 s |
| Clean in-tunnel h3 | behind (−14 to −18 %) | cut padding overhead, as Rome's nofullpad did, and fix FEC self-loss. A small lead at best |
| 高安全/优先TCP under loss | behind (0.7 vs 18.5) | reliable carriage (16.0 at n=3), and more. Uncertain |
| Passive/active stealth | tie (AUC at ceiling) | must beat VLESS-Reality. Uncertain |

Work on Solomon starts when Rome's improvements are done. The usage rules and the single final lab run apply as for
Rome.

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
   - TCP-TERM streams don't arm the stall watchdog or throttle rule R1. The fix switches are on the robustness track.
   - The client's bb1 request overrides the relay's losstol downlink.
4. **Lab runs.** Finish the matrix (r17) and DNS-B (r16) runs.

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
