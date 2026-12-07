# Handoff (shield): LOSSY-1 隧道丢包修复, the codec and the simulation, for **wire**

This was §8 of shield.md. It has its own file so the fec range merges on its own, without the loss cells
(`fieldlab/loss`, which wait for dns's speed package).

## Codec `core/internal/fec`

Pure Go, fixed memory, no allocation per packet.
- `Config{Window ≤ 32, Step, Repairs, MaxRepair ≤ 1405, NoBudget}`; repairs are
  `firstSeq u32 | mask u32 | id u8 | symLen u16` then the symbol (11-byte header), the payload of envelope kind 9.
- Encoder: `Add(seq, pkt)` (the SeqData payload **without** its 4-byte seq; over 1392 B goes unprotected),
  `Skip(seq)`, `NextRepair(dst)`, `SetSchedule(step, repairs)` (0 = off), `SetMaxRepair(n)`, `Pending()`,
  `ForceBurst(n)`.
- Decoder: `Source`, `Repair` (deliver must not re-enter), `Missing` (only seqs a received repair covered),
  `Expire(before)` (stops reporting, keeps data), `Begin(seq)` (a decoder created mid-stream), counters
  Recovered, Expired, Refused, Inconsistent, OverBudget, Redundant.
- **Work budget, on by default** (R3): every new source earns 3 repairs and half a kept repair (a schedule heavier
  than that earns twice its own Repairs/Step), capped at 64 and 32; a repair without credit is refused from its mask
  alone, before any work, and counted in **OverBudget**, not Refused: an honest channel under heavy reordering sees
  a few (1 % adjacent swaps: none; 50 % swaps at 5 % loss: about 2 % of repairs, no recovery lost), so OverBudget
  alone is not a hostile signal. A refused repair still marks what it covered, so `Missing` keeps reporting those
  gaps to the ARQ. A repair covering no missing source is dropped unread (Redundant): verifying that it cancels cost
  as much as using one. `TestBudgetHonest`: the heaviest schedules, a forced burst after every source, up to 10 %
  loss, and reordering recover exactly what they recover without the budget.
- Hostile peer (authenticated: repairs ride in the session's sealed envelopes), decoder CPU per packet offered on an
  idle amd64 Xeon 2.3 GHz, with the budget: up to 5.4 µs (2.4 × the honest stream at 10 % loss, 2.3 µs; the worst is
  a source every 2 seqs with one full kept repair after each), against up to 15 µs without it. Patterns: R3's (a
  source every 1–16 seqs, 4 full repairs after each) and the reviewer's (1–2 full kept repairs per source).
  `TestHostileBudget` asserts ≤ 3 × honest (a ratio, so CI speed does not matter);
  `BenchmarkDecodeHostileBudget`; `BenchmarkDecodeHostile` is the budget-off worst case.
- Corruption check: a recovered source that then arrives (ARQ, reordering) is compared; a mismatch counts
  Inconsistent. A relay can stop decoding a session whose Refused or Inconsistent counters climb.
- CPU (honest): encode about 290 MB/s, decode at 3 % loss about 200 MB/s (under 1 % of a core at 20 Mbit/s).
  arm64 under qemu user emulation (relative only): encode about 37 MB/s, decode 43 MB/s.
- **Memory: 138 KB per decoder and 45 KB per encoder**, so about 180 KB per session on the relay even with repairs
  off. Allocate lazily, accepting that protection starts one window (32 sources) after repairs turn on: the ingress
  creates (or `Reset`s) its encoder when its level leaves off; the egress creates its decoder on the session's first
  repair and calls `Begin(newest seq received + 1)` before giving it any repair or source. Repairs covering seqs
  before that are refused (Refused, harmless here) rather than taken as covering missing sources, which would
  re-deliver a packet and report it to the ARQ. Alternatively keep the decoder while the session negotiated fec, or
  pool decoders; free both after a long time at off.
- The 8-bit repair id repeats coefficients only after 256 repairs over the same first seq, which the schedule never
  reaches; a repeated repair is merely redundant (`TestRepairIDWrap`).

## The controller (the simulation `core/internal/fec/sim`, `adaptive()`; `adapt` and `judgeGaps` are the reference)

- Window 32. Levels (**the lead's decision**): loss < 0.1 % off; < 1.5 % `SetSchedule(32, 2)`; < 4 % `(16, 2)`;
  < 8 % `(8, 2)`; else `(8, 3)` (`DefaultLevels`). **Low Data Mode** (`NWPath.isConstrained`): the same with off
  below 0.3 % (`ConstrainedLevels`). The ingress starts **off**. A simulation result until the bridge cells measure
  it.
- **Egress, the loss rule (wire implements exactly this):** every tunnel seq is judged once. A first copy (not an
  ARQ retransmission) arriving as the new highest seq is "received". Every seq skipped over is a gap, judged when
  the reorder window (NackDelay, 10 ms; RTT/4 without ARQ) has passed: "lost" unless its first copy arrived
  meanwhile (a late, reordered arrival). Repairs and retransmissions never undo a loss: it is the path's loss. The
  egress must tell an ARQ retransmission from a first copy (a flag in the SeqData, or its own NACK record); if it
  cannot, the rule still holds as long as the reorder window is shorter than NackDelay + RTT, which it is (a
  retransmission cannot land inside it). Late arrivals are tracked only for seqs still inside the window (a bounded
  set: the gaps of the last reorder window). The
  egress keeps two running totals (lost, judged) and reports them every 50 ms on the reverse path.
- **Ingress:** keeps the reports covering the last 2048 judged seqs (an older or repeated report is ignored).
  - Up, at once: to the highest level j above the current one such that the Wilson 99 % lower bound of the loss over
    those seqs is ≥ the ceiling of level j − 1. One loss more or less never moves it (R3: the per-seq EWMA's
    hysteresis band was narrower than one loss).
  - Down, only after 3 s at the current level and never in a report that stepped up, and on evidence too: to the
    lowest level j such that the Wilson 99 % **upper** bound of the loss over the **most recent min(seqs since the
    level was entered, 16,384) judged seqs** is under 70 % of level j's ceiling. (A point estimate flapped at the
    0.1 % band, where 3 s holds only a few losses. The window slides, so a long lossy spell does not hold the level
    after it ends: 3 % for 4 minutes then clean, off again after about 14 s; with the window fixed at the level's
    start it stayed at level 2 for all 2 clean minutes. `TestAdaptAfterLossySpell`.) The ingress keeps the reports
    covering the last 16,384 judged seqs (about 180 at 20 Mbit/s); the step-up's 2048 window is read from the same
    ring.
  - **Low Data Mode changes** (`NWPath.isConstrained` flips): swap the level table and keep the level index (the
    tables have the same shapes); the next report re-evaluates; the dwell and the level's start are not reset. Wire
    tests this in its controller.
  - Until 2048 seqs have been judged, the window is everything judged so far.
  - The totals are u32 on the wire: compare and subtract them wrapping (`int32(judged − last) > 0` is newer).
  - By design the Wilson rule is a level late rather than oscillating: uniform loss of about 0.1 % stays off, about
    1.5–2.2 % at level 1, and stepping down takes several seconds of clean evidence (from level 1 on a clean path:
    about 9,500 judged seqs).
- **Effective turn-on** (the up rule needs the Wilson 99 % lower bound over 2048 judged seqs past the off band's
  ceiling: at least 6 losses in a window for 0.1 %, 13 for 0.3 %, so windows that happen to run high): about
  0.12–0.15 % uniform loss by default and about 0.5–0.6 % in Low Data Mode. Near those values a run is on for part of
  the minute and then stays on (at that loss the last 16,384 seqs hold too many losses to step down, which is right),
  so the time at level 1 varies by seed: per seed,
  60 s at 80 ms, CUBIC: 0.10 % on for 0, 26 and 20 s; 0.12 % 18, 60, 54 s; 0.15 % 56–60 s (10.5–11.2 % overhead,
  16.6–17.4 Mbit/s); Low Data Mode 0.30 % 0 s (3.7–4.5 Mbit/s); 0.40 % 20–34 s; 0.60 % 51–60 s. One switch per run
  at most. Simulation figures, not for the README.
- R3's probe, now (20 Mbit/s, 80 ms, CUBIC, 60 s, 3 seeds; level changes per minute, then mean overhead and
  goodput): 0.02 % 0 0 0 (0 %, 16.5); 0.05 % 0 0 0 (0 %, 10.8); 0.10 % 0 1 1 (4 %, 8.8); 0.15 % 1 1 1 (11 %, 17.0);
  0.2–0.4 % 1 (11 %, 16.3–17.0); 1–1.2 % 1; 1.5–3.5 % 2; 4–4.5 % 2–3; 8 % 3–4. Was 6–80. `TestAdaptStable` (the
  0.05–0.15 % band included; Low Data Mode: no repair bytes at 0.2 %), `TestAdaptReorder` (1 % adjacent swaps, no
  loss: no repairs, no retransmissions), `TestAdaptSteps`; `SIM_SWEEP=switches` prints the probe.
- Time bound: `ForceBurst(2)` once a source has waited min RTT/8 (inside Linux RACK's min RTT/4 reordering
  window; one repair is too fragile).
- ARQ: NACK a gap once, 10 ms after it is seen; retransmit while the source is younger than 2·RTT + 50 ms. Alone it
  gains nothing (ARQ only column): the inner sender's own recovery wins the race. The gain below is the code's.

## Simulated

Inner TCP through the tunnel, 20 Mbit/s, n = 10, 30 s. The model without repair is about 2× more optimistic than
tlab's bridge, so read the ratios, not the absolute figures.

| loss | RTT | inner | no repair Mbit/s | ARQ only Mbit/s | adaptive Mbit/s (95 % CI) | residual % | overhead % |
|---|---|---|---|---|---|---|---|
| 0 % | 80ms | reno | 19.24 | 19.24 | 19.24 ± 0.00 | 0.0000 | 0.0 |
| 0 % | 80ms | cubic | 19.24 | 19.24 | 19.24 ± 0.00 | 0.0000 | 0.0 |
| 0 % | 200ms | reno | 13.08 | 13.08 | 13.08 ± 0.00 | 0.0000 | 0.0 |
| 0 % | 200ms | cubic | 17.91 | 17.91 | 17.91 ± 0.00 | 0.0000 | 0.0 |
| 1 % | 80ms | reno | 2.25 | 2.16 | 15.06 ± 0.80 | 0.0005 | 11.8 |
| 1 % | 80ms | cubic | 2.05 | 2.01 | 15.19 ± 0.78 | 0.0005 | 11.7 |
| 1 % | 200ms | reno | 2.40 | 1.75 | 5.82 ± 1.33 | 0.0025 | 9.7 |
| 1 % | 200ms | cubic | 3.00 | 2.37 | 9.43 ± 1.43 | 0.0016 | 7.7 |
| 3 % | 80ms | reno | 1.38 | 1.36 | 9.86 ± 1.52 | 0.0005 | 16.6 |
| 3 % | 80ms | cubic | 1.19 | 1.19 | 10.57 ± 1.92 | 0.0003 | 17.2 |
| 3 % | 200ms | reno | 1.19 | 0.82 | 4.52 ± 0.80 | 0.0014 | 16.4 |
| 3 % | 200ms | cubic | 1.23 | 1.05 | 8.49 ± 2.11 | 0.0050 | 14.5 |
| 10 % | 80ms | reno | 0.81 | 0.74 | 5.27 ± 1.58 | 0.0012 | 40.7 |
| 10 % | 80ms | cubic | 0.97 | 0.68 | 3.11 ± 0.54 | 0.0024 | 45.0 |
| 10 % | 200ms | reno | 0.40 | 0.38 | 1.26 ± 0.51 | 0.0165 | 44.3 |
| 10 % | 200ms | cubic | 0.58 | 0.39 | 2.73 ± 2.25 | 0.0065 | 42.7 |
| GE 3 % | 80ms | reno | 1.85 | 1.85 | 3.45 ± 0.32 | 0.0008 | 23.3 |
| GE 3 % | 80ms | cubic | 1.83 | 1.69 | 3.04 ± 0.37 | 0.0012 | 29.5 |
| GE 3 % | 200ms | reno | 1.49 | 1.31 | 1.28 ± 0.26 | 0.0035 | 19.0 |
| GE 3 % | 200ms | cubic | 2.24 | 1.52 | 1.61 ± 0.45 | 0.0253 | 20.2 |
| 0 %, 1 % adjacent swaps | 80ms | cubic | — | — | 19.24 ± 0.00 | 0.0000 | 0.0 |
| 0 %, 1 % adjacent swaps | 200ms | cubic | — | — | 14.75 ± 1.32 | 0.0000 | 0.0 |

Reading it (deterministic per seed; this table reproduces):
- Clean paths, and 1 % reordering without loss: 0 repair bytes. (The reorder model delays a datagram by 1.5 packet
  times: an adjacent swap when the link is busy, jitter when it is idle. At 200 ms the reordered row's goodput dip
  is the model's inner TCP, not the tunnel: nothing was resent or repaired.)
- Residual inner loss ≤ 0.01 % in every cell but two: 10 % at 200 ms Reno (0.017 %), GE at 200 ms CUBIC
  (0.025 %); 10 % at 200 ms CUBIC is 0.0065 %.
- Goodput: 7–9× the no-repair figure at 1–3 % and 80 ms; 2–7× at 200 ms. ARQ alone is at or below no repair.
- Overhead: 8–12 % at 1 %, 15–17 % at 3 %, 41–45 % at 10 %. At 1–3 % the floor comes from the time bound (two
  repairs per RTT/8), not from the loss.
- Not met: the rivals' ~19 Mbit/s at 3 %/80 ms (we reach ~10.6 here). Gilbert-Elliott bursts at 200 ms: **no gain
  at about 20 % overhead** (1.28 vs 1.49 Reno, 1.61 ± 0.45 vs 2.24 CUBIC; slightly worse).
- R3's rule "stop paying when recoveries per repair sent fall low" was measured and not adopted: it cannot tell the
  burst cell (0.078 recoveries per repair, GE 3 %/200 ms) from uniform 1 %/80 ms (0.074), where repair gains 6×.
  Recoveries per **path loss** do separate them (0.49 against 0.91–0.98 in the cells that gain): a candidate rule
  (below 0.6 over the dwell: step to off and hold), not in the simulation yet.
- The off band (decided): with repairs off, inner CUBIC at 80 ms gets 6.7 Mbit/s at 0.1 % loss and 5.0 at 0.2 %
  (16.5 at 0.02 %); with off below 0.1 %, about 17 at 0.15–0.4 % for about 11 % overhead, still 0 bytes at
  ≤ 0.05 %. Low Data Mode keeps 0.3 %.
- Optimistic in the model, so the bridge must confirm: the time bound and the deadline use the true RTT; loss
  reports cost nothing (the real 20 reports a second are a TLV on the reverse path); a loss at the very end of a
  run is not counted; overhead's denominator includes inner retransmissions.

## Wiring (shield took it over from wire; branch claude/r16-shield-lossy1)

- **Negotiation:** NEG bit 16 `fec`, HTTPS/3 only (the relay drops it on other carriers); spl is never granted beside it,
  and fec is never granted beside wire's `ev4` (bit 19) until a test covers fec over envelope v4 (lead's decision).
  Client: `wg.Config.LossRepair`, or `wg.EnableLossRepair(on)` from the 实验性 row 隧道丢包修复
  (`mobile/experimental_lossrepair.go`: Requires Cuven + HTTPS/3, Excludes 高安全 and 智能, RelayBit 16). Relay:
  `-fec` (off by default), `-fec-max-sessions` (0: `-max-peers`/4).
- **Envelopes:** kinds 8 SeqData and 9 Repair, version 3 only. SeqData TLV type 2 is `lost u32 | judged u32 | flags u8`
  (bit 0: Low Data Mode).
- **One object per side of a carrier session:** `cuventransport.FECSession`, used by the client (`wg/fec.go`) and the
  relay hub (`relay_hub.go`). Every Data message goes as SeqData. A message too large for SeqData at the current room
  goes as plain Data, unnumbered and unprotected.
- **Allocation:** the encoder and a 256-source ARQ ring exist only while the level is not off. They are freed after
  60 s without a source, whatever the level (R3: a session quiet at a level above off kept them and its slot). The
  level is kept, and the next source allocates them again unless the session is capped. The decoder is created on
  the first Repair (`Begin` past the newest seq) and freed after 60 s without one. When a session goes quiet holding
  either, one tick is scheduled at 60 s, so freeing and the limiter slot's release do not wait for traffic. The relay
  caps the sessions holding either (`FECRelayCounters.Capped`).
- **Reports:** only data arrivals keep the 50 ms reports going. A report-only envelope counted as an arrival before R3's
  follow-up, and two idle sessions then reported to each other about 19 times a second each, indefinitely.
  Pending sources keep the 10 ms ticks only while a forced burst can still become due.
- **Seal errors:** `FECPort.SendFEC` returns `ErrFECRefused` for a local queue refusal (a local drop, seq reused) and
  the seal error otherwise; then `Send` returns false and the caller sends plain Data.
- **Local drops:** a send our own queue refuses reuses its seq, so there is no gap and it is never repaired. Our
  CoDel drops after sealing are not seen (the queue has no drop callback), so the peer counts them as path loss. This
  residual is rare (edge's simulation: 1–7 CoDel drops per 30 s run).
- **Forced repairs:** the min RTT/8 burst is bounded by a credit of 2 × the level's Repairs/Step per source. At a low
  packet rate every source got a burst of two (100–200 % overhead), and on a lossy path QUIC's own congestion
  control then lost more than repair recovered: `TestHTTPS3LossRepair` at 3 % went from 126 of 600 lost (33 without
  fec) to 0 of 600 with the bound.
- **Counters:** `mobile.Stats.FEC*` (client), the relay's operator endpoint `fec_*`, and data-report tag
  `cover.SourceFEC` (repair and retransmission bytes, outside the 混淆 caps). A retransmission received downstream is
  booked as data, not FEC.
- **Tests:**
  - `internal/fec`: TestControllerSteps, TestControllerSlidingAndConstrained, TestLossJudge, TestEncoderDrop;
    `fec/sim` runs the same Controller and LossJudge.
  - `cuventransport`: TestFECSessionRecovers, TestFECSessionCleanAndLocalDrops (with a seal error),
    TestFECSessionLimiter, TestFECSessionIdleFrees (fails without the quiet tick), TestSplitGrant (fec never on TCP,
    granted beside ev4), TestSeqData (loss TLV of length 8 or 10 rejected); `internal/fec`: TestControllerLostClamp.
  - `wg`: TestHTTPS3LossRepair, end to end against the in-process relay at 3 % datagram loss, and
    TestHTTPS3LossRepairOverEnvelopeV4, the same over envelope v4.

## Lab (shape's runner, `core/internal/fieldlab/results/2026-12-lossy1-fec/`)

1 % loss, n = 3 (Mbit/s): fec=0 down 1.12 / up 1.28; fec=1 down 1.42 / up 1.65; WireGuard-1280 down 1.16 / up 1.26.
3 % loss, smoke n = 1: fec=0 0.41 / 0.54; fec=1 0.71 / 0.61; WireGuard-1280 0.37 / 0.52.

- fec is active: level 1, 170–430 repairs per run, no capsule drops, no over-budget.
- The gain is real in direction but not significant at n = 3.
- Throughput is capped by congestion control: the path is inner-TCP-limited, WireGuard is no faster, and the carrier's
  QUIC controller backs off on random loss. 4× the forced-repair credit doubled the repairs and gained nothing.
- So the simulation's several-fold gains need an outer controller that ignores random loss (tunnel-CC: tcc/bb3).
- `-fec` stays off by default.

BBRv3 as the outer controller, both ways (`cc=bbr3`, lab install before its gate; README in the results directory):

- **1 % loss, n = 3:** fec=0 1.12 / 1.12; fec=1 1.75 / 1.79; repair overhead about 10–12 %.
- **3 % loss, n = 1:** fec=0 0.51 / 0.51; fec=1 1.68 / 1.15.
- **The outer controller was not the limit:** with fec off, BBRv3 is no faster than NewReno. That corrects the reading
  above.
- **What limits it:** the loss the inner TCP still sees. Repair recovers about half the drops; ARQ resends arrive an
  RTT late.
- **A time-sized level-1 window gave no clear gain:** one repair per min RTT / 8 (n = 1 smoke, not committed) reached
  1 % 1.64 / 2.29 and 3 % 1.20 / 1.07 at about 19 % overhead.
- **Parked:** LOSSY-1 stays experimental and off by default.

## fec + split: compatibility note (design only; nothing built)

**Today.** The relay grants `spl` and `fec` never together (fec wins). With fec, a Data message too large for a SeqData
envelope at the current room goes as plain Data. On HTTPS/3, an envelope over the DATAGRAM room then rides the
reliable stream as a capsule, which is what `spl` exists to avoid. This only matters on paths under about 1446 B and
during PMTUD. The lab (path MTU 1500) saw no capsule drops.

**Options:**

1. **Pieces as fec sources (recommended if fec is revived for small-MTU paths).** Split first, then send each piece
   as its own SeqData source with a new TLV type 3, `piece`: `id u16 | index u8`, 5 bytes with its header. Repairs
   cover pieces like any source (each piece is at most the room, so a repair still fits a datagram). A lost piece is
   repaired or NACKed instead of losing the pair. The receiver reassembles after fec delivery, as `split_session.go`
   does now, and drops an incomplete pair once both seqs are judged.
   - Cost: 5 TLV bytes and one seq per extra piece.
   - Wire change: REGISTRY row 16 (TLV 3), the grant rule (allow spl with fec), one reviewer round.
2. **fec over whole messages, the SeqData envelope split.** Rejected: a repair is as long as its longest source, so a
   message over the room makes a repair over the room — a capsule again, or the source left unprotected.
3. **Keep them exclusive (status quo).** Right while LOSSY-1 is parked and off by default.

**Tests for option 1, if built:**
- A pair at 3 % loss recovers through repair.
- An incomplete pair is dropped, not delivered.
- A piece TLV outside SeqData is rejected.
- A SeqData is never split without the TLV.
- The grant table: spl+fec on HTTPS/3, neither on TCP, fec never with ev4.

## Results: lossy A/B on the trm path (Solomon push, 2026-12-07)

**Decision (lead):** TCP-TERM with BBRv1 at both ends: relay `-trm-cc bbr1`, client `LossTolerantCC` off. No fec or
dup on the trm path.

**Setup:**
- **Tree:** a scratch merge of claude/r16-shield@8d7cc14a with claude/r17-losscc (b97d0d0f for the losstol rows).
- **Runner:** shape's loopback fieldlab runner (`-tags 'fieldlab advlab tcpterm'`).
- **Path:** 20 Mbit/s both ways, a drop-tail queue of 1 BDP, random loss each way.
- **Measurement:** gVisor inner TCP, bulk goodput over seconds 2–10 of an 8 s span; n = 1 per cell (a quick A/B, not a
  publishable cell).
- **Scratch-only knobs:**
  - `FIELDLAB_LT=1` sets `wg.LossTolerantCC(true)` and the relay's `TrmLossTolerant`.
  - `FIELDLAB_TRMCC=bbr3` sets `wg.LabTCPTermUplinkBBR3` and the relay's `TrmBBR3`.
  - `FIELDLAB_DUP=1` turns on NEG dup.
- **Checks:** every arm's downlink controller was confirmed in the relay counters (`carrier_cc_bbr1`,
  `cc_trm_losstol`).

Goodput in Mbit/s, down / up:

| arm | 1 %, 80 ms | 3 %, 80 ms | 10 %, 80 ms | 1 %, 200 ms | 3 %, 200 ms | 10 %, 200 ms |
|---|---|---|---|---|---|---|
| no trm (dev today) | 1.02 / 1.23 | 0.55 / 0.57 | 0.25 / 0.01 | 0.30 / 0.25 | 0.16 / 0.25 | 0.14 / 0.04 |
| **trm + BBRv1** | **18.84 / 18.66** | **19.17 / 19.24** | **17.61 / 18.07** | **19.70 / 19.63** | **19.07 / 19.10** | **18.02 / –¹** |
| trm + BBRv3 | 18.44 / 18.39 | 17.05 / 17.08 | 2.53 / 2.29 | 18.36 / 19.44 | 16.40 / 17.55 | 11.06 / 8.78 |
| trm + losstol (b97d0d0f) | 14.13 / 13.93 | 14.69 / 14.36 | 12.80 / 7.60 | 13.46 / 12.06 | 12.85 / 12.22 | 11.07 / 9.98 |
| trm + losstol (9c39ae8e) | 14.38 / 13.73 | 14.77 / 14.00 | 14.97 / 13.23 | 12.65 / 12.41 | 12.16 / 11.83 | 9.61 / 0.61 |
| trm + losstol + fec + dup | 14.74 / 13.94 | 15.16 / 13.24 | 11.97 / 10.23 | 12.14 / 12.09 | 12.34 / 12.02 | 11.03 / 8.87 |

¹ Harness, not a rate: the run is flagged "no upload result in band or out of band" (the server's result file was
not delivered at 10 % loss and 200 ms). The download in the same cell is 18.02.

- **trm is the whole win:** 90–98 % of the line rate up to 10 % loss and 200 ms, against 0.1–1.2 Mbit/s for the
  packet tunnel, whose inner TCP sees every loss.
- **BBRv3** collapses at 10 % loss: its 2 % loss threshold caps inflight.
- **losstol at b97d0d0f** sat at 60–75 % of the link even at 1 % loss. r17-losscc traced this to steady-state
  under-sending. Its fixes in 9c39ae8e did not move the lab: 12–15 Mbit/s, against BBRv1's 18–19.7.
- **fec and dup** add nothing on the trm path: TCP rides streams, not SeqData. fec stays for the datagram path (UDP,
  QUIC in the browser).
- **The fec level A/B** (3 % loss, n = 1, packet tunnel): the old levels gave 0.59/0.65 Mbit/s, the denser levels
  0.57/0.61 with about twice the repairs. `fec.PushLevels` is off (8d7cc14a).

### Decision run: trm + losstol (r17-losscc c8f0e273) against trm + BBRv1, n = 3, interleaved

**Setup:**
- **Build:** the same lab and path as above, on claude/r16-shield with c8f0e273 merged.
- **Arms:** run in one runner invocation, interleaved per run index on the same seed. The arm is a per-row knob
  (`lt=1`) carried in the setup file to both helpers.
- **Cells:** the six lossy cells and 0 %/80 ms as the equality check.

Per-run goodput in Mbit/s:

| cell | dir | trm + BBRv1 | trm + losstol |
|---|---|---|---|
| 0 %, 80 ms | down | 18.61 18.61 18.63 18.63 | 18.61 **0²** 18.62 18.09 |
| 0 %, 80 ms | up | 18.66 19.56 18.66 | 18.64 18.75 19.56 |
| 1 %, 80 ms | down | 18.54 18.66 19.48 | 18.76 18.68 18.46 |
| 1 %, 80 ms | up | 19.74 18.63 19.34 | 18.66 18.65 18.78 |
| 3 %, 80 ms | down | 18.82 18.51 19.22 | 18.69 19.77 18.76 |
| 3 %, 80 ms | up | 18.98 19.24 19.12 | 19.55 18.55 19.63 |
| 10 %, 80 ms | down | 17.76 17.62 17.78 | 19.61 19.32 18.79 |
| 10 %, 80 ms | up | 17.87 17.82 17.84 | 19.46 19.81 19.55 |
| 1 %, 200 ms | down | 19.73 18.37 19.51 | 18.70 18.67 18.31 |
| 1 %, 200 ms | up | 18.35 19.41 18.27 | 18.34 18.34 19.37 |
| 3 %, 200 ms | down | 18.94 18.95 19.05 | 19.59 18.42 19.47 |
| 3 %, 200 ms | up | 19.21 19.16 18.83 | 18.47 20.19 20.24 |
| 10 %, 200 ms | down | 17.25 17.68 17.37 17.73 17.80 | 19.70 **0² 0²** 18.93 18.91 |
| 10 %, 200 ms | up | 18.45 18.07 17.55 | 18.62 19.72 10.71 |

² Flagged and kept at 0 by the runner: "tunnel did not come up: WireGuard peer handshake: context deadline exceeded".
That is 3 of the losstol arm's runs (one at 0 % loss) and none of BBRv1's. The runner reruns a failed run, hence
more than three runs in two rows.

**Verdict, by the lead's rule: BBRv1 stays the trm default.** losstol must be ≥ BBRv1 in every cell and above it by
more than the run-to-run spread in the lossy cells.
- **Clear win only at 10 %/80 ms:** about +1.6 Mbit/s down and up, about 9 % above BBRv1, beyond the spread.
- **Level elsewhere:** at 1 % and 3 % the arms are equal within the spread. At 1 %/200 ms losstol is slightly lower.
- **Three handshake timeouts in the losstol arm,** including one at 0 % loss, against none for BBRv1. An upload run
  also fell to 10.71 at 10 %/200 ms. Unexplained; for r17-losscc to look at before a rerun.

### Decision rerun: trm + losstol (r17-losscc e6a5414f) against trm + BBRv1, n = 3, interleaved

Same setup as the decision run above, on e6a5414f: losstol is BBRv1's own CanSend, window and pacing until random
loss is detected, and the relay wraps it like BBRv1. **No run failed** (the handshake timeouts of c8f0e273 are gone).

| cell | dir | trm + BBRv1 | trm + losstol | mean Δ |
|---|---|---|---|---|
| 0 %, 80 ms | down | 18.63 18.62 18.62 | 18.63 18.64 18.63 | 0 (identical) |
| 0 %, 80 ms | up | 18.63 18.63 18.64 | 18.63 18.63 18.64 | 0 (identical) |
| 1 %, 80 ms | down | 18.59 18.66 18.54 | 18.62 18.63 18.50 | 0 |
| 1 %, 80 ms | up | 19.52 19.49 18.76 | 19.40 18.62 18.78 | −0.32 |
| 3 %, 80 ms | down | 19.08 19.29 19.16 | 19.38 18.69 19.52 | +0.02 |
| 3 %, 80 ms | up | 19.11 19.24 19.20 | 18.78 19.52 19.56 | +0.10 |
| 10 %, 80 ms | down | 17.84 17.48 18.21 | 19.48 19.45 18.28 | **+1.23** |
| 10 %, 80 ms | up | 18.16 18.40 17.79 | 19.20 19.21 19.45 | **+1.17** |
| 1 %, 200 ms | down | 18.44 19.46 19.45 | 18.57 18.38 18.41 | −0.66 |
| 1 %, 200 ms | up | 19.33 19.42 19.46 | 19.33 18.30 18.30 | −0.76 |
| 3 %, 200 ms | down | 18.35 19.04 19.30 | 18.50 18.44 19.48 | −0.09 |
| 3 %, 200 ms | up | 19.09 19.09 18.45 | 19.38 18.48 18.11 | −0.22 |
| 10 %, 200 ms | down | 18.19 17.85 17.57 | 19.78 19.49 18.69 | **+1.45** |
| 10 %, 200 ms | up | 17.39 18.39 8.40 | 18.82 19.17 16.04 | **+3.28** |

**Reading:**
- **0 %:** identical by construction.
- **1 % and 3 %:** equal within the run-to-run spread. At 1 %/200 ms losstol's means are about 3.5–4 % lower,
  inside BBRv1's own spread (18.44–19.46).
- **10 %:** losstol is clearly ahead, by 6–7 % beyond the spread, and steadier. BBRv1 had one 8.40 upload at
  10 %/200 ms.
- **The lead's rule** (≥ BBRv1 in every cell, above it beyond the spread in the lossy cells) is met at 10 % only. The
  1 %/200 ms cell is the judgment call.

## Follow-up (after the release): repairs on clean paths

shield's UDP cells (2026-12-07, lab Hook 2cb54adc's relay counters): on the clean 20 Mbit/s 80 ms path an inner HTTP/3
download through Solomon made the relay send 2-7 MB of fec repairs per session (fec_repairs_sent 1.7-5.5k). The loss it
repaired is the inner QUIC's own congestion loss at the bottleneck, which the egress judges like random loss. Turning
fec off did not raise the clean download (14.5 against 14.7 Mbit/s, n=3), so it is waste rather than the cap, but it
costs data and battery. Candidate: count a report's loss toward the level only while the carrier shows no standing
queue (srtt − minRTT under a small bound), as losstol learns its floor from queue-free rounds.
