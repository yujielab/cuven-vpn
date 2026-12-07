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
  Recovered, Expired, Refused, Inconsistent, Redundant.
- **Work budget, on by default** (R3): every new source earns 2 repairs and half a kept repair (or the config's
  Repairs/Step if more), capped at 64 and 32; a repair without credit is refused (Refused) from its mask alone,
  before any work. A repair covering no missing source is dropped unread (Redundant): verifying that it cancels cost
  as much as using one. An honest sender stays far inside the budget (heaviest schedule 3/8 repairs per source, a
  forced burst ≤ 2 per source, and only repairs covering a loss are kept).
- Hostile peer (authenticated: repairs ride in the session's sealed envelopes), R3's pattern (one source every
  1–16 seqs to slide the window, 4 full-window full-size repairs after each), decoder CPU per packet offered on an
  idle amd64 Xeon 2.3 GHz: 0.1–2.1 µs with the budget, 5–15 µs without; the honest stream at 10 % loss costs
  2.1 µs. `TestHostileBudget` asserts ≤ 3 × honest (a ratio, so CI speed does not matter);
  `BenchmarkDecodeHostileBudget`; `BenchmarkDecodeHostile` is the budget-off worst case (about 29 µs per repair).
- Corruption check: a recovered source that then arrives (ARQ, reordering) is compared; a mismatch counts
  Inconsistent. A relay can stop decoding a session whose Refused or Inconsistent counters climb.
- CPU (honest): encode about 290 MB/s, decode at 3 % loss about 200 MB/s (under 1 % of a core at 20 Mbit/s).
  arm64 under qemu user emulation (relative only): encode about 37 MB/s, decode 43 MB/s.
- **Memory: 138 KB per decoder and 45 KB per encoder**, so about 180 KB per session on the relay even with repairs
  off. Allocate lazily: the ingress creates its encoder when its level first leaves off; the egress creates its
  decoder on the session's first repair and calls `Begin(seq of the newest source)` before giving it the repair
  (repairs covering earlier seqs are then refused rather than taken as covering missing sources). A pool of
  decoders also works; free both after a long time at off.
- The 8-bit repair id repeats coefficients only after 256 repairs over the same first seq, which the schedule never
  reaches; a repeated repair is merely redundant (`TestRepairIDWrap`).

## The controller (the simulation `core/internal/fec/sim`, `adaptive()`; `adapt` and `judgeGaps` are the reference)

- Window 32. Levels: loss < 0.3 % off; < 1.5 % `SetSchedule(32, 2)`; < 4 % `(16, 2)`; < 8 % `(8, 2)`; else
  `(8, 3)`. The ingress starts **off**.
- **Egress, the loss rule (wire implements exactly this):** every tunnel seq is judged once. A first copy (not an
  ARQ retransmission) arriving as the new highest seq is "received". Every seq skipped over is a gap, judged when
  the reorder window (NackDelay, 10 ms; RTT/4 without ARQ) has passed: "lost" unless its first copy arrived
  meanwhile (a late, reordered arrival). Repairs and retransmissions never undo a loss: it is the path's loss. The
  egress keeps two running totals (lost, judged) and reports them every 50 ms on the reverse path.
- **Ingress:** keeps the reports covering the last 2048 judged seqs (an older or repeated report is ignored).
  - Up, at once: to the highest level j above the current one such that the Wilson 99 % lower bound of the loss over
    those seqs is ≥ the ceiling of level j − 1. One loss more or less never moves it (R3: the per-seq EWMA's
    hysteresis band was narrower than one loss).
  - Down, only after 3 s at the current level: to the lowest level whose ceiling the loss **since the level was
    entered** is under 70 % of.
- R3's probe, now (20 Mbit/s, 80 ms, CUBIC, 60 s, 3 seeds; level changes per minute): 0.2 % 0 0 0 (no repair
  bytes); 0.35 % 2 0 2; 0.4 % 1 3 1; 1–1.2 % 1; 1.5 % 1–2; 1.8–3.5 % 2; 4–4.5 % 2–3; 8 % 3–4. Was 6–80.
  `TestAdaptStable`, `TestAdaptReorder` (1 % adjacent swaps, no loss: no repairs, no retransmissions),
  `TestAdaptSteps`; `SIM_SWEEP=switches` prints the probe.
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
| 1 % | 80ms | reno | 2.25 | 2.16 | 13.19 ± 0.69 | 0.0005 | 12.0 |
| 1 % | 80ms | cubic | 2.05 | 2.01 | 13.82 ± 0.94 | 0.0005 | 11.8 |
| 1 % | 200ms | reno | 2.40 | 1.75 | 5.10 ± 1.51 | 0.0033 | 9.4 |
| 1 % | 200ms | cubic | 3.00 | 2.37 | 9.20 ± 1.47 | 0.0012 | 7.7 |
| 3 % | 80ms | reno | 1.38 | 1.36 | 9.51 ± 1.16 | 0.0005 | 16.8 |
| 3 % | 80ms | cubic | 1.19 | 1.19 | 9.93 ± 1.76 | 0.0007 | 17.6 |
| 3 % | 200ms | reno | 1.19 | 0.82 | 4.01 ± 1.02 | 0.0025 | 16.7 |
| 3 % | 200ms | cubic | 1.23 | 1.05 | 8.11 ± 2.21 | 0.0052 | 14.6 |
| 10 % | 80ms | reno | 0.81 | 0.74 | 5.27 ± 1.58 | 0.0012 | 40.7 |
| 10 % | 80ms | cubic | 0.97 | 0.68 | 3.11 ± 0.54 | 0.0024 | 45.0 |
| 10 % | 200ms | reno | 0.40 | 0.38 | 1.26 ± 0.51 | 0.0165 | 44.3 |
| 10 % | 200ms | cubic | 0.58 | 0.39 | 2.73 ± 2.25 | 0.0065 | 42.6 |
| GE 3 % | 80ms | reno | 1.85 | 1.85 | 3.27 ± 0.29 | 0.0024 | 22.8 |
| GE 3 % | 80ms | cubic | 1.83 | 1.69 | 3.01 ± 0.38 | 0.0013 | 30.1 |
| GE 3 % | 200ms | reno | 1.49 | 1.31 | 1.29 ± 0.24 | 0.0035 | 19.4 |
| GE 3 % | 200ms | cubic | 2.24 | 1.52 | 1.87 ± 0.74 | 0.0269 | 19.5 |
| 0 %, 1 % adjacent swaps | 80ms | cubic | — | — | 19.24 ± 0.00 | 0.0000 | 0.0 |
| 0 %, 1 % adjacent swaps | 200ms | cubic | — | — | 14.75 ± 1.32 | 0.0000 | 0.0 |

Reading it (deterministic per seed; this table reproduces):
- Clean paths, and 1 % reordering without loss: 0 repair bytes. (At 200 ms the reordered row's goodput dip is the
  model's inner TCP, not the tunnel: nothing was resent or repaired.)
- Residual inner loss ≤ 0.01 % in every cell but three: 10 % at 200 ms Reno (0.017 %), GE at 200 ms CUBIC
  (0.027 %); 10 % at 200 ms CUBIC is 0.0065 %.
- Goodput: 4–8× the no-repair figure at 1–3 % and 80 ms; 2–7× at 200 ms. ARQ alone is at or below no repair.
- Overhead: 8–12 % at 1 %, 15–18 % at 3 %, 41–45 % at 10 %. At 1–3 % the floor comes from the time bound (two
  repairs per RTT/8), not from the loss.
- Not met: the rivals' ~19 Mbit/s at 3 %/80 ms (we reach ~10 here). Gilbert-Elliott bursts at 200 ms: **no gain
  at about 20 % overhead** (1.29 vs 1.49 Reno, 1.87 ± 0.74 vs 2.24 CUBIC; the medians are slightly worse).
- R3's rule "stop paying when recoveries per repair sent fall low" was measured and not adopted: it cannot tell the
  burst cell (0.078 recoveries per repair, GE 3 %/200 ms) from uniform 1 %/80 ms (0.074), where repair gains 6×.
  Recoveries per **path loss** do separate them (0.49 against 0.91–0.98 in the cells that gain): a candidate rule
  (below 0.6 over the dwell: step to off and hold), not in the simulation yet.
- Decision for the lead: the off band. With repairs off, inner CUBIC at 80 ms gets 6.7 Mbit/s at 0.1 % loss and
  5.0 at 0.2 % (16.5 at 0.02 %). With off below 0.1 % instead of 0.3 %: 13.0 Mbit/s at 0.2 % for 8 % overhead,
  14.4 at 0.1 % (off below 0.05 %), still 0 bytes at ≤ 0.02 %. The default stays 0.3 % (it meets R3's "0 repair
  bytes at 0.2 %" line) until you choose.
- Optimistic in the model, so the bridge must confirm: the time bound and the deadline use the true RTT; loss
  reports cost nothing (the real 20 reports a second are a TLV on the reverse path); a loss at the very end of a
  run is not counted; overhead's denominator includes inner retransmissions.
