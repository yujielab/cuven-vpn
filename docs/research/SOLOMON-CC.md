# Solomon carrier congestion control (SGT 2026-12-09)

Branch `solomon-cc`. Every behaviour is behind a switch that is off by default (core/internal/cc/solcc). Without a
switch, the client's upload sender and the relay's downlink sender are exactly what shipped.

## Switches (final row)

- `env:CUVEN_R18_SOLCC=drain+confirm+ltmax=40+ltpolice+ltfast` (the same value on the client and the relay)
  - `drain`: patch 36's drain-to-target.
  - `confirm`: MinRTTConfirm.
  - `ltmax=40`: losstol pays back up to 40 % loss.
  - `ltpolice`: Rome's policer guard.
  - `ltfast`: Rome's FastFloor and DecayOnQueue.
- `env:CUVEN_R18_DOWN_LOSSTOL=1` (relay): the relay serves a trm session's bb1 grant with its `-trm-cc losstol`
  controller, not plain BBRv1. This is the fix to shipped 标准.
- Also available, not in the final row:
  - `drainmax=K`: quic-go patch 47, bounded drain. It takes share back from CUBIC; the lead said not to.
  - `ltbias=P`.
  - The app's 实验性功能 row 低排队拥塞控制 (cc-drain) sets drain and confirm on the client.

## Real stack (internal/soltest/cclab, n=3, mean [range])

Setup:
- The fork's quic-go, with the controller solcc makes, through a user-space drop-tail shaper.
- Path: 20 Mbit/s and 80 ms; random loss before the queue, as in the lab's emulate.
- Load: one bulk stream, with 1-byte probes on a second stream.
- Left out: the WireGuard and TCP-TERM layers.
- Raw logs: core/internal/soltest/cclab/results/.

| Cell | shipped (bbr1 down / losstol up) | final | limit |
|---|---|---|---|
| bloated up, RPM | 433 [428–437] | 678 [676–681] | 750 |
| bloated down, RPM | 432 [428–440] | 680 [678–681] | 750 |
| clean up, RPM | 422 [418–424] | 688 [687–689] | 750 |
| clean down, RPM | 437 [430–445] | 680 [675–684] | 750 |
| bloated, goodput Mbit/s | 18.6 | 19.2 | ≈19.2 (payload) |
| loss3 up, Mbit/s / RPM | 18.7 / 557 | 19.2 / 682 | ≈19.2 |
| loss10 down, Mbit/s | 17.3 (bb1) | 19.2 | ≈19.2 |
| loss20 down, Mbit/s | 13.9 (bb1; lab 13.2) | 18.6 | |
| loss30 down, Mbit/s | 2.1 (bb1; lab 1.9) | 18.7 | |

Notes on the table:
- The lab's rivals: TUIC 535 RPM and HY2-bbr 530 RPM bloated; HY2-brutal 17.1 Mbit/s at 30 % and 19.0 at 20 %.
- The fix alone, losstol on the downlink with no other switch, gives 16.5 Mbit/s at 30 % and 18.6 at 20 %.

## Simulation (romecc's model, internal/cc/romecc/solomon_sim_test.go; SIMULATED)

- **Fairness against one CUBIC flow (n=3).** Solomon's share of the link:

  | Buffer | shipped | drain | drain+confirm |
  |---|---|---|---|
  | 1 BDP | 0.90 | 0.42 | 0.37 |
  | 1 s FIFO | 0.24 | 0.24 | 0.24 |

  The lab measured 91 % → 48 % on 1 BDP. With drainmax=2 the share is 0.67–0.80.
- **3 % loss after the bottleneck,** where the limit is (1−p) = 0.97:
  - Goodput: final 0.9696; Brutal 0.9696.
  - Queue: 7 ms; Brutal 79 ms.
  - Wire bytes beyond 1/(1−p): 0.2 %; Brutal 17.9 %.
- **Policer:**
  - Wire bytes per delivered byte: final 1.13–1.18; shipped losstol 1.30; Brutal at line rate 6.25.
  - Goodput is at the token rate for all of them.
