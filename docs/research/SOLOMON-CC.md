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

## In-tunnel h3 at 10 % loss: the scoreboard's lead was not robust

The scoreboard records 10.36 Mbit/s against HY2's 0.36, with "2 of 27 crashed". That lead came from an accident.
Shipped Solomon collapses on this cell.

**Cause.** A data envelope goes as a QUIC DATAGRAM whenever it fits the outer connection's datagram room. Otherwise
it goes as a DATAGRAM capsule on the request stream, which QUIC retransmits.
- The room follows PMTUD. At 10 % loss PMTUD's probes are mostly lost, so full-size (1280 B) inner packets did not
  fit and rode reliable capsules. The inner h3 then saw no random loss.
- When PMTUD succeeded, the same packets went as datagrams. The inner QUIC then saw the path's 10 % loss and fell to
  HY2's level. Those are the "crashed" runs.

**Repro.** wg/h3loss_lab_test.go, TestH3LossLab, build tags advlab, CUVEN_PERF=1. The setup:
- a real Solomon client and relay (HTTPS/3) over advlab/emulate at 20 Mbit/s and 80 ms, with 10 % loss both ways;
- BBRv1 both ways (bb1), or the loss-tolerant downlink (`H3LAB_DOWN=losstol`);
- an inner quic-go HTTP/3 download over raw IPv4/UDP through the tunnel.

Results:

| Configuration | n | Throughput | Collapses (< 1 Mbit/s) |
|---|---|---|---|
| shipped (bb1) | 5 | 0.36–0.69 Mbit/s | 5 of 5 |
| `CUVEN_R18_LOSSY_CAPSULE=3` with the final row's switches | 30 | median 12.0 Mbit/s [IQR 4.4–13.4; range 2.3–16.1] | 0 of 30 |

Still open: 9 of the 30 runs are slow, at 2.3–4.9 Mbit/s. In those runs neither the outer nor the inner congestion
window is the limit, and no capsules were dropped. The cause is not known.

**Fix.** `CUVEN_R18_LOSSY_CAPSULE=P` (cuventransport/lossy_capsule.go, used by the relay and by wg/https3.go):
- Each end measures its outer connection's loss as an EWMA over 250 ms windows.
- Above P %, data envelopes go as capsules whatever their size. Below P/2 they go back to datagrams.
- A new meter starts reliable until its first sample. Without this the result was bimodal, about 2.5 or about
  12 Mbit/s, because the inner slow start met the raw loss.
- Cover envelopes are never sent as capsules.

**Cost on real-time UDP.** TestRTLossLab is the matrix's udp-rt measure: loss is a packet with no echo within 1 s;
jitter is the round trip's p95 − min. n=3, mean.

| Path | Arm | Loss | Jitter | One-way p50 / p99, up and down |
|---|---|---|---|---|
| 3 % | shipped | 5.6 % | 2.7 ms | 41 / 43–47 ms |
| 3 % | P=3 | 3.2 % | 93 ms | 41–45 / 121–199 ms |
| 10 % | shipped | 18.6 % (HY2 in the lab: 18.8 %) | 6.9 ms | 41 / 47–53 ms |
| 10 % | P=3 | 0 % | 292 ms | 118–130 / 278–328 ms |

Three scopes were tried, and all failed. None of them is in the tree; the lead's decision is P=3 unscoped, with
real-time jitter disclosed as behind.
- **A minimum envelope size, after padding.**
  - At 1200 B the relay's padding still lets the real-time download through.
  - At 1330 B real-time keeps its latency, but h3 falls to about 1.5 Mbit/s.
- **P=8.** Real-time at 3 % keeps shipped behaviour, but h3 at 10 % becomes bimodal: 1.4–13.7 Mbit/s.
- **A minimum size before padding** (the relay marked bulk by the WireGuard message length before it padded,
  split pieces carried their message's mark, and the client had a threshold of its own; solomon-cc b22a024d, not
  merged). At 10 % loss with a 1200 B threshold:
  - Real-time returned to the datagram baseline: loss 19.6 %, jitter 6.9 ms, one-way p50 41 ms (n=2).
  - h3 fell to 1.1–1.8 Mbit/s against 10–14 unscoped (n=6), although nearly all h3 data still rode capsules. It
    stayed there with the client unscoped and with the split pieces marked.
  - Unexplained: something only the unscoped capsule path covers matters to the inner QUIC. Not found.

Constraints any scope must meet:
- **Real-time packets are 1000 B.** The matrix's real-time flow sends 1000 B packets (fieldlab speed RTSize), so its
  WireGuard messages are about 1060 B against about 1312 B for a full-size inner h3 packet. Only a threshold
  between the two can tell them apart; a threshold near 1000 B catches the real-time flow.
- **The relay cannot classify inner flows,** because it sees only WireGuard ciphertext.

**Also unexplained: the slow runs.** 9 of the 30 unscoped runs are slow, at 2.3–4.9 Mbit/s. In those runs:
- neither the outer congestion window (about 265 KB at an 83 ms RTT) nor the inner one (about 110–137 KB at
  150–165 ms) is the limit;
- no capsules were dropped, and the inner sender lost only 2–19 packets.

No cheap cause was found. They still do not collapse: HY2 gets 0.36 Mbit/s on this cell.

## The queue cap token (R20, not built in)

`qcap` (target m/12) and `qcap=N` put the controller under core/internal/cc/qcap. It is NOT in the built-in
setting. Evidence:

- Measured (fieldlab, bloated upload, n=10, 12/8, qcap at m/8 over shipped losstol, no drain): working latency
  p50 92.1 ms [91.7, 92.5] and p95 105.5 ms against 标准 123.6 / 155.9 and TUIC 111.7 / 141.8; goodput 18.51 vs
  18.50 Mbit/s. Data: core/internal/fieldlab/results/rivals/bloat-working-latency/.
- Simulated (romecc TestSolSimMatrixCells, n=5, 12/15) on top of the built-in drain+confirm: no change on loss3,
  loss10, bloated and policed (queue 0.8 ms either way on bloated); with 5 ms ACK bursts the queue is 13.5 ms
  (qcap) and 14.9 ms (qcap=8) against 9.1 ms without, goodput 0.9963 against 0.9997. Without drain, qcap=8 gives
  17.6 ms against BBRv1's 82.3 ms there.

So the cap helps where drain is absent and adds nothing over drain+confirm in the simulator. The final lab run can
compare `…+qcap` with the built-in row (`CUVEN_R18_SOLCC` on the client, `-solomon-cc` on the relay) before any
default changes.

