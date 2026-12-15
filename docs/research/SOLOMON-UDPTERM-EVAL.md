# Solomon UDP-TERM: loss repair and evaluation (session C, SGT 2026-12-09)

Branch `solomon-udpterm-eval`. Design: docs/design/UDP-TERM.md (session A, `solomon-udpterm`). Everything here is off
by default. The numbers are in-process measurements; the single final lab run decides.

## Loss repair on terminated flows (`CUVEN_R18_UDPFEC`)

- **Core.** cuventransport/udpterm_fec.go, `UDPTermFEC`. It is Solomon's FECSession (internal/fec's sliding-window
  RLC, loss reports, one NACK-driven resend while young) with Rome's udpfec parts, ported without touching
  rome_*.go:
  - the loss gate: plain until this side's QUIC connection has lost ≥ 3 packets that are ≥ 0.1 % of those sent; it
    seeds the level from that loss, and turns off after 60 s without a loss;
  - level table A, and the denser split table when more than 30 % of payloads are split;
  - split pieces (rome.Fragments, at most 8) for a payload over the datagram room.
- **Hook (agreed with A).** It plugs in through A's per-flow `UDPTermWrap`. RFC 9298 context IDs: client 2 = data, 4 =
  repair; relay 1 = data, 3 = repair. Context 0 passes through untouched while the gate is off. It also needs an
  optional `UDPTermFlowPath` on the flow IO: the datagram room, the RTT, and the packet counts for the gate.
- **Negotiation.** NEG bit 25, `ufec`: asked and granted only with `utm`.
- **Switch.** `CUVEN_R18_UDPFEC=1` on both ends; `always` holds the gate on (A/B only).
- **Cost.**
  - Clean path: none (plain datagrams).
  - Gate on: 6 B per packet (1 B message tag, 5 B SeqData), plus the level's repairs (Repairs/Step: 6.25 % at
    ≤ 1.5 % loss, 25 % above 8 %).

## Overhead budget per packet (sim, internal/solomongoodput, clean, n=3)

20 Mbit/s, 80 ms, a 1 BDP queue, 1500 B path. The inner QUIC download has the TUN's 1252 B payloads unless the row
says otherwise. The rows are framing shapes on the same quic-go and relay sender (the final row's lean wire).

| Row | Per packet before the inner payload | Mbit/s |
|---|---|---|
| HY2 shape (bbr) | 24 B | 15.83 (lab 16.9) |
| Solomon final, WireGuard path | 2 + 21 + 32 + 28 + pad16 | 17.51 |
| UDP-TERM, v4 envelope, 1252 | 2 + 21 + 2 | 18.30 |
| UDP-TERM, v4 envelope, gate held on | 2 + 21 + 2 + 6 | 18.22 |
| UDP-TERM, v4 envelope, 1472 B carrier, inner to room | 2 + 21 + 2 | 18.47 |
| **UDP-TERM, no envelope (A's wire), 1252** | 2 + 1 | **18.58** |
| **UDP-TERM, no envelope, 1472 B carrier, inner to room** | 2 + 1 | **18.74** |
| UDP-TERM with shipped FullPad and bucket padding | (padded) | 14.8–15.7 |

- ≥ 18.6 needs A's wire, with no per-packet envelope. Any 21 B envelope caps it at about 18.5.
- At the TUN's 1252 B the margin is nil (18.58). A larger inner payload clears it: TUN 1376, or the 1472 B carrier
  (patch 41, pmtu1500) with inner payloads up to the room.
- FullPad must not touch UDP-TERM datagrams: the lean wire (`CUVEN_R18_LEANWIRE=1`), or a FullPad exemption.
- Holding the gate on costs 0.4 %. The gate keeps a clean path at 0.

## Baselines: today's Solomon (in process, wg advlab, emulate 20 Mbit/s 80 ms, BBRv1 bb1, n=5)

"cap3" is `CUVEN_R18_LOSSY_CAPSULE=3` with the losstol downlink and CUVEN_R18_SOLCC=drain+confirm+ltmax=40+ltpolice+
ltfast, as in SOLOMON_ALL_SWITCHES.

In-tunnel h3 (TestH3LossLab), Mbit/s per run:

| Path | shipped | cap3 |
|---|---|---|
| clean | — | 16.30–16.41 (median 16.32) |
| 10 % | 0.39–0.69 (median 0.49; 5 of 5 collapse) | 12.55–14.12 (median 12.75; 0 collapse) |

The clean in-process figure is the real stack (cover 平衡, newreno inner) and reads below the sim's 17.51. Compare
UDP-TERM against it in the same harness.

Real-time UDP (TestRTLossLab: 250/s × 1000 B echoed; loss = no echo in 1 s; jitter = RTT p95 − min). Median over
runs, with the range:

| Path | Arm | Loss % | Jitter ms | One-way p50 up/down ms |
|---|---|---|---|---|
| 3 % | shipped | 6.00 (5.60–6.36) | 3.8 (2.3–148) | 41.3 / 41.4 |
| 3 % | cap3 | 2.44 (1.52–3.92) | 107 (87–150) | 41.5 / 44–56 |
| 10 % | shipped | 19.36 (18.56–19.68) | 17.3 (2.6–49) | 41.3 / 41.5 |
| 10 % | cap3 | 0.04–0.20 | 266–323 | 119–121 / 130–135 |

- Rivals (lab): HY2 18.8 % loss at 10 %; Brutal jitter 0.6 ms.
- On this container the datagram arm's jitter is bimodal: some runs carry a 200 ms p99 spike that the earlier
  session's n=3 did not show (2.7 / 6.9 ms). So report medians and ranges, not means.

## Evaluation plan (once A's skeleton lands)

Arms, all n ≥ 5 on the same seeds:

1. today's Solomon, cap3 (the baselines above);
2. UDP-TERM;
3. UDP-TERM + udpfec;
4. UDP-TERM + udpfec + cap3, which keeps cap3 for what stays in WireGuard.

Cells:

- **Clean in-tunnel h3 through terminated flows** (A's wg/udpterm_test.go, extended). Target ≥ 18.6; also at TUN
  1376 and with the 1472 B carrier.
- **Real-time at 3 % and 10 %.** Loss, jitter (p95 − min) and p50 one-way. Target: loss under HY2's 18.8 % and near
  R18's 0.17 %, and jitter near the datagram baseline, not cap3's 300 ms.
- **h3 at 10 % loss.** Median ≥ 12 with no collapse (< 1 Mbit/s). The inner flows run on datagrams with FEC, not
  capsules.
- **TCP-TERM regression.** Bulk, page and RPM, with UDP-TERM on against off: the solomongoodput down cell and the
  soltest cclab RPM cells.

Then the LOSSY_CAPSULE question: what stays in WireGuard with UDP-TERM is DNS, ICMP, fallback flows and non-标准
modes. If UDP-TERM + udpfec carries the h3 and real-time cells, cap3 is kept only if a WireGuard-path cell (fallback,
高安全) still needs it. That is measured in arm 4 against arm 3.

Lab wiring: SOLOMON_ALL_SWITCHES gains `env:CUVEN_R18_UDPTERM=1 relay:-udp-termination env:CUVEN_R18_UDPFEC=1` and
the relay's udpfec key once A's flag exists. The switch dump already records `cuventransport.udpfec`.
