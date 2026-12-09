# HANDOFF: R18 robustness (paused 2026-12-08 ~15:27 SGT)

Branch `claude/r18-fable-robustness` (shared by the coordinator and its sub-sessions). Nothing here changes a
default; every prototype is behind a switch, off. All figures: lab bridge, 20 Mbit/s, 80 ms, **n=3 quick runs
(direction only, not publishable)** unless marked otherwise. The n=10 runs were in flight at the pause.

## 1. 高安全 under loss (coordinator) — prototype works, n=10 pending

Finding: in 高安全 the inner TCP sees every carrier loss. Hiding the loss needs three things together; each alone
does nothing (measured): in-order recovery, a loss-tolerant outer controller, and a queue rule for the longer
inner round trip.

- **rc, reliable carriage** (NEG 39 proposal; relay `-reliable-carriage=on`, client `wg.SetReliableCarriage`,
  lab env `CUVEN_R18_RC=1`): Data messages over 160 B ride DATAGRAM capsules on the CONNECT-UDP request stream
  (RFC 9297, a path every client and relay already has), under TCP-TERM's loss-tolerant controller. Smaller
  messages (bare TCP ACKs, DNS), probes and cover stay DATAGRAMs. No wire format change, no quic-go patch; the
  relay still carries only WireGuard ciphertext.
- **ord, ordered loss repair** (NEG 38 proposal; `CUVEN_R18_RC=ord`): LOSSY-1 with in-order release at the
  receiver, the resend ring at every level, a second NACK. Unit test: 3 % loss, plain LOSSY-1 shows the inner
  side 170 holes of 6000, ordered 0.
- Queue rule: rc/ord senders give sendq's CoDel 8× the carrier RTT (scale 1: 9.0/8.3 Mbit/s up/down; 3:
  13.9/13.9; 6: 15.7/15.4; 10: 16.6/16.5; 20: 15.7/16.3).

3 % loss, upload / download Mbit/s, n=3, 20 s windows:

| Row | up | down |
|---|---|---|
| 高安全 (shipped) | 0.70–0.77 | 0.7 |
| 高安全 + loss-tolerant CC only (control) | 0.64 | — |
| 高安全-rc | 14.5–16.3 | 15.6–16.1 |
| 高安全-rc with the small-message rule (latest) | 16.0 [15.4, 16.7] | 16.1 [15.4, 16.8] |
| 高安全-ord | 9.9–10.2 (with the small-message rule: 12.4, wide) | 10.1 |
| hysteria2-bbr | 18.9 | 18.5 |
| wireguard | 0.79 | 0.70 |

Reading: rc is about 20× 高安全 and WireGuard (the only rival that also never terminates TCP), and about
13–15 % behind Hysteria 2. **Not a lead claim yet: n=3.** The rest of the gap is the inner CUBIC's saw-tooth
against the tunnel queue, which a terminating proxy does not have.

Promises touched: (a) "relay never sees inner TCP": kept. (b) "no experimental features": rc is new and would
have to graduate. (c) DESIGN19's "高安全 stays on NewReno": rc replaces it with a loss-tolerant sender, a FOCI
loss-response tell (not measured yet). Wire: one NEG position; capsule vs DATAGRAM frames are inside QUIC
encryption, but packet sizes follow stream packing (classifier not run yet).

Tried and dropped: an app-limited signal for BBRv1 as a fork patch (no gain once the queue rule was right;
without a STARTUP guard it pinned pacing at 2.9×); plain FEC + tolerant CC without ordering (0.64).
Known open: ord's slow start (inner retransmits in the first second, ssthresh ≈ 16); rc under NewReno (the
variant without the FOCI tell) not measured; latency cells (RPM, page, real-time UDP) and clean-path regression
not measured. Idea not built: a client-side receive-window governor to remove the inner saw-tooth.

State: committed prototype fa70051 (pinned for the n=10 runs at 9429b37). The small-message rule and its tests
are in the commit that adds this file. Tests of the touched packages pass (cuventransport, wg, relay, losstol,
sendq); internal/registry fails only on the tcp-stripe sub-session's unregistered labels and NEG 41.

## 2. Sub-sessions (all push to this branch; briefs in docs/research/r18-robustness/BRIEF-*.md)

- sub tcp-stripe (session_01GV2vmHUoSvENHKy58JcCTH): no reply, branch claude/r18-fable-robustness (code pushed:
  cuventransport/stripe.go, NEG 41 `stp`; its registry rows are missing).
- sub ipblock (session_01GV2vmLFueSuJ3X6kWA1Zw1): no reply, branch claude/r18-fable-robustness (was running an
  n=10 address-block campaign).
- sub udp-throttle (session_01GV2vmKFHAe7TLj113PVXN3): no reply, branch claude/r18-fable-robustness.
- sub handover (session_01GV2vmHpQvGjqw296J6nn7K): no reply, branch claude/r18-fable-robustness.
- sub lab-a (session_01GV2vmM5WbWk3kuFb14Z2ck; rc n=10 on loss3, clean): no reply, branch
  claude/r18-fable-robustness; results would land in core/internal/fieldlab/results/r18-robustness-rc/a/.
- sub lab-b (session_01GV2vmLstMFQAtTVnvgu9Xb; rc n=10 on loss10, loss1): no reply, same branch, …/rc/b/.

## 3. On RESUME

1. Collect lab-a/lab-b n=10 tables; rerun the rc row at the latest commit if the small-message rule holds.
2. Tells: FOCI cell (internal/fieldlab/loss) and the advlab classifier for rc on/off; rc under NewReno.
3. Latency: RPM under bulk, page loads and the real-time UDP cells at 3 % loss, rc vs Hysteria 2 vs WireGuard.
4. Collect the four sub-track write-ups (docs/research/r18-robustness/<key>.md) and verify their claims.
5. Lab hygiene learned: concurrent builds void bulk runs; `-quick` 10 s windows under-read slow inner ramps.
