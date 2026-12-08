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

Reading: rc is about 20× 高安全 and WireGuard (the only rival that also never terminates TCP) and 13–15 % behind
Hysteria 2 (the inner CUBIC's saw-tooth against the tunnel queue). **Not a lead claim yet: n=3.**

Promises touched: (a) "relay never sees inner TCP": kept. (b) "no experimental features": rc is new and would
have to graduate. (c) DESIGN19's "高安全 stays on NewReno": rc replaces it with a loss-tolerant sender, a FOCI
loss-response tell (not measured yet). Wire: one NEG position; capsule vs DATAGRAM frames are inside QUIC
encryption, but packet sizes follow stream packing (classifier not run yet).

Dropped: a BBRv1 app-limited fork patch (no gain once the queue rule was right); FEC + tolerant CC without
ordering (0.64). Open: ord's slow start; rc under NewReno (no FOCI tell) unmeasured; latency cells and clean-path
regression unmeasured. State: prototype pinned for the n=10 runs at 9429b37; the small-message rule is in the
commit adding this file. Touched packages' tests pass; internal/registry fails only on tcp-stripe's unregistered
labels and NEG 41.

## 2. Sub-sessions (all push to this same branch; briefs in docs/research/r18-robustness/BRIEF-*.md)

- sub tcp-stripe (session_01GV2vmHUoSvENHKy58JcCTH): no PAUSED line; stripe.go and NEG 41 `stp` pushed; registry rows missing
- sub ipblock (session_01GV2vmLFueSuJ3X6kWA1Zw1; area moved to r18 stealth by the lead): interim only, prototype aa6d435, cmd/cuven-ipblock. n=10: shipped 标准 recovers in 19.0 s ±0.03; reactive hop 2.17 s ±0.06, download survives 10/10
- sub udp-throttle: PAUSED e017218, results/r18-robustness-udp-throttle/, write-up r18-robustness/udp-throttle.md, resume via its queue.sh
- sub handover: PAUSED 9c81269, results/r18-robustness-handover/run1/ (n≈3 only), resume via run1/resume.sh
- sub lab-a (session_01GV2vmM5WbWk3kuFb14Z2ck, loss3+clean) and lab-b (session_01GV2vmLstMFQAtTVnvgu9Xb, loss10+loss1): no reply; results/r18-robustness-rc/{a,b}/; resume: BRIEF-labworker.md
- BUGS the subs measured in shipped 标准 (TCP-TERM streams bypass carrierManager's send bookkeeping): the stall watchdog is not armed (path death seen at +12 s, not +0.2 s) and throttle rule R1 never closes a window (0 moves to TCP in 120 s, n=10). Fix switches, off: wg.EnableTermWatch, wg.EnableThrottleStreamArm
## 3. On RESUME
1. Collect lab-a/lab-b n=10 tables; rerun the rc row at the latest commit.
2. Tells (FOCI cell, advlab classifier, rc under NewReno) and latency (RPM, page, real-time UDP at 3 % loss).
3. Collect and verify the four sub-track write-ups (docs/research/r18-robustness/<key>.md).
