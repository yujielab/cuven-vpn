# Solomon loss: 高安全 under loss and two loss bugs (session solomon-loss, SGT 12/9)

All figures are in-process (core/internal/sim, `-tags sim`): the real client, relay and WireGuard server on a
20 Mbit/s, 80 ms path with random loss both ways, 20 s windows after a warm-up. They are not lab numbers. The
inner TCP is either the sim's TCP model (CUBIC with HyStart, SACK, virtual time) or gVisor's TCP (real time). Both
read low against Linux: on a clean 80 ms path the model reaches about 13 of 17.7 Mbit/s in 20 s. Compare arms
within one tool, not with the lab.

## 1. Reliable carriage (rc) on solomon

The robustness track's rc and ord came over from archive 1f0f76480b (switches off: relay
`-reliable-carriage=on`, client `CUVEN_R18_RC=1`). The lab-only `LabPacingRate` in internal/cc/losstol was left
out: it is shared code and it panicked `TestPoliceHold`.

3 % loss, Mbit/s, mean of n=3 unless marked:

| Arm | model up | model down | gVisor up | gVisor down |
|---|---|---|---|---|
| plain 高安全 | 0.96 (n=2) | 0.92 (n=2) | 0.85 (n=1) | — |
| rc | 9.36 | 8.71 | 10.21 | 10.52 |
| rc, CoDel scale 20 | 10.02 | 9.49 | — | — |
| ord | 4.48 | 5.59 | — | — |

1 % and 10 % loss, model: plain 1.83 / 1.85 and 0.42 / 0.28 (up / down); rc 10.48 / 10.35 and 5.55 / 2.44.

The ranking is the lab's (rc ≫ plain, rc > ord). The level is about 60 % of the lab's 16.

## 2. Why rc stays below the link

- **HyStart, not loss.** rc turns every carrier loss into about one carrier RTT of head-of-line delay. The inner
  CUBIC's HyStart reads that as queueing and leaves slow start at cwnd ≈ 25 by 0.6 s. CUBIC then takes about 10 s
  to fill the link. With HyStart off in the model, rc reaches 12.8. Slow start then overshoots about 10× the BDP
  and overflows sendq (1460 drops). Inner RTOs follow, with a go-back-N resend of the whole window.
- **Tried and dropped** (no gain, code removed):
  - A receiver-side hold. Sender-stamped capsules, released at a constant delay that covers one repair. Model:
    9.46 up at 1.25 RTT, 8.22 at 2 RTT, 6.40 at 3 RTT. gVisor: 7.38. 26 % of envelopes outlast a 1.25-RTT budget
    (tail losses wait for the PTO), and a longer constant RTT slows CUBIC more than the hold helps.
  - A pacing floor on the outer controller (pace at window/srtt or more). The outer BBR is app-limited while the
    inner ramps (4 Mbit/s for 8 s). Model: 9.09. gVisor: 7.25.
- **The ceiling.** At the 1280-byte inner MTU, inner IP/TCP (40–52 B), WireGuard (32 B), the envelope and QUIC cost
  about 8 % more than Hysteria 2's proxied stream. At 3 % loss that puts 高安全 near 17.1–17.2 Mbit/s against HY2's
  18.5–18.9, whatever the repair. **This cell cannot lead HY2 on throughput.** It belongs with the physically capped
  cells. The secondary metric is end-to-end inner TCP: the relay never terminates it. The rival that also keeps
  end-to-end TCP, WireGuard, gets 0.79.

## 3. Bug 1: the first data packet after a new carrier (fixed behind a switch)

- **Cause.** While a carrier is replaced, `carrierManager.current` is nil. `sendDataOn` then drops every WireGuard
  data message with `errNoCarrier`; only initiations are held. The cases are a wake redial, a watchdog reconnect and
  a network change.
- **Fix.** `wg/gap_hold.go` holds those messages and flushes them in order at the next install: copies, up to 64
  messages or 128 KiB, for up to 3 s.
- **Switch.** `wg.EnableGapHold`, lab `CUVEN_R18_GAPHOLD=1`.
- **Test.** `TestFirstPacketAfterRedial`: Sleep, 200 s, Wake with the redial, then one inner packet at once. Without
  the hold, 27 of 30 are lost. With it, 0 of 30, arriving in 203–204 ms (or 40 ms).

## 4. Bug 2: in-tunnel h3 collapsing at 10 % loss (not reproduced)

- **The harness.** `TestInnerQUICLoss` runs a quic-go download inside the tunnel.
- **A fidelity fix it needed.** Without PMTUD in the sim, every carrier stays at 1200 B, so full inner packets ride
  capsules and bypass FEC. `cuventransport.SetSimInitialPacketSize` (sim only) sets 1452 on both sides; turn it on
  with SIM_PKT=1452.
- **Result.** At 10 % loss, plain gets 0.41 and fec 0.38 (n=3), although fec recovers about 200 packets per run.
  This row never shows the lab's 10.36, so the collapse (the lab's 0.34) cannot be told apart here. The lab row's
  engine settings and its inner QUIC client are the next thing to match.

## Reproduce

```sh
cd core
SIM_LOSS=0.01,0.03,0.10 SIM_N=3 SIM_ARMS=plain,rc go test -tags sim -run TestLossRC ./internal/sim -v
SIM_LOSS=0.03 SIM_N=3 go test -tags sim -run TestLossGVisor ./internal/sim -v -timeout 30m
SIM_TRIALS=30 SIM_GAPHOLD=1 go test -tags sim -run TestFirstPacketAfterRedial ./internal/sim -v
SIM_PKT=1452 SIM_LOSS=0.10 SIM_N=10 go test -tags sim -run TestInnerQUICLoss ./internal/sim -v -timeout 60m
```
