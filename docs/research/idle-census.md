# Idle-send census (R21 mobile-9, step 1)

What an idle Solomon tunnel sends, by source, and how many radio wake-ups that is. All numbers here are
**simulated**: `core/internal/sim` runs the real client, relay and WireGuard server in virtual time on a clean
20 Mbit/s, 80 ms path, one idle hour per arm after a 5-minute settle, one run. They are the two ends' own schedules.
They are not a radio or battery measurement, and no device was involved.

Run it: `cd core && go test -tags sim -run TestIdleSendCensus ./internal/sim -v`

## How it counts

- Every place in the client that causes a send names itself just before it sends (`wg.censusSend`, compiled only
  with the `sim` tag; the product build has an empty function). The names: `keeper-wg`, `keeper-passive` and
  `keeper-quic` (the obfuscation's keepers), `cover` (scheduled cover), and by envelope `wg-keepalive`,
  `wg-handshake`, `wg-data`, `probe` (the health monitor's), `probe-ack`.
- A client packet on the path takes the names tagged since the previous client packet. A packet with no name is
  QUIC's own: `quic-ack` when a relay packet arrived in the 60 ms before it, else `quic-timer` (quic-go's
  keep-alive PING, a probe timeout).
- A wake-up is a client send at least 1 s after the previous one, as `wg`'s TestIdleWakesLab counts them. "Either
  direction" also counts a relay packet that arrives 1 s or more after the last packet.
- Careful resume and hibernation send nothing on an idle tunnel in these arms (hibernation is off by default; the
  careful-resume sampler only reads counters, and since R21 mobile-10 holds no timer while idle).

## Result, per idle hour

| Arm | Client packets | Relay packets | Client wake-ups | Of them with a keeper | Either direction |
|---|---|---|---|---|---|
| Cover 平衡, idle keepers on (the app's default) | 418 | 333 | 164 | 164 | 164 |
| Cover 强, idle keepers on | 480 | 378 | 163 | 163 | 163 |
| Cover off | 732 | 708 | 470 | 0 (no keepers) | 465 |
| Cover 平衡, idle keepers off (高安全's rhythm) | 798 | 778 | 527 | 409 | 522 |

What begins a wake-up:

| Arm | Begun by |
|---|---|
| 平衡, keepers on | the WireGuard keeper, 164 of 164 |
| 强, keepers on | the WireGuard keeper, 163 of 163 (强's idle cover, 41 packets, leaves inside them) |
| Cover off | quic-go's PING 229, the health probe 116, wireguard-go's persistent keepalive 125 |
| 平衡, keepers off | the QUIC keeper 232, the WireGuard keeper 173, the health probe 122 |

Packets by source, 平衡 with keepers on: keepalives 191 (76 named with the keeper, 115 that follow the probe in the
same wake), probes 100, rekey handshake initiations 27, QUIC acknowledgements 112, other QUIC 2.

## Findings

1. **The default is already aligned.** With cover on and the idle keepers on, every wake-up carries the single
   keeper, and the relay sends nothing on a clock of its own. The health probe, the rekey handshakes, the
   acknowledgements and 强's idle cover all leave within a second of a keeper send. 164 wake-ups an hour is one per
   keeper silence (18–26 s). The census test now pins this: it fails if a send gets a clock of its own.
2. **Cover off has three clocks**, about 470 wake-ups an hour. There is no obfuscation to own the keepalives, so
   quic-go, wireguard-go and the health monitor each keep time.
3. **高安全's rhythm has three clocks too**, about 527 an hour. That is the earlier decision: it keeps today's idle
   rhythm because the changed rhythm has no classifier measurement.
4. **An idle tunnel rekeys about 27–30 times an hour.** WireGuard starts a new handshake when a keepalive is sent
   more than 120 s after the last one. The handshakes share the keeper's wake, so they add packets and CPU, not
   wake-ups. This is WireGuard's own behaviour with a persistent keepalive.

## What was tried and dropped

Cover off, the health probe waiting for wireguard-go's next keepalive (as it waits for the keeper with cover on):
simulated, three runs each way.

| | Client packets /h | Client wake-ups /h |
|---|---|---|
| Today | 729–735 | 479–482 |
| Probe aligned | 617–620 | 432 |

It saves 10 % of the wake-ups, not the two thirds the keepers save, because quic-go's PING restarts 10 s after
every packet received and stays on its own clock. It also changes the packet count: the probe's cycle lengthens to
as much as 50 s, so there are fewer probes and more PINGs. That fails both conditions set for this step (wake-ups no
more than the keeper count, same packet count), so the change is not on the branch.

## What would reduce the other two arms

Both need a change to what the wire shows, so neither is a tell-neutral alignment and both are the owner's call:

- **Cover off:** let the idle keepers own the keepalives when the tunnel is idle, as they do with cover on. Argued
  from the two arms above: about 470 → about 165 wake-ups an hour. The idle rhythm would change from fixed 10 s and
  25 s clocks to one randomized 18–26 s keeper, and the packet count would fall by about 40 %. Not built, not
  measured.
- **高安全:** the same keepers, which it refuses today. It needs the classifier comparison of the two idle rhythms
  first.
