# R18 Rome: loss repair for UDP flows (`exp:udpfec`)

Branch `rome-fec`. Experiment switch `udpfec`, off by default. Set it on **both ends**: the relay's `-rome-exp` and the
product client's `CUVEN_ROME_EXP` / `mobile.SetRomeExperiments`. It needs no relay flag and applies on carrier Q
only. Times are SGT.

## Design

- **Negotiation.** It goes in `ROME_SETTINGS` (ROME-v1 §9.3 put it in `ROME_UDP_OPEN`, whose parser refuses unknown
  flag bits).
  - A relay with the switch sends `UDP_FEC (0x08) = 1` in its settings.
  - A client with the switch, on carrier Q, answers on that attachment with its own `ROME_SETTINGS UDP_FEC = 1`.
  - From then on, each side sends through FEC. The relay accepts envelopes as soon as it has offered, since datagrams
    can overtake the settings capsule.
- **Envelopes.** They are HTTP Datagrams on flow ID 0, which is never a flow (§6.1): `0 ‖ kind (0 data, 1 repair) ‖
  envelope`, 2 bytes.
  - A data envelope is Solomon's SeqData: sequence number, optional loss report and NACK, then the message.
  - The message is the HTTP Datagram payload of §7.2 (flow ID, then the UDP payload).
  - A repair is `internal/fec`'s.
  - A first version used 8-byte flow IDs above 2³²−1, as §9.3 sketches. That put 13 bytes on every packet, which
    lifted a 1200 B inner packet over the relay's full-size padding threshold (FullPadPolicy, R17). Every such
    packet was then padded to the path maximum, and the clean 1200 B origin download fell 11 %.
- **Codec and control.** `cuventransport.FECSession` is Solomon's: the sliding-window RLC of `internal/fec`, the
  loss-driven levels, forced bursts after min RTT/8, and one NACK-driven resend while a source is younger than
  2·RTT + 50 ms. Rome gives it its own level table, `RomeFECLevels`, through `SetLevelTable`; Solomon keeps
  `DefaultLevels`:

  | Loss | Default (Solomon) | Rome |
  |---|---|---|
  | under 0.1 % | off | off |
  | 0.1–1.5 % | 32 sources, 2 repairs | the same |
  | 1.5–4 % | 16, 2 | the same |
  | 4–8 % | 8, 2 | 16, 3 |
  | over 8 % | 8, 3 | 8, 2 |

- **Loss gate.** A side sends plain payloads (no envelope, repair or report), exactly as without udpfec, until its own
  QUIC connection has lost at least 3 packets that are at least 0.1 % of those sent. QUIC's own count needs nothing
  from the peer.
  - When the gate turns on, it seeds the FEC level from the loss it measured (`FECSession.SeedLoss`), so repairs
    start before the peer's reports have judged enough sequence numbers.
  - It turns off after 60 s without a loss.
  - `exp:udpfec-always` keeps it on (A/B only).
  - The onset of loss costs about 10 packets at 10 % (250 packets/s each way, n=1), all in the first second. There is one FECSession per attachment,
  so a resume starts a fresh one. The relay bounds the sessions that hold codec memory at 1024.
- **Oversize payloads.** A payload over the datagram room (an origin's 1452 B QUIC packets after PMTUD) used to ride
  the session stream, reliable and unprotected.
  - With udpfec it is split into up to 8 even pieces (`rome.Fragments`). Each piece is an FEC message on inner flow
    ID 0: `0 ‖ id u16 ‖ index u4 ‖ count u4 ‖ bytes`.
  - Pieces are numbered and repaired like any payload, and joined on the far side by `rome.Reassembler`, which
    holds at most 8 payloads.
  - Larger payloads still use the stream.
- **Counters.** `romeclient.Stats.UDP` has QueueDrops, FECRepairs, FECRetransmits, FECRecovered and FECSplit. The
  relay has `cuventransport.RomeFECCounters` and `RomeFECSplit`.

## Findings

- **The suspected `udpQueue` drop is real but small.** There were 20 drops in one PMTUD-origin 3 % cell, and none
  elsewhere.
- **The clean-path cost came from padding, then from the envelope.**
  - With 13-byte envelopes the clean 1200 B origin download fell from 17.93 to 15.92 Mbit/s (n=3), because of
    FullPad, as described under Envelopes.
  - With 2-byte envelopes it was 17.74 against 18.04 (n=1).
  - The gate removes the rest: a clean path carries no envelope at all.
- **Overhead is not the cap.** Level tables tried on the 1200 B origin, n=1, Mbit/s:

  | Table | 3 % | 10 % |
  |---|---|---|
  | default | 13.6 | 11.6 |
  | A: (16,3) for 4–8 % loss, (8,2) above | 13.6 | 12.1 |
  | B: leaner | 9.1 | 6.8 |
  | C: Solomon's push table | 13.2 | 9.2 |
  | D: (8,2) from 1.5 % | 13.1 | 10.8 |

  Residual loss costs the inner sender far more than repair bytes do. A became `RomeFECLevels` (lead-approved,
  Rome-only).
- **An in-order hold doesn't help.** I tried making payloads after a gap wait 15 ms for the repair. It changed
  nothing (10 %: 11.39 with it, 11.44 without), so it was removed. The inner origin's declared losses are about the
  same on the clean path, so they are congestion drops, not spurious reordering losses.
- **At 3 % the link is not full** (about 85 %). The outer sender backs off for random loss. With `cc:losstol` and
  the rest of Rome-all, the 3 % cell rises from 13.6 to 14.7 (n=1).

## Numbers

All are in-process emulations (core/internal/rometest UDP lab), not the field lab: 20 Mbit/s, 40 ms one way, 100 ms
drop-tail queue, random loss each way.

- The inner QUIC download uses quic-go's default sender: an origin capped at 1200 B, and a PMTUD origin with 1452 B
  packets.
- Real-time is 250 packets/s of 1000 B echoed; loss means no echo within 1 s.
- Default is today's Rome. Rome-all is rome-final.sh's merged switches with `cc:losstol`.

Pending: the n=3 run of rome-fec@e0c27b84 (default, udpfec and Rome-all; clean, 1, 3 and 10 %).

The limit (owner's definition) is (1 − p) × the loss-free goodput, minus the least FEC overhead.

## Reproduce

```sh
cd core && ROME_UDP_LAB=1 ROME_UDP_LAB_ARMS=default,udpfec,all go test ./internal/rometest -run TestRomeUDPLab -v -count=3 -timeout 90m
```
