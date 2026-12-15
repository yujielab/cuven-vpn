# solomon-goodput: clean in-tunnel h3 and clean bulk (SGT 2026-12-09)

Branch `solomon-goodput`. Every switch is off by default. In-process evidence only: no lab run.

## Switches (final row)

Final row keys (no commas): `env:CUVEN_R18_LEANWIRE=1 env:CUVEN_R18_CODEL_SHARE=0.25`. The row also carries cc's
`env:CUVEN_R18_SOLCC=drain+confirm`.

| Switch | Where | What |
|---|---|---|
| `CUVEN_R18_LEANWIRE=1` | client and relay | Bulk-sized QUIC packets (≥ 1100 B) skip FullPad, on the client only in 标准; bulk Data/SeqData envelopes skip the buckets (`cuventransport/leanwire.go`) |
| `CUVEN_R18_CODEL_SHARE=0.25` | relay | The HTTPS/3 session queue's CoDel target is 0.25·sRTT instead of 5 % (`sendq.Queue.SetTargetShare`) |
| `CUVEN_R18_SOLCC=drain+confirm` | relay (cc's switch, `internal/cc/solcc`) | TCP-TERM's losstol downlink drains to target and confirms the minimum RTT. It is connection-wide, so the carrier's datagrams use it too |
| `CUVEN_R18_TRMCC=rome[+drain][+rttconfirm]` | relay | Not in the final row. It gives Rome's losstol flavour and measured equal to SOLCC in every cell (n=3, 0/1/3 % loss) |

Relay `-quic-ack-decimation` is left out. Final row against final + ackdec, n=3:

| Cell | Clean | 1 % loss | 3 % loss |
|---|---|---|---|
| h3 | 17.51 / 17.61 | 2.02 / 1.95 | 1.03 / 1.08 |
| Bulk | 19.24 / 19.24 | 19.19 / 19.21 | 19.18 / 19.20 |

All of these differences are within noise.

## Where the clean h3 gap came from

At 20 Mbit/s, 80 ms, with an app TUN of 1280:

- **Padding.** A 1280 B inner packet goes downstream as a v4 envelope of 1333 B. The buckets pad it to 1360 B, and
  FullPad then pads it to 1452 B, so 93 of the 1480 wire bytes are padding.
  - The payload ceiling with that padding is 16.53 Mbit/s.
  - Without it, the ceiling is 17.61 Mbit/s.
- **CoDel.** The outer sender paces at the bottleneck, so the inner flow's queue forms in the relay's sendq. A 5 %
  target (4–5 ms) drops about 11 inner packets per 25 s with no path loss.
- **BBRv1's PROBE_RTT.** It empties the line for 200 ms every 10 s.

HY2 carries UDP payloads behind a 24 B header. Its ceiling is about 17.8, and the inner QUIC fragments. Solomon pays
32 B for WireGuard, 21 B for the envelope and 28 B for the inner IP/UDP header. Within today's wire format, 17.61 is
Solomon's limit.

## Emulation (internal/solomongoodput, `go test -tags sim -run TestSolomonGoodput -v`)

The setup:

- virtual time;
- the fork's quic-go;
- the real sendq/CoDel, losstol, romecc, FullPad and wire policies;
- a 1-BDP drop-tail queue.

The queue column is the mean of LatestRTT − MinRTT over the window. n=5 unless marked.

| Cell | Row | Mbit/s | Queue ms | Losses |
|---|---|---|---|---|
| h3 | HY2-shape, socket buffer | 15.36±1.00 | 38.6 | 25 |
| h3 | HY2-shape, no socket buffer | 17.05±0.25 | 57.2 | 25 |
| h3 | Solomon 标准 as shipped | 15.24±0.22 | 10.9 | 0 (13 CoDel) |
| h3 | Solomon lean only | 16.36±0.54 | 10.5 | 0 (11 CoDel) |
| h3 | **Solomon final** | **17.61±0.00** | 19.0 | 20 |
| bulk down | HY2-shape | 18.65±0.02 | 50.6 | 201 |
| bulk down | Solomon 标准 as shipped | 18.65±0.04 | 52.4 | 227 |
| bulk down | **Solomon final** | **19.24±0.00** | **8.9** | 26 |

- **h3 ceilings.** Shipped 16.53, lean 17.61. In the lab, HY2-bbr ran at 16.90 (n=10), between the emulation's two
  HY2 models.
- **Bulk ceiling.** 19.23 for 1452 B stream packets.

At 10 % loss (n=3), the final row is no worse than shipped:

- h3: 0.53 against 0.51. The lab's lossy-h3 lead comes from loss repair, which the emulation does not model.
- Bulk: 18.96 against 18.03.

CoDel share sweep, final row (n=3):

| Share | h3 Mbit/s | Queue ms |
|---|---|---|
| 0.125 | 17.23 | 8.9 |
| 0.25 | 17.62 | 19.3 |
| 0.5 | 17.65 | 40.2 |
| 1.0 | 17.65 | 83.1 |

## Larger inner MTU (stopped; for a later push)

The lead stopped this work on 2026-12-09 SGT. It costs too much risk for the gain in this push.

### Gains

- **h3.** The overhead per inner packet is 166 B:

  | Header | Bytes |
  |---|---|
  | Outer IP/UDP | 28 |
  | Outer QUIC | ≈26 |
  | HTTP/3 prefix | 2 |
  | Envelope v4 | 21 |
  | WireGuard | 32 |
  | Inner IP/UDP | 28 |
  | Inner QUIC | 29 |

  On a 1500 B path the h3 ceiling is therefore at most about 17.8 for any inner MTU, about the same as HY2's.
  - Emulation with TUN 1376 and patch 41 (1472 B outer packets, fast PMTUD): 17.68–17.78.
  - Emulation with TUN 1280: 17.51–17.62.
  - Gain: +0.9 % (n=3).
- **Reliable carriage and the TCP carrier.** These are not bound by the path MTU. Going from 1280 to 1392 adds about
  8 % payload per packet, which still does not take 高安全 past HY2.

### Caps in today's code

- **Envelope payload (the binding cap).** `cuventransport.validPayload` limits a Data payload to `MaxPayloadSize`
  (1405 B, sized for v3's 47 B overhead) for every envelope version, both on seal and on open, at both ends. That
  holds the TUN at 1360 (`wireGuardMTU`) on every carrier.
  - An in-process test (wg, HTTPS/3 and TCP carriers, ev4 granted) carried 600 B and 1280 B packets but dropped
    1376 B packets. A 1376 B packet makes a 1408 B WireGuard message, which the relay refused.
  - To go higher, a new NEG bit (for example `lmt`) would let a v4 Data, SeqData or Split envelope carry up to
    MaxDatagramSize − 21 = 1431 B. That allows a TUN of 1392, or 1376 with headroom for SeqData's TLVs. The wire
    datagram limit (`MaxDatagramSize` = 1452) stays as it is.
  - Raw UDP and the early (v3) key of 快速恢复连接 stay at 1360.
- **Relay WireGuard interface.** `scripts/vps/cuven-install.sh:1820` writes `MTU = 1280` for the kernel wg0, which
  all peers share. Inner packets above 1280 going downstream are dropped at the relay (DF UDP gets an ICMP
  frag-needed).
  - Design: set wg0 to 1392, and give each peer a /32 route with `mtu 1280` by default. Raise a peer's route to
    1392 only when its session was granted `lmt`, through cuvenctl or the relay.
  - The lab's Solomon relay needs the same change.
- **iOS.** `NEPacketTunnelNetworkSettings.mtu` has no documented cap, and the engine accepts up to 9000.
  - `TunnelConfiguration.mtu` (1280, `ios/Shared/VPNProfile.swift:29`) is used in about ten places in
    `ios/Tunnel/PacketTunnelProvider.swift`: the network settings, the start and pairing of Solomon and Rome, the
    shield reading and the batch decode.
  - The MTU would have to be one value per NE session, chosen before the early settings. It would also be shared
    with Rome in smart mode.
- **Rule proposed.** Choose the TUN MTU once at session start, from the mode and the carrier preference, and keep
  it fixed. After a carrier change, or when PMTUD finds a smaller room, oversize messages go as Split (NEG spl) or
  as capsules. The MSS clamp follows the TUN MTU.

## CPU per GB at the same throughput

The cost cell (wg TestPerfCostCell) on loopback: HTTPS/3, 1280 B packets, a fixed 150 Mbit/s, n=5, mean ± 95 % CI
in CPU-s/GB. The lean wire is off, then on.

| Direction | Role | Lean off | Lean on |
|---|---|---|---|
| Down | Relay | 16.1±2.0 | 16.4±1.8 |
| Down | Client | 12.3±1.1 | 13.3±0.9 |
| Down | All | 45.3±4.8 | 47.3±1.7 |
| Up | Relay | 11.3±1.1 | 11.8±1.2 |
| Up | Client | 18.4±1.0 | 18.9±1.4 |
| Up | All | 45.7±1.9 | 46.6±1.7 |

- **Result.** Every role's interval overlaps between off and on, so the lean wire does not change CPU.
- **Why.** The lean wire saves wire bytes, about 6 % per bulk packet, not cryptography or system calls: the padding
  it removes is AEAD'd zeros and QUIC padding.
- **Rivals.** The secondary metric against them comes from the final run's comparative cost cell. The efficiency
  track's earlier data, n=6 at 80 % load: Solomon down 6.67±1.08 CPU-s/GB against HY2 10.43±0.95.

## Left

- The lab's verdict against the real HY2.
- A larger h3 lead needs UDP termination. The estimate went to the lead: a cap of 18.4–18.8 Mbit/s, FEC to be
  ported from Rome's rome_udpfec.go, and about 3–5 sessions.
