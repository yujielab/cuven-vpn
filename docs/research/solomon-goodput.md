# solomon-goodput: clean in-tunnel h3 and clean bulk (SGT 2026-12-09)

Branch `solomon-goodput`. Every switch is off by default. In-process evidence only: no lab run.

## Switches (final row)

Final row keys (no commas): `env:CUVEN_R18_LEANWIRE=1 env:CUVEN_R18_CODEL_SHARE=0.25 env:CUVEN_R18_SOLCC=drain+confirm`.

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

## Larger TUN MTU

Per inner packet, Solomon carries 166 B of overhead:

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

- **Measured.** TUN 1376 with patch 41 (1472 B outer packets, fast PMTUD) gives 17.68–17.78, against 17.51–17.62
  at TUN 1280 (n=3), a gain of 0.9 %.
- **Largest fit.** The largest inner MTU that fits one outer datagram is 1391 B: 1376 B as a multiple of 16, with
  margin for an 8 B CID and a 4 B packet number.
- **Prerequisites.** It needs MaxDatagramSize above 1452 B (wireGuardMTU stops at 1360 today), the relay to accept
  the larger datagrams, and inner PMTUD.
- **What it would take to lead by 5 %.** A clean-path lead of 5 % or more needs UDP termination, as Rome does, so
  that the WireGuard and inner IP/UDP headers are not sent. A larger MTU does not get there.

## Left

- CPU per GB at the same throughput (the cost cell, lean on/off).
- The lab's verdict against the real HY2.
- A larger lead would need a wire-format change, for example UDP termination or a lighter in-QUIC envelope.
