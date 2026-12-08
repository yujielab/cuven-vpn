# Rome goodput per byte on the wire (rome-goodput, SGT 2026-12-08)

Task: the cells where Rome and Hysteria 2 both fill the 20 Mbit/s, 80 ms line (upload, download, H3 in the tunnel).
Rome can only come out ahead there through fewer bytes per payload byte, larger packets, fewer wasted packets, or
reaching the line rate sooner.

## 1. Bytes per full-size packet, carrier Q

A bulk TCP flow on carrier Q is one HTTP/3 request stream. One full packet at quic-go's maximum of 1452 B UDP payload
looks like this:

| Bytes | What | Rome | HY2 |
|---|---|---|---|
| 20 + 8 | IPv4, UDP | 28 | 28 |
| 1 + DCID + 2 | QUIC short header (PN 2 B at this BDP) | 7 up (relay CID 4), 11 down (persona SCID 8; 4 without the persona) | 7 (CIDs 4) |
| 16 | AEAD tag | 16 | 16 |
| 1 + 1 + 4 | STREAM frame: type, stream ID, offset (8 B past 1 GiB); no length on the packet's last frame | 6 | 6 |
| ~0.2 | HTTP/3 DATA frame header, one per write (5 B per 32 KiB) | 0.2 | 0 |
| | Rome flow framing per packet | none | none |
| | Padding of a full bulk packet | none: FullPad only touches near-full packets, and stream packets are full | none |
| **Payload** | | 1423 of 1480 IP bytes (96.1 %); 1419 down with the persona | 1423 (96.1 %) |

Best goodput on 20 Mbit/s, counting IP bytes: 19.23 Mbit/s at 1452 B, 19.24 at 1472 B. PMTUD's binary search stops
at about 1436 B (Rome) or 1439 B (HY2, Initial 1252), which costs about 0.05 % against 1452. **For bulk streams,
overhead is a wash: under ±0.3 % between the two in either direction.** The persona's 8-byte client SCID makes Rome's
download packets 4 B heavier than HY2's (−0.27 %).

ACK-only packets (about 55 B on the wire) travel the reverse direction, so they never take capacity from the
bottleneck direction of these cells. With quic-go's default ACK every 2 packets, there are 0.53 reverse packets per
data packet; patch 28 decimation brings that to 0.16. That saves CPU and air time, not goodput on the line.

UDP flows (H3 in the tunnel). Per inner packet, Rome adds 2 B (quarter stream ID, flow ID) plus the DATAGRAM frame
(1–3 B). Hysteria 2 adds about 24 B: session ID 4, packet ID 2, fragment ID and count 2, address length 1, address
~15. With the lab's 1280 B TUN, a 1252 B inner payload leaves Rome as a 1280 B packet (1308 B on the wire) and HY2 as
a 1302 B packet (1330 B on the wire): Rome is structurally about 1.6 % ahead, close to the smoke's 18.0 vs 17.7.
**But the relay's FullPad (on by default, DESIGN19 R17) pads every such packet to the path maximum, 1436 or 1472 B,
about 11 % of the wire.**

## 2. What the lab actually measures

`speed.warmFor` discards max(5 s, 40 RTT) of warm-up before the 20 s window (10 s with `-quick`). So ramp-up and
PMTUD time, which are both under 2 s on this path, do not enter the lab's upload, download or H3 numbers. Only
steady state counts: bytes per payload byte, losses and probe dips.

## 3. Changes, all behind core/rome/exp switches, off by default

| Switch | Where | What |
|---|---|---|
| `pmtu1500` | client and relay | quic-go patch 41: max_udp_payload_size 1472 (a 1500 B IPv4 MTU), sockets read up to 1472 B, ceiling-first PMTUD as soon as the handshake is confirmed, later probes 1 SRTT apart |
| `ackdec` | client and relay | quic-go patch 28 ACK decimation (every 10 packets or ¼ min RTT) |
| `nofullpad` | relay | packets of 1100 B and up keep their size (no FullPad, and the profile's wire policy doesn't draw them larger); smaller packets keep the wire policy's shaping (3 % budget) |

Tells:
- `pmtu1500` sends 1472 B packets where browsers send at most 1452 B (Chrome often less), and the relay announces 1472
  in its transport parameters. With the persona, the client keeps announcing 1452, so only the uplink grows.
- `nofullpad` brings back R17's tell, but only for UDP flows: their full tunnel packets sit in a 1280–1310 B class
  instead of real H3's full-size class. Bulk TCP packets are full anyway and keep the full-size class. Small packets
  keep the profile's shaping. HY2 sends natural sizes too, and with Salamander its sizes are its own plus 8, so this
  is no worse than HY2+Salamander.
- `ackdec` acknowledges as Chromium does, which is closer to a browser than the default.

## 4. Emulation, n=3 (mean ± SD over seeds)

Setup: core/internal/romegoodput, run with `ROME_GOODPUT_N=3 go test -tags sim -run TestGoodput -v ./internal/romegoodput`.
- Path: virtual time; 20 Mbit/s each way, 40 ms each way, a drop-tail queue of 1 BDP, ±1 ms jitter, IPv4+UDP headers
  counted, 1500 B MTU.
- Rows are shapes, not the products. Every row runs the same quic-go fork and BBRv1.
  - Rome: carrier Q settings, the relay's real packet size policy (FullPad over the profile's wire policy), HTTP/3
    DATA framing, 2 B datagram prefix, and a DATAGRAM-capsule fallback on a stream.
  - HY2: Initial 1252 B, upstream PMTUD, raw streams, 24 B UDP header, fragmentation.
- Inner H3: quic-go defaults with Initial 1200 B, as in the lab's labQUIC.
- Goodput is payload in Mbit/s over the lab's 20 s window after its 5 s warm-up. Ceiling: 19.23 Mbit/s at 1452 B.

| Cell | HY2-shape | Rome | +pmtu1500 | +pmtu1500,ackdec | +pmtu1500,ackdec,nofullpad |
|---|---|---|---|---|---|
| up | 18.59±0.02 | 18.59±0.02 | 18.63±0.02 | 18.67±0.02 | 18.68±0.02 |
| down | 18.65±0.02 | 18.64±0.02 | 18.68±0.03 | 18.72±0.01 | 18.70±0.05 |
| H3, 1280 TUN (the lab's) | 17.92±0.02 | 16.20±0.02 | 15.82±0.02 | 15.86±0.05 | **18.23±0.02** |
| H3, 1500 TUN | 16.68±0.39 | 17.88±0.01 | 18.11±0.08 | 18.16±0.00 | **18.38±0.01** |

Other measures, all switches against HY2-shape:
- Reverse packets per data packet: 0.16 against 0.53.
- Payload per wire byte: 0.961 against 0.959 on bulk, 0.938 against 0.923 on H3 at the 1280 TUN.
- Queue delay (SRTT − min RTT): 47–51 against 56–61 ms on bulk.
- Lost packets per 25 s: 156–174 against 186–210 on bulk.

The first H3, 1500 TUN run gave Rome 13.7 rather than 17.9. In that cell, inner packets cross between datagrams and
the capsule stream, so it is unstable; only the switched rows are steady.

Time to line rate, the first 500 ms window at 95 % of the ceiling: 1.0–1.2 s for every row (BBRv1 startup). Fast
PMTUD reaches 1472 B within about 1 RTT of the handshake; upstream needs about 1.6 s to reach ~1436 B. This doesn't
show in the lab, which discards its 5 s warm-up.

## 5. What is left

- Bulk up and down: all switches give +0.4 % over HY2-shape, not 1–3 %. Overhead per byte is spent: the ceiling is
  19.23 and the shapes reach 18.6–18.7. The remaining ~3 % goes to BBRv1 (PROBE_RTT dips, about 190 lost packets per
  25 s from queue overflow), which the cc session owns.
- The model's H3 cell doesn't reproduce the smoke's Rome 18.0 at its defaults (it gives 16.2), so the lab may differ
  in the inner packet sizes. The final lab row is the check.

## 6. All switches together (after merging rome d6402171 and rome-fec 01c305c1), n=3

`nofullpad` is now applied where the relay builds its packet size policy (`https3QUICConfig`), not by unwrapping
afterwards. Anything that wraps the policy later wraps `romeBulkKeep`. TestRomeGoodputNoFullPad checks it with every
switch of the final row named at once.

The all-on row models what the emulation can reach:
- `pmtu1500`, `ackdec` and `nofullpad`;
- udpfec's envelope on every UDP payload: a 15 B prefix instead of 2 (FEC flow ID 2^32 as an 8 B varint, sequence 4,
  TLV length 1, flow ID 1), with no repairs on a clean path;
- romecc `losstol` on both ends with `cc-rttconfirm,cc-lt-probe=64,cc-lt-police,low-queue`.

Window 5–25 s, Mbit/s:

| Cell | HY2-shape | Rome today | Rome all-on |
|---|---|---|---|
| up | 18.59±0.00 | 18.61±0.03 | **19.08±0.00** (+2.6 %) |
| down | 18.66±0.03 | 18.63±0.00 | **19.12±0.00** (+2.5 %) |
| H3, 1280 TUN | 17.92±0.02 | 16.19±0.04 | **18.48±0.00** (+3.1 %) |
| H3, 1500 TUN | 16.91±0.33 | 15.02±2.44 | **18.62±0.00** |

Queue delay with all switches: 36–46 ms against 56–65 ms for HY2-shape.

## 7. Startup: `cc-resume` (TestStartup, n=3)

The relay's LOSSY-5 memory now covers Rome downlinks, and the client keeps an in-memory uplink memory per relay
address. The next connection jumps to half the remembered window once its first RTT is within 2× of the remembered
one. The jump is paced, and a loss in the unvalidated flight retreats. The client arms after `up-cc`'s install,
because an install restarts the controller.

The limit is 96.1 % of the line from the first RTT after the handshake. Mbit/s:

| Case | up 0–1 s | up 0–2 s | down 0–1 s | down 0–2 s | up / down 0–10 s |
|---|---|---|---|---|---|
| HY2-shape cold | 14.11±0.22 | 17.28 | 11.79±1.80 | 17.28 | 18.81 / 18.83 |
| Rome all-on cold | 12.21±2.82 | 17.34 | 14.31±0.06 | 16.97 | 18.85 / 18.63 |
| Rome all-on resumed | **17.04±0.04** | **18.13** | **16.87±1.29** | **18.07** | **19.01 / 19.04** |
| Resumed, rate now 5 Mbit/s | 4.47 | 4.64 | 2.34±1.04 | 4.66 | 4.75 / 4.73 |
| HY2-shape cold, 5 Mbit/s | 4.50 | 4.64 | 4.51 | 4.65 | 4.77 / 4.78 |

The safety case is a path whose rate fell to a quarter at the same RTT. The RTT check can't see it, so the jump
happens and the loss retreat recovers it within 2 s. The uplink loses nothing; the downlink loses about 2 Mbit/s
over its first second, with 210 lost packets.

The lab discards its 5 s warm-up, so startup shows only in measures without warm-up, such as page loads, short
flows and RPM.
