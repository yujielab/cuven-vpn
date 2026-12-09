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

## 8. Against the better HY2 row (rome-goodput2, SGT 2026-12-09)

The copy bar compares Rome with the better of HY2-bbr and HY2-brutal in each cell. Sections 4–7 compared with an
HY2 shape running BBRv1. On the bulk cells the better row is Brutal, and the lab already has it at the line.

### 8.1 What the lab archive says

The archive's matrix-final A run (80b7b415, `core/internal/fieldlab/results/matrix-final/a/`, n=10, hysteria
v2.14.0) gives these Mbit/s. The payload ceiling is 19.23.

| Path | HY2-brutal down / up | HY2-bbr down / up |
|---|---|---|
| clean | 19.2 [19.2, 19.3] / 19.1 | 18.7 / 18.6 |
| loss1 | 19.1 / 19.1 | 18.9 / 19.0 |
| loss10 | 19.1 [19.0, 19.1] / 19.0 | 17.2 / 17.2 |

The rome-t1-bulk run (fe3e2b23) agrees: Brutal 19.14 down and 19.13 up at loss10.

The emulated link (advlab/emulate) applies its stages in this order: random loss, then the policer, then the
drop-tail queue (1 BDP), then the delay. Brutal is configured at the path's rate (configs/protocols.go). Brutal's
rate counts QUIC packet bytes, not IP or UDP headers, so it overshoots the line by about 2 %, fills the queue
(79 ms) and pays its own overflow back through the ack rate. The line stays busy whatever the loss, so Brutal
reaches the ceiling on every bulk path. **Clean and lossy bulk are capped cells: no sender can lead Brutal by 5 %
there.**

### 8.2 Why HY2-bbr is about 3 % short on a clean path

HY2-bbr runs BBRv1, a port of quic-go's. Every 10 s it enters PROBE_RTT: four packets in flight for 200 ms plus
about one RTT. That is roughly 280 ms at near-zero rate in every 10 s, or about 2.8 % of the line, which is all of
its shortfall (18.66 against 19.23 in the emulation, 18.7 against 19.2 in the lab).

Rome's `cc-rttconfirm` renews the minimum RTT from samples within 1/32 of it, so Rome skips PROBE_RTT while the
queue is seen empty. That explains the +2.5 % against HY2-bbr in §6, but it is no lead against Brutal: in the
emulation Brutal measures 19.13 down and Rome 19.25, which is +0.7 %, within the ceiling's noise.

### 8.3 In-process loss paths with the real stacks (TestGoodputLoss)

`internal/romegoodput/loss_sim_test.go` runs the following rows over Cuven Sim, with Bernoulli loss each way
before the queue as the lab drops it:

- HY2-brutal: a port of Hysteria's Brutal at the line's rate, with its 5-slot ack rate, 0.8 floor and 2×BDP window;
- HY2-bbr;
- Rome's final row before this work;
- Rome's final row now.

It reproduces the lab: Brutal 18.9–19.15 and HY2-bbr 16.9–17.0 at loss10.

The table gives n=8 paired seeds, as Mbit/s and as the difference against Brutal with its 95 % CI. "before" is
the old final row. "+ackdec-loss,bias3" is this branch's final row: quic-go patch 52 plus `cc-lt-bias=3`.

| Path | Dir | Brutal | before | + ackdec-loss | + bias3 | + ackdec-loss, bias3 | no ackdec + bias3 |
|---|---|---|---|---|---|---|---|
| clean | down | 19.13 | +0.66 % [0.37, 0.95] | +0.72 % | +0.65 % | **+0.72 % [0.43, 1.00]** | +0.72 % |
| clean | up | 18.97 | +1.26 % | +1.33 % | +1.26 % | **+1.33 % [1.00, 1.65]** | +1.33 % |
| loss1 | down | 19.08 | +0.94 % | +1.03 % | +0.85 % | **+0.98 % [0.54, 1.41]** | +1.00 % |
| loss1 | up | 18.91 | +1.32 % | +1.65 % | +1.44 % | **+1.69 % [1.05, 2.32]** | +1.68 % |
| loss3 | down | 19.02 | +0.61 % | +1.04 % | +0.86 % | **+0.95 % [0.52, 1.39]** | +1.06 % |
| loss3 | up | 18.90 | +1.07 % | +1.27 % | +1.30 % | **+1.58 % [0.38, 2.79]** | +1.68 % |
| loss10 | down | 19.15 | −2.86 % [−4.29, −1.44] | −1.02 % | −1.94 % | **−0.77 % [−1.89, 0.35]** | −0.25 % |
| loss10 | up | 19.10 | −2.72 % [−3.36, −2.09] | −2.55 % | −1.62 % | **−0.55 % [−1.29, 0.18]** | −0.31 % |

Secondary metrics, Rome's final row against Brutal:
- Queue (SRTT − min RTT): 6–19 ms against 79 ms at every loss level; it was 5–11 ms before bias3.
- Bytes sent per payload byte: 1.143 against 1.256 at loss10; 1.06 against 1.16 at loss3; 1.022 against 1.120
  clean. Brutal sends its overflow and the ack rate's overshoot for nothing.

Policed path (10 Mbit/s token bucket on 50 Mbit/s, n=6): every row gets the token rate (Rome 9.65, Brutal 9.39–9.44,
HY2-bbr 9.46). Rome sends 1.19–1.21 bytes per payload byte, Brutal 7.4–7.5.

The run also showed that patch 19's pacing guard took a zero deadline as later than every check under synctest,
whose monotime is negative, so the run loop spun (seed 2006). Patch 52 makes zero mean "now". The production
clock is positive, so the relay never spun there.

### 8.4 The two changes, both off by default

- **`ackdec-loss` (quic-go patch 52, client and relay).** ACK decimation pauses while at least 1 % of a
  256-packet window of the peer's packet numbers is missing, so every second ack-eliciting packet is
  acknowledged again until a window with fewer. Decimated ACKs cost a BBR sender about 2 % of the line at 10 %
  loss.
  - quic-go skips at most one packet number per 256, so a clean path never pauses: clean behaviour and relay CPU
    are unchanged.
  - Reordering counts as gaps, so a path that reorders 1 % of packets acknowledges as quic-go's default.
- **`cc-lt-bias=3` (existing switch, now in the final row).** losstol paces 3 % above the compensated rate while it
  pays random loss back. That keeps a few milliseconds queued against random shortfalls of arrivals.
  - In romecc's simulation (n=12) loss10 goes from 0.9896 to 0.9938 of the line with loss before the bottleneck,
    and from 0.9988 to 0.9989 with loss after it.
  - Cost: in the simulation the mean queue at loss rises from 1.5–3.2 ms to 7–8 ms, and simulated RPM falls from
    721–736 to 683–688 (Brutal 616–697, HY2-bbr 743). Under a policer at 3 % loss the bytes per delivered byte rise
    from 1.16 to 1.20 (Brutal at the line's rate: 6.25).
  - A clean path has no floor, so nothing changes there.

Tried and dropped:
- A loss probe held until a queue covers it (`ProbeOnQueue`): at n=12 it is within noise of bias3 alone.
- `cc-lt-probe=0`, which reaches 0.997 in the simulation: it gives up the policer guard.
- `cc-lt-bias=5`: no better than 3.

### 8.5 H3 in the tunnel, corrected

udpfec's envelope is 9 B per payload, not 15 as §6 modelled: rome.FECFlowID is 0, a 1-byte varint. Each part
counts as follows:
- quarter stream ID: 1 B;
- FEC flow ID: 1 B;
- kind: 1 B;
- sequence number: 4 B;
- TLV length: 1 B;
- flow ID: 1 B.

With the lab's 1280 TUN a full packet carries:
- 1252 B of inner payload (1223 B of goodput behind the inner QUIC header);
- the DATAGRAM type: 1 B;
- the envelope: 9 B;
- the outer short header with the persona's 8-byte CID: 11 B;
- the AEAD tag: 16 B;
- the IP and UDP headers: 28 B.

That makes 1317 B on the wire, and a ceiling of 18.57 Mbit/s.

In the emulation (n=3) Rome all-on gets 18.57 against HY2-shape's 17.94, which is +3.5 %. HY2's own packet ceiling
is about 18.4 (a 24 B header); its BBRv1 PROBE_RTT costs it the rest. Sending udpfec's envelope only on lossy paths
would add about 0.5 % (18.67, +4.1 %); it is not built.

Against the lab's measured HY2 in-tunnel H3 (smoke, n=1: 17.7 bbr, 17.6 brutal), 18.57 would be +5 % to +5.5 %. A
5 % lead in this cell therefore depends on HY2 measuring in the lab as it did in the smoke; the physics leaves no
margin beyond that.

## 9. Physical limits after the owner's push (SGT 2026-12-09, afternoon)

The owner asked the working group to approach the physical limits and lead HY2 by a wide margin. These are the
goodput session's findings.

### 9.1 Where the bulk cells stand

Rome's final row now sits at the payload ceiling on clean, loss1 and loss3 bulk, both ways (19.2 of 19.23; §8.3).
At loss10 it is 0.99 of the ceiling. The last 1 % costs a standing queue (cc-lt-bias), which the lead declined for
RPM. Brutal is within 0.5–1 % of the ceiling on every bulk path, so none of these cells can show a 10 % lead.

### 9.2 In-tunnel H3, clean: bimodal, decided by the origin's PMTUD

Real-stack UDP lab (internal/rometest), PMTUD origin, clean, 15 s windows, n=2 each:

| Mode in a run | Goodput (Mbit/s) | Link bytes per app byte |
|---|---|---|
| The origin's packets stay at 1252 B, in HTTP Datagrams | 17.93–17.97 | 1.07 |
| The origin's PMTUD reached 1452 B, carried in DATAGRAM capsules on the session stream | 18.37–18.43 | 1.058–1.061 |

udpfec's gate stayed off (GateOns 0), so clean payloads carry the 2-byte prefix, not the 9-byte envelope.

The 17.99 against 18.44 in R18-rome-udpfec.md is at least partly this bimodality.
- udpfec alone, and udpfec with losstol and with cc-rttconfirm, showed both modes in the bisect.
- Rome-all's five runs were all in the datagram mode: 17.29–18.02, three of them 6 s windows.
- Whether its switches (pipeline, early-flows, cc-drain) make the capsule mode rarer is open at this n.

The packet ceiling of the datagram mode is 18.67. The capsule mode packs 1452-byte inner packets into full-size
outer packets, which is the most payload per wire byte available at the lab's 1280 TUN.

### 9.3 udp-fit, tried and dropped

The idea: while udpfec carries a session, drop a QUIC flow's new short-header sizes that exceed one envelope, so
that the origin's DPLPMTUD stops at the room instead of every packet being split. Same lab, PMTUD origin, n=2,
Mbit/s:

| Loss | udpfec | udpfec + udp-fit |
|---|---|---|
| clean | 17.93 / 18.43 | 17.94 / 18.41 |
| 1 % | 14.33 / 12.64 | 6.96 / 6.81 |
| 3 % | 13.87 / 12.94 | 3.59 / 4.84 |
| 10 % | 9.98 / 7.68 | 1.42 / 1.75 |

The probes were dropped and nothing was split, as designed, but FEC recovered far less. At 1 % the client
recovered 58 payloads by FEC, and 82 needed NACKs, against 459 FEC-recovered when payloads were split.

Splitting doubles the message rate, so FEC blocks of 32 close twice as fast, and repairs win the race against the
receiver's 10 ms NACK and the inner sender's loss detection. Whole ~1390-byte payloads at about 790 messages/s
take about 40 ms per block.

For the FEC owner: on lossy H3 the lever is FEC recovery latency, not packet size. With loss before the
bottleneck (the lab's emulate order) lost packets never use the line. The physical limit of FEC'd H3 at loss10 is
therefore close to the clean ceiling, about 18.5. Rome gets 8–10 there with the PMTUD origin; HY2 gets 0.36 in the lab.

### 9.4 The TUN MTU: a CPU lever

iOS sets the TUN MTU to 1280 for every protocol (ios/Shared/VPNProfile.swift), and the lab runner mirrors it.
Rome terminates TCP in its own netstack, so for TCP the MTU only sets the device-side segment size.

internal/romecpu TestClientCPU, with the MTU raised by a temporary edit (not committed), GOMAXPROCS=2. The cells are
CPU-s/GB, MTU 1280 → 9000:

| Shape | Unpaced, 8 MB | 20 Mbit/s, 80 ms, 48 MB, n=2 |
|---|---|---|
| Product engine, down | 14.1 → 8.1 | 49.8 → 41.7 (−16 %) |
| Product engine, up | 20.4 → 12.6 | 35.0 → 30.1 (−14 %) |
| Netstack floor, down | 11.0 → 5.2 | 40.9 → 31.2 (−24 %) |
| Netstack floor, up | 10.8 → 7.5 | 19.0 → 13.9 (−27 %) |
| SOCKS shape (control) | — | 18.5 down / 23.4 up whatever the MTU |

At 20 Mbit/s data reaches the netstack in packet-sized pieces, so segments stay small and the gain is smaller than
unpaced.

A product change needs:
- a Rome-only MTU on iOS (shared PacketTunnelProvider and VPNProfile code);
- a check of the NE memory limit and the accepted utun MTU on a device;
- a UDP rule so that inner QUIC PMTUD can't climb past the DATAGRAM room into capsules, which the bimodality above
  shows matters.

sing-box's and Hysteria's own TUN modes default to MTU 9000. In the lab, HY2 runs as SOCKS5 with no TUN at all.
