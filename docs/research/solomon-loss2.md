# Solomon loss 2: 高安全 under loss, real-time jitter and 优先TCP, paired against Hysteria 2 (SGT 12/9)

Session solomon-loss2, branch `solomon-loss2`. All figures are in-process (core/internal/sim, `-tags sim`): the real
client, relay and WireGuard server on a 20 Mbit/s, 80 ms path with random loss both ways (before the queue, as the
matrix), 20 s windows after a warm-up, one process per run, n=10 seeds, mean ± 95 % t interval. The inner TCP is the
sim's TCP model (CUBIC, MSS 1200), which reads low against Linux; compare arms, not levels with the lab.

## Harness

- `TestLossPaired` (internal/sim/hy2_paired_test.go): the Solomon arms of `TestLossRC` and two Hysteria 2 arms on the
  same path and seeds. Hysteria 2 terminates the app's TCP on the device, so its arm is one QUIC stream's bulk
  transfer under Brutal at the link rate (a transcription of Hysteria 2's brutal controller) or BBRv1. It also
  reports wire bytes (IP and UDP headers included) per goodput byte. Driver: one process per run (`SIM_SEED0`),
  `GOGC=400`.
- `TestRealtimeGE` (internal/sim/realtime_test.go): the lab's real-time UDP cell (250 × 1000 B/s echoed; loss = no
  echo within 1 s; jitter = p95 − min round trip), on random loss (`SIM_RT_LOSS`) or Gilbert-Elliott bursts
  (`SIM_GE_*`, the lab's `bursty` by default). The sim path gained Gilbert-Elliott loss for it.
- Lab arm `rc+reno` (`wg.LabReliableNewReno`, `cuventransport.SetReliableKeepController`): reliable carriage under
  the connection's own controller, as 高安全's NewReno rule asks.

Sim defects found on the way (not product changes):

- `cuventransport.DownlinkSwitch` was set only by cuven-wg-relay's main, so in process every downlink controller
  grant (bb1, bb3) was withdrawn and the relay sent with NewReno. Fixed: `StartStackWith` installs the relay's
  switch (internal/sim/downlink.go; `SIM_NO_DOWNLINK=1` restores the old behaviour for before/after rows). No earlier
  sim cell asked for a downlink controller, so no earlier figure ran NewReno *in place of* bb1. But the one cell meant
  to stand for 标准, `TestInnerQUICLoss` (solomon-loss.md §4), ran 标准's repair without 标准's controllers. With
  them (arm `std`: fec, dup, losstol up, bb1 down) it reaches the lab's regime. In-tunnel h3 download at 10 % loss,
  n=10, Mbit/s: plain 0.39 ± 0.02, fec 0.37 ± 0.02, std without the fix 0.35 ± 0.02, **std 6.33 ± 0.99** (lab
  10.36). The "collapse at 10 % loss" that solomon-loss.md could not tell apart was the sim's NewReno downlink.
- With `SIM_PKT` set, the path's MaxPayload (SIM_PKT + 20) drops the carriers' PMTUD probes. Under loss a carrier then
  spins in quic-go's `maybeSendAckOnlyPacket` without virtual time advancing (`SIM_NOMTU=1` lifts the limit). Whether
  a real path that black-holes PMTUD probes makes a busy loop in real time is not tested.
- quic-go's BBRv1 on a bulk stream spins under synctest, so the Hysteria 2 arm uses Brutal.
- Real-time runs: `SIM_NOMTU=1 SIM_PKT=1300` (a 1000-byte packet needs about 1120 B of carrier; at 1200 it falls back
  to stream capsules). Some runs still livelock and are dropped by the driver's timeout; n is given per row.

## 1. 高安全 under loss: capped

Mbit/s, n=10, loss 1 / 3 / 10 %:

| Arm | down | up |
|---|---|---|
| 高安全 (shipped: DATAGRAMs, NewReno) | 1.69 / 0.88 / 0.42 | 1.72 / 0.94 / 0.45 |
| rc under NewReno (E4 kept) | — | 1.74 / 0.95 / 0.46 |
| rc, BBRv1 down / loss-tolerant up | 10.10 / 8.47 / 5.09 | 10.53 / 9.11 / 5.10 |
| Hysteria 2, Brutal | 18.96 / 18.91 / 18.77 | 18.91 / 18.83 / 18.70 |

Paired rc − Hysteria 2, down: −8.86 [−9.28, −8.44], −10.44 [−11.28, −9.60], −13.68 [−14.49, −12.87]; up: −8.38,
−9.73, −13.60 (every interval excludes 0). rc under NewReno against shipped: +0.02 / +0.01 / +0.01, no gain.

Why no arm can lead within 高安全's rules:

1. **Encapsulation.** On a clean path 高安全 delivers 1.20 (up) to 1.25 (down) wire bytes per goodput byte against
   Hysteria 2's 1.05 (sim, 1200-byte carriers). Every inner packet carries its own IP/TCP header, WireGuard's 32 B,
   the v4 envelope's 21 B and the capsule or DATAGRAM frame; Hysteria 2 carries the app's bytes on one stream. At
   the lab's packet sizes the same arithmetic puts 高安全's ceiling near 17.2 Mbit/s at 3 % loss against Hysteria 2's
   18.5–18.9 (docs/research/solomon-loss.md §2). Loss repair cannot recover bytes the encapsulation spends.
2. **The controller is the whole lever, and stealth fixes it.** Reliable carriage helps only under a loss-tolerant
   outer controller (rc under NewReno: 0.95 against 0.94 at 3 %). A loss-tolerant sender keeps its rate through an
   induced loss episode by definition: in the FOCI cell BBRv1's ratio is 1.00 and NewReno's 0.10
   (LEDGER-2026-12-W1 #13). Chrome uploads with CUBIC, so a loss-tolerant upload stands out against browsers.
   DESIGN19 §5 #1 already decided "download first, where real servers run BBR; no loss-tolerant upload sender".
   The upload therefore stays at shipped 高安全's level.

Secondary metric: end-to-end inner TCP. The relay never terminates it; the only rival that also keeps it is
WireGuard (lab 0.70–0.79 Mbit/s at 3 %).

**Ruled (lead, SGT 12/9): approved, and built on solomon-loss2.** DESIGN19 §3 #1 carries the exception.
`wg.Config.ReliableDownload` asks rc and leaves the upload as it was; the relay gives every rc session
`police.Wrap(solcc.BBRv1())` whatever `-trm-cc` says (`TestReliableDownload`, `TestReliableDownlinkIsPlainBBRv1`,
REGISTRY row 39 landed). The Solomon defaults session turns it on: the relay's `-reliable-carriage` default and
installer, 高安全 setting the field in core/mobile, and README. 智能 is its own mode (mobile/solomon_mode.go) and does
not take this. Cost: a real-time UDP flow in 高安全 shares the reliable stream downstream, so its lost packets wait
for QUIC's recovery: the privacy session's TestCoverHOL measured about +120 ms p95 one-way delay at 3 % loss and
+175 ms at 10 % for rc. 标准 and 智能 never ask rc. The proposal as made: 高安全's download over rc with plain BBRv1 (no loss compensation; its FOCI response is that
of a BBR server, inside DESIGN19's baseline population of nginx, Caddy and quiche servers), the upload unchanged.
That is a change to "高安全 stays on NewReno" for the download only, and is not a default until decided. M2 is fixed
(solomon-privacy P6), so rc no longer separates data from cover.

## 2. Real-time jitter under loss: BBRv1's PROBE_RTT, then the p95 threshold

**The cause was not repair.** 标准 sends with BBRv1 both ways (自动's lossy pick: losstol, whose core is BBRv1, up;
bb1 down). A 2 Mbit/s real-time flow is application-limited, its minimum RTT expires every 10 s, and PROBE_RTT cuts
the window to four packets for 200 ms or more: at 250 packets per second the flow queues behind it and some of it
is dropped. On a clean path that alone gives 标准 0.42 % loss and 145 ms jitter (n=1). The lab's 89 ms on the bursty
cell, where recovered packets stay under 5 % and cannot reach p95, fits this and not repair.

quic-go patch 36's MinRTTConfirm (solcc `confirm`: an RTT sample within max(minRTT/32, 1 ms) of the minimum renews
it, so PROBE_RTT is skipped while the path's queue is already empty) removes it. It is off in the product today; only
the final lab row's CUVEN_R18_SOLCC sets it. In-process, 20 Mbit/s, 80 ms, random loss both ways, n=10 (fewer where
runs hit the sim livelock below), loss % / jitter ms:

| Arm | 1 % | 3 % | 10 % |
|---|---|---|---|
| 标准 shipped (confirm off) | 0.00 / 135 ± 15 (n=4) | all runs hung | 0.00 / 180 ± 107 (n=4) |
| 标准 + confirm | 0.00 / 0.54 ± 0.15 (n=8) | 0.00 / 6.72 ± 1.37 (n=8) | 0.00 / 18.0 ± 1.4 (n=4) |
| 标准 + drain + confirm | 0.00 / 0.46 ± 0.23 (n=7) | 0.00 / 6.40 ± 1.21 (n=7) | 0.00 / 18.3 ± 1.9 (n=4) |
| no repair (BBRv1 + confirm; the Hysteria 2 shape) | 1.95 / 0.10 | 5.75 / 0.10 | 19.0 / 8.7 ± 4.5 (n=3) |

`confirm` alone does it; `drain` adds nothing here and has a known fairness cost beside CUBIC, so the proposal is
`confirm` alone, on both ends (the client's uploader and the relay's BBRv1 downlink).

**What remains is the p95 threshold.** The lab's jitter is p95 − min over the packets that arrive. A sender that
repairs nothing loses its lost packets from the sample; one that recovers everything adds each recovered packet late.
Once round-trip loss (≈2p) passes 5 %, p95 lands on the recovered packets and the jitter is the recovery delay: 6.7
ms at 3 % (LOSSY-1's repair, well under an RTT) and 18 ms at 10 %. At 1 % (≈2 % round trip) 标准 is at the path's
spread. Closing the rest would need a copy sent back to back with each packet (at best a tie, 2× the flow's bytes, a
wire change for the downlink copy) or a receiver-side constant hold (jitter ≈0, latency + one recovery, sender
timestamps on the wire). Neither is built.

## 3. 优先TCP under loss: bound by the device's kernel TCP

The sim path carries datagrams only, and an outer kernel TCP would need gVisor, which does not run under synctest,
so this cell has no in-process measurement. The bound:

- **Upload.** The sender is the phone's kernel TCP (CUBIC on iOS, not selectable by an app). One connection reaches
  the Mathis rate, MSS/RTT × 1.22/√p ≈ 1.0 Mbit/s at 3 % and 80 ms. N connections reach about N× that, so 18.5 Mbit/s
  needs about 19 parallel TLS connections to one address. The archived tcp-stripe lab rows (n=3) measured 2.4 / 3.8 /
  5.7 / 6.0 Mbit/s at 4 / 8 / 12 / 16 connections, against VLESS's 0.88. Each connection stays CUBIC, so the
  stripes answer loss as a browser does. Above the six connections a browser opens per host, the connection count
  itself becomes a tell.
- **Download.** The relay's sockets already run BBR, and the HTTP/2 windows are not the limit (the client grants
  4 MiB, the relay 1 MiB). The archived rows show 6.9–8.5 Mbit/s at 3 %, against 18.2 for VLESS with a BBR server.
  The difference is termination: TCP-TERM is HTTP/3-only (mobile/experimental_tcpterm.go requires the HTTP/3
  carrier), so on the TCP carrier the inner TCP always runs end to end over the outer TCP. The outer TCP repairs the
  loss and the inner CUBIC sees head-of-line delay and leaves slow start early (the HyStart exit of rc,
  docs/research/solomon-loss.md §2). VLESS terminates at the server and sends one BBR flow.
  - Lever, 标准 only: TCP-TERM on the TCP carrier (the relay terminates the inner TCP and sends its bytes on the
    carrier's HTTP/2 connection). Expected near VLESS-on-BBR. It is design work (TCP-TERM.md covers HTTP/3 only),
    the sim cannot measure it (no outer TCP in process), and it changes nothing in 高安全, which never terminates.
  - 高安全 on 优先TCP keeps the end-to-end limit by its own rule.

**Framing (lead, SGT 12/9).** 优先TCP is built for networks that block UDP, where Hysteria 2 and the other QUIC
protocols do not run at all. Its comparison is with the TCP rivals (VLESS+REALITY, NaiveProxy). There the stripes
lead the upload by about 3× at 6 connections (archive, n=3), and the download is the open item above.

Verdict: against Hysteria 2 (UDP) this cell cannot lead within the mode's rule (TCP carrier, kernel TCP on the
device). Against TCP-only rivals the upload leads with stripes (about 3× at 6 connections, n=3, archive). The
secondary metric: it survives where UDP is blocked, the only reason to choose the mode.
