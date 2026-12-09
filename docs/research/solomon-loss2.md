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

**Ruled (lead, SGT 12/9): approved.** DESIGN19 §3 #1 carries the exception; the Solomon defaults session builds it
in. The proposal as made: 高安全's download over rc with plain BBRv1 (no loss compensation; its FOCI response is that
of a BBR server, inside DESIGN19's baseline population of nginx, Caddy and quiche servers), the upload unchanged.
That is a change to "高安全 stays on NewReno" for the download only, and is not a default until decided. M2 is fixed
(solomon-privacy P6), so rc no longer separates data from cover.

## 2. Real-time jitter under loss: the p95 threshold

The lab's jitter is p95 − min of the round trips of the packets that arrive. A sender that repairs nothing (Brutal)
loses its lost packets from the sample, so its p95 is the path's own spread (lab: 0.6 ms). A sender that recovers
every packet adds each recovered packet to the sample late. Once the round-trip loss, about 2p, passes 5 %, p95 lands
among the recovered packets and the jitter becomes the recovery delay:

| Random loss per direction | Round-trip loss (2p) | Repairing sender's p95 lands on |
|---|---|---|
| 1 % | ≈2 % | the path's spread (a tie on jitter, a lead on loss) |
| 3 % | ≈5.9 % | the recovery delay: a NACK resend, about an RTT (lab 89 ms) |
| 10 % | ≈19 % | the recovery delay |

In-process, Gilbert-Elliott bursts (lab `bursty`, ≈1.9 % per direction), n=1: 标准 0.00 % loss and 0.6 ms jitter;
no repair (BBRv1 both ways) 4.8 % and 0.1 ms. At 3 % random loss, n=1: 标准 0.00 % and 88 ms, which reproduces the
lab's 89 ms. The n=10 random-loss runs did not complete: with PMTUD live, even the no-repair arm shows 130–180 ms in
the sim, far from the lab's 0.6 ms, so those runs are not evidence.

What could lead, and what it costs (a decision for the lead, not built):

- **Recovery faster than the path's spread.** Only a copy sent back to back with the original can do that. At
  20 Mbit/s a 1100-byte copy arrives 0.44 ms later, so p95 − min ≈ the spread + 0.44 ms against Brutal's spread alone.
  At best that is a tie, and it costs 2× the flow's bytes. The relay sees only ciphertext and cannot pick out a
  real-time flow, so the downlink copy would need a client hint (a NEG position and a message-length hint): a wire
  change.
- **A receiver-side constant hold for real-time flows.** Every packet of the flow is released at the sender's time +
  D, with D covering one recovery (about an RTT + 20 ms, or a few ms with copies), so recovered and on-time packets
  leave alike. Jitter goes to about 0 and loss stays 0, but latency rises by D. It needs sender timestamps in the
  envelope (a wire change) and a relay-side hold for the uplink.

## 3. 优先TCP under loss: bound by the device's kernel TCP

The sim path carries datagrams only, and an outer kernel TCP would need gVisor, which does not run under synctest,
so this cell has no in-process measurement. The bound:

- **Upload.** The sender is the phone's kernel TCP (CUBIC on iOS, not selectable by an app). One connection reaches
  the Mathis rate, MSS/RTT × 1.22/√p ≈ 1.0 Mbit/s at 3 % and 80 ms. N connections reach about N× that, so 18.5 Mbit/s
  needs about 19 parallel TLS connections to one address. The archived tcp-stripe lab rows (n=3) measured 2.4 / 3.8 /
  5.7 / 6.0 Mbit/s at 4 / 8 / 12 / 16 connections, against VLESS's 0.88. Each connection stays CUBIC, so the
  stripes answer loss as a browser does. Above the six connections a browser opens per host, the connection count
  itself becomes a tell.
- **Download.** The relay's sockets already run BBR. The archived rows show 6.9–8.5 Mbit/s at 3 %, against 18.2 for
  VLESS with a BBR server. The gap is the inner TCP's own recovery behind the outer TCP's head-of-line delay (the same
  HyStart exit as rc, docs/research/solomon-loss.md §2).

Verdict: against Hysteria 2 (UDP) this cell cannot lead within the mode's rule (TCP carrier, kernel TCP on the
device). Against TCP-only rivals the upload leads with stripes (about 3× at 6 connections, n=3, archive). The
secondary metric: it survives where UDP is blocked, the only reason to choose the mode.
