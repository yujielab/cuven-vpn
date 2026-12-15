# Rome switches: built in, held or removed (rome-builtin2, SGT 2026-12-09)

The owner's direction (12/9): the app has no experimental switches; what helps Rome is built into the protocol. Every
Rome switch got a verdict here, from evidence already measured (no new measurements, as asked):

- **BUILT IN**: helps on paired evidence and hurts no other cell; adds no tell or leak; on by default on both ends and
  compatible both ways with old clients and old relays. A lab-only kill-switch stays.
- **HELD**: helps, with an open issue. Off until the issue is fixed; still in final.sh's Rome-all row so the final
  lab run measures it on top of the defaults.
- **REMOVED**: no measured help. Deleted with its code unless a research reason is stated.

## Mechanism

`core/rome/exp` has a `builtin` table: those switches are on unless named `name=off`, and `builtin=off` turns them
all off (lab only; the app never names either). The table is read by both ends, so the relay needs no flag and the
VPS installer (which never wrote `-rome-exp`) installs the defaults as it is. Two relay flag defaults changed:
`-rome-quic-cc losstol` (was `bbrq`) and `-rome-resume-session-kb` 0 now means 8192 KiB (was 32768); the lab turns
them back with the flags. The "Rome" row of final.sh now measures the defaults; Rome-all keeps only the held switches.

Compatibility. Every built-in switch is local to one end or negotiated:
- udpfec is offered in ROME_SETTINGS, so an old peer never sees an envelope;
- pipelining and 0-RTT flows are in ROME-v1 (§5, §8.3), which every relay serves;
- early-gate only holds a 0-RTT flight's bytes past a ClientHello until the handshake completes, at no cost to an
  honest client;
- ack-every and ack-every-relay only space ROME_FLOW_ACKs (the 250 ms tick stays; 192 KiB is under the client's
  256 KiB uplink buffer);
- the rest (CC, ACK decimation, coalescing, read-ahead, inline writes, the receive window, recovery timers) change
  how one end schedules its own packets and reads.

## Verdicts

| Switch | Verdict | Evidence |
|---|---|---|
| pipeline | BUILT IN | Cold connect 3.09 → 2.05 RTT (in-process, 100 ms, n=3; 7eaabcf). Flows pipelined behind the session request are in ROME-v1. |
| early-flows (safe subset) | BUILT IN | 0-RTT connect 2.05 → 1.03 RTT (n=3). Only the CONNECT and a TLS ClientHello ride 0-RTT; 0-RTT itself stays 标准-only and off with the persona (mobile/rome.go). `early-flows=any` stays lab-only (it measures what the safe subset costs). |
| early-gate (relay) | BUILT IN | Security, no cost: a replayed 0-RTT flight delivers at most a ClientHello to a destination (rome_early_gate.go). Pairs with early-flows. |
| t-lowat | BUILT IN | Carrier T rpm-up 71 → 441 clean, 483 bloated (rpmlab, real stack, n=3; f7be667); goodput unchanged. A local socket option. |
| cc:losstol, up-cc=losstol | BUILT IN | Bulk +2.5 % against HY2-bbr shape (emulation n=3, rome-goodput §6); against Brutal +0.7 to +1.7 % on clean/loss1/loss3 with a 6–19 ms queue against 79 (§8.3, n=8 paired). Loss10 −1.0/−2.5 % against a Brutal at the ceiling (a capped cell). No new tell beyond HY2-brutal's: not backing off on random loss is visible only to an observer that injects loss. |
| cc-rttconfirm, cc-drain | BUILT IN | RPM down/up 467/459 → 676/679 (rpmlab, n=3); skips BBR's PROBE_RTT dip (+2.8 % of the line). |
| cc-lt-police | BUILT IN | Under a policer, bytes sent per payload byte 1.29 → 1.12 at equal goodput (sim; 498cdb9); implies cc-lt-ptest. |
| cc-resume | BUILT IN | First second after resume: up 12.2 → 17.0, down 14.3 → 16.9 Mbit/s (n=3); a quarter-rate path recovers within 2 s (rome-goodput §7). |
| recover-keep, recover-fresh, recover-retry, recover-redial, recover-return-q | BUILT IN | Reconnect after a 10 s outage on Q 1642 → 83 ms with recover-keep (HANDOFF-rome §8); auto with all recovery switches 84 ms and back on Q 3/3 (recoverylab n=3; de8f23e). Both bugs in the handoff (early-unheard dial, stuck on T) were fixed in de8f23e. Retry and redial only re-dial while a flow waits on a dead path, as an application retrying would. |
| cold-return-q (R21, client) | BUILT IN on the lead's R21 order; unit tests only, no lab row | A session that carrier T won at its start used to stay on T for good: recover-return-q needed carrier Q to have carried the session. Now it goes back to Q once QUIC is shown to work on the network: the race's losing Q completed its handshake within the 1 s grace, or a 0-RTT flight on Q merely went unheard before T took over. A network remembered as blocking QUIC, or whose Q dial failed or stayed silent through the grace, gets no try. The race's head start is also never shorter than one lost Initial takes to repair (300 ms, quic-go's first probe timeout, plus 1.5 × the remembered round trip; it could be 225 ms). Evidence: romeclient tests over fake dialers (TestColdStartTWinsQProvenReturnsToQ, TestColdStartQUICBlockedStaysOnT, TestRaceOneLostInitialNoFallback, TestUnheardEarlyQThenBackToQ, TestColdReturnQOff). How often T wins a cold start on a lossy path is the lead's estimate (about 11 % at 10 % loss), not measured here. Tell: one more QUIC handshake about 1 s after T's connection was installed (the race's losing Q is closed, as before, and a return try dials again), then the server ends T with GOAWAY 3; after an unheard 0-RTT flight on a network that does block QUIC, up to six tries over about a minute where there were none. A head start up to 75 ms longer on a first connection. Kill-switch `cold-return-q=off`. |
| cold-keep-q (R21, client) | BUILT IN on the lead's R21 order; unit tests only, no lab row | With cold-return-q, the race's losing Q connection that completed its handshake within the grace is kept instead of closed, and the session moves onto that connection as soon as it is there: no second QUIC handshake and no wait for recover-return-q's first try (1 s). A kept connection that nothing adopts within 3 s is closed (as it used to be at once); a path change and the session's end close it too; at most one is held. The connection's receive-window limit (QUIC keeps one callback for a connection's life) is re-pointed at the adopting attachment before anything is requested on it, so the limit is still the one announced on that connection's own session stream (race.go, windowRef). Evidence: romeclient TestColdStartKeepsLosingQ (dials Q and T only; on Q well before the 5 s first try; T closed), TestSpareQBounded, TestWindowRefRebind; TestColdStartTWinsQProvenReturnsToQ covers `cold-keep-q=off` (the redial). Tell: it removes cold-return-q's extra handshake; what remains is the race as before, a QUIC connection idle for up to about a second, then the session request on it and GOAWAY 3 on T, like a client that raced and kept QUIC. Real stack (romeclient TestReturnToQRealStack: the product client's session against a real relay behind a loopback path whose first QUIC datagrams are 600 ms late): T wins, the session ends on Q with one QUIC dial in all (two with `cold-keep-q=off`), a 600 KiB echo flow opened on T crosses the move byte-exact, a flow opened after it works, the relay hands T's connection GOAWAY 3, and the Q connection's limit is its own attachment's. **A bug that test found, fixed with it:** the return (recover-return-q's as well) moved a session whose T worked even when nothing could be resumed, by logging in again with the key: a new session, every flow reset. A session without tickets (高安全模式 keeps none) with a flow open hit it. The return now needs the server to have resumed the session on Q, or a session with no flows; without a ticket a session with flows is not tried (TestReturnToQKeepsFlowsWithoutTickets). Not covered: a 0-RTT (early) Q that lost the race is still closed and redialed. Kill-switch `cold-keep-q=off`. |
| probe-heard (R21, relay and client) | BUILT IN on the lead's R21 order; unit tests only, no lab row | Rome was left out of quic-go patch 58: only Cuven Solomon armed it. Now the connection of an admitted Rome session (relay) and carrier Q's connection (client) answer the first packet heard while their probe timeouts run with one probe at once, instead of at the backed-off timer; the timer itself is quic-go's. With it: recover-keep's standby stands down only when the kept connection delivers a capsule on the session's stream (a PONG, a flow acknowledgement) or a flow's bytes, not on any QUIC packet (an ACK-only packet proved nothing about the session); and ROME_PINGs are 0.5 to 1.5 s apart, 1 s on average, instead of exactly 1 s. Evidence: cuventransport TestRomeProbeHeardArmsSessionsOnly (an admitted session's connection is armed once; a visitor's and a refused key's are not; none with the switch off), romeclient TestStandbyIgnoresAckOnlyPackets, TestStandbyStandsDownOnPong, TestStandbyStandsDownOnFlowBytes, TestPingGaps. The recovery time it buys was not measured for Rome. Tell: Solomon's documented residual (docs/research/solomon-reconnect.md): an observer who drops only one direction sees one probe per packet heard instead of the timer's; no fixed 1 Hz ping any more. Kill-switch `probe-heard=off` (the ping gaps and the stand-down rule have no switch). **Removed with it:** recover-probe and recover-probe-relay (HELD until now for their fixed 200 ms probe series) and their code; quic-go patch 37 stays for Solomon's -quic-probe-ceiling. |
| ackdec, ackdec-loss | BUILT IN | Reverse packets per data packet 0.53 → 0.16, bulk +0.2 % (emulation n=3); ackdec-loss makes loss10 level with no-ackdec (§8.3, CIs overlap). Acknowledges as Chromium does, closer to a browser than quic-go's default. |
| udpfec | BUILT IN | Real-time loss at 10 % 19.4 → 0.17 %; inner QUIC at 1 / 3 / 10 % 2.5 / 1.1 / 0.5 → 15.7 / 14.8 / 12.1 Mbit/s (n=3; a95a48f). Loss gate: plain on a clean path, no cost there. Negotiated. |
| udpfec-sparse (R21, relay and client) | BUILT IN on the lead's R21 order; synthetic-clock unit tests only, no lab row | On a lossy path (the level's schedule on) every source of a slow flow is followed at once by one repair over the window, so a lost real-time packet is rebuilt one packet behind. Slow: at most 30 sources in each of the last two 50 ms windows (600 packets a second), measured from the flow's first source, so a fast flow never counts. The repairs added stay under 4 Mbit/s (a token bucket); beyond that, and for fast flows, the level's schedule is as before. Evidence (cuventransport/fec_sparse_test.go, testing/synctest, 250 packets/s of 1000 B, 80 ms round trip, one source lost at each of 16 consecutive places): late by min / median / max 2 / 6 / 98 ms at the 3 % level and 2 / 6 / 10 ms at the 10 % level with the level's schedule, 0 / 0 / 0 ms with sparse repair; a 2000 packets/s flow sends the same repairs with and without; 600 packets/s of 1300 B sends 4.02 Mbit/s of repairs (1.06 without); a session that does not set it (Solomon's) sends byte-identical envelopes (a hash taken on the tree before the change). Cost: a slow flow's repair bytes go from 12.5–25 % of its data to about 100 % while the path is lossy (the real-time cell's 2 Mbit/s flow sends 2 Mbit/s of repairs); nothing on a clean path. Tell: on lossy paths only, one more datagram of the data's size class right behind each datagram of a slow flow, inside the tunnel's encryption but visible as doubled packet counts for such flows. Risk: a repair that overtakes its source on the path is kept by the decoder and spends its kept-repair budget; a path that reorders neighbours often loses some of the gain (seen in the test harness before its path kept order, not measured on a real path). Kill-switch `udpfec-sparse=off`. |
| coalesce, coalesce-relay | BUILT IN | Relay CPU per GB on a download 32.4 → 27.5 s; tiny relay packets 1575 → 0 per 25 MB (1bc1d36). Fewer tiny packets is closer to real H3. |
| ack-every=256, ack-every-relay=192 | BUILT IN | Server peak memory at or under HY2's (flows10 69.2 against 80.9 MiB, n=5; daa7054, bea17c9). |
| relay:-rome-resume-session-kb=8192 | BUILT IN (flag default) | Part of the same n=5 cost row; dlmax at ~380 Mbit/s unchanged with it (rome-cpu, relaycost). |
| readahead-relay | BUILT IN | Relay ul20 CPU 56.5 → 50.4 s/GB; no regression on dl20, flows10, dlmax (n=3; rome-cpu). |
| inline-relay, sendinline-relay (relaycost) | BUILT IN | Relay CPU against HY2: ul20 −7.3 %, dl20 −11.7 %, dl150 peak −16 % (n=5 paired; rome-cpu "relay's cost is wakeups"). |
| bulkread-relay (rome-cpu2) | BUILT IN | A bulk flow's download read in 128 KiB buffers, not 32 KiB; small reads go back to 32 KiB. Relay CPU against HY2 (romecost, paired, with the final row's switches): dlmax +8.5 % → −2.0 % ± 4.0 % (n=10), flows10 −2.8 % → −7.6 % ± 3.0 % (n=10); relay peak dlmax −12.0 % ± 0.8 %, flows10 −17.6 % ± 1.4 %. Against off (n=4): dl20, ul20, idle CPU level; dl150 −6.6 % ± 6.5 %; relay peak +1 to +2.5 % (about 0.5 MiB). |
| rwin=6144 (relaycost) | BUILT IN | Max download 160 → 371–396 Mbit/s (HY2 355–379); client peak on flows10 59.6 against HY2's 79.3 MiB. |
| fit (rome-mtu, relay and client) | BUILT IN | H3 in the tunnel, PMTUD origin, clean: 18.19 → 18.56 Mbit/s, +2.0 % [+0.4, +3.7] over the built-ins without pmtu1500 (rometest TestRomeMTUFitPaired, real stack, n=6 paired). The built-ins alone are bimodal: in 4 of 6 runs the origin's packets outgrow the datagram room and ride DATAGRAM capsules (18.0). rtt150 and 1200-B origins unchanged (CIs span 0). No tell: it drops only an inner QUIC probe above the datagram room (at most 3 per flow in 10 s, never a size the flow uses, never a non-QUIC flow, never while udpfec sends) and adds no outer size or packet. Pinned by TestRomeFitDropsOnlyProbes and TestFitDropsOnlyProbes. |
| sched (R20, relay and client) | BUILT IN on the owner's R20 order; emulation only, no lab row | Carrier Q flows leave interactive first: a burst's first 64 KiB at urgency 4, up to 1 MiB at 5, the rest at 6 (the session's stream stays at 3); a 0.5 s pause starts a new burst; streams of one urgency share round-robin. Bytes ahead of the bulk class spend a 2 MiB per-connection credit that bytes sent at bulk urgency earn back 3:1, and a flow without credit sends at bulk urgency: bytes ahead of the bulk class are at most 2 MiB + 3 × the bulk-class bytes. The bulk class (long transfers and demoted short flows, round-robin) so keeps at least a quarter beyond the first 2 MiB; one long transfer's own share can be less. Evidence: unit tests (order, the class bounds, the starvation bound: rome/sched, cuventransport TestRomeSchedWrites) and one in-process emulation on the real stack (rometest TestRomeSchedShortFlowAheadOfBulk: 20 Mbit/s, 80 ms, four bulk flows, median of 5): a 256 KiB object on a new flow, download 639–644 → 205–257 ms (plain and resumable flows), upload 625–628 → 316–321 ms. No field-lab run and no comparison with Hysteria 2 exists; page-load and RPM leads are expected, not shown. No tell: the order is inside the encryption; packets, sizes and pacing are the congestion controller's. Uses quic-go's RFC 9218 stream priorities locally (patch 57 exposes them on the client's request stream); nothing is sent to the peer. Kill-switch `sched=off`. |
| flowcopy, flowcopy-relay (R21, client and relay) | BUILT IN on the owner's R21 order; no Rome lab row | Carrier Q: a new TCP flow's start is sent in at most 2 more packets each way, 8–15 ms apart; each copy is one frame in one packet with the stream's first ≤1200 B sent by then (quic-go patch 38, SetRepeatWhole), only after the handshake and only while the connection declared a loss in the last 30 s (dated at flow starts). Evidence: Cuven Solomon's same mechanism in process (80 ms, 10 % loss, n=200: 135 → 94 ms to the first byte); rometest TestRomeFlowCopy*: none on a clean path, both ends arm at 8 % loss and each sends at most 2 copy frames per armed flow (counted at the stream layer), a bulk answer adds no bulk copies (past 8 KiB within the spacing its start is not copied at all). Tell: on lossy paths only, at most 2 more packets per flow in each direction, each no larger than the flow's first 1200 B plus framing; the second copy can be larger than the first when more of the start was sent in between. Lab arm: flowcopy-always. |
| UDP receive backlog (R20, client) | Already the default (not a switch), NOT measured | A received payload was dropped when the socket's reader was 64 payloads behind (romeclient/udp.go). Now up to 512 KiB per socket and 2 MiB per session wait behind those 64, and the oldest go first beyond that. Evidence: unit tests (a 300-payload burst kept in order, drop-oldest at the bound, the session bound, a concurrent reader). Whether the old drop cost goodput in the lab was never confirmed. |
| 0-RTT anti-replay cache growing with use (relaycost) | Already the default | Not a switch. |
| pmtu1500 | HELD | Bulk +0.2 % (emulation). Open issue: a tell. 1472-byte packets where browsers send at most 1452, and the relay announces 1472. |
| nofullpad (relay) | HELD | H3 in the tunnel 15.86 → 18.23 Mbit/s (+15 %, emulation n=3), the cell the copy bar's H3 lead depends on. Open issue: it brings back R17's tell for UDP flows (full tunnel packets in a 1280–1310 B class). That is no worse than HY2+Salamander, but it is a new tell against today's Rome. The owner decides; it is in Rome-all so the final run prices it. |
| procs=1 (client) | HELD | Client CPU −16 to −30 % (n=3). Open issue: an iPhone's single-core ceiling is unmeasured (rome-cpu: measure on a device first). |
| gc-relay=50 (rome-cpu2) | BUILT IN | Rome relay peak at dlmax, defaults against HY2 v2.14.0: +7.4 % ± 0.9 % behind without it (n=10 paired), −12.0 % ± 0.8 % with it (n=10, final-row set). It is process-wide, so Cuven Solomon's relay was priced in core/wg's in-process cells, GOGC 50 against 100, paired n=6: relay CPU/GB at 20 Mbit/s https3 up −1.8 % ± 5.9 %, down −1.6 % ± 6.1 %, tcp up −2.2 % ± 12.8 %, down −1.6 % ± 13.1 %; flood relay µs/packet https3 up −0.9 % ± 7.2 %, down +3.1 % ± 3.5 %, tcp up −4.9 % ± 8.6 %, down −1.3 % ± 3.3 % (none significant); the process's peak memory −44.8 % ± 7.2 %. No tell: a local GC setting. |
| t-frame | HELD | rpm-up on T 487 → 514–536 with t-lowat (n=1 only). Open issue: no paired n≥3 run. |
| cc-qcap | HELD | Simulated RPM at 10–20 ms ACK aggregation 555/479 → 579/514 over cc-drain. Open issue: simulation only, never in a lab row. |
| cc-lt-bias=3 | HELD | Loss10 goodput level with Brutal, but lossy-path RPM −7.5 % (51b932b): it hurts another cell. |
| recover-swift-relay | REMOVED from the inventory; code kept | Never measured on its own. Research reason: it is the only fix proposed for carrier T's 1 s GOAWAY wait, for recoverylab to price. |
| egress-cc (relay) | REMOVED, code deleted | No measurement of it in any cell. |
| 连接前先确认目标 (dial-first, 实验性功能 row) | REMOVED (row deleted) | No measured help in any cell. On Rome it costs a round trip per flow (connect() waits for the relay's answer, so the first bytes can't ride with the CONNECT). Engine.SetDialFirst and the tunnel's DialFirst stay: the iOS extension still calls them (ios/ is the app session's), and ROME-v1 keeps truthful connect semantics as a client option. |
| cc-lt-plain, cc-lt-ptest, cc-lt-probe, cc-lt-max, udpfec-always, udpfec-levels, early-flows=any | Lab knobs, kept | A/B and research parameters of the switches above; never on in a product. |

## Tells, switch by switch

Checked against rome-goodput.md §3, solomon-reconnect.md ("The tell"), ROME-v1's persona notes and README's 隐私 list:
- **Recorded tells, so held:** pmtu1500 (1472 B packets, more than any browser sends), nofullpad (R17's size class for
  UDP flows).
- **Closer to a browser than before:** ackdec (Chromium's ACK rate) and coalesce/coalesce-relay (no lone 2–5 B
  DATA-header packets).
- **Not on the wire, or inside the encryption:** t-lowat and rwin (local socket and window limits), readahead, inline
  sendinline and bulkread (relay scheduling; bulkread's larger DATA frames are inside the encryption, the packets and their pacing are unchanged), ack-every (flow ACKs inside streams), udpfec (its envelope is inside the QUIC
  datagram; repairs exist only once loss appears, sized like the data), cc-resume (a paced jump within 2× of a
  remembered window).
- **0-RTT:** pipeline and early-flows send nothing a browser's H3 0-RTT does not. 0-RTT itself is unchanged: 标准
  only and off with the persona. That the relay accepts 0-RTT was already listed (-rome-0rtt).
- **losstol:** it keeps BBR's response to congestion and pays back only random loss, at most 25 %. It is not
  Turbo's fixed rate. An observer sees it only by dropping packets itself, which is active probing. HY2-brutal goes
  further.

Carrier, recovery and FEC tells (R20/R21), each recorded and priced in the loss3 arm of final-tell.sh:
- **back-to-Q after a T win (recover.go, GOAWAY 3):** when carrier T wins the race Rome keeps trying carrier Q in
  the background; a try that succeeds sends ROME_GOAWAY reason 3 on T and the session returns to Q. An on-path
  observer sees the TCP carrier carry a session, then a GOAWAY and close, with a QUIC connection to the same relay
  taking over: the race's own losing Q connection, kept up to 3 s (cold-keep-q), or a new one about 1 s later. The
  return happens only when the relay resumes the session on Q or the session has no flows. It is a TCP→QUIC handover
  correlated in time. Browsers do not hand a session
  from H2/TCP to H3/QUIC this way, so it is a behavioral tell; it fires only after T wins, which is itself the
  uncommon case (Q usually wins the race).
- **sparse udpfec repair (lossy real-time flows only):** on a slow real-time flow (≤30 sources per 50 ms) each source
  datagram is followed at once, in the same send, by one repair the size of the window's largest symbol, so the
  flow's datagram count doubles while the path is lossy. The envelope is inside the QUIC datagram (already listed),
  but the back-to-back source→repair pairs are a timing/pairing signature an observer can see once loss appears.
  No repair on a clean path (the loss gate).
- **flow-start copies on carrier Q (recent loss only):** with flow duplication, a new flow's opening is followed by
  at most 2 copy packets per direction, each holding the flow's first ≤1200 B sent by then, 8–15 ms apart, and only
  when the path saw loss in the last 30 s. The copies'
  near-size, short-delay burst at flow start is a tell, gated on recent loss so a clean path shows none; it is the
  Rome carrier-Q form of Solomon's LOSSY-E duplication and no worse than it.
- **reactive probe on Rome (Solomon's residual, probe-heard):** after an outage, each end sends one extra probe as soon
  as it hears a packet from the other (quic-go patch 58, at most one per PTO interval); with no packet heard the
  probes are quic-go's own. recover-probe's 200 ms probe series was removed in R21. ROME_PINGs on an active session
  are spaced uniformly in [0.5, 1.5) s instead of every 1 s, so the session stream has no fixed period to lock onto.

## The app's Rome page

What a user must decide: 高安全模式 only (it trades 0-RTT, resume tickets and plain DNS for a slower connect).
The transport preference is not needed: Rome races carrier Q and carrier T and recovers between them itself. Rome's
server sees every flow's destination (a name or an address, and its port) in every mode, 高安全模式 included, because
it dials them; it does not see the content of TLS traffic inside a flow.
