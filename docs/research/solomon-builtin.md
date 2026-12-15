# Solomon built-ins: one verdict per switch (SGT 2026-12-09)

Branch `solomon-builtin2`. The owner's direction (12/9) is that the app has no experimental switches. A switch
that helps Solomon is built into the protocol, and the app's Solomon page has one choice, 模式: 智能 · 标准 · 高安全
(core `mobile.SetSolomonMode`). Every switch below got one verdict:

- **BUILT IN:** it helps on paired evidence and hurts no other cell, and it is clean. It is on by default in the
  modes its design allows, and its relay side is on by default (flag default and installer). The lab can still turn
  it off with `CUVEN_LAB_OFF=name+name` or `relay:-flag=false`; the app cannot.
- **HELD:** it helps but has an open finding, so it stays off until that finding is fixed.
- **REMOVED:** it has no measured help. Its row is deleted. Its code goes too, unless a research reason is stated.

Evidence is in-process or from earlier lab runs. The single final lab run decides every cell.

## Modes

| | 标准 | 智能 | 高安全 |
|---|---|---|---|
| Relay terminates TCP/UDP | yes | no (the relay process forwards WireGuard ciphertext; the VPS's WireGuard still sees destinations, as in every mode) | no |
| Packet policy (plain DNS refused, inbound filtered) | no | yes | yes |
| 0-RTT, ACK shaping, loss repair, flow duplication, 自动 CC, carrier engine | yes | yes | no |
| PQ rotation | alongside the first handshake | alongside, in the carrier only | before the handshake, fail-closed when granted |

智能's remaining exclusions, each with its reason, are in `core/mobile/solomon_mode.go` (`smartExclusions`).
`TestSolomonModeEffectiveConfig` pins each mode's effective configuration.

## Verdicts

| Switch | Verdict | Evidence | Clean | Modes |
|---|---|---|---|---|
| TCP 加速 (`tcp-term`, `-tcp-termination`) | BUILT IN (shipped) | lab n=10: 19 Mbit/s at 1–3 % loss vs WireGuard 0.6–1.2 | review table, M1 copy fixed | 标准 |
| UDP 加速 + FEC (`udp-term`, `-udp-termination`, `-udp-termination-fec`) | BUILT IN (lead's decision) | h3 lead needs it (solomon-goodput.md: cap 18.4–18.8) | M5 copy in README; M4 relay buffers to watch | 标准 |
| Speculative first flight (`CUVEN_SPECULATIVE`, `-tcp-termination-speculative`) | BUILT IN | archive lab n=10: 177 vs TUIC 225 ms | pin-only rule; tell undecided in-process (final-tell.sh decides) | 标准 (the app persists the relay's grant) |
| TCP 加速 early stream window (`early-window`, `mobile.SetTCPTermEarlyWindow`) | BUILT IN (lead, R20) | no lab figure; flow-control arithmetic (a response over 64 KiB waits one round trip less) and wg TestTCPTermEarlyWindowLetsFirstFlightPast64K | client only; one MAX_STREAM_DATA leaves earlier inside 1-RTT; connection window unchanged; on a speculative open the raise leaves before the carrier request is answered | 标准 (with the optimistic open) |
| Speculative opening shape (`spec-shape`, wg/flight_slot.go; quic-go patch 60) | BUILT IN (lead, R21) | in process only: the client flight after the handshake with one staged connection is `1250, hello` instead of `1250, ~180, hello, ~465` (wg TestSpecShapeFlightCounts); cold connect 2.11 vs 2.12 RTT (n=15). Not measured against the opening classifier. | client only; no round trip added (a stream's HEADERS wait at most the 2 ms GET gap, never the device's bytes); with three large hellos the packing varies more than the saving | 标准 with the browser flight and the speculative first flight |
| `-handshake-replay` | BUILT IN | lost-response connect 5.26 s → 0.26 s (n=10) | solomon-connect.md §1; FuzzHandshakeReplay | all |
| Browser opening, flight, `-browser-answer` | BUILT IN (lead's decision) | stealth cell: first 6 records match Chromium | H1 fixed (quic-go patch 55: hold only with a request); L7 fixed | all; 1280-MTU paths fall back to TCP |
| `-cover-pause-silent` | BUILT IN | reconnect after 10 s outage 1602 → 82 ms (n=5) | review L6: removes a tell | all |
| 封锁快速切换 (stall TCP leg, fast stall, term watch) | BUILT IN | UDP block recovery 2.8 → 1.2 s; TCP-TERM saw no stall for 19 s without term watch | review L5 | all |
| Gap-hold (`CUVEN_R18_GAPHOLD`) | BUILT IN | first packet after a redial: 27/30 lost → 0/30 | review L4 | all |
| 闲置时减少心跳 (`idle-keepers`) | BUILT IN | tlab n=3: 534 → 180 wakes/h | review L4; the idle-rhythm tell is not measurable in process, so final-idle.sh decides | 标准, 智能 (高安全 keeps today's rhythm) |
| Idle sampler (`idle-sampler`, R21 mobile-10) | BUILT IN (R21) | not measured: unit tests only. The careful-resume sampler holds no timer on an idle tunnel (was one fire a second per carrier, 3600 an hour); the relay's sampler backs off to 8 s on a session that receives only keepalives. The parked sampler still samples once at each keepalive sent, so a remembered window does not expire while the carrier hears from the relay (review G1-1) | no wire change: the sampler only reads counters | all modes; `CUVEN_LAB_OFF=idle-sampler` |
| solcc `drain+drainmax=2+confirm+ltmax=40+ltpolice+ltfast` (client, `-solomon-cc`) | BUILT IN | drainmax=2 (R20, simulated: beside CUBIC on 1 BDP 0.67–0.80 of the link vs 0.37–0.41 unbounded, alone the same queue); cclab n=3: bloated RPM 433 → 678; loss30 down 2.1 → 18.7 | CC only; yields share to CUBIC (no cell) | where the controller is BBRv1/losstol, including 高安全's rc download |
| `-down-losstol` (`CUVEN_R18_DOWN_LOSSTOL`) | BUILT IN | the fix to shipped 标准: loss30 2.1 → 16.5 alone | CC only | 标准 (trm sessions) |
| 快速恢复连接 (`fast-resume`) | BUILT IN | 298 → 216 ms to first byte | 0-RTT carries the connect request only | 标准, 智能 |
| 确认包整形 (`ack-shape`) | BUILT IN | uplink ACK rate at a browser's | client-only | 标准, 智能 |
| 握手合并, 连接端口立即复用, 唤醒后立即重连, 提前安装隧道设置 | BUILT IN (shipped defaults) | solomon-connect.md, STATUS | reviewed | per their rows (Rome unchanged) |
| 后量子前向安全 | BUILT IN, no connect cost | TestPQConnectTimeCell (25 ms each way, n=20): alongside 120.9 ms, none 118.6, before-handshake 222.3 | review PQ section; pqpsk formal model and chaos gates | 标准/智能 alongside; 高安全 before the handshake when granted; installer `--pq-psk` on for new installs |
| Reactive probe (`probe-heard`, `-quic-probe-heard`, quic-go patch 58) | BUILT IN (R20) | R18 lab n=3, 5 s outage, running download: first new byte 4.6 s after the path's return; probe-on-heard alone 0.8–4.2 s. The client's probe on an OS path event is new and unmeasured | one extra packet per event, at most one per PTO interval; the PTO timer is not restarted (fork tests: without an event the probes equal upstream's over 10 s and 120 s, after an event the timer-driven probes keep their times, an event with an expiring PTO adds nothing); the relay arms it per authorized session. Tell, not measured: an observer who drops one direction only sees the blocked end probe at once; a path event on a dead path sends one packet upstream would not | all |
| Loss book of the loss-tolerant senders (`lossbook`, `-solomon-lossbook`; internal/cc/losstol) | BUILT IN (R21) | not measured: unit tests only (a refunded spurious loss leaves the floor exactly as if never reported; a 10 s blackout and a round over 2 × the loss bound are not learned; a restart after a migration keeps the floor finite). `CUVEN_LAB_OFF=lossbook` on the client and `-solomon-lossbook=false` on the relay give the learning before it back, also under `-solomon-cc=off` | no wire change: only what the sender learns about its path's loss |
| Ordered retransmission (`ordered-retransmit`, `-ordered-retransmit`, quic-go patch 48) | BUILT IN (R21, lead's decision) | pre-pause lab data only (a download resumes with its first missing bytes after a network change); not re-measured | no wire change: only the order in which a sender resends its own lost STREAM frames; process-wide in the fork, so Rome sessions in the same process get it | all |
| Stall yields to a network change (`stall-yield`, client only) | BUILT IN (R21, lead's decision) | not measured: unit tests only (the network change is handled within 200 ms of its report instead of behind the 250 ms confirmation); the R18 handover cell's runs predate the pause and were not repeated | no wire change and no extra packet: the migration the client would make anyway starts up to max(250 ms, 2·SRTT) earlier; bounded to 3 yields in a row per 10 s, then a stall is handled to its end |
| 断网快速恢复, `-quic-probe-ceiling`, probe split | HELD | reconnect 82 ms (cover-pause alone gives it) | M3: the probe count and timing still tell (privacy session: split AUC 1.00 on timing) | off |
| Reliable download (`rc`, `-reliable-carriage=auto`) | BUILT IN | solomon-loss2.md §1, prior 3 % loss simulation, 0.88 → 8.47 Mbit/s down with **both directions** changed. The download-only default has no measured throughput yet. | M2 fixed. Real-time UDP pays about +120 ms p95 one-way at 3 % loss. Upload unchanged. | 高安全 over HTTPS/3, lab opt-out `CUVEN_LAB_OFF=rc` |
| 按需可靠承载 (`smart-rcg`, NEG `rcg` 27, `-reliable-carriage=auto`) | HELD (lead, SGT 12/15): off by default, lab opt-in `CUVEN_R18_SMART_RCG=1`; the relay still offers `rcg`, inert until a client asks | Held because the gate cannot see the case it was meant for: an inner TCP the loss has already cut below the path's rate does not fill the connection, so it reads as application-limited and stays on DATAGRAMs; the gain where the gate does act is unshown. No lab run. The gate (internal/gatemeter) starts on DATAGRAMs and moves a session to the stream only when its sender measures over 1 % loss (off under 0.5 %) and has been held back by its own connection (a send queue that does not empty) for about 1.75 s. SIMULATED with the real senders (romecc TestGateSimAppLimitedAndBulk, 3 seeds, 20 Mbit/s, 80 ms, 3 % and 10 % loss): 0.5, 2 and 4 Mbit/s application-limited flows are on the stream 0 % of the time under both ends' shipped BBRv1 and losstol; a sender that always has more is on it 100 %. Plain BBRv1 (solcc off) put a 2 Mbit/s flow on the stream for 5.6 % of one run in three at 10 % loss. The first rule (offered rate against cwnd/srtt) put every such flow on the stream under BBR and was replaced (R21 review G0-1). NOT covered: an inner TCP already cut below the path's rate by the loss reads as application-limited and stays on DATAGRAMs with loss repair, so the gate acts only for transfers that fill the connection despite the loss; its gain there over loss repair is unmeasured, and so are real-time latency beside such a transfer and the tell. Needs an n≥10 lab run before any gain is claimed. | Relay stays blind (WireGuard ciphertext only). While on the stream: stream-packed full-size packets instead of one DATAGRAM per envelope, and no repair or flow-start copies; unmeasured. | off (智能 over HTTPS/3 with the opt-in) |
| Lossy capsules, reliable upload and ordered repair (`ord`) | HELD | solomon-loss2.md §1 | Lab only. The default relay offer excludes ord. | off |
| 备用服务器地址 (`alt-relay`) | BUILT IN (failover session, solomon 6fa38d0) | IP block 2.30 s all / 2.92 s alt vs urltest ≈97 s (n=10) | H2, M6, M7, L11 fixed; alternates in-tunnel (NEG 26 `alt`) | every HTTPS/3 mode |
| 闲置时休眠 (`idle-hibernate`) | HELD | 486 → 0 wakes/h | a sleeping tunnel cannot receive (inbound pushes wait for the next device packet); unmeasured on a device | off |
| Unpadded seal on a backlogged reliable stream (`CUVEN_R18_RC_UNPADDED`, R21 loss-8) | HELD (R21 review G1-2) | argued, not measured: about 2 % of the bytes under reliable carriage (1333 → 1360 padding that full packets hide anyway); a test on a real QUIC connection shows padded and bare envelopes both give only full packets while backlogged | the tell is unmeasured (a backlogged burst's byte count loses the padding's noise), and reliable carriage runs in production only on 高安全 downloads, the stealth-first mode; final-tell must compare sub-full packet lengths in a bulk transfer first. The client's half acts only under the lab's reliable-carriage switch | off |
| Lean wire (`CUVEN_R18_LEANWIRE`) | HELD | h3 15.24 → 16.36 (sim) | R17 tell (full packets in their own size class); relay-wide, so 高安全 sessions get it | off |
| CoDel share (`CUVEN_R18_CODEL_SHARE`) | HELD with the lean wire | only measured together with it | — | off |
| 精简确认包 (`ack-thinning`) | REMOVED | 0–34 % fewer uplink packets, no throughput change; ACK shaping covers it | — | engine seam kept: its device gate never ran |
| 公平排队 (`fairqueue`) | REMOVED | no cell shows it | — | wg seam kept for FQ-TUNNEL's download half |
| iPhone 握手外观 | REMOVED | none; may be easier to tell apart | — | chrometls kept for FP-0's captures |
| QUIC 握手伪装, TCP 分段适配 | REMOVED | never wired | — | rows deleted |
| 隧道丢包修复 row (`lossrepair`) | REMOVED (row) | duplicated the push default (`pushLossRepair`) | — | the default stays |
| 低排队拥塞控制 (`cc-drain`) | REMOVED (row) | folded into the built-in solcc | — | — |
| 隧道拥塞控制 picker | REMOVED (row) | 自动 is the default; 断路器 never installs | — | SetTunnelCC stays for the lab |
| 报文大小整形 | REMOVED | stealth cell: AUC 1.000 with and without it | fails closed | `core/shaping` kept for research |
| `CUVEN_R18_PROCS` | REMOVED from Solomon all | client CPU 25.3±1.9 vs 22.6±2.7 (intervals overlap) | — | code kept for a device check |
| `-tcp-termination-readahead` | REMOVED from Solomon all | no gain in process (59.7 vs 65.0 CPU-s/GB) | — | flag kept: Rome measured a gain at 40 ms |

## The final run

`scripts/lab/final.sh`: `SOLOMON_ALL_SWITCHES` is empty, so "Solomon all" is 标准 as shipped. The "Solomon 标准"
row is dropped, because the pre-built-in behaviour is no longer a configuration anyone runs. "Solomon 智能 all" is
the mode API's 智能. The lab relay gets the installer's new defaults (`-udp-termination`, `-udp-termination-fec`).
The lab relay has no root helper, so it leaves out `-pq-psk-rotation`; the PQ connect cost is the in-process cell
above.
