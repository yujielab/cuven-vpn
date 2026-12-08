# R18 efficiency and mobile: findings

Branch `claude/r18-fable-efficiency`, on dev 314acd61 (Cuven 0.2.1 build 327). Times are SGT. Written 2026-12-08.

## Verdict

**No technique in this area reaches medium-high confidence of a large lead over the best rival.** WireGuard is the
best rival on every efficiency cell, and the best this work shows against it is a tie (idle wake-ups, with a
prototype whose tell is unmeasured). Against Hysteria 2 the picture is mixed, and one headline gap turned out to be a
lab artefact.

Everything below is labelled measured, simulated or argued. All measurements are from one 4-core x86 container.
None is an iPhone reading.

### Scoreboard

| Cell | Solomon today | Best rival | Hysteria 2 | Where it stands |
|---|---|---|---|---|
| Client CPU-s/GB, download (§1) | 6.67 ± 1.08 | WireGuard 5.42 ± 1.19 | 10.43 ± 0.95 | 1.2× WireGuard (intervals overlap); 0.64× Hysteria 2 |
| Client CPU-s/GB, upload (§1) | 8.32 ± 0.85 | WireGuard 3.24 ± 0.40 | 10.28 ± 1.52 | 2.6× WireGuard; 0.81× Hysteria 2. No lever found (§8) |
| In-tunnel HTTP/3 download, clean, Mbit/s (§7) | 14.45 (13.76–15.13) | Hysteria 2 Brutal 17.59 | BBR 16.90 | Behind by 14–18 %. Not CPU-bound. Owned by throughput |
| In-tunnel HTTP/3 download, 10 % loss, Mbit/s (§7) | 10.36 (7.81–12.91) | Hysteria 2 0.36 | 0.36 | Large lead, holds after the harness fix |
| Idle wake events per hour (§9) | 486 | WireGuard 0 | 354 | Behind Hysteria 2 today. 216 with the shipped experimental switch; 0 with the hibernation prototype |
| Handover stall, silent Wi-Fi (§2) | T + 0.16 s | WireGuard T + 0.04 s | not run | Prototype 1.6 s regardless of T; iOS feasibility doubtful |

What changed the picture:

1. Two lab errors, both fixed on this branch. The cost cell's WireGuard row used Linux batching an iPhone lacks
   (§1). The in-tunnel HTTP/3 download of every proxy row bypassed the proxy, so Hysteria 2's numbers there were
   the bare line's (§7).
2. One product bug: the first data datagram on a carrier a few milliseconds old is sometimes lost (§10).
3. Solomon is behind Hysteria 2 when idle today (§9).

## 1. CPU per GB: the WireGuard reference row was not iPhone-faithful (measured)

`core/wg` `TestPerfCostCell` built its bare WireGuard client with `conn.NewDefaultBind()`. On Linux that bind batches
with sendmmsg, UDP GSO and GRO. wireguard-go on iOS has `BatchSize` 1, and Solomon's rows already ran without GSO.
The WireGuard row was therefore cheaper than an iPhone's would be.

Fix (test-only, sha dedb5cb): `wg/perf_nooffload_test.go`, one datagram per syscall. `CUVEN_COST_WG_OFFLOAD=1`
restores the old row.

Results, each n=6 interleaved, 80 % of the slowest row's calibrated rate, 1280 B packets, no GSO on any QUIC stack,
mean ± 95 % CI, client CPU-s/GB. Three runs, because the offered rate follows the slowest row in the run:

| Run (setup) | Rate up / down, Mbit/s | Row | client up | client down |
|---|---|---|---|---|
| A: WG no offload, HY2 app/v2.14.0 (source build, commit c2b181e0, the matrix pin) | 518 / 489 | Solomon HTTPS/3 | 8.32 ± 0.85 | 6.67 ± 1.08 |
| | | WireGuard, no offload | 3.24 ± 0.40 | 5.42 ± 1.19 |
| | | Hysteria 2 | 10.28 ± 1.52 | 10.43 ± 0.95 |
| B: WG with Linux offloads (`CUVEN_COST_WG_OFFLOAD=1`, the old row) | 1279 / 428 | Solomon HTTPS/3 | 6.53 ± 0.97 | 6.50 ± 1.09 |
| | | WireGuard, offload | 1.78 ± 0.19 | 2.25 ± 0.19 |
| C: WG no offload, HY2 2.7.0 (release binary) | 392 / 465 | Solomon HTTPS/3 | 8.29 ± 0.87 | 6.28 ± 0.49 |
| | | WireGuard, no offload | 3.02 ± 0.42 | 5.40 ± 0.70 |
| | | Hysteria 2 | 15.0 ± 1.2 | 14.4 ± 1.5 |

Relay CPU-s/GB, up / down: Solomon 4.92 / 6.66 (run A); Hysteria 2 v2.14.0 12.4 / 10.2; Hysteria 2 2.7.0 16.7 / 14.9.

- **Against WireGuard without offloads (runs A and C, the iPhone-like row):** download 1.16–1.23×, with overlapping
  intervals in run A; upload 2.6–2.7×.
- **Against WireGuard with offloads (run B):** upload 3.7×, download 2.9×. This is the row earlier ledgers quoted.
  It describes a Linux client, not an iPhone.
- **Against Hysteria 2:** 0.81× up and 0.64× down against v2.14.0; 0.55× and 0.44× against 2.7.0. The version
  explains the difference: 2.14.0 is about 30 % cheaper than 2.7.0 in this cell. r17-crypto's 0.67–0.73× was
  against v2.14.0 and sits inside this run's range. **Quote the v2.14.0 row**: it is the version the matrix pins.
- Solomon's upload cost falls with rate (8.3 at 518 Mbit/s, 6.5 at 1279), so ratios only compare within one run.

Which setup is closer to iOS: the no-offload WireGuard row, and v2.14.0 for Hysteria 2. Neither Hysteria row is
iPhone-exact. Its client is fed through a loopback UDP socket (UDP forwarding) where Solomon and WireGuard read an
in-memory TUN, so Hysteria pays one extra socket read or write per packet that an iPhone client would not. Its true
ratio to Solomon is therefore somewhat less favourable to Solomon than the table shows; I did not measure by how
much. Solomon's client also reads with recvmmsg here, and Darwin falls back to single reads, so Solomon's download
number is slightly flattered. Syscall cost on Darwin is unknown.

### Where the client's upload CPU goes (measured, 1 kHz profile, 2 runs, 480 Mbit/s)

| Share of client CPU | Solomon up | Solomon down |
|---|---|---|
| Syscalls (one sendmsg or recv per packet) | 28 % | 18 % |
| WireGuard ChaCha20-Poly1305 | 14 % | 12 % |
| Envelope v4 (seal/open and codec) | 9 % | 11 % |
| QUIC packet protection | 7 % | 7 % |
| Go select and goroutine hand-offs | 12 % | 10 % |
| Rest of quic-go and wireguard-go | ~30 % | ~42 % |

In absolute terms on upload (the same profile, scaled to run A's 8.3 CPU-s/GB): sendmsg about 2.3, the three AEAD
passes together about 1.9 (WireGuard 1.1, envelope and QUIC AES-GCM 0.8), envelope codec work outside the cipher
under 0.2, select and hand-offs about 1.0, the rest of quic-go and wireguard-go about 2.5–3. WireGuard without
offloads spends about 3.2 in total. So even with both redundant AEAD passes and all envelope work removed, upload
would be about 7.3, still 2.3× WireGuard. **The upload gap is quic-go's per-packet send path** (packer, sent-packet
tracking, three goroutine hand-offs per packet), not cryptography and not the envelope. Closing it means a
dedicated datagram send path inside the fork, which I did not prototype.

## 2. Standby-path hedge for silent Wi-Fi stalls (measured in lab; field feasibility doubtful)

**What it is.** Every single-path client, Solomon included, acts on a dying Wi-Fi path only when the OS moves the
default route. A replacement dialed on the same interface dies with it. The prototype (sha 1aacc43, default off, no
gomobile entry) takes a second path the OS reports as available (`Tunnel.SetStandbyPath`), pre-dials the
replacement carrier on it at the watchdog's early suspicion, and installs it make-before-break:

- `EnableStandbyHedge`: on the confirmed stall (existing 1 s floor plus probe);
- `EnableStandbyEager`: as soon as the standby handshake finishes while the primary has stayed silent.

A hedged tunnel tries to return to the primary after 20 s, then with doubling backoff up to 5 min. The standby is
never used in Low Data Mode.

**Lab result.** `TestStandbyHandoverLab`, n=10 interleaved. Two emulated paths on loopback (primary 20 ms RTT,
standby 60 ms RTT). The primary blackholes without link-down. The OS route move is modelled at T = 5 s, which is a
lab parameter. Stall is the time until an inner packet sent after the blackhole reaches the server.

| Arm | p50 ms | min–max ms |
|---|---|---|
| Solomon today | 5161 | 5160–5162 |
| WireGuard (roams at T) | 5041 | 5031–5041 |
| Hedge, on confirmed stall | 1600 | 1589–1609 |
| Hedge, eager | 410 | 390–429 |

By construction the first two rows are T plus a constant (161 ms and 41 ms). Hysteria 2 was not run: its client
sets `DisablePathManager: true`, detects a dead path by idle timeout (30 s default) and reconnects lazily, so it is
at least as slow as WireGuard here (argued from its source).

**False positives.** Control case, n=5: a 300 ms pause on the primary that heals. The eager arm moved to the
standby in 5 of 5 runs. The stall-confirmed arm moved in 0 of 5. Eager as written is too trigger-happy to ship.

**Why confidence is medium-low.** The lead depends on two things outside the lab:

- *Whether a packet tunnel provider can send on cellular while Wi-Fi is primary.* Apple forum answers say it tends
  not to work: a user reports cellular-bound sockets failing with EADDRNOTAVAIL "only after my tunnel is started";
  Apple's engineer says "I fear that the root cause of this is issue is NECP policy, and so your attempts will all
  end up being blocked" (developer.apple.com/forums/thread/692930 and /thread/795079). The repository's own
  `netpath.DialUDP` comment says that with `includeAllNetworks` the system only lets a provider use the default
  interface. If this holds, the technique cannot ship on iOS.
- *How long iOS takes to leave a bad Wi-Fi.* MultipathTester (De Coninck and Bonaventure, 2019; iOS 11, Multipath
  TCP, users walking away from the access point) reports a median maximum application delay of 2.6 s and a 70th
  percentile of 6 s. That is with multipath enabled, so single-path stalls should be no shorter. No source was
  found for single-path iOS walk-outs.

**Gate.** One device test decides it: inside the running tunnel extension, open a UDP socket with `IP_BOUND_IF` on
`pdp_ip0` while Wi-Fi is primary and see whether a datagram reaches the relay, with `includeAllNetworks` on and
off. If it passes, the stall-confirmed arm is worth productising; the lead over WireGuard would be T − 1.6 s.

**Costs and detectability.** About 250 lines. No per-packet cost. Cellular data only while hedged. One extra
handshake per suspicion, at most one per 5 s. On the wire each leg is an ordinary carrier dial; the relay sees a
takeover from another address, as on any network change. A censor that sees both access networks could link the two
flows by timing; that is the same exposure as a normal Wi-Fi-to-cellular move.

## 3. Dropped

- **One AEAD pass ("fused" envelope: seal only the WireGuard header and trailer, authenticate the body as
  associated data).** Integrity stays complete; the body's confidentiality would rest on WireGuard alone.
  Microbenchmark, AES-256-GCM, 1300 B, n=5: full seal 288 ns, fused 149 ns; open 256 ns against 140 ns. That saves
  about 0.14 µs of a client's roughly 10 µs per packet: 1–2 %. Removing the envelope and QUIC passes entirely would
  save at most the 16–18 % in the table above. Not a large lead, and it costs a NEG bit, a codec mode and a
  formal-model update.
- **ACK decimation on the Solomon carrier.** Already measured by r17-crypto as no CPU gain and worse goodput at
  1–3 % loss (merge c4655e4). Not repeated.
- **Beating WireGuard on CPU at all.** Not reachable while quic-go is on the data path: syscalls and quic-go's
  machinery alone exceed wireguard-go's whole client cost on upload.

## 4. Argued only, not surfaced

- **Idle hibernation** was argued here at first; it is now prototyped and measured in §9.
- **AES-GCM instead of ChaCha20-Poly1305 on arm64.** x/crypto has no arm64 assembly for ChaCha20-Poly1305 (Poly1305
  is generic Go there); Go's AES-GCM has. A published Apple M1 figure is 3747 MB/s against 747 MB/s (gocryptfs
  benchmarks, AES-256-GCM against XChaCha20-Poly1305, Go 1.16). So on an iPhone WireGuard's own cipher is the slow
  one, and Solomon's envelope and QUIC layers are cheap. This narrows the device gap further than the x86 table
  shows, but it is not measured on a phone.
- **Darwin batch syscalls (`sendmsg_x`, `recvmsg_x`).** Would attack the 18–28 % syscall share. Private API; not
  testable here.

## 7. In-tunnel HTTP/3 download: not CPU-bound, and the rival rows were wrong (measured)

The lab's clean-path gap, Solomon 14.3–14.5 against Hysteria 2's 19.2–19.3 Mbit/s, was unexplained, with CPU
contention the one hypothesis not excluded.

**CPU is not the limit.** Cell: `TestUDPCells`, "inner QUIC (HTTP/3) download", 20 Mbit/s, 80 ms, n=3 per setup.
Per-process and per-core CPU sampled from /proc once a second.

- Rows on two cores (the lab's default pinning): those cores are 27–38 % busy on average, 47 % at most. No thread
  exceeds 9 % of a core. Solomon's client uses about 24 % of a core and the relay about 22 %.
- Rows squeezed onto one core: Solomon's goodput is unchanged (14.9 against 15.0 Mbit/s). The core is 28–46 % busy.

**The Hysteria 2 rows never crossed Hysteria.** `speed/udp.go` gave quic-go a SOCKS5 wrapper that embeds
`*net.UDPConn`. quic-go writes with `WriteMsgUDP` on such a connection and skips the wrapper's `WriteTo`, so the
download went straight to the origin. Evidence: during those runs the hysteria client and server used 0.01 % CPU,
and both Hysteria rows read exactly 19.20 Mbit/s, the bare line minus headers.

- Fix: 538edd6 (quic-go gets only the `net.PacketConn` methods). Regression tests: 9d8be33
  (`TestH3DownloadCrossesProxy`, `TestH3DownloadBypassWithoutFix`).
- Scope: only `speed.H3DownCell`, rows hysteria2-bbr and hysteria2-brutal, on every path. The real-time UDP cells
  call `WriteTo` themselves. The matrix runner does not use this job. No other wrapper in the fieldlab or advlab
  trees, on this branch or on claude/r17-matrix, embeds a concrete socket.

**Corrected numbers**, n=10 interleaved, 20 s windows, Hysteria 2 app/v2.14.0, Mbit/s, mean (95 % interval). Stored
with per-run values in `core/internal/fieldlab/results/rivals/h3-down/`.

| Path | Solomon HTTPS/3 | Hysteria 2 BBR | Hysteria 2 Brutal |
|---|---|---|---|
| clean | 14.45 (13.76–15.13) | 16.90 (16.68–17.13) | 17.59 (17.55–17.63) |
| 10 % loss | 10.36 (7.81–12.91), median 11.28 | 0.36 (0.34–0.39) | 0.36 (0.34–0.38) |

- Clean: Solomon is 14 % behind BBR and 18 % behind Brutal, not 25 %. Paired differences −2.30 and −3.18 Mbit/s,
  intervals excluding zero.
- 10 % loss: the lead holds.
- Solomon's clean runs are bimodal (three of eleven near 13, the rest 14.4–15.4), and one 10 % run collapsed to
  0.34. Both are for the throughput track.
- In this cell Hysteria 2's client uses about 23 % of a core at 17 Mbit/s and Solomon's about 24 % at 15, so
  Solomon spends roughly 18 % more client CPU per Mbit here. The paced cost cell at 20 Mbit/s says the opposite
  (§8). The two differ in workload (an inner QUIC flow with its ACKs through the full app engine, against a paced
  one-way flood), and I have not reconciled them.

## 8. Lean QUIC send path: first step measured, a tie (measured)

Prototype a3256a1, default off: quic-go `Config.DirectSend` writes each packet from the connection's run loop
instead of handing it to the send queue's goroutine. Same packets, order and bytes.

| Offered rate | Arm | client up | client down |
|---|---|---|---|
| 1211 / 475 Mbit/s, n=6 | default | 6.53 ± 0.89 | 6.68 ± 0.62 |
| | direct send | 6.20 ± 0.55 | 6.00 ± 0.56 |
| | WireGuard, no offload | 2.96 ± 0.52 | 4.89 ± 0.68 |
| 20 / 20 Mbit/s, n=8 | default | 26.7 ± 3.7 | 21.5 ± 5.6 |
| | direct send | 26.1 ± 4.2 | 21.3 ± 5.3 |
| | WireGuard, no offload | 9.7 ± 1.0 | 9.3 ± 1.4 |

A 5–10 % change inside the intervals at high rate and nothing at 20 Mbit/s. Dropped as a tie.

Matching WireGuard on upload is not reachable by this route. At high rate sendmsg (about 2.3) and the three AEAD
passes (about 1.9) already exceed WireGuard's whole 3.2. At 20 Mbit/s every stack costs about three times more per
GB because each packet wakes its goroutines alone; Solomon's cost there is spread across quic-go with no single
function above a few percent of the profile. Hysteria 2 at 20 Mbit/s read 49–56 (n=3), so Solomon is about half of
it there.

## 9. Idle wake-ups (measured)

`core/wg` `TestIdleWakesLab`: a UDP tap between each client and its server counts datagrams while no inner traffic
flows. One 600 s window per arm, loopback. A wake event is a client send at least one second after the previous
one. Radio-on is modelled with a 10 s tail after each packet in either direction.

| Arm | Client datagrams/h | Wake events/h | Radio-on |
|---|---|---|---|
| Solomon, cover off (today) | 732 | 486 | 99 % |
| Solomon 平衡 (today) | 762 | 486 | 92 % |
| Solomon 平衡 + 闲置时减少心跳 (shipped, experimental, off) | 396 | 216 | 51 % |
| Solomon + idle hibernation (prototype 34c2bed, off) | 0 | 0 | 0 % |
| Hysteria 2 v2.14.0 | 372 | 354 | 98 % |
| WireGuard, no persistent keepalive (the app's default) | 0 | 0 | 0 % |
| WireGuard, persistent keepalive 25 s | 192 | 144 | 40 % |

- Today Solomon is behind Hysteria 2 when idle.
- The shipped experimental switch puts it ahead of Hysteria 2 by 39 % in wake events. Its tell is not measured;
  r18 stealth has been asked.
- Nothing can beat WireGuard's zero. The hibernation prototype ties it.

**Hibernation prototype** (`core/wg/carriers_hibernate.go`, `EnableHibernation`). After 45 s without an inner
packet the supervisor closes the carrier the ordinary way and stops the WireGuard keepalives. The first inner packet
read from the TUN redials; what wireguard-go emits meanwhile is held (up to 32 messages) and sent when the carrier
is up.

- Resume delay for one packet, loopback, n=10: p50 3 ms, with fresh keys and with expired keys. In the field add
  the path's round trips: one with 0-RTT.
- Cost: while hibernated the relay cannot reach the client, so a packet from the far side for an idle inner flow is
  lost, as with WireGuard without keepalive once the NAT binding expires.
- Wire: keepalives become silence, and each activity burst after a pause opens a new connection to the relay. That
  is a new rhythm. Chromium's own idle connection timeout is 30 s and it pings only while streams are open, so the
  rhythm has a browser counterpart, but nothing here is measured against a classifier. 高安全模式 must refuse it
  until r18 stealth has a number.
- It depends on a fix for the bug in §10.
- Single 600 s windows, one per arm: a direction, not a distribution.

## 10. Bug: the first data datagram on a new carrier can be lost (measured)

Found through the hibernation lab. With a single-packet workload after a redial with expired WireGuard keys, 2 to 3
of 30 packets never arrive. The trace shows the redial finishing, the held handshake initiation going out 2 ms
later, the handshake completing, and the client's data message leaving 1 ms after that on the same carrier and never
reaching the server. With a 30 ms pause between the redial and the first send, 30 of 30 arrive. On a live carrier
(keys expired, one packet, no redial) 30 of 30 arrive, on HTTPS/3 and on UDP. The initiation-resend guard is not
involved.

The existing reconnect lab pushes a packet every 10 ms, which hides this. In the field an app's first packet after
a reconnect would be lost about one time in ten and wait for its own retransmission. Cause not found. Repro:
`TestHibernateResumeLab/resume-rekey` with `CUVEN_HIB_SETTLE_MS=0` against `30`. Handed to r18 throughput.

## 5. What would have to hold in the field

- The CPU table maps to an iPhone only in ratio, and only roughly: arm64 changes the cipher costs in Solomon's
  favour, Darwin changes syscall costs in an unknown direction.
- The hedge needs the device gate in §2 and a real walk-out measurement of T.

## 6. Reproduce

```
cd core
CUVEN_PERF=1 CUVEN_PERF_RUNS=6 CUVEN_COST_LOADS=80 CUVEN_PERF_CARRIERS=https3,wg,hysteria2 \
  CUVEN_HYSTERIA_BIN=<hysteria 2.7.0> go test ./wg -run '^TestPerfCostCell$' -count=1 -v -timeout 30m
CUVEN_PERF=1 CUVEN_PERF_RUNS=10 go test ./wg -run '^TestStandbyHandoverLab$' -count=1 -v -timeout 30m
CUVEN_PERF=1 CUVEN_PERF_RUNS=5 CUVEN_STANDBY_FALSEPOS=1 CUVEN_STANDBY_ARMS=eager,hedge \
  go test ./wg -run '^TestStandbyHandoverLab$' -count=1 -v
CUVEN_PERF=1 CUVEN_COST_ARMS=direct CUVEN_PERF_CARRIERS=https3,wg go test ./wg -run '^TestPerfCostCell$' -count=1 -v
CUVEN_PERF=1 CUVEN_HYSTERIA_BIN=<hysteria> go test ./wg -run '^TestIdleWakesLab$' -count=1 -v -timeout 40m
CUVEN_PERF=1 CUVEN_HIB_SETTLE_MS=0 go test ./wg -run '^TestHibernateResumeLab$' -count=1 -v
go test -tags "fieldlab advlab" ./internal/fieldlab/speed -run 'TestH3Download' -count=1 -v
```
