# R18 efficiency and mobile: findings

Branch `claude/r18-fable-efficiency`, on dev 314acd61 (Cuven 0.2.1 build 327). Times are SGT. Written 2026-12-08.

## Verdict

**No technique in this area reaches medium-high confidence of a large lead over the best rival.** The best rival for
every efficiency item is WireGuard, and nothing measured or argued here beats it by a clear margin. What the work
did produce:

1. A correction: the lab overstated the CPU gap to WireGuard. Measured faithfully, Solomon's client is about 1.2×
   WireGuard on download and 2.6–2.7× on upload, and 0.64–0.81× Hysteria 2 (v2.14.0).
2. One prototype with a large measured effect in the lab (handover stall 0.41 s against 5.0 s for WireGuard), whose
   field feasibility on iOS is doubtful. It is held at medium-low confidence until one device test is run.
3. Two ideas dropped with numbers, and one left as argued only.

Everything below is labelled measured, simulated or argued. All measurements are from one 4-core x86 container on
loopback. None is an iPhone reading.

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

- **Idle hibernation.** Let the carrier close after about 30 s without inner traffic and resume with 0-RTT on the
  first packet. Chromium's idle connection timeout is 30 s and it sends keep-alive PINGs only while streams are
  open (verified in `net/quic/quic_context.h` and QUICHE's `quic_ping_manager.cc`). Hysteria 2 keeps alive every
  10 s (360 wake-ups/h); Solomon measured 180–534/h; WireGuard's default is none. Resume cost measured on loopback:
  wake redial p50 11 ms, n=10, so about one round trip in the field. It would tie WireGuard and lead Hysteria 2,
  but it changes the wire rhythm, which DESIGN19 conflict 8 forbids without a device reading, and inbound packets
  for idle inner flows would be lost while hibernating. Crosses into the stealth track.
- **AES-GCM instead of ChaCha20-Poly1305 on arm64.** x/crypto has no arm64 assembly for ChaCha20-Poly1305 (Poly1305
  is generic Go there); Go's AES-GCM has. A published Apple M1 figure is 3747 MB/s against 747 MB/s (gocryptfs
  benchmarks, AES-256-GCM against XChaCha20-Poly1305, Go 1.16). So on an iPhone WireGuard's own cipher is the slow
  one, and Solomon's envelope and QUIC layers are cheap. This narrows the device gap further than the x86 table
  shows, but it is not measured on a phone.
- **Darwin batch syscalls (`sendmsg_x`, `recvmsg_x`).** Would attack the 18–28 % syscall share. Private API; not
  testable here.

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
```
