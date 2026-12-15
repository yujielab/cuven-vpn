# Solomon security and privacy review (SGT 2026-12-09)

Branch `solomon-secreview`, from `solomon` = main at 69927fe4. This review covers the speed features of the push, and
the three feature branches read without merging them: `solomon-stealth2`, `solomon-multiendpoint` and
`solomon-udpterm` with `solomon-udpterm-relay`. Each feature was checked on six points:

1. Active probing: a client without the key sees today's decoy.
2. Logs and persistence.
3. Linkability.
4. Abuse and denial of service.
5. Crypto, and what the relay can see.
6. Parsers.

Severity scale:

- **High:** it weakens a guarantee the copy states, in a default or shipped configuration.
- **Medium:** a tell or a leak behind a switch that is off, or a copy error about what the server sees.
- **Low:** defence in depth.
- **Info:** checked and clean, recorded so it is not reviewed again.

## Summary, ranked

| # | Severity | Where | Finding | State |
|---|---|---|---|---|
| H1 | High | solomon-stealth2 | `-browser-answer` holds HANDSHAKE_DONE and ACKs for about 4 ms on every connection, so a prober without the key can see it | open, fix before merge |
| H2 | High | solomon-multiendpoint | the alternate is dialled with the primary's session ticket and QUIC token, so one packet links the addresses | open, fix before merge |
| M1 | Medium | solomon (app, README) | 隐私说明 called TCP 加速 opt-in, but it is on by default in 标准 | **fixed** (copy) |
| M2 | Medium | solomon, behind switches; fec in shipped 标准 | lossy capsules, rc, fec and ord: retransmission tells data from cover | **fixed** (P6, solomon-privacy) |
| M3 | Medium | solomon, behind switch | `-quic-probe-ceiling`: the probe rate is a tell to a censor who blackholes a flow | open: the ceiling stays off; P7's split (patch 46, `-quic-probe-split`) closes the count but is **held: residual tell** (timing, AUC 1.00) |
| M4 | Medium | solomon-udpterm-relay | 128 KiB of buffers per flow, so the relay-wide cap is about 2.1 GB | open, fix before merge |
| M5 | Medium | solomon-udpterm | the copy doesn't say the relay sees UDP payloads | open, before any app switch |
| M6 | Medium | solomon-multiendpoint | every code carries every alternate | open, owner's design choice |
| M7 | Medium | solomon-multiendpoint | failover can be triggered, and comes as one burst in a fixed order | open |
| L1–L12 | Low | all | see each section | open, except L2 (fuzzed) |
| PQ | (lead's ask) | solomon | 后量子前向安全 was never wired to the app | **built**, off by default, fails closed |

Fixes on this branch:

- **M1:** copy fix in ios/ (shared code) and README.
- **后量子前向安全 wired:** behind its existing 实验性 switch, off by default, in core/mobile (shared code).
- **FuzzHandshakeReplay:** a new test.

## Findings on `solomon-stealth2` (8b42226, quic-go patch 55)

Checks: `go vet`, `go test ./cuventransport/ ./cmd/cuven-wg-relay/`, and patch 55's own tests with `-race` all pass.
The vendored quic-go matches third_party.

### H1. -browser-answer is visible to a prober without the key (open, for the branch)

- **Where:**
  - https3_relay.go:184-186 sets `FlightHold` on every connection of the listener.
  - quic-go's `handleHandshakeComplete` starts the hold when the handshake completes.
  - The only early release is in `serveHTTP` (https3_relay.go:1190-1194).
- **Effect:** a connection that has not sent a request holds HANDSHAKE_DONE, NEW_TOKEN, the session ticket and every
  ACK for about 4 ms. Without the switch they leave at once.
- **Probe:** complete the handshake and send nothing, or send the GET a few ms later. The next server datagram comes
  4.45–4.50 ms after the handshake, every time (the reviewing session's test, n=3, since deleted).
- **Why it matters:**
  - It is deterministic and needs no key.
  - Common HTTP/3 servers do not hold HANDSHAKE_DONE waiting for a request.
  - It tells on and off apart.
  - While the hold lasts, ACK timing also follows how long the relay takes to refuse a keyless CONNECT-UDP.
- **Fix before merge:** arm the hold only when the datagram that completes the handshake also carries 1-RTT stream
  data, which Chromium's flight does. Otherwise send at once, as with the switch off.
  - The weaker alternative is to arm it only once `serveConnectUDP` has authorized the request.

### L7. A client can wait for a release that never comes (open, for the branch)

- `flightSent` is closed only after a successful send after the release. It is never closed when the run loop exits
  during the hold (close, idle timeout, or a send error).
- wg/https3.go:568-574 waits on `ReleaseFlight` or `ctx.Done()`. If the connection dies during the 5 ms hold,
  `exchange` blocks until the dial context ends, and with a dial context that has no deadline the goroutine leaks.
- **Fix:** close `flightSent` when the run loop exits, or also wait on the connection's context.

### L8. The browser flight's second datagram doesn't depend on the host name (open, for the branch)

wg/browser_opening.go:774 draws 462–468 B for every relay. A real Chromium GET grows with `:authority`, whose length
the ClientHello's SNI shows in domain mode. Derive the size from the real request: a base plus `len(serverName)`.

### Info

- Flight sizes that the flight did not use stay in `flightSizes`. If pacing holds the flight back, they pad later
  packets, including a 1-RTT CONNECTION_CLOSE. Clear them when the flight round ends.
- Held ACKs can cause an extra handshake retransmission (PTO) on paths under about 1.5 ms RTT.
- `answered` is set before `RelaySkipSealWhenFull` may drop the envelope. That can release the hold on the probe reply,
  which breaks the shaping but exposes nothing.
- With `-decoy-url`, the second datagram is a padded PING that does not match the decoy's answer.
- Keys, 0-RTT and replay are unchanged: early paths are excluded on both sides. There are no logs, no persistence and
  no per-install identifier.
- With the switches off, the wire bytes are the same as before.

## Findings on `solomon-udpterm` and `solomon-udpterm-relay` (6fe6cdc)

Checks: `go vet` and the UDP-TERM tests pass. Three fuzz targets ran 60 s each with no failures: the CONNECT-UDP path
parser with the egress policy (about 418k executions), the capsule reader (157k) and the datagram parser (216k). The
targets are reproduced under Fuzz targets below, for the branch to commit.

### M4. Each flow holds about 128 KiB of buffers: a 2.1 GB ceiling (open, for the branch)

- **Where:** udp_term.go:372 allocates `UDPTermMaxPayload+16` (64 KiB) for the capsule reader of every flow, and :389
  allocates another 64 KiB for the reply reader. `maxFlowsTotal` is 16384, which comes to about 2.1 GB. I checked
  these lines myself.
- **Who can reach it:** authenticated users only. 64 sessions × 256 flows does it, which is 16 keys at
  `-max-sessions-per-key 4`. That runs a small VPS out of memory.
- **Fix:**
  - Size the reply buffer to `maxDatagram+1`. Replies over 4096 B are dropped anyway.
  - Allocate the capsule buffer only at the first capsule, or take it from a `sync.Pool`.
  - Or lower `maxFlowsTotal` to the memory budget.

### M5. The copy does not say that UDP payloads are visible to the relay (open, for the branch, before any app switch)

- **What the relay sees:** in UTM mode, every terminated flow's destination, port and **payload**. The payload is in
  clear unless the app encrypts it: games, VoIP media, STUN, plain DNS to other resolvers.
- **What the copy says now:**
  - README's TCP 加速 entry says 「UDP（包括 QUIC）仍经 WireGuard」.
  - 「仍可被观察的信息」 and the app's 隐私说明 mention TCP only.
- **Exposure:** the client turns UTM on only through the lab environment (`wg.UDPTermFromEnv`), so no shipped user is
  affected yet. The installer row for `--udp-termination` does warn.
- **Fix before an app switch:**
  - One line in each of those three places.
  - 高安全 and 智能 must exclude UTM, as they exclude trm.

### L9. A client that stops granting stream credit pins a handler (open, for the branch)

- **Where:** a reply between the datagram room and 4096 B goes as a capsule (udp_term.go:396 and :295).
- **Effect:** when the flow ends, :412-414 frees the socket and the flow's place in the cap, but `wg.Wait()` waits for
  a `Write` that is blocked. The handler and its buffers stay until the QUIC connection ends.
- **Bound:** it is limited by the stream limit of each connection, and only a key holder can do it.
- **Fix:** call `stream.CancelWrite` or `SetWriteDeadline(now)` before `wait`.

### L10. Concurrent opens can pass the per-session flow cap (open, for the branch)

`reserve` (udp_term_egress.go:264) counts `len(s.flows)`, which includes only flows that finished dialling. A burst can
therefore hold about 256 + 127 flows. The relay-wide cap still holds. Keep a reserved count instead.

### Info: probing, logs, reflection and parsers are clean

- **Active probing:** `serveConnectUDPTerm` returns to the decoy at once when the connection has no trm session. It
  creates no state and adds no wait. The only new answer is a 503, which comes behind an authorized carrier, as with
  TCP-TERM.
- **Logs:** there are no logs and no persistence. The seven new RelayCounters fields are aggregate. The session map is
  keyed by an in-process ID and deleted when the session ends.
- **Reflection:**
  - Destinations are literal addresses only, so DNS rebinding is impossible.
  - The policy is TCP-TERM's egress table plus Rome's rules. It refuses private, CGNAT, link-local, multicast,
    broadcast, 0/8, 240/4 and every IPv4-in-IPv6 form; the relay's own addresses, which it checks again after the dial;
    port 0; and the amplification ports.
  - Sockets are connected, so the relay is not full-cone.
  - A key holder's reach is smaller than through WireGuard's own egress.
- **Blocked ports:** the list could add 3702, 10001, 1434, 5683, 3283, 37810 and 32414. Their amplified replies go back
  to the client, and the reply-ratio cap bounds them, so they add little.
- **Parsers:** percent-encoded hosts, zoned or bracketed IPv6, leading zeros, out-of-range ports and queries are all
  rejected. Oversized capsules are refused.

## Findings on `solomon-multiendpoint` (bab812c, 备用服务器地址)

Checks:

- `go vet` and the tests pass.
- `-alt-host`, `-payload-alt-host` and `--extra-address` have README lines.
- Three fuzz targets ran 60 s each with no failures: FuzzHostAlternates (151k executions), FuzzDecodeAny (690k) and
  FuzzParseAlternateEndpoints (175k).

### H2. The alternate is dialled with the primary's session ticket and QUIC token, which links the addresses (open, for the branch)

- **Where:** the alternates' dialers (wg/tunnel.go:516-560 on the branch) use the profile's ServerName and authority
  and the same caches: `caches.quicTLS`, `caches.tokens`, `caches.persona` and `caches.utls`. Without an SNI,
  ServerName is the primary's IP. I checked these lines myself.
- **Effect:** the first ClientHello or QUIC Initial to alternate B carries the PSK identity (the ticket) and the
  NEW_TOKEN issued by A. Anyone on the path can read both.
- **Why it is High:** a censor who blocked A and logged its tickets and tokens finds B from one packet. That defeats
  the feature's purpose.
- **Fix:** key the session caches and the token store by endpoint, for example `serverName|endpoint`. Or dial an
  address the first time with no resumption and no token.

### M6. One leaked code exposes every alternate (open, a design choice for the owner)

- cuvenctl writes the one global `S_EXTRA_ADDRESS` into every code, including multi-device enrol codes, which are
  made to be shared.
- One leaked code gives a censor the primary and all alternates to block together.
- **Options:**
  - Separate alternate sets for each code or group.
  - Keep alternates out of enrol codes and deliver them inside the tunnel after enrolment (best: nothing in a code).

### M7. Failover can be triggered and seen, and comes as a burst (open, for the branch)

- **Trigger:** the gate opens when every primary dial fails, or after max(800 ms, 10·SRTT) ±25%.
  - A censor who injects RST packets or blackholes A makes the client show its alternates within about 1 s.
  - Before any SRTT exists, a slow first connect on a lossy cross-border path dials the alternates with no block at
    all.
- **Burst:** when the gate opens, every waiting alternate dials at once, QUIC and TCP legs, in a fixed order. That is
  up to 4 identical handshakes to new IPs together. `altMinGap` (10 s) prevents retry storms.
- **Fix:**
  - Stagger again after the gate opens, in a random order.
  - Require one real failure on the primary before the timer path can open the gate.
- **Inherent:** every address serves the same certificate or pin and SNI, so scanning certificates links them. The
  README should say so.

### L11. Installer address checks (open, for the branch)

- `valid_extra_addresses` splits on any whitespace. It accepts `' '`, space-separated lists, `::` and `0.0.0.0`, and
  an embedded newline writes a bare line into settings, which breaks the next run.
- This is operator input only.
- **Fix:** check against a regex before splitting, then split with `IFS=, read -ra`.

### L12. "ha" accepts any address class (open, for the branch)

- Loopback, RFC 1918, link-local, multicast and IPv4-mapped addresses are all accepted.
- A malicious code can make the client attempt TLS to LAN hosts. "h" already allows that, so the new risk is small.
- **Fix:** reject loopback, multicast, unspecified, link-local and 4-in-6 in Go and in iOS.

### Info

- iOS compares alternates as strings, while Go compares parsed addresses. iOS therefore accepts `2001:db8::1` next to
  `2001:DB8::1`, which Go rejects.
- Some comments say alternates are raced 「in every mode」. In fact they are used only with the `alt-relay` experiment
  and HTTPS/3.
- The rest is clean:
  - **Logs and persistence:** none found.
  - **Security on failover:** no downgrade. The alternates use the same pin, keys and carriers.
  - **Size limits:** at most 2 alternates in a code, and the payload is capped at 2048 B.


## Findings on `solomon` (the merged features)

### M1. The privacy copy called TCP 加速 opt-in (fixed, copy)

The iOS 隐私说明 statement 「服务器能看到什么」 said 「开启实验性「TCP 加速」且服务器开启 -tcp-termination 时」. TCP 加速 is
`DefaultOn` in 标准模式 (core/mobile/experimental_tcpterm.go), and the installer turns `-tcp-termination` on for new
servers, so a user who never opened 实验性功能 read that the server could not see their TCP destinations and bytes. It
can. README's 「仍可被观察的信息」 had the same wording in its traffic-shape item.

- **Fix:** both now say that it is on by default in 标准模式, can be turned off, is not available in 高安全 or 智能,
  and needs `-tcp-termination`, which new servers have.
- **Files:** ios/App/Screens/Settings/PrivacyView.swift (shared code) and README.md.

### M2. Under lossy capsules and reliable carriage, retransmission marks data and not cover (open)

This applies to CUVEN_R18_LOSSY_CAPSULE and to rc/ord. With either one on, data envelopes go as DATAGRAM capsules on
the request stream, which QUIC retransmits. Cover envelopes stay DATAGRAM frames, which QUIC never retransmits
(lossy_capsule.go: 「Cover envelopes are never capsules」).

An on-path observer who drops a few packets of a flow can see which drops are followed by a size-matched packet about
one RTT later. Those were data; the rest were cover. This undoes cover for an active censor, which is the point of
cover.

- **Exposure:** the switches are off by default, and 高安全 never uses lossy capsules.
- **Not fixed:** a fix changes the switches' cost.
- **Proposal (P6):** while a session carries data reliably, send cover the same way, or drop cover in that state and
  say so. Before either switch defaults on, add a lab cell in which the classifier is allowed to drop packets.
- **Also found:** LOSSY-1 (fec, on by default in 标准 HTTPS/3) has the same tell: SeqData is repaired and NACK-resent,
  Cover never is; ord likewise.
- **Fix (P6, SGT 12/9):** cover sized as a Data message takes the path such data takes. Under rc and lossy capsules
  it rides the request stream (`SendCoverCapsule`, never waiting: no room drops it). Under fec and ord it is a
  numbered SeqData of zero bytes (`FECSession.SendCover`), which the receiver drops before delivery and does not
  count as an arrival. `cuventransport.SetCoverFollowsData(false)` restores the old rule, for A/B only.
- **Test:** `TestCoverRetransmissionTell`: an observer drops 3 % each way; the weighted per-size AUC of
  "resent if dropped" between data and cover is 0.88–1.00 with the old rule and 0.49–0.59 with P6, in each of rc,
  lossy, fec and ord (n=3 runs per arm, 20–40 cover and 220–400 data envelopes per run).
- **Cost (sim, 20 Mbit/s, 80 ms, cover level 1, inner CUBIC bulk, n=10 per arm, Mbit/s P6 vs old rule):** rc
  1 %: up 10.79 vs 10.51, down 9.93 vs 10.35; 3 %: up 8.65 vs 9.04, down 8.63 vs 8.76; 10 %: up 5.39 vs 4.95,
  down 4.46 vs 4.53. Every difference is inside its 95 % CI (±0.4 to ±2.0). ord 10 % is the largest drop (up 2.55 vs
  3.11, down 2.26 vs 2.68). Bulk transfers leave cover little room, so these figures do not cover the head-of-line
  delay that a lost cover adds to interactive traffic under rc.
- **Head-of-line delay (sim, internal/sim TestCoverHOL):** a 172-byte UDP flow every 20 ms both ways, cover level 1,
  20 Mbit/s, 80 ms RTT, n=10 per arm. Mean p95 one-way delay ±95 % CI, P6 vs old rule, up / down in ms:

  | Loss | rc | lossy | fec | ord |
  |---|---|---|---|---|
  | 1 % | 54±8 / 61±10 vs 56±9 / 54±8 | 42±4 / 40.5 vs 40.4 / 42±4 | 40.3 / 40.2 vs 40.3 / 40.2 | 66±10 / 62±10 vs 58±12 / 53±8 |
  | 3 % | 118±4 / 120 vs 118±4 / 117±5 | 115±7 / 120±1 vs 116±5 / 120±2 | 40.3 / 40.4 vs 40.4 / 41±1 | 97±6 / 91±5 vs 100±7 / 95±7 |
  | 10 % | 170±7 / 179±9 vs 174±10 / 166±6 | 178±9 / 215±34 vs 177±13 / 252±67 | 65±2 / 100±19 vs 67±3 / 114±17 | 170±16 / 150±10 vs 163±16 / 157±12 |

  The p50 is the path's 40 ms in every arm except rc and lossy at 10 % (42–50 ms, with or without P6). No pair
  differs beyond its CIs; the largest gap is rc down at 10 % (+12.5 ms, CIs just overlap). P6 adds no material
  head-of-line delay: the delay in the table is rc's and ord's own, which the flow pays with or without cover on the
  stream (without recovery the same flow loses 1, 3 and 10 % of its packets at p95 40 ms). No fix is proposed.

### M3. The probe ceiling has a rate tell (open)

This applies to `-quic-probe-ceiling` and patches 37 and 45. Patch 45 removes the fixed period, but the rate remains.

During an outage an authorized session probes about every ceiling ± jitter for 15 s, and it answers the first packet
after the outage at once. Every other connection to the same listener (visitors, the decoy, probers) keeps quic-go's
doubling PTO. Browsers' stacks double too.

A censor who blackholes a flow for a few seconds can count probes. For example, with a 200 ms ceiling: about 25 probes
in 5 s, against 4 to 5 with doubling. That marks the flow as an authorized Cuven session, and it needs no key.

- **Exposure:** the switch is off by default, and the client's side is an 实验性 row.
- **Proposal (P7):** cap the number of dense probes (for example the first 4, then doubling), which keeps most of the
  reconnect gain. Or start the dense phase only once the client's own probe arrives, which needs a client hint.
- **Fix (P7, quic-go patch 46, SGT 12/9):** split probe pairs (`Config.ProbeSplit`; relay `-quic-probe-split`, client
  `wg.SetQUICProbeSplit`). quic-go sends 2 packets per PTO at b, 3b, 7b, 15b; split sends 1 at b, 2b, 3b, 5b, 7b,
  11b, 15b. Its k-th packet never leaves before quic-go's k-th, so the count over any window from the outage's start
  never exceeds quic-go's. Patch 37's answer to the first packet heard comes with it.
- **Measured (wg TestOutageLab blackout, 80 ms RTT, a download, n=10 per arm, mean ±95 % CI of the first byte after
  the path is back):**

  | Outage | quic-go doubling | ceiling 200 ms | split |
  |---|---|---|---|
  | 1 s | 190 ±9 ms | 114 ±28 ms | 191 ±7 ms |
  | 3 s | 815 ±10 ms | 108 ±32 ms | 435 ±21 ms |
  | 5 s | 2279 ±27 ms | 182 ±32 ms | 221 ±55 ms |

  AUC of the packets counted during the blackout (relay, then relay and client together), against quic-go's
  doubling: ceiling 0.61 and 0.63 at 1 s, 0.83 and 0.99 at 3 s, 1.00 and 1.00 at 5 s. Split: 0.53 and 0.47 at 1 s,
  0.42 and 0.45 at 3 s, 0.65 and 0.59 at 5 s, with every bootstrap CI including 0.5.
- **Not closed:** timing. quic-go's 2 packets per PTO leave back to back. Split's leave one at a time, so a classifier
  that counts send events (gaps of 50 ms or more) separates split from quic-go with AUC 1.00 at every outage, as it
  does the ceiling. Closing that would mean sending pairs at quic-go's times, which gives back the gain. Chrome-like
  schedule: quiche's code snapshots show 2 probes per PTO by default and 1 with k1PTO, but its current defaults were
  not confirmed, so no Chrome AUC is claimed. Split is stealthier than the ceiling (a count is a coarser feature
  than a gap pattern), but it is not invisible.
- **Decision (lead, SGT 12/9): held: residual tell.** An active blackhole alone separates split by its timing (AUC
  1.00), the kind of tell we don't ship. Split is not built in, and `-quic-probe-split` and `wg.SetQUICProbeSplit`
  stay off. The ceiling stays off too.

### L1. Speculative first flight (spc): clean, with one hardening note

What was checked:

- A CONNECT stream with `Cuven-Carrier` goes to the decoy unless the path names a live key (a map lookup) **and** the
  exporter-bound bearer verifies.
- The bearer needs the completed handshake's exporter, so it cannot ride 0-RTT and cannot be replayed on another
  connection. The client also never sends spc in 0-RTT (wg/tcpterm_speculative.go).
- A prober without the key costs the same table lookup it costs today. It learns nothing: the path is derived from the
  key.
- The 2 s wait and the 503 exist only behind a verified bearer, and the wait honours the request's context.
- With `-decoy-url`, the decoy answers every CONNECT with an empty 404 and never proxies it. A speculative stream that
  meets an old or changed relay therefore never carries its `:authority` (the user's destination) or its bearer to
  the upstream site.

Hardening note: the wait costs one goroutine per stream, bounded by QUIC's stream limit for each connection, and only
for a key holder. A key holder with `-max-sessions-per-key` connections can hold that many × stream-limit goroutines
for 2 s at a time. That is acceptable, but a per-key count of waiting streams would cost little.

### L2. Handshake replay and the duplicate-initiation drop: clean

relay_hsreplay.go runs inside an authorized session. It holds one 148-byte initiation and one 92-byte response for each
session, and nothing else: no map that a peer could grow, and nothing written to disk. It answers only a byte-identical
initiation, with the response whose receiver index is that initiation's sender index, within 4.5 s.

From the network, the replay looks like a resent initiation that WireGuard accepts. A prober without the key never
reaches it.

The review added FuzzHandshakeReplay (cuventransport/relay_hsreplay_fuzz_test.go). Over arbitrary series of messages, it
checks for panics, the memory bound, and that a reply from memory only ever goes to a byte-identical initiation, with
the matching response and only when the switch is on. It ran 214k executions with no failures.

Info: the response stays in memory until the session ends. It is WireGuard ciphertext, not a secret.

### L3. Netstack no-TIME_WAIT: clean for privacy

This is on by default (a bug fix in shared code core/tunnel). It is visible only to the device. A stale segment for a
reused 4-tuple must still fall in the window of gVisor's random ISN. Nothing leaves the tunnel.

### L4. Hibernation, idle keepers and gap-hold: behind their switches, as stated

- **Hibernation:** the `Excludes` rule in core/mobile/experimental_hibernate.go enforces its exclusion from 高安全. Its
  wire change (silence, then a new connection with 0-RTT for each burst) is disclosed in the 实验性 copy.
  - Each wake is a new connection whose start is the user's activity.
  - A 0-RTT resumption ticket links the connections for the server. The README already says so for tickets.
- **Gap-hold:** bounded at 64 messages, 128 KiB and 3 s. It holds WireGuard ciphertext only, in memory.
- **Debug tracing (`dbg`):** compiled only with `-tags hibdebug`. Linked code has no writer.

### L5. Fast stall and TERM_WATCH: no security change

These only change when the client replaces a carrier. A censor who adds 500 ms of delay can force a switch from h3 to
TCP. Both carriers have the same crypto (README 「传输方式」), so the switch is a tell and not a downgrade.

### L6. -cover-pause-silent: removes a tell rather than adding one

Cover that keeps going into a black hole is itself unusual. The pause begins only after max(3·SRTT, 500 ms) of client
silence, and the next client packet ends it.

## What each mode protects (as of this review)

| | 高安全 | 智能 | 标准 (TCP 加速 on, default) | 优先 TCP |
|---|---|---|---|---|
| Outer layer | QUIC/TLS 1.3, X25519MLKEM768 offered (Go 1.26 default), cert pin or CA | same | same | TLS 1.3 over TCP (uTLS Chrome 133 hello, offers X25519MLKEM768) |
| Inner layer | WireGuard (Noise IK, X25519) + per-device PSK from the code | same | WireGuard for UDP and for TCP the relay can't terminate; **TCP-TERM streams have no WireGuard layer**, only the outer TLS | same as the mode it runs in (优先 TCP is a carrier choice, not a mode); TCP-TERM is HTTP/3 only, so all inner traffic is WireGuard |
| Envelope (v3/v4) | key from the code + TLS exporter | same | same | same |
| 0-RTT | never | never | reconnect request only, no app data (快速恢复连接, `-early-data`) | n/a (TCP) |
| Relay process sees | WireGuard ciphertext, sizes, timing | same | for each terminated TCP connection: destination, port and bytes (plaintext unless the app used TLS) | as the mode |
| VPS as a whole sees | destinations of all traffic (the WireGuard server decrypts on the same host) | same | same | same |
| Harvest-now-decrypt-later | outer layer hybrid PQ if negotiated; inner WireGuard safe while the per-device PSK is secret (PSK is mixed into Noise IK) | same | TCP-TERM streams rely on the outer hybrid alone | same |

The README states this correctly in 「仍可被观察的信息」 and in the TCP 加速 entry. Before M1, the app's 隐私说明 did
not. Two places outside this branch must keep the statement true:

- UDP termination: see its section. Its README entry still says 「UDP（包括 QUIC）仍经 WireGuard」.
- The relay's choice of group. Nothing fails closed if the relay negotiates a classical group. The relay is the
  operator's own, so this is not a third-party downgrade, but 高安全 could require it (P2).

## Post-quantum protection: state, what was built, and the path to default

The lead asked this after an app audit: the settings row 后量子加密 always shows 「不适用」, and 后量子前向安全 was
registered but hidden.

### Today

- **Outer layer:** already hybrid post-quantum.
  - The client's QUIC and TLS use Go 1.26's default groups, which put X25519MLKEM768 first.
  - The relay's persona prefers it.
  - The uTLS Chrome 133 hello offers it.
  - 诊断 shows the group that was negotiated.
- **Inner WireGuard:** Noise IK with X25519, which is classical.
  - Its PSK (from the code) is mixed in, so traffic recorded today stays safe from a future quantum computer while
    that PSK stays secret.
  - Anyone who later gets the code (a photo of the QR code, a keychain backup, the server's config) and has the
    recording reads everything. Nothing rotates the PSK.
- **TCP-TERM streams (标准):** they have no WireGuard layer. They rely on the outer hybrid alone.
- **The settings row 「不适用」:** it describes Hysteria 2's old 「require PQ」 switch. For Solomon it should show the
  negotiated state. That is the app session's job.

### Built on this branch (behind the existing switch, off by default)

The client (core/wg pq_psk.go and pq_carrier.go) and the relay (`-pq-psk-rotation` and the enrolment helper) were
complete and had passed their CI gates: the formal models and pq-chaos.sh. Only the app seam was nil. Now:

- core/mobile/experimental_pqforward.go sets `setPostQuantumForward`, so the 实验性 row 后量子前向安全 is listed.
- engine.go passes the switch to `wg.Config` as follows:
  - `PQPresharedKeyRotation` on HTTPS carriers: the PSK is rotated with ML-KEM-768 before the first handshake and
    every 2 h.
  - `RawUDPPostQuantum` on raw UDP: the envelope key exchange with X25519 and ML-KEM-768.
  - `PQInCarrierOnly` in 高安全 and 智能: the rotation must ride the carrier connection, padded to 1280 B, over
    X25519MLKEM768. Otherwise it fails closed, so no separate connection ever shows.
- It fails closed in every mode. With no grant or a failed rotation, the tunnel never carries traffic.
- The README now names the row and its cost, and the three README lines that said the switch was not wired are
  corrected.
- Test: TestPQForwardConfig.
- **Still for the app session:** map `wg.ErrPostQuantumUnavailable` to the message 「服务器未完成后量子密钥协商。请关闭「后量子前向安全」或更新服务器。」.
  Today it shows as a generic start error.

### Cost, with numbers

- **Connect:** one more round trip before the first WireGuard handshake. The lab's connect-time cell
  (TestPQConnectTimeCell, loopback relay, 25 ms each way, n=20) gave a median of 207.5 ms with rotation off, 260.3 ms
  in the carrier, and 314.6 ms over the separate connection.
  - The rotation also turns off 握手合并 and the speculative first flight.
  - In 标准 that would give up the cold-connect lead (177 ms against TUIC's 225 ms). 高安全 uses neither, so there the
    cost is the one RTT alone.
- **Bytes:** a 1280 B request and a 1280 B answer for each rotation: about 2.6 KB per connect and every 2 h.
- **Relay CPU:**
  - One ML-KEM-768 encapsulation, tens of µs in Go.
  - The real cost is the enrolment helper: systemd starts a process for each request, which then runs `wg set`.
    Estimated at a few ms of CPU per rotation; no measurement yet.
  - At 512 peers rotating every 2 h, that is about 4 per minute, which is negligible.
- **Tell:**
  - In 高安全 and 智能 the rotation is one more padded request on the carrier connection.
  - The first WireGuard handshake comes one RTT later than it would otherwise.
  - A rotation and a revert differ in timing, which is not yet measured (the §5 gate's AUC has not been run).
- **Risk:** failure closes the tunnel, and if the helper or the relay breaks, users lose service. The relay side is
  default off (`--pq-psk`), so a 高安全 default needs the installer default to flip first, and the app needs a clear
  error.

### Proposal P1 (replaces the earlier P1): roll it out in this order

1. **Now (done):** the switch is listed, off by default, and fails closed everywhere. It is in-carrier only in 高安全
   and 智能.
2. **Relay:** the installer turns on `--pq-psk` by default (`-pq-psk-rotation`) after one field run on the VPS job.
   - Cost: none until a client asks.
   - Risk: the helper's rate-limit files under /run/cuven-pq hold rotation times for each peer. They are in memory and
     cleared on reboot, but they should get the residue check's review.
3. **高安全 and 智能:** turn on by default when the relay granted pqi at the last connect, using the same one bit per
   server that spc uses (`RelayGranted…`).
   - The cost is one RTT at connect, about 50 ms at 25 ms each way.
   - An old relay keeps working: no grant means no rotation and the copy says so. A relay that granted pqi and then
     fails is the fail-closed case.
4. **标准:** rotate late and do not fail closed. The tunnel starts on the static PSK as today, so it keeps spc,
   握手合并 and the cold-connect lead, and rotates in the carrier within the first seconds, then every 2 h.
   - Traffic before the first rotation is protected as today. Everything after it has post-quantum forward secrecy.
   - This needs one client change, already supported by the periodic path (rotatePeriodically): don't wait for the
     first rotation. It is a policy change, not a wire change.
   - Cost: 2.6 KB and a helper run per connect, and nothing on the critical path.
5. **TCP-TERM streams:** they stay outer-hybrid only. Say so in the copy, or route them through WireGuard in 高安全,
   which already happens because 高安全 has no TCP-TERM.

## Proposals

Each entry gives the cost, the risk, and whether it changes the protocol.

**P1. Post-quantum forward secrecy by default.** See the section above: roll-out steps 2 to 4.

**P2. 高安全 and 智能 fail closed on a classical outer group.**

- Refuse the carrier unless its TLS key exchange is X25519MLKEM768. The check already exists for the rotation
  (`pqOuterGroup` in wg/pq_carrier.go).
- **Cost:** a few lines in the client.
- **Risk:** an operator's old relay without the group stops working in those modes, with a clear error.
- Not protocol-breaking.

**P3. ECH for the decoy's TLS in domain mode.**

- The domain is in clear in the ClientHello today. With ECH, the outer SNI is a cover name, for example the CDN's or a
  shared one.
- **Cost:** the relay needs an ECH key and a published HTTPS/SVCB record. Go 1.24+ has server ECH.
- **Risk:** ECH is itself a signal in some networks, and GFW-style censors block or measure it. The IP-only mode
  already sends no SNI. So offer it only in domain mode, and as an option.
- Not protocol-breaking for the carrier.

**P4. Key rotation inside long sessions.**

- WireGuard already rekeys every 2 minutes. The envelope key is fixed for each TLS session.
- A session-lifetime cap, for example a new carrier connection every few hours with jitter, bounds what one leaked
  session key exposes.
- **Cost:** a redial, which hibernation and the reconnect work already make cheap.
- **Risk:** a periodic new connection is a rhythm. Use jitter, and tie it to idle moments.

**P5. A padding policy for metadata.**

- Pad TCP-TERM CONNECT requests (the `:authority` length is visible as stream size) and the CONNECT-UDP request to
  fixed buckets.
- Pad the speculative flight so that the opening's size doesn't vary with how many TCP connections the device opened.
- **Cost:** bytes on the opening only.
- **Risk:** none on the wire format. The H3 padding is in the HEADERS frame or a PADDING frame.

**P6. Cover carried the same way as data.** See M2.

**P7. A bounded dense-probe phase.** See M3.

**P8. A per-key cap on waiting speculative streams.** See L1.

**P9. Fuzz in CI.**

- The repo has fuzz targets, but CI runs them only as unit tests over their seed corpus.
- A nightly `-fuzztime` job would cover these targets: the payload "ha", the CONNECT-UDP template, the capsule parser,
  envelope v4, and FuzzHandshakeReplay.
- **Cost:** CI minutes. No risk.

## Fuzz targets for the branches

The reviewing sessions wrote these and did not commit them, so that each feature branch can add its own:

- **solomon-udpterm:** `FuzzParseUDPTermPath` checks the path parser and the egress policy together.
  - Any path it accepts must have no zone, a non-zero port and no 4-in-6 form, and must round-trip.
  - An allowed destination must not be private, loopback, link-local, multicast, unspecified, broadcast, CGNAT, the
    relay's own address or a blocked port. Embedded IPv4 is checked too.
  - Two more targets: `FuzzUDPTermCapsules` (the capsule reader over arbitrary bytes) and `FuzzUDPTermDatagram`
    (round trip).
- **solomon-multiendpoint:** `FuzzHostAlternates` inserts arbitrary "ha" JSON into the golden wg and enrol payloads.
  - The decode must either fail with ErrInvalid or round-trip.
  - It must give at most 2 alternates, with no zones and no duplicates by parsed address.
  - Also `FuzzParseAlternateEndpoints` (at most 4 alternates, all valid, no duplicates).
