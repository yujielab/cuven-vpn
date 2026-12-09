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

<!-- BRANCH-FINDINGS -->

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

## Proposals

Each entry gives the cost, the risk, and whether it changes the protocol.

**P1. Post-quantum forward secrecy by default (`--pq-psk` with ML-KEM-768 rotation).**

- Today the per-device PSK is static. Someone who later obtains the code (a photo of the QR code) and recorded the
  traffic, with a quantum computer, reads it. Rotation fixes that.
- **Cost:** the app switch 「后量子前向安全」, which exists but is not wired. Then one enrolment-helper round trip for
  each rotation, and the helper's rate limits already exist.
- **Risk:** it is not field-tested. Rotation must finish before any inner packet, which conflicts with spc (already
  excluded).
- **Suggested order:**
  1. Wire the switch as 实验性, on in 高安全 first.
  2. Make the installer's `--pq-psk` the default once one field run passes.
  3. Default it in every mode.
- Not protocol-breaking: the relay offers it in NEG.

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
