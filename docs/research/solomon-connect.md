# Solomon connect: cold connect, the 68 s page stall, warm connect (SGT 2026-12-09)

Branch `solomon-connect`, based on `solomon` 77e508d. Every change is behind a switch that defaults off. No lab run
was made: the numbers below are in-process (loopback, the wg test forwarder) unless marked as archive.

## Switches for the final row

`标准-connect=obf:1,transport:0,cc:0,env:CUVEN_SPECULATIVE=1,env:CUVEN_SPECULATIVE_GRANTED=1,relay:-tcp-termination-speculative,relay:-handshake-replay`

| Switch | Side | What it does |
|---|---|---|
| `CUVEN_SPECULATIVE=1`, `CUVEN_SPECULATIVE_GRANTED=1` (mobile.SetSpeculativeFirstFlight, SetRelayGrantedSpeculative) | client | The first TCP-TERM streams leave in the same flight as the CONNECT-UDP request. |
| `-tcp-termination-speculative` (NEG `spc`) | relay | Serves those streams once they verify. |
| `-handshake-replay` | relay | Answers a resent WireGuard initiation with the response it already relayed. |
| none: on by default (tunnel.SetNoTimeWait; app row `no-timewait`, `CUVEN_NO_TIMEWAIT=0` turns it off) | client | The netstack keeps no TIME_WAIT (the 68 s stall). |

## 1. Cold connect

- **Speculative first flight.** Ported from the archive (f748861f, 0ba492c4). The archive's qcap proposal was left
  out. Archive lab, n=10, clean 80 ms: 177.4 [176.5, 178.2] ms against TUIC 224.9 (−21 %). At rtt150, 319.3 against
  365.9.
- **The 5440 ms connect at 3 % loss: traced and fixed.** The WireGuard response travels as one DATAGRAM. When it is
  lost, the client's guard resends the *byte-identical* initiation, and the server drops that as a replay. So a lost
  response always cost WireGuard's 5 s REKEY_TIMEOUT. A lost initiation is covered by the resends. A lost response
  happens on about 3 % of connects at 3 % loss, which matches 1 in 30.
  - Reproduced in-process: the first response is dropped before the client.
    - Without the fix: 5.26 s to first data.
    - With the relay's `-handshake-replay`: 254–261 ms (n=10). The floor is the guard's 250 ms wait.
  - At 80 ms RTT, a lost response should now cost about +250 ms, not +5 s.
  - The loss3 cell had no lead (n=30, interval includes 0) only because of these tails: 标准 had a mean of 520 and a
    median of 272. Not re-measured.
- **Why `-handshake-replay` is safe.**
  - **The bytes:** the replayed response is bytes the WireGuard server already sent to this client. The relay holds no
    keys and makes nothing new. The client's WireGuard takes a response only while its handshake waits for one, so a
    second copy is dropped and it is consumed at most once.
  - **The memory:** it is a local of `runSession`, which only an authorized carrier session reaches (after the 200),
    so it holds one entry per session and is freed when the session ends. It answers only a byte-identical
    initiation that arrives under that session's codec, never another session's or another key's
    (TestHandshakeReplayPerSession).
  - **Probers:** probers and unauthorized connections get the decoy before any of this runs, so nothing changes for
    them.
  - **What an observer sees:** a response-sized datagram after a resent initiation, as a server that answered it
    would send.
- **Pin-only rule.** Speculation now also needs `Config.CertificatePin`. Before the relay's 200, early streams carry
  destinations and first bytes, and a CA-only configuration could hand them to a mis-issued certificate. The lab
  rows carry a pin, so the row is unchanged.
- **Early-window race tests (-race).**
  - Eight device flows, status reads and the early-window switch race the opening: 8/8 served, all speculative.
  - The lifecycle calls (network change, sleep and wake, check, mode) race it, and Close then ends it.
  - The mobile switches race a start's reads.
- **Opening-classifier tell check** (advlab battery, in-process, n=40 per arm, first 350 ms at the forwarder):
  - spec vs off: AUC 0.999.
  - off vs plain H3: 0.999–1.000.
  - spec vs plain H3: 0.999–1.000.
  - **Not decidable in-process.** The reference is quic-go fetching the decoy, not Chrome, and obfuscation is off. The
    baseline is already at the ceiling, so spec cannot be shown to add or remove a tell. Spec only changes which
    Solomon opening an observer sees. Deciding it needs real browser traces: `scripts/lab/final-tell.sh` (Chromium over
    HTTP/3 to the same relay's decoy site; about 6 min at N=100). The smoke run at n=5 had off vs browser already at
    1.000, so the full run may come back undecided. The switch stays off by default until it decides.

## 2. The 68 s page stall (0e4b288), reviewed

TIME_WAIT 0 is safe across the TUN, for three reasons:

- **The final ACK is still sent.** gVisor sends it while it processes the FIN, before the zero timer fires.
- **A lost ACK is harmless.** The device's retransmitted FIN gets a RST, which closes a socket the app has already
  closed.
- **No stale segment can arrive.** The TUN does not reorder or duplicate. The device is the passive closer, so it
  cannot reuse the pair before LAST_ACK ends, and everything it sent before its FIN arrives first.

The same argument holds for Rome and Hysteria 2, which share the netstack. TestTCPSameTupleAfterRemoteClose fails
with the switch off (8 s timeout) and passes with it on (0.9 s per case, including two 300 ms pauses).
On by default since 2895e299 (lead 2026-12-09), with the off switch kept for one release.

## 3. Warm connect (capped cell)

Warm connect takes 1 RTT, with the switch off and on:

- **In-process:** 1.01–1.04 RTT (n=5 per arm, 100 ms RTT). The test fails above 1.5 RTT.
- **Archive lab, n=10, at 80 ms RTT:** 标准 81.73 ms, spec 81.72, TUIC 81.28.
- **Archive lab, n=10, at 150 ms RTT:** 标准 151.73 ms, TUIC 151.66.

Solomon is at the limit in every case. Its secondary metric (recovery after an outage) is outside this task.

## 4. Stealth cell: the browser-template opening (SGT 2026-12-09)

All numbers here are in-process. Every arm runs against headless Chromium loading the same relay's decoy site over
HTTP/3, through the test forwarder (100 ms RTT, a 1 s window), n=30 per arm. The classifier is the advlab battery
(`TestSpeculativeOpeningTell`, `CUVEN_SPEC_TELL_K`).

**Opening AUC against Chromium** (the first K records; 95 % intervals in the run's TELL.md):

| Arm | first 2 | first 4 | first 6 | first 8 | first 10 | first 15 | opening (30) |
|---|---|---|---|---|---|---|---|
| Solomon off | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| template (`CUVEN_BROWSER_OPENING=1`) | 0.883 | 0.872 | 0.856 | 0.963 | 0.983 | 0.983 | 0.983 |
| template + Chrome QUIC persona | 0.841 | 0.813 | 0.806 | 0.956 | 0.972 | 1.000 | 1.000 |
| HY2-Salamander (v2.14.0) | 1.000 | 0.999 | 0.983 | 0.999 | 0.999 | 1.000 | 1.000 |

The existing tools on their own (persona, the 智能 neural shaper, both) stay at 1.000.

**What the template does.**
- **Sizes:** its Initial datagrams are 1250 B, Chromium's size, instead of quic-go's 1200. With that, the first 6
  records match Chromium's sizes.
- **First divergence:** the client flight after the handshake. Solomon sends 3 datagrams there (about 45 B, then about
  900 B: the CONNECT-UDP request with the coalesced WireGuard handshake), where Chromium sends 2 (1250 + 467).
- **Second divergence:** the relay's padded answer is 5 datagrams, where the decoy answers with 2.
- **Residual tell:** in the first 2 records, the sizes are equal, so the classifier can only be reading the timing
  between the two Initials, which is how the two stacks pace them.

**Cost.**
- **Latency:** no added round trip.
- **Bytes:** about 150 B per connection.
- **Small-MTU paths:** a 1250 B Initial does not cross a 1280-byte MTU (IPv6's minimum, a 464XLAT path to an IPv4
  relay). On such a path the QUIC attempt fails and Solomon falls back to its TCP carrier, as Chromium falls back to
  TCP. Solomon keeps 1200 for that reason when the switch is off. The fallback time on such paths has not been
  measured.

**Reality arm** (`scripts/lab/final-tell-reality.sh`, called by final-tell.sh as root). VLESS-Reality-Vision is
compared against Chromium over TLS/TCP to the same site, served by `cuven-advlab site`. Status in this container:
- The xray Reality server and client connect in the namespace.
- Chromium loads the site over TCP through Reality's fallback.
- tcpdump captured packets only intermittently here; most runs got 0, even without a filter. The script retries each
  capture 3 times, then stops rather than score an empty trace.
- It needs one `TELL_N=5` smoke run on a lab host before the final run.

**Decision (lead, 2026-12-09).** The final row sets `env:CUVEN_BROWSER_OPENING=1`. The switch stays off by default
because of the 1280-MTU fallback risk. The Reality smoke run on a lab host is the final run's first pre-flight step.

**Next steps (not in this push).** The template stops matching Chromium at the 8th record. Three things still
separate the two openings:

1. **The client's flight after the handshake.** Solomon sends 3 datagrams (about 45 B, then about 900 B: the
   CONNECT-UDP request with the coalesced WireGuard handshake), where Chromium sends 2 (1250 + 467, its GET). Splitting
   the coalesced handshake would match it, but would cost the cold-connect lead (one round trip). Packing the 45 B
   frame into the request's datagram, or sizing the request like a GET, may not.
2. **The relay's answer.** The relay answers the CONNECT-UDP request with 5 padded datagrams, where the decoy site
   answers a GET with 2. Shaping that answer is relay work and was out of the 2 h box.
3. **Pacing.** The two Initials have equal sizes but different spacing, which is how quic-go and Chromium each pace a
   flight. It is the only signal left in the first 2 records (AUC 0.88).

## 5. Stealth cell: the browser flight (SGT 2026-12-09, branch solomon-stealth2)

Two switches on top of the template. Both are off by default.

- Client: `CUVEN_BROWSER_FLIGHT=1` (wg.SetBrowserFlight). It acts only together with `CUVEN_BROWSER_OPENING=1`.
- Relay: `-browser-answer`.

Both use quic-go patch 55: `Config.FlightHold`, `Conn.ReleaseFlight`, `Conn.PadPing` and `Config.InitialGap`.

**What changed on the wire** (in process, same forwarder and decoy as section 4):

| Flight | Chromium / decoy | template | flight |
|---|---|---|---|
| Client's two Initials, gap (median) | 126 µs | 85 µs | Chromium's deciles |
| Client, after the handshake | 1250, ~467 (0.5–0.6 ms apart) | 1250, 35–140, 525–1160 | 1250, 462–468 (Chromium's gaps) |
| Relay's answer | 2: policy-sized, then 1097 or 1200 (~0.35 ms apart) | 5–6, each padded on its own | 2: policy-sized, then 1097 or 1200 |

- **Client.** Wire shaping padded the 493 B request (CONNECT-UDP headers, probe capsule and WireGuard initiation) to
  about 1100 B, in a datagram of its own. The control stream's SETTINGS also went alone. Now quic-go holds the
  Finished's datagram until the request is written, so the request rides in that datagram's Initial padding. One PING
  datagram of a Chromium GET's size follows, after a gap drawn from Chromium's (deciles from these captures).
- **The Initials.** The two Initials leave a gap apart that is drawn from Chromium's (patch 55's InitialGap).
- **Relay.** It held nothing, so each frame (HANDSHAKE_DONE and the ticket, MAX_DATA, the 200, the probe reply, the
  WireGuard response) left in its own padded packet. Now quic-go holds everything until the first envelope back (the
  probe reply), and it leaves as one datagram sized by the wire policy. The WireGuard response is the second
  datagram. Its packet is padded to the size of the decoy's front page answer, which the relay computes from its own
  decoy at start (983 B + 114 = 1097, or the path's maximum where full-size padding takes it). It leaves no earlier
  than a decoy-like gap after the first. A PING of that size stands in when the response is already in the first
  datagram, or does not come within 4 ms. Every other request (the decoy, probers) is released at once.

**Opening AUC against Chromium** (n=30 per arm, 1 s window, advlab battery; one run, all arms interleaved; 95 %
intervals about ±0.13):

| Arm | first 2 | first 4 | first 6 | first 8 | first 10 | first 15 | opening |
|---|---|---|---|---|---|---|---|
| Solomon off | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| spec | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| template | 0.669 | 0.691 | 0.652 | 0.940 | 0.926 | 1.000 | 1.000 |
| template + flight | 0.507 | 0.529 | 0.588 | 0.860 | 0.970 | 1.000 | 1.000 |
| template + flight + spec (final row) | 0.564 | 0.499 | 0.536 | 0.958 | 0.986 | 1.000 | 1.000 |
| HY2-Salamander | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |

Through the first 6 records (both Initials, the server's handshake datagrams, the client's 1250 B datagram), the
flight is at chance against Chromium: every interval includes 0.5.

**What still separates them** (single features over the first 10 records):

- **flight:**
  - the client's next datagram, where the tunnel's traffic begins (s9: 0.97, 78 B against Chromium's 27 B ACK);
  - the relay's time to answer (g7: 0.80, about 0.9 ms more than the decoy's);
  - the gap between the answer's two datagrams (g8: 0.77, 0.78 ms against 0.43).

  g7 and g8 are mostly the in-process WireGuard server's 1–2 ms response time. The relay waits for it, and a kernel
  WireGuard on a relay host answers much faster. That is not measured here.
- **flight + spec:**
  - the speculative TCP-TERM stream (a CONNECT request and the first data, about 1.3 KB) leaves right after the
    GET-sized datagram;
  - the relay's answers to it are in the same round trip (s7, s8, g7: 0.93–0.99).

  Chromium sends its next request only after the first response. So with spec on, the opening matches Chromium only
  through record 6, and that comes with the cold-connect lead. This is the trade-off: spec's one round trip against
  the shape of records 7–10.

**Cold connect** (in process, 80 ms RTT, n=10 per arm, median; TestBrowserFlightColdConnect):

| Arm | without spec | with spec |
|---|---|---|
| off | 264.9 ms (3.31 RTT) | 169.2 ms (2.11 RTT) |
| template | 264.6 ms (3.31 RTT) | 169.6 ms (2.12 RTT) |
| flight | 264.7 ms (3.31 RTT) | 171.0 ms (2.14 RTT) |

No round trip is added. The waits are local: the client writing its request (under 1 ms), a gap under 2 ms, and the
relay's WireGuard response (at most 4 ms).

**Not shapeable by the opening.** From record 9 on, the tunnel's own traffic (the device's TCP connection through
WireGuard) follows, where Chromium sends an ACK and its next GET. That is the workload. It is why every arm reaches
1.000 by K=15 and on the whole opening.
