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
