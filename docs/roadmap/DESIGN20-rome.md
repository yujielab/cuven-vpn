# DESIGN20: Cuven Rome, a proxy protocol that is meant to beat Hysteria 2

Lead protocol design, revision 1, 2026-12-06. The wire specification is `docs/protocol/ROME-v1.md`; this document says
why it is shaped that way, what it must beat and how that will be measured, what the server work is, and what still
needs the owner. Nothing here is measured yet: every number in the targets is a target, and every Hysteria 2 number is
from the field lab (`fieldlab`, 2026-12-03) or the Solomon report of 2026-12-05.

## 0. Owner decisions (2026-12-06)

1. **A new protocol, Cuven Rome.** It borrows Hysteria 2's model (a QUIC proxy: the client terminates the device's TCP,
   the server dials each destination) and nothing else; it does not interoperate with Hysteria 2. Cuven's Hysteria 2
   mode stays as it is for standard Hysteria 2 servers.
2. **Positioning:** ahead of Hysteria 2 in speed, privacy, security and resistance to detection; **speed and privacy
   come first** when they conflict with the other two.
3. **Turbo mode (极速模式)**: a fixed-rate sender, off by default, switched on only by the user after being told it is
   detectable and unfair. This lifts DESIGN15 §4's rejection of Brutal-style senders for Rome only.
4. **Multi-user operation** is supported as well as a single user's own server.
5. **Regions:** China (GFW), Russia (TSPU) and Iran, all three.
6. **Roles:** the lead designs the protocol and builds the server; the owner builds the client.
7. **Co-location:** the Rome server runs inside the Solomon relay (`cuven-wg-relay`) on the same ports, certificate,
   website and admission control.
8. **"按你的方案来" (go with the lead's plan), on §6's questions:** the server proceeds as a CONNECT proxy (question 2);
   no lifeline in v1 (question 4); quota counters stay in memory (question 6); ticket keys stay in memory
   (question 7).

## 1. What Rome is, in one paragraph

A Rome client opens an HTTP/3 connection (or HTTP/2 over TLS over TCP when UDP fails) to the operator's own server,
proves its key with an Ed25519 signature over the TLS exporter, and then asks for each TCP connection with a CONNECT and
for each UDP destination with a capsule on its session stream, all pipelined behind the session request. The server answers everyone else
with its real website. Flows survive a lost connection: the server keeps them for a grace period and the client
re-attaches them on a new connection, on either carrier, with a single-use ticket that also allows 0-RTT. Sessions
exist only on hybrid post-quantum TLS. The server writes nothing about who connected or where they went. Turbo is there
for users who choose speed over stealth.

## 2. Why this shape

**HTTP semantics for every object.** The session is a CONNECT to the server itself whose stream carries capsules (an
Extended CONNECT on HTTP/3, because only Extended CONNECT can give a request HTTP Datagrams, RFC 9297 §2; a plain
CONNECT on HTTP/2, where the reference web server the relay imitates announces no Extended CONNECT and Rome needs no
datagrams), a TCP flow is a CONNECT, a UDP flow lives inside the session (opened by a capsule, payloads in the
session's HTTP Datagrams or DATAGRAM capsules), errors are status codes with `Proxy-Status`. Nothing is announced in
SETTINGS that the reference does not announce. The alternative, Hysteria's raw QUIC streams with a private
header, is a few bytes leaner per flow and nothing else: inside TLS neither shape is visible, and the speed of a proxy
is decided by congestion control, loss recovery, round trips and the data path, not by a HEADERS frame per flow. HTTP
semantics give one protocol on both carriers (HTTP/2 has streams too), standard error meanings richer than Hysteria's
single status byte, the server's existing request routing with the Solomon relay, and a client the owner can build on
quic-go's `http3` and Go's HTTP/2 client.

**Ed25519 bound to the TLS exporter.** Solomon proves an HMAC key over the exporter. Rome signs instead, so the server
keeps public keys only: an operator's user list can leak without anyone being able to log in with it, which matters
once there are many users. The proof is bound to the connection, so it cannot be replayed elsewhere.

**Single-use tickets.** One object does three jobs: a cheaper login after the first (an HMAC instead of a signature),
0-RTT (the server accepts each ticket once, checked before anything in the flight acts), and the handle that moves a
session to a new connection. Single use bounds replay but does not rule it out: an on-path attacker can race a copy of
the 0-RTT flight ahead of the original; the copy is the one accepted, and the relay forwards its early flow data (up to
16 KiB per flow) once, while the client, refused, sends the same requests again, so a destination can see an early
request twice. Only requests that are safe to repeat belong in 0-RTT (R2's audit). Ticket keys stay in memory: a
restart costs every client one signature login and leaves nothing on disk.

**Resumable flows.** Today a Hysteria 2 client resets every proxied TCP connection when its QUIC connection dies (the
Cuven HY2 README says so for our own client). QUIC migration covers a network change only while the old connection is
alive and the new path takes it; Rome adds a layer above it: offsets acknowledged on the session stream, unacknowledged
bytes kept on both sides up to a buffer, and a re-request that names the flow and its offset. Speed wins over
resumability when they conflict: a sender that outruns its buffer keeps sending and the flow loses only its
resumability.

**Pipelining and optimistic data.** A cold Hysteria 2 connection spends the QUIC handshake, an authentication round trip
and a flow round trip before the first destination byte comes back. Rome sends the session and flow requests right
behind the handshake and needs one round trip after it; with a ticket in 0-RTT, one round trip in total. The client
chooses per flow between optimistic data (fast) and waiting for the dial (truthful connect semantics, as the
experimental 「连接前先确认目标」 does today).

**Turbo with a breaker.** It holds the granted rate up to 20 % loss and halves itself above 50 %, then gives up at 80 %
for 10 s. It exists because the owner asked for a mode that beats Brutal on lossy lines; the breaker keeps it from
pushing into a collapsed path, and the spec makes the client say what it costs.

**Inside the Solomon relay.** Two processes cannot share UDP 443 for QUIC. One process means one website, one
certificate, one server persona and one admission control for both protocols, so a prober sees a single server; it also
means Rome inherits the relay's hardening (no core dumps, systemd sandbox, no logging of addresses) and its tests for
probe parity.

## 3. Targets against Hysteria 2

"Ahead" is claimed per row only from field lab cells (n ≥ 10, 95 % intervals not overlapping), as for Solomon. Rows
without a measurement say what decides them by construction.

| Row | Hysteria 2 | Rome target | Decided by |
|---|---|---|---|
| Clean line, 20 Mbit/s, 80 ms | 18.7–19.2 (proxy class, measured) | Tie within the interval | The line: no proxy beats it on a clean path |
| 3 % random loss | BBR 18.45, Brutal 19.13 (measured) | Default ≥ BBR; turbo ≥ Brutal | Controller (§9 of the spec); FEC in 1.1 |
| 10 % random loss | BBR ≈ 17.1, Brutal ≈ 19.1 (extrapolated, untested) | Default ≥ BBR; turbo ≥ Brutal | As above |
| Round trips to the first destination byte, cold | 3: handshake, authentication, flow (Cuven's HY2 client; flows wait for authentication) | 2 | Pipelining (spec §5.4) |
| Same, warm | 3 (Cuven's HY2 client sends no 0-RTT) | 1 | 0-RTT with tickets (spec §8.3) |
| UDP blocked | No connection | Works over TCP 443 | Carrier T |
| Connection lost, path back within 30 s | Proxied TCP reset | Flows resume | Spec §8.2 |
| UDP overhead per datagram | 8 bytes plus the address | 2–3 bytes | Flow ID instead of an address (spec §7.2) |
| Error detail on a failed connect | Success or failure | Refused, unreachable, DNS, timeout, prohibited | `Proxy-Status` |
| Post-quantum confidentiality | Only if both ends offer it | Required | Spec §4.3 |
| Server logs | Destination addresses by default | None | Spec §10.3 |
| Exit address | The entrance | May differ | Spec §10.2 |
| What a prober sees | Hysteria's masquerade | The relay's website and persona, with probe-parity tests | Shared front |
| Passive classifier AUC | Not measured | Measured, no target yet | Field lab after the client exists |

## 4. Regions

What the protocol and server provide; the client's own choices (carrier order, fingerprints) are the owner's.

| Region | Threat (Solomon report, chapters 8–10) | Rome v1 | Later |
|---|---|---|---|
| China | QUIC blocked by the SNI in the Initial; fully-encrypted-traffic rule; forged QUIC packets | Carrier T always available; nothing random-looking on the wire (real TLS and HTTP); the client ignores pre-handshake Version Negotiation and CONNECTION_CLOSE | QUIC handshake hiding (TCP first, then migrate; DESIGN14 R1, NEG `boot`) |
| Russia | Foreign datacentre IPs frozen after 16–20 KB; SNI filtering of QUIC; mobile allow-lists; several handshakes in a burst freeze a name | Entrance and exit separation; carrier T; the client should not race several handshakes | Signed endpoint updates (spec §10.6); lifeline (owner decision 4 below) |
| Iran | UDP and QUIC blocked wholesale; greylisted datacentre IPs throttled; shutdowns | Carrier T | Domestic or residential entrance through a two-hop chain; endpoint updates |

## 5. Server work (the lead's)

Code lives in `core/rome` (protocol: link codec, authorization, tickets, capsules, headers; importable by the owner's
client) and in the relay (`core/cuventransport/rome_*.go`, flags in `core/cmd/cuven-wg-relay/flags_rome.go`).

| Phase | Content | Size |
|---|---|---|
| **P1** (now) | Both carriers; both authorization types; tickets, the used-ticket register, resumption and 0-RTT; TCP flows with pipelining, optimistic data and `Proxy-Status`; UDP flows with datagrams and capsule fallback; default controller per connection and the turbo controller with its breaker; egress policy and exit addresses; per-user limits and fair sharing; padding levels 0–2; users file reloaded on SIGHUP and `cuvenctl` commands; probe-parity and end-to-end tests with a test client; test vectors in the spec | about 6–8 engineer-weeks |
| **P2** | FEC for UDP flows (context 1); unlinkable tokens (type 3); signed endpoint updates; path reports; cover traffic; QUIC packet-size shaping; hybrid ML-DSA authorization | about 6 engineer-weeks |
| **P3** | QUIC handshake hiding; sessions over two connections (Wi-Fi and cellular); stream FEC and ACK frequency in the quic-go fork; two-hop chain; per-deployment dialects | open |

**P1 status (2026-12-06).** Landed on the server: both carriers, both authorization types, tickets and the used-ticket
register, resumption, 0-RTT, TCP and UDP flows, the default and turbo controllers with the breaker, the egress policy
and exit addresses, per-user session, flow and rate limits, padding levels 0–2, the users file with SIGHUP reloads,
`cuven-wg-relay -rome-new-user`, `cuven-install.sh --rome` and `cuvenctl rome`, probe parity on both carriers,
end-to-end tests with a test client, and the spec's test vectors (`core/rome/testdata/ROME-v1-vectors.json`). A lab
client (`core/cmd/cuven-rome-labclient`) and the emulated field lab (`core/internal/fieldlab/romelab`) measured Rome
against Hysteria 2 v2.14.0 (results in `claude/dazzling-cannon-a8slgc@c5896d56:core/internal/fieldlab/romelab/results/`). After those measurements: Rome's connections send with
`bbrq` by default (`-rome-quic-cc`: BBRv1 that keeps 0.75 of the BDP in flight in PROBE_RTT, quic-go patch 29); resume buffers are 8 MiB per flow by default, bounded per session (32 MiB) and per
server (sized for the host: an eighth of its memory, or a quarter of GOMEMLIMIT, 16 to 256 MiB); finished flows release their slot and destination at once; the relay's CPU per GB fell from about 20 % to about 8 %
above Hysteria 2's (resume bytes kept in the buffers they were read into). The owner's own privacy measure is
ROME-v1 §4.4: the client's first flight is a current browser's (hello, groups, transport parameters, Initial layout);
the server's conformance test dials it with the Chromium 158 persona, and the lab client has `-persona`. That persona
is still experimental: with its own socket and an empty source connection ID the repository's passive oracle measured
AUC 0.35–0.58 per feature group at 60 flights a side (ROME-v1 §4.4), which rules out only coarse differences;
DESIGN14's gate (AUC ≤ 0.55 at 2000 flights a side) has not been run (`core/testdata/personas/README.md`). The test
shows only that the server takes such a flight. Still open in P1: fair sharing between users at a saturated uplink (§10.4 SHOULD; today each session is its own congested
connection, so a user's share grows with its sessions, at most `sessions=`, default 4, and operators can cap users with
`rate=`); the measurements of §7 on a real server and network; and the owner's client.

Changes P1 makes to the shared relay, each with its probe-parity run: QUIC stream limits from 16/8 to 100/100
(closer to the persona reference, which has 100/100); receive windows that may grow, on Rome-authorized connections
only, as they already do for the speed test; the request router gains Rome between the Solomon carrier and the decoy;
a Rome-authorized QUIC connection changes to Rome's sender when it is admitted (quic-go patch 19's
`SetInitialCongestionControl`), so Cuven Solomon's sessions keep `-quic-cc`.
Nothing new is announced in SETTINGS on either HTTP version.

## 6. Conflicts with standing rules, and owner questions

1. **Turbo** against DESIGN15 §4 (Brutal rejected): lifted for Rome by decision 3. The rejection stays for Solomon.
2. **The server terminates TCP.** DESIGN19 binds "no relay TCP split", and the owner rejected DESIGN17 A1 (splitting TCP
   at the relay exit) over a patent question. Rome's flows are CONNECT requests to an HTTP proxy, the behaviour of
   every forward proxy since HTTP/1.1 and of Hysteria 2 and Shadowsocks; the Solomon relay is unchanged. **Question:**
   is the patent concern behind A1 cleared for a CONNECT proxy?
3. **0-RTT.** The owner lifted "No 0-RTT" for 标准 only. Rome's server accepts it when the client sends it (single-use
   tickets); whether the client sends it in 高安全 and 智能 is a client decision that should follow that ruling.
4. **Lifeline** (CDN fronting or DNS) for allow-list networks: needs a third party, against "no third-party names".
   **Question:** build it, and through whom? Not in v1.
5. **ECH, QUIC v2, Initial fragmentation**: standing rejections (DESIGN14, DESIGN15). The Solomon report's second round
   found private ECH and QUIC v2 useful in some networks. Not in v1; revisit with field evidence.
6. **Quotas across restarts** need byte counters on disk per user. **Question:** allow a per-user byte counter (no
   addresses, no times) on disk for operators who sell quotas? v1 keeps counters in memory.
7. **Ticket keys in memory only** (a restart costs one signature login per client). Proposed as is; confirm.

## 7. Measurement

- Field lab: Rome rows next to Hysteria 2 (both modes), TUIC and Solomon in the speed and loss cells (DESIGN18 §2.1),
  connect time cold and warm, recovery after a carrier is cut, and the passive classifier cells once the client exists.
- Server: probe parity against the reference website with Rome on and off; the turbo breaker on a collapsing path;
  resumption under loss; the egress policy against every prohibited range; per-user fairness; CPU per gigabyte and
  memory per session on a 1 vCPU VPS.
- Device numbers (CPU, battery, wake-ups) belong to the owner's client.

## 8. Risks

- **Server load from HTTP/3 per-flow streams and goroutines** at many users: measured in P1 on a small VPS before any
  claim; flows are cheap objects, the copy loops use pooled buffers.
- **Resume buffers** cost memory: capped per flow and per session, and a flow over its cap loses resumability, not speed.
- **Turbo misuse** by users on shared lines: operator caps per user, the breaker, and the spec's disclosure duty.
- **The QUIC Initial shows the server name** until handshake hiding (P3); in China the client should be ready to
  prefer carrier T.
- **The operator still sees each user's destinations** in v1 (as with any proxy, and as the Solomon relay sees at the
  IP layer); unlinkable tokens in P2 separate them from the account.
- **Claims:** only measured rows; never "undetectable", "anonymous" or "quantum-proof".
