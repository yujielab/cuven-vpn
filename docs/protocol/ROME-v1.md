# Cuven Rome, version 1: wire specification

Draft 3, 2026-12-06. The owner approved the plan on 2026-12-06. Draft 2 replaced draft 1's CONNECT-UDP with UDP
inside the session; draft 3 keeps Extended CONNECT for the session on carrier Q only, where HTTP Datagrams need it
(§1). Design rationale, phases, targets and open decisions are
in `docs/roadmap/DESIGN20-rome.md`. The keywords MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in BCP 14
(RFC 2119, RFC 8174) when they appear in capitals.

Priorities, in order: speed and privacy, then security and resistance to detection. Where they conflict, this
document says which wins and why.

## 1. Overview

Rome is a proxy protocol. The client terminates the device's TCP connections and UDP flows locally and asks the
server to open each one; the server dials the destination. This is what makes a QUIC proxy fast on lossy paths: the
application's TCP never sees the path's loss. Rome shares that model with Hysteria 2 and nothing else: its wire
format, authentication, sending behaviour and server behaviour are new, and it does not interoperate with Hysteria 2.

Everything Rome sends is ordinary HTTP inside TLS 1.3, to the operator's own server, which serves a real website to
anyone who is not an authenticated Rome client:

| Rome object | HTTP form | Standard |
|---|---|---|
| Session | Carrier Q: Extended CONNECT, `:protocol` = `rome`. Carrier T: `CONNECT` to the server's own authority. Either way a long-lived request stream whose bodies are capsules | RFC 9220, RFC 9113 §8.5, RFC 9297 |
| TCP flow | `CONNECT` to `host:port`, one request stream per flow | RFC 9113 §8.5, RFC 9114 §4.4 |
| UDP flow | Opened and closed by capsules on the session stream; payloads in the session stream's HTTP Datagrams (carrier Q) or DATAGRAM capsules | RFC 9297 |
| Errors | Status code plus `Proxy-Status` | RFC 9209 |

Why the session request differs by carrier: HTTP Datagrams may only be sent on a request whose method defines them,
and only an Extended CONNECT protocol can (RFC 9297 §2), so on carrier Q the session is an Extended CONNECT. The
reference web server whose behaviour the server's front reproduces (the Solomon relay's server persona) announces
Extended CONNECT on HTTP/3 but not on HTTP/2; on carrier T Rome needs no HTTP Datagrams (UDP payloads travel in
capsules), so it uses a plain CONNECT there and announces nothing the reference does not.

Two carriers carry the same HTTP semantics:

```
device app ──TCP/UDP──> Rome client (local termination)
                          │  session (capsules; UDP inside it) + TCP flows (CONNECT)
                          ├── carrier Q: HTTP/3 over QUIC v1, UDP 443
                          └── carrier T: HTTP/2 over TLS 1.3 over TCP 443
                                   │
              Rome server (the same process and port as the Cuven Solomon relay; decoy website for everyone else)
                                   │
                              destination
```

A client SHOULD prefer carrier Q and MUST be able to use carrier T: UDP is blocked outright on some networks, and
throttled or filtered by SNI on others.

## 2. Terms

- **Server**: the Rome server. In the reference deployment it is part of `cuven-wg-relay` and shares its ports, TLS
  certificate, decoy website, server persona and admission control with Cuven Solomon.
- **Connection**: one QUIC connection (carrier Q) or one TLS-over-TCP connection (carrier T).
- **Session**: the authenticated state created by a session request. A session lives on one connection at a time and
  can move to a new connection (§8).
- **Flow**: one proxied TCP connection or UDP destination. Every flow belongs to the session on its connection.
- **User**: a credential holder. A single-user deployment has one; an operator's server has many.
- **Varint**: the QUIC variable-length integer (RFC 9000 §16). `u16`, `u64`: big-endian unsigned integers.
  `‖`: concatenation. Strings are ASCII without a terminator unless a `0x00` is written.
- **b64url**: base64url without padding (RFC 4648 §5).

## 3. Provisioning link

A client is provisioned only from a link, normally shown as a QR code:

```
ROME1:<b64url(JSON)>
```

The JSON object is compact, at most 2048 bytes after encoding, and has only these keys; a decoder MUST reject
duplicate keys, unknown keys and wrong types.

| Key | Type | Required | Meaning |
|---|---|---|---|
| `v` | number | yes | `1` |
| `t` | string | yes | `"rome"` |
| `n` | string | yes | Display name: 1–64 Unicode code points, valid UTF-8; clients strip control and bidi characters for display |
| `h` | array of strings | yes | 1–8 numeric entrance addresses (IPv4 or IPv6), tried in order |
| `p` | number | yes | Port, normally 443, used for both carriers |
| `sni` | string | no | Server name for TLS and `:authority`. Without it the client sends no SNI and uses the address literal |
| `pin` | string | no | SHA-256 of the server's leaf certificate DER, 64 lowercase hex. Without it the certificate MUST validate against the system roots and `sni` |
| `u` | string | yes | Key ID, b64url of 16 bytes |
| `k` | string | yes | Ed25519 private key seed, b64url of 32 bytes (RFC 8032) |
| `spk` | string | no | Server signing key, b64url of a 32-byte Ed25519 public key (endpoint updates, §10.6) |
| `c` | number | no | Carriers allowed: 1 = Q, 2 = T, 3 = both (default 3) |

At least one of `sni` and `pin` MUST be present. The server keeps only the public key of `k`; the seed exists only in
the link and on the device.

## 4. Carriers

### 4.1 Carrier Q: HTTP/3

- QUIC version 1 (RFC 9000, RFC 9001). ALPN `h3`. HTTP/3 (RFC 9114).
- The server's SETTINGS enable HTTP Datagrams (`SETTINGS_H3_DATAGRAM` = 1) and its transport parameters include
  `max_datagram_frame_size`, and it announces `SETTINGS_ENABLE_CONNECT_PROTOCOL`, as its reference web server does,
  for the session request (§5.1). The client's SETTINGS MUST enable `SETTINGS_H3_DATAGRAM`.
- The server allows at least 100 concurrent bidirectional streams per connection, as its reference does. A client that
  needs more TCP flows MAY open a second connection and a second session.
- `max_udp_payload_size` SHOULD allow 1452 bytes; path MTU discovery SHOULD be on at both ends.

### 4.2 Carrier T: HTTP/2

- TLS 1.3 over TCP. ALPN `h2`. HTTP/2 (RFC 9113). Nothing beyond the reference web server's SETTINGS is needed.
- UDP flows on carrier T carry their payloads in DATAGRAM capsules on the session stream (§7.2).
- The server SHOULD set `TCP_NOTSENT_LOWAT` and the operator SHOULD enable BBR and `fq` on the host, as the Solomon
  installer does.

### 4.3 TLS, both carriers

- TLS 1.3 only. A Rome session is accepted only when the negotiated key exchange group is `X25519MLKEM768`
  (hybrid post-quantum). The server still completes handshakes with other groups, which then reach only the website;
  a client MUST offer `X25519MLKEM768` and SHOULD offer it first.
- The client MUST authenticate the server before sending anything other than 0-RTT data permitted by §8.3: with `pin`,
  the leaf certificate's SHA-256 equals the pin (constant-time comparison, also on resumed connections); without
  `pin`, the WebPKI and the name in `sni`.
- TLS session resumption is allowed. 0-RTT is allowed only as §8.3 describes.

### 4.4 The client's first flight

Before any key exchange a passive observer reads the client's first flight: the TLS ClientHello in the clear on
carrier T, and on carrier Q inside Initial packets whose keys anyone derives (RFC 9001 §5.2). Version 1 does not hide
the server name (§13). The client makes its first flight that of one current browser release, chosen per client build
and updated with that browser's releases:

- **ClientHello, both carriers:**
  - the browser's cipher suites, extensions and extension order, including its per-connection shuffling and GREASE
    values;
  - its supported groups and key shares (current Chromium offers `X25519MLKEM768`, `X25519`, P-256 and P-384 and
    sends `X25519MLKEM768` and `X25519` shares);
  - its signature algorithms and ALPN (`h3` on carrier Q; `h2` and `http/1.1` on carrier T);
  - the extensions it sends without an ECH configuration, as that browser sends them.

  A hello offering `X25519MLKEM768` alone, as the lab client's stock hello does, is itself a mark: no browser or
  common TLS library sends it.
- **Carrier Q:**
  - the browser's transport parameters (set, values and order, its GREASE parameter included);
  - its connection ID lengths, first packet number and Initial datagram size;
  - its first-flight layout. Chromium 158's, in all 60 captured first flights
    (`core/testdata/personas/chromium-158-quic-flights.jsonl`):
    - the ClientHello spans two Initial packets of 1250 bytes; the first carries a 1-byte packet number (number 1),
      the second a 2-byte one, and the client's source connection ID is empty;
    - the first packet carries the hello's first 55–86 bytes and its last 759–796 bytes, ⌊n/2⌋ − 2 of its n bytes
      together, the second one contiguous middle range;
    - in each packet, as QUICHE's chaos protection does: its ranges are cut 2–10 times at random points, 2–10 PING
      frames are added, each frame in turn takes a PADDING run of a random length up to what is left of the packet,
      the rest is one more run, and the frames are shuffled.

  Where the server name falls follows the browser's extension order. The first packet holds it in 36 of 60 flights,
  and in its bytes from offset 0 in 3 of 60.

  The reference persona, `chromium-158-loopback` in `core/chrometls`, reproduces this when the connection has a
  socket of its own and an empty source connection ID, as the lab client dials it (`-persona`). The repository's
  passive oracle (`TestP2Oracle`: a logistic classifier per feature group, 60 flights a side) does not tell that
  first flight from Chromium's. Over five runs it measured AUC 0.48–0.58 on the hello, 0.49–0.57 on transport
  parameters and 0.35–0.57 on Initial packetization (`claude/dazzling-cannon-a8slgc@c5896d56:core/internal/fieldlab/romelab/results/lead/firstflight/`).
  The same persona with quic-go's 8-byte connection ID scores 1.00 on the last two. The oracle sees only its
  features: an independent review found the first packet's share of the hello, which none covered and which the
  persona then got wrong, so a match on these features is not a match on everything. Sixty flights rule out only
  coarse differences. DESIGN14 asks for AUC ≤ 0.55 with 2000
  flights a side before a persona stops being experimental, and `core/testdata/personas/README.md` keeps it
  experimental. A client takes its first flight from the browser's own captures.
- **Not to be used:**
  - a random-looking first packet (Salamander-style obfuscation), which no browser sends and which a censor can
    single out because it does not open as a QUIC Initial;
  - QUIC to an address without a server name, which browsers do not do;
  - another site's name.

The server accepts every CRYPTO order, fragmentation and interleaving RFC 9000 allows, and any packet number
length. The reference server's conformance test `TestRomeChromeFirstFlight` dials it with that persona as the lab
client does and shows only this: a two-packet, out-of-order first flight from a uTLS stack works. The ClientHello is
complete only with the second datagram, key login uses the TLS exporter of the stack that ran the handshake, and a
session and a flow follow. The oracle above, not this test, measures the match with Chromium. The lab client sends
that persona's first flight with `-persona`, on carrier Q, without 0-RTT.

A browser's receive windows (Chromium: 6 MiB a stream) stay within §6.5's three quarters of `RESUME_BUFFER` only
when the server keeps its default of 8 MiB or more. With a smaller buffer the client chooses between the browser's
look and resumability.

## 5. The session

### 5.1 Session request

The session request addresses the server itself:

| Field | Carrier Q (HTTP/3) | Carrier T (HTTP/2) |
|---|---|---|
| `:method` | `CONNECT` | `CONNECT` |
| `:protocol` | `rome` (Extended CONNECT, RFC 9220) | absent |
| `:scheme` | `https` | absent |
| `:path` | Any absolute path chosen by the client, for example a page of the website | absent |
| `:authority` | The server's own authority: `sni` (or the entrance address literal, IPv6 in brackets) and the port, for example `example.com:443` | the same |
| `rome-session` | absent | `?1`: marks the session request among the connection's CONNECTs |
| `authorization` | `Bearer <b64url(T)>`, T as in §5.2 | the same |
| `rome-pad` | Optional: 0–255 random characters from `[0-9A-Za-z]` | the same |

On carrier T this is a plain CONNECT (RFC 9113 §8.5). The client SHOULD send it on the
connection's first request stream, in the same flight as the end of the TLS handshake, and MAY send flow requests
right behind it (§5.4).

### 5.2 Authorization

`T` starts with a type byte.

**Type 1, key (always available).**

```
T  = 0x01 ‖ key_id (16) ‖ signature (64)
E1 = TLS-Exporter(label = "EXPORTER-Cuven-Rome-Authorization",
                  context = "cuven/rome/1" ‖ key_id,
                  length = 32)
M1 = "cuven/rome/authorization/v1" ‖ 0x00 ‖ E1 ‖ u16(len(A)) ‖ A
signature = Ed25519-Sign(seed k, M1)
```

`A` is the TLS server name the client sent (SNI), in lowercase, or the empty string when it sent none. It is not the
request's `:authority`: flow requests carry the same value (§5.2, "one value per connection") with a destination as
their authority, and a server behind 1:1 NAT or a port redirect cannot know the address and port the client dialed.
The exporter binds the proof to this TLS connection, so a proof cannot be replayed on another one; the label differs
from every Solomon label, so neither protocol's credential works for the other.

**Type 2, ticket (after a first session; required for 0-RTT).**

```
T  = 0x02 ‖ flags (1) ‖ u16(len(ticket)) ‖ ticket ‖ tag (32)
flags: bit 0 = early (the request is sent as 0-RTT data); other bits 0
E2 = TLS-Exporter(label = "EXPORTER-Cuven-Rome-Ticket", context = "cuven/rome/1", length = 32)   (1-RTT only)
M2 = "cuven/rome/ticket-auth/v1" ‖ 0x00 ‖ flags ‖ u16(len(A)) ‖ A ‖ X
X  = E2 when early = 0; empty when early = 1
tag = HMAC-SHA256(ticket_secret, M2)
```

`ticket` and `ticket_secret` come from a `ROME_TICKET` capsule (§5.5) of an earlier session. A ticket is single-use:
the server accepts each ticket at most once, whether the request was early or not (§8.1). A client MUST NOT send the
same ticket twice, except that a ticket the server never saw (0-RTT rejected by TLS) MAY be sent again on the next
attempt.

**One value per connection.** Every Rome request on a connection, the session request and each flow request,
carries the same `authorization` value. The server verifies the first one it processes (it may process a connection's
requests in any order) and compares the others with the verified value in constant time. For type 2 the single use is
per connection: the first verified request enters the ticket in the used-ticket register, and the same value stays
valid on that connection only.

**Type 3** is reserved for unlinkable tokens (Privacy Pass, RFC 9576–9578; DESIGN20 phase 2). Other types are
invalid.

**Server checks**, in this order, all of which MUST pass:

1. TLS 1.3, the carrier's ALPN, group `X25519MLKEM768`, handshake complete (type 1 and type 2 with early = 0) or
   0-RTT accepted (type 2 with early = 1).
2. `T` well-formed. The request is a session request when it is a CONNECT with `:protocol` = `rome` (carrier Q) or
   a plain CONNECT with `rome-session: ?1` (carrier T); any other CONNECT carrying the value is a flow request.
3. Type 1: `key_id` names an enabled user, and the signature verifies against that user's public key.
   Type 2: the ticket decrypts under a current ticket key, has not expired, names an enabled user, the tag verifies,
   and the ticket ID is not in the used-ticket register; then the ID is added to the register.
4. The user is under its session limit, and the server has a session slot.

A failure at steps 1–3 makes the server answer the request exactly as the website would answer the same request
without `authorization` and `rome-*` fields (§10.1). Step 4 fails with `429` (user limit) or
`503` (server full), each with `Proxy-Status: rome; error=connection_limit_reached`; these reach only authenticated
clients.

### 5.3 Session response

On success the server answers `200` and, when the session was resumed (§8.2), `rome-resumed: ?1`. From then on the
client's request body and the server's response body on this stream are sequences of capsules (§5.5). The server's
first capsule is `ROME_SETTINGS`, followed by a `ROME_TICKET`. The stream stays open for the session's life. Closing
it (FIN or reset, either side) ends the session; the server then ends its flows, unless the connection was lost and
the session is resumable (§8.2).

### 5.4 Pipelining

Because every request carries the connection's authorization value (§5.2), a client MAY send flow requests right
behind the session request, before any response. The server serves each one as soon as it is verified, in whatever
order it processes them, and attaches it to the connection's session. A cold connection therefore reaches the
destination one round trip after the TLS handshake, and a 0-RTT connection (§8.3) one round trip after its first
flight. The session request is still required: the server ends the flows of a connection whose session request has
not arrived 10 s after its first verified request. No request ever waits for another, so the server answers a request
that is not Rome exactly as fast as the website would.

A client that waits for the session response before its first flow request spends one more round trip on every cold
connection. A client that sends `rome-resume: ?0` (§8.2) sends it on every request it pipelines behind the session
request too: the server decides on the first request of the connection that it verifies, which may be a flow request.

### 5.5 Session capsules

Capsules (RFC 9297) on the session stream: `Type (varint) ‖ Length (varint) ‖ Value`. A receiver MUST ignore capsule
types it does not know and MUST close the session on a malformed known capsule.

| Type | Name | Direction | Value |
|---|---|---|---|
| 0x00 | `DATAGRAM` (RFC 9297) | both | `flow_id (varint) ‖ UDP payload` (§7.2) |
| 0x3a00 | `ROME_SETTINGS` | both | Sequence of `id (varint) ‖ value (varint)` |
| 0x3a01 | `ROME_TICKET` | server → client | `ticket_secret (32) ‖ lifetime_s (varint) ‖ ticket (rest)` |
| 0x3a02 | `ROME_FLOW_ACK` | both | Sequence of `flow_id (varint) ‖ received_offset (varint)` |
| 0x3a03 | `ROME_CC` | both | `mode (varint) ‖ rate (varint, bytes/s) ‖ reason (varint)` |
| 0x3a04 | `ROME_PING` | both | `id (varint) ‖ padding` |
| 0x3a05 | `ROME_PONG` | both | `id (varint) ‖ padding`, echoing a `ROME_PING` id |
| 0x3a06 | `ROME_PADDING` | both | Ignored bytes |
| 0x3a07 | `ROME_GOAWAY` | server → client | `reason (varint) ‖ retry_after_ms (varint)` |
| 0x3a08 | `ROME_ENDPOINTS` | server → client | Reserved (§10.6) |
| 0x3a09 | `ROME_QUOTA` | server → client | Reserved: remaining bytes and seconds |
| 0x3a0a | `ROME_COVER` | client → server | Reserved: cover traffic request |
| 0x3a0b | `ROME_PATH_REPORT` | server → client | Reserved: the server's view of the path (loss, RTT, rate) |
| 0x3a0c | `ROME_UDP_OPEN` | client → server | `flow_id (varint) ‖ flags (varint) ‖ authority (rest)` (§7.1) |
| 0x3a0d | `ROME_UDP_STATUS` | server → client | `flow_id (varint) ‖ status (varint) ‖ error (varint)` (§7.1) |
| 0x3a0e | `ROME_UDP_CLOSE` | both | `flow_id (varint)` (§7.3) |
| 0x3a0f–0x3aff | — | — | Reserved for Rome |

**Settings** (`ROME_SETTINGS`; unknown IDs are ignored; a setting absent from the server's capsule takes its default):

| ID | Name | Sender | Default | Meaning |
|---|---|---|---|---|
| 0x01 | `MAX_FLOWS` | server | 96 | Concurrent flows (TCP and UDP) allowed in the session; on carrier Q the connection's stream limit also applies |
| 0x02 | `RESUME_GRACE_MS` | server | 0 | How long the server keeps a lost session (§8.2); 0 = no resumption |
| 0x03 | `RESUME_BUFFER` | server | 0 | Bytes per flow and direction the server keeps for resumption |
| 0x04 | `TURBO_MAX_RATE` | server | 0 | Highest turbo downlink rate in bytes/s (§9.2); 0 = no turbo |
| 0x05 | `IDLE_TIMEOUT_MS` | server | 30000 | The server ends a session idle for this long |
| 0x06 | `EARLY_DATA` | server | 0 | 1 = the server accepts type 2 authorization in 0-RTT |
| 0x07 | `PADDING` | client | 0 | Requested padding level: 0 off, 1 balanced, 2 strong (§10.5) |

**`ROME_CC`.** From the client: the requested mode (0 default, 1 turbo) and, for turbo, the downlink target rate;
`reason` is 0. From the server: the mode in force, the granted rate (0 in default mode) and a reason: 0 granted,
1 turbo not offered, 2 above the user's cap (rate lowered), 3 circuit breaker (§9.2: with mode 1 the rate was
halved; with mode 0 turbo ended), 4 policy.

**`ROME_GOAWAY` reasons:** 0 shutdown, 1 user disabled, 2 quota exhausted, 3 session replaced by a resumed one,
4 maintenance (retry after `retry_after_ms`).

**`ROME_TICKET`.** The server sends one right after `ROME_SETTINGS` and MAY send more later. Tickets are opaque to the
client. A client keeps at most the two newest, drops a ticket once used, and drops all of them when the user's key
changes.

**Keepalive.** The server never sends on its own on an idle session except as §9 and §10.5 allow.

- **Idle.** With no flow active, a client keeps NAT bindings with a `ROME_PADDING` capsule of random length after a
  random 10–20 s of silence, not with fixed-interval QUIC PINGs. The server answers only with the transport's
  acknowledgement. In the field lab the lab client's idle minute was 9–12 packets up and 6–8 down, against Hysteria 2's
  12–14 and 9–10. With a ROME_PING every second it was 120 and 61, because each ping draws a `ROME_PONG` and its
  acknowledgement.
- **Flows active.** While a flow is active, the client MAY send `ROME_PING` every second and treat the path as dead
  after about 3 s without a `ROME_PONG`, counting from when the flow became active (the field lab measured a 4 s
  stall when the path was cut). On carrier T it uses `ROME_PING` the same way.
- A receiver answers a `ROME_PING` with a `ROME_PONG` within 50 ms, padded to a random length.

## 6. TCP flows

### 6.1 Request

| Field | Value |
|---|---|
| `:method` | `CONNECT` |
| `:authority` | `host:port`. Host is a DNS name or an IP literal (IPv6 in brackets) |
| `rome-flow` | Optional. `<flow_id>` for a resumable flow (§6.5); `<flow_id>; o=<offset>` when resuming |
| `rome-pad` | Optional, as in §5.1 |

No `:scheme` and `:path`, as RFC 9113 and RFC 9114 require for CONNECT. The client SHOULD send the host name when it
knows it (from the device's DNS query or the TLS server name): the server's resolver then picks the address family and
the content network's location for the server's position, which is faster than an address resolved on the device.
Flow IDs are chosen by the client, unique within the session (TCP and UDP flows share one space), never reused,
and at most 2^32−1; larger values are reserved. A client SHOULD number its flows upward: a server keeps the IDs a
session used as ranges, counting an ID as used once a request names it, even when the request is refused. Once it
keeps many ranges, a server MAY treat every ID below a new upward ID as used, and MAY refuse an ID that would open a new
gap below its highest used ID (429 `connection_limit_reached`). Upward IDs, even arriving out of order or with gaps
left by lost requests, are therefore never refused for this reason.

### 6.2 Optimistic data

The client MAY send the first bytes of the flow right after the request headers, before the response. The server
buffers up to 64 KiB of them and writes them to the destination once connected; it discards them if the dial fails.
A client that wants truthful connect semantics (the device's connection succeeds only when the destination accepts)
waits for the response before completing the device's handshake; one that wants speed completes it at once and sends
optimistically. The choice is the client's.

### 6.3 Response

| Status | `Proxy-Status` error (RFC 9209) | Meaning |
|---|---|---|
| 200 | — | Connected. Data follows |
| 400 | `http_request_error` | Malformed authority or a flow ID reused |
| 403 | `destination_ip_prohibited` | The server's egress policy refuses the destination (§10.2) |
| 410 | `connection_terminated` | A resumed flow the server no longer has (§6.5) |
| 429 | `connection_limit_reached` | The session's `MAX_FLOWS` or the user's limits |
| 502 | `connection_refused`, `destination_unavailable`, `destination_ip_unroutable`, `dns_error`, `connection_terminated` | The destination refused, was unreachable, or its name did not resolve (`dns_error` carries `rcode`) |
| 504 | `connection_timeout`, `dns_timeout` | The dial or the lookup timed out (server dial timeout: 10 s) |

The proxy name in `Proxy-Status` is `rome`. A client SHOULD map these onto the device's connection: refusal and
prohibition to a TCP reset, unreachable to ICMP-like failure where the platform allows, timeout to a timeout.

### 6.4 Data, half-close and reset

After `200`, the request and response bodies are the byte stream in each direction (HTTP/3 DATA frames; HTTP/2 DATA
frames).

- End of the client's body (HTTP/3 stream FIN; HTTP/2 END_STREAM) = the device closed its sending side: the server
  half-closes its TCP connection (shutdown write). The reverse direction works the same way.
- A TCP reset from the destination: the server resets the stream (HTTP/3 `H3_CONNECT_ERROR`; HTTP/2 `RST_STREAM`
  with `CONNECT_ERROR`). A client reset: the server resets its TCP connection.
- Either side MAY use HTTP/2 `PADDED` DATA frames on carrier T. On carrier Q, a sender MAY insert reserved HTTP/3 frame
  types (`0x1f·N + 0x21`), which receivers ignore (RFC 9114 §7.2.8), as padding.

### 6.5 Resumable flows

A flow requested with `rome-flow` is resumable while the session is (§8.2). For each resumable flow, each side counts
`received`: bytes of the peer's stream it has accepted from the carrier. Each side:

- sends `ROME_FLOW_ACK` with its `received` for the flow whenever it has grown by 64 KiB or by a quarter of the
  server's `RESUME_BUFFER` since the last acknowledgement, or 250 ms after unacknowledged growth;
- keeps the bytes it sent and the peer has not yet acknowledged, up to `RESUME_BUFFER` (the server's setting applies
  to both directions; a client MAY keep less and then MUST NOT ask to resume past what it kept).

If a sender's unacknowledged bytes exceed its buffer, it keeps sending (speed first) and the flow stops being
resumable; a later resume attempt for it gets `410`. The server also bounds the buffers of one session's flows
together and of all sessions together: on a live connection, a flow that would go over either bound stops being
resumable in the same way; while the session waits for a resume, the server stops reading a flow's destination until
there is room.

A flow's unacknowledged bytes are at most the receiver's stream window plus what the receiver has taken off the stream
but not yet acknowledged. A client that wants every flow to stay resumable however slowly its device reads keeps its
stream receive window for a resumable flow (QUIC's on carrier Q, HTTP/2's on carrier T) at most three quarters of
`RESUME_BUFFER`. A larger window lets one flow go faster on a path with a large bandwidth-delay product and only costs
resumability when the flow outruns the buffer.

When both directions of a flow have ended, each side sends its last `ROME_FLOW_ACK` for the flow at once. A finished
flow no longer counts against `MAX_FLOWS`, and its destination connection is closed; the sender keeps the flow's
unacknowledged bytes only for that acknowledgement, while a resume could need them (the reference server drops them
once the client's acknowledgement has not moved for 35 s while the connection lives, longer than the QUIC idle
timeout).

When a session resumes on a new connection, the client sends the flow's request again with
`rome-flow: <flow_id>; o=<received>` and the same `:authority`; the server answers `200` with
`rome-flow: <flow_id>; o=<its received>`, and each side resends from the offset the other reported. Bytes are never
delivered twice and none are lost: a receiver counts as received the bytes it has taken off the stream to deliver,
and once it has asked to resume from an offset it delivers nothing more that it reads from the old stream, because the
peer sends those bytes again.

## 7. UDP flows

### 7.1 Opening

A client opens a UDP flow with `ROME_UDP_OPEN` on the session stream: a new `flow_id`, flags (bit 0 resumable,
bit 1 resume an existing flow, §8.2; other bits 0) and the destination `host:port` (a DNS name or an IP literal, IPv6
in brackets). The server answers with `ROME_UDP_STATUS`; status and error codes mean what §6.3 says:

| status | error | Meaning |
|---|---|---|
| 200 | 0 none | Open |
| 400 | 1 `http_request_error` | Malformed authority, or a reused flow ID |
| 403 | 2 `destination_ip_prohibited` | The egress policy refuses the destination (§10.2) |
| 410 | 3 `connection_terminated` | A resumed flow the server no longer has |
| 429 | 4 `connection_limit_reached` | `MAX_FLOWS` or the user's limits |
| 502 | 5 `dns_error`, 6 `destination_ip_unroutable`, 7 `destination_unavailable` | The name did not resolve, or there is no route |
| 504 | 8 `dns_timeout` | The lookup timed out |

The client MAY send datagrams for the flow right after `ROME_UDP_OPEN`: the server keeps up to 8 of them (at most
64 KiB) until the flow is open and sends them then, or drops them if it fails. A DNS query therefore costs one round
trip. The server opens one UDP socket per flow, connected to the destination and bound to the egress address (§10.2),
so the destination sees one stable source port for the flow's life.

### 7.2 Payloads

A UDP payload of a flow travels as `flow_id (varint) ‖ payload`:

- carrier Q: in an HTTP Datagram of the session stream (RFC 9297; on the wire `quarter_stream_id ‖ flow_id ‖ payload`
  in a QUIC DATAGRAM frame), or in a DATAGRAM capsule (type 0x00) on the session stream when it does not fit the
  path's datagram size;
- carrier T: in a DATAGRAM capsule on the session stream.

The prefix is 2–3 bytes for the first 16,383 flows. A receiver drops payloads for flow IDs it does not know; version
1.1 uses flow IDs above 2^32−1 for repair datagrams (§9.3).

### 7.3 Lifetime

Either side ends a flow with `ROME_UDP_CLOSE`. The server ends a flow that carried nothing either way for 60 s
(10 s for destination port 53 after a response) and tells the client with `ROME_UDP_CLOSE`. A resumable UDP flow keeps
its server socket, and so its source port, during the resume grace; the client re-opens it with flags bit 1, the same
`flow_id` and the same authority. Datagrams lost meanwhile are lost.

## 8. Tickets, resumption and 0-RTT

### 8.1 Tickets

A ticket is the server's encrypted record of `ticket_id (16)`, `key_id (16)`, `session_id (16)`, issue and expiry
times, flags and `ticket_secret (32)`, sealed with AES-256-GCM under a ticket key the server keeps only in memory and
rotates at least daily. Lifetime: at most 7 days. The used-ticket register holds each used ticket ID until the ticket
would have expired, so a ticket works once in its lifetime. After a server restart all tickets are invalid and
clients fall back to type 1 (privacy first: no ticket key on disk).

### 8.2 Resuming a session

When a connection dies without a clean close (idle timeout, path loss, reset), the server keeps its session and the
session's resumable flows for `RESUME_GRACE_MS` (default 30 s, at most 120 s). Destination connections stay open; the
server keeps reading from them until each flow's resume buffer is full.

A client resumes by opening a new connection (either carrier, any entrance address) and sending a session request with
type 2 authorization whose ticket names that session. The server answers `200` with `rome-resumed: ?1`, moves the
session to the new connection, closes the old one if it still exists (`ROME_GOAWAY` reason 3), and waits for the rest
of the grace, and at least 5 s, for the client to re-request each resumable flow (§6.5, §7.1). TCP flows not
re-requested by then are closed: a finished one is forgotten, an open one is reset. UDP flows not re-opened end by
their idle timeout. Turbo (§9.2) belongs to a connection: a resumed session starts in default mode, and a client that
wants turbo asks again with `ROME_CC`. A ticket whose session has ended starts a new session; the response then has no `rome-resumed`, and the client
resets the device connections it was carrying. It does the same when the session request is refused or its
connection fails before the answer: no flow waits for a resume that cannot come.

A client MAY send `rome-resume: ?0` in a type 2 session request to start a new session even when the old one lives;
the server then ends the old one.

### 8.3 0-RTT

When the server's `EARLY_DATA` setting was 1, a client resuming TLS MAY send in 0-RTT data: the session request with
type 2 authorization and `early` = 1, and flow requests with up to 16 KiB of optimistic data each. The server:

- checks the ticket and the used-ticket register before acting on anything in the flight, so a replayed flight finds
  its ticket used and gets the website's answers (§10.1);
- MAY dial the flight's flows before the handshake completes; this is where 0-RTT saves its round trip;
- sends nothing but the website's answers on a connection whose handshake never completes.

0-RTT data is not forward-secret against a compromise of the server's TLS session ticket key: a client that ranks
privacy above the saved round trip does not use it, and the server keeps that key only in memory and rotates it at
least daily.

## 9. Sending behaviour

### 9.1 Default mode

Both ends run a congestion controller that responds to congestion as RFC 8085 §3.1 asks. Implementations SHOULD use a
BBR-family controller, which does not cut its rate for random loss the way a loss-based one does.

The reference server runs `bbrq` on Rome's connections by default. `bbrq` is BBRv1 (ported from Hysteria 2 v2.14.0,
whose default it is) except in PROBE_RTT: it first keeps 0.75 of the BDP at the minimum RTT that expired in flight instead of the 4-packet
minimum window, as QUICHE's BBRv1 does with `probe_rtt_based_on_bdp` (quic-go patch 29; QUICHE sizes it from the RTT
sample that expired the minimum, which carries the standing queue). If that finds no RTT within 1.125 times the
minimum that expired (a standing queue the gentle window did not drain, as when several flows share a bottleneck),
PROBE_RTT continues at the minimum window, as BBRv1's does, before it renews the minimum RTT. Plain
BBRv1 drops to 4 packets for about 200 ms and a round trip every 10 s whenever no lower RTT has renewed its estimate,
about 3 % of a long transfer at 80 ms. The operator can choose `bbr1` or NewReno instead, and the in-house BBRv3 replaces `bbrq` once
it passes its gate. The lab client sends with `bbrq` as well.

Field lab, one flow, 20 Mbit/s, 80 ms, downloads in Mbit/s, mean and 95 % interval of 5 runs, fewer where the lab
voided runs: 4 for `bbrq` at 3 % loss, and 3, 3 and 4 at 10 %. These cells ran before the fallback above was added
(the final build's cells are in `claude/dazzling-cannon-a8slgc@c5896d56:core/internal/fieldlab/romelab/results/2026-12-07-lead.md`):

| Path | `bbrq` | `bbr1` | Hysteria 2 BBR |
|---|---|---|---|
| clean | 19.18 [19.16, 19.20] | 18.68 [18.66, 18.71] | 18.66 [18.64, 18.68] |
| 3 % random loss | 18.65 [18.59, 18.70] | 18.41 [18.27, 18.55] | 18.45 [18.24, 18.67] |
| 10 % random loss | 17.34 [17.11, 17.56] | 17.29 [17.16, 17.42] | 17.26 [17.07, 17.44] |

`bbrq` leads on the clean path. At 3 % loss its interval lies above BBRv1's and overlaps Hysteria 2's; at 10 % all three
overlap. The lab claims no lead for a cell with a void run.

The final build (f7bbfa3: the gentle window sized from the expired minimum, and the fallback) measured, down and up:
19.09 [19.07, 19.10] and 19.05 [19.04, 19.05] on the clean path, against Hysteria 2 BBR's 18.66 [18.64, 18.68] and
18.60 [18.59, 18.60]; 18.68 and 18.61 at 3 % loss, against 18.45 and 18.54 (intervals overlapping); 17.36 and 17.39
at 10 %, against 17.26 and 17.34 (a tie). NewReno kept 11 %, 7 % and 4 % of `bbr1`'s download rate
at 1 %, 3 % and 10 % random loss. On carrier Q the controller is per connection.

### 9.2 Turbo mode (极速模式)

Turbo is a fixed-rate sender. It holds a target rate through loss instead of backing off, which makes it faster than
a congestion controller on lossy paths, unfair to other traffic on the same bottleneck, and easy to detect from its
loss response (Wang et al., FOCI 2025, found such senders 100 % identifiable). Therefore:

- A client MUST NOT request turbo unless the user turned it on knowingly; the client MUST tell the user, before turbo
  can be switched on, that it is detectable and unfair. A server MAY offer no turbo at all (`TURBO_MAX_RATE` = 0).
- The client asks with `ROME_CC` (mode 1, the downlink rate it wants, normally the measured line rate). The server
  grants min(requested, the user's cap, `TURBO_MAX_RATE`) and answers with `ROME_CC`; until then the default controller
  runs. A client MAY return to default mode at any time with `ROME_CC` mode 0.
- **The turbo controller**, normative for every turbo sender (the server downlink; a client uplink if it offers turbo):
  - `A` is the acknowledged fraction of sent bytes over the last `max(4·SRTT, 1 s)`, with ECN-CE counted as loss, and
    `A_c` the same fraction over that period's rounds without a standing queue (the last value when the period had
    fewer than 32 packets' worth of them);
  - a round ends at the first acknowledgement one SRTT or more after it began; a loss timer's declaration ends none. A
    round has a standing queue when its lowest RTT sample exceeds the base RTT by more than `max(base/8, 6 ms)`. A
    round without an RTT sample counts as neither (its bytes go to `A` only, and `C` stays);
  - base RTT: the lowest RTT sample. A sample within `max(base/32, 1 ms)` of it confirms it. When none has for 28 s, a
    **forced drain** paces at 0.9·`P` until a sample confirms the base, or for at most two SRTTs, after which the base
    RTT is that drain's lowest sample; a base still unrenewed at 30 s takes the next sample. A queue that never
    empties would otherwise let the base drift up;
  - queue cap `C`: none at first. After a round with a standing queue, `C = max(0.95·D / max(A_c, 0.8), R/2)`, where `D`
    is the mean delivery rate (acknowledged bytes per second) over the current run of rounds with a standing queue,
    the line's rate while its queue holds. The drain stops just short of empty: as soon as an RTT sample is within
    `max(base/32, 1 ms)` of the base, `C` returns to `D / max(A_c, 0.8)`. After a round without a standing queue, `C`
    grows by 5 %, and goes once it reaches `R/0.8`. The guard before this one drained to empty and left the line
    short until the next round: the field lab measured it 0.65 % under Brutal at 100 Mbit/s and 20 ms, 95.1–95.4
    against 96.0 Mbit/s, and this one at 96.0–96.1;
  - pacing rate `P = min(R / max(A_c, 0.8), C)`, where `R` is the granted rate: it compensates up to 20 % loss, but
    not the loss of its own queue. Without the cap, a sender asked for slightly more than the line carries (the line
    rate counts packet headers, `R` does not) overflows its queue, raises its rate for the loss, overflows more, and
    ends at `R/0.8` with a full queue: the field lab measured 1.25 wire bytes per payload byte (Hysteria 2's Brutal,
    which has the same loop with a slower 5 s average, 1.17) and 372 round trips per minute under load against BBR's
    490;
  - congestion window `max(2·P·SRTT, 32 packets)`;
  - **circuit breaker**: if `A < 0.5` over three consecutive measurement periods, halve `R` (never below 256 KiB/s);
    if `A < 0.2` for 10 s, end turbo: switch to the default controller and send `ROME_CC` (mode 0, reason 3). The
    client may ask again after 60 s.
- Turbo applies to carrier Q only. On carrier T, TCP's own congestion control applies.

### 9.3 Loss resilience (reserved for version 1.1)

Version 1.1 adds forward error correction for UDP flows: repair datagrams under flow IDs above 2^32−1, parameters
negotiated in `ROME_UDP_OPEN`, sent only to clients that ask. Stream FEC and key-packet duplication follow in later
versions. Version 1 senders send none, and version 1 receivers drop them.

## 10. Server behaviour

### 10.1 Probe resistance

- Any request without a valid authorization value for its connection (§5.2), whether it is shaped like a session
  request or a flow request, is answered exactly as the website answers the same request without the
  `authorization` and `rome-*` fields, and as fast. The server shares the
  website, TLS certificate, server persona and admission control of the Solomon relay, so a prober sees one website.
- A failed authorization changes no state a prober can observe, except the used-ticket register when a valid ticket is
  replayed (which yields the website's answer).
- Verification cost is a constant-time Ed25519 or HMAC check, small against network jitter; the server does not answer
  a failed attempt faster or slower on purpose.

### 10.2 Egress

- The server MUST refuse (`403`, `destination_ip_prohibited`) destinations in loopback, unspecified, link-local,
  private (RFC 1918, RFC 4193), shared (100.64.0.0/10), multicast, broadcast and reserved ranges, the server's own
  addresses, and IPv4-mapped or NAT64 forms of these, checked after name resolution and again on the connected
  address. It refuses TCP port 25 unless the operator allows it.
- **Entrance and exit separation.** The operator MAY give the server exit addresses (IPv4, IPv6); flows then leave from
  them, so the address that destinations and their trackers see differs from the address the device connects to.
- The server resolves names with its configured resolver and keeps answers only in an in-memory cache bounded by
  their TTL.

### 10.3 Privacy

- The server MUST NOT write to logs or disk any client address, key ID, destination, flow timing or volume. It keeps
  sessions, flows, tickets and the used-ticket register in memory only, and reports only aggregate counters
  (sessions, flows, bytes) without user or destination.
- Core dumps are disabled and the process is not dumpable, as for the Solomon relay.
- What the server necessarily learns: the client's address, the user's key ID, each flow's destination, and its
  timing and volume. This is inherent in a proxy; the Solomon relay sees the same at the IP layer. Type 3 tokens
  (phase 2) remove the key ID from what the server learns.

### 10.4 Multi-user operation

- Each user has a key ID, an Ed25519 public key and limits: concurrent sessions, flows per session, a downlink rate,
  a turbo cap and a quota. Violations get `429` on the request that would exceed them; an exhausted quota gets
  `ROME_GOAWAY` reason 2.
- Users share the host's bandwidth fairly: when the server's uplink is saturated, it SHOULD divide it between active
  users equally before any user's share is divided between that user's flows.
- Removing or disabling a user ends that user's sessions at once and voids that user's tickets.

### 10.5 Padding

- Every request and response MAY carry `rome-pad`; the server adds one of random length to every Rome response.
- The server's first write in a session, `ROME_SETTINGS` and `ROME_TICKET`, has the same size in every session; at
  every level the server ends it with a `ROME_PADDING` capsule of random length (the reference server: 0–255 bytes).
- With `PADDING` = 1 (balanced) the server pads its capsules and `ROME_PONG`s to random lengths (the reference server:
  each write of capsules ends with a `ROME_PADDING` capsule of 0–64 bytes, and a `ROME_PONG` carries 0–64 bytes after
  its id), and with 2 (strong) it also sends `ROME_PADDING` capsules in idle gaps, within a byte budget of at most
  12 % of the session's real bytes (the reference server: 64–1024 bytes when nothing went to the client for 200 ms,
  checked every 0.25–1.25 s; padding counts against the budget, real bytes are flow data and control capsules).
  Packet-size shaping of QUIC packets (Solomon's size policies) is version 1.1.

### 10.6 Endpoint updates (reserved for version 1.1)

`ROME_ENDPOINTS` will carry a list of entrance addresses, ports and carriers with a validity window, signed with the
server signing key (`spk` in the link), so a client can follow the server to new addresses after a block. The same
signed object is meant to be published out of band.

## 11. Client duties that the protocol depends on

The client is the owner's; these are the parts of its behaviour the protocol's guarantees rest on.

- Authenticate the server (§4.3) and require `X25519MLKEM768` before sending Rome requests, except type 2 early data.
- Keep the link's seed, tickets and ticket secrets in the platform's secure storage or memory, never in logs.
- Send the connection's one authorization value on every Rome request of the connection (§5.2).
- Never reuse a ticket the server has seen; never reuse a flow ID in a session.
- Ask for turbo only after the user's informed choice (§9.2).
- Send random-length `rome-pad` values; do not send device, version or network information in any field.
- Prefer carrier Q; fall back to carrier T when QUIC fails; resume (§8.2) rather than start over after a network
  change that QUIC migration could not survive.
- Make its first flight a current browser's (§4.4): hello, groups, transport parameters, connection ID lengths
  (Chromium's client SCID is empty, so each connection has a socket of its own), packet number lengths and Initial
  layout.
- Acknowledge as current Chromium does once a download is under way (ACK decimation): after the first 100
  ack-eliciting packets, every 10 of them or after a quarter of the minimum RTT (at least 1 ms), never later than
  `max_ack_delay`, and missing packets at once. The field lab measured, at 100 Mbit/s with the same BBR sender,
  alternating with Hysteria 2, five pairs without a void run (`claude/dazzling-cannon-a8slgc@c5896d56:core/internal/fieldlab/romelab/results/2026-12-07-lead.md`):
  - packets up per packet down: 0.072 against 0.193;
  - the server's CPU per GB: 0.873 [0.830, 0.915] of Hysteria 2's (paired), from about 1.08 in an earlier batch;
  - wire bytes both ways per payload byte: 1.070 against 1.077.

## 12. Registry

Labels are in `core/REGISTRY.md`; the other values are entered there with the first code that uses them:

| Kind | Value |
|---|---|
| Link prefix | `ROME1:` |
| Extended CONNECT protocol (carrier Q session) | `rome` |
| Exporter labels | `EXPORTER-Cuven-Rome-Authorization`, `EXPORTER-Cuven-Rome-Ticket` |
| Labels | `cuven/rome/1`, `cuven/rome/authorization/v1`, `cuven/rome/ticket-auth/v1`, `cuven/rome/ticket/v1` |
| Header fields | `rome-flow`, `rome-pad`, `rome-resumed`, `rome-resume`, `rome-session` |
| Capsule types | 0x3a00–0x3aff (§5.5); DATAGRAM 0x00 is RFC 9297's |
| Settings IDs | 0x01–0x07 (§5.5) |
| Flow IDs | 1 to 2^32−1; above that reserved for repair datagrams (§7.2, §9.3) |
| `Proxy-Status` name | `rome` |

## 13. Security considerations

- **Authentication.** Type 1 proves possession of the user's Ed25519 key for this TLS connection; the server holds
  public keys only, so a leak of its user list does not let anyone log in. Ed25519 is not post-quantum; forging it
  needs a quantum computer at login time, not later. A hybrid with ML-DSA is planned.
- **Confidentiality.** Rome sessions exist only on `X25519MLKEM768` connections, so recorded traffic stays protected
  if X25519 is broken later.
- **Replay.** Type 1 proofs are bound to the connection's exporter. Type 2 tickets are single-use; 0-RTT flights are
  replay-checked before anything acts on them.
- **Denial of service.** Before authentication a client costs the server a TLS handshake and one signature check,
  under the admission control the Solomon relay already applies (per-address and global limits, QUIC Retry under
  load). Every later request on the connection costs a constant-time comparison.
- **The server as an open proxy.** Only authenticated users reach the egress, and §10.2 keeps them off the server's own
  network and from sending mail.
- **Turbo** is detectable by design (§9.2).
- **Detection residuals.**
  - The TLS server name stays readable on both carriers. On carrier Q an observer that reassembles the Initials reads
    it, and §4.4 only puts it at a random place.
  - The client's QUIC and TLS fingerprints are the client's: §4.4 requires a current browser's, and a client that
    ignores it is marked by its own.
  - See DESIGN20 for the planned handshake hiding and the regional profiles.

## 14. Test vectors

The vectors are in [`core/rome/testdata/ROME-v1-vectors.json`](../../core/rome/testdata/ROME-v1-vectors.json). The
reference implementation's `TestVectors` (core/rome) computes every one of them from fixed inputs and fails when the
file differs from what the code produces; the messages, signatures, tags and encodings were also re-derived
independently from the formulas of this document. Byte strings are lowercase hex unless the field is a wire value
(a link, an `authorization` value, a header value).

| Key | Vectors |
|---|---|
| `links` | Three links (§3): a pin with both carriers; a server name, an IPv6 and an IPv4 address, carrier Q only, `spk` and a non-ASCII name; a server name and a pin with carrier T only. Each gives the fields, the JSON, the link text and the Ed25519 public key of the seed |
| `invalid_links` | Links a decoder MUST reject: a duplicate key, an unknown key, a number as a string, version 2, neither `sni` nor `pin`, an uppercase pin, a host name in `h`, a 31-byte seed, base64 padding, another prefix, `c` = 4 |
| `key_authorizations` | Type 1 (§5.2) with and without a server name: the exporter's label and context, a fixed exporter output E1, then M1, the signature and the `authorization` value |
| `ticket_authorizations` | Type 2 (§5.2) in 1-RTT data (with a fixed E2) and in 0-RTT data, with and without a server name: M2, the tag and the `authorization` value |
| `capsules` | `ROME_SETTINGS`, `ROME_TICKET`, `ROME_FLOW_ACK`, `ROME_CC` (a request and a capped grant), `ROME_PING`, `ROME_PONG`, `ROME_PADDING`, `ROME_GOAWAY`, `ROME_UDP_OPEN` (resumable, and a resume to an IPv6 destination), `ROME_UDP_STATUS` (open and prohibited) and `ROME_UDP_CLOSE` (§5.5, §7.1), each as a complete capsule |
| `datagrams` | UDP payloads as HTTP Datagram payloads and as `DATAGRAM` capsules (§7.2), with one- and two-byte flow IDs |
| `rome_flow` | Valid and invalid `rome-flow` values (§6.5) |
| `authorities` | Valid and invalid destinations of TCP and UDP flows (§6.1, §7.1), with the host or address and port a server takes from each valid one |
| `proxy_status` | The `Proxy-Status` value of each error type (§6.3) and its `ROME_UDP_STATUS` error code (§7.1) |

Keys, exporter outputs, tickets and secrets in the vectors are counting byte sequences, not values of a real
connection. A sealed ticket (§8.1) has no vector: its format is private to the server that issued it, clients treat
tickets as opaque bytes, and ticket keys never leave the server's memory.

## Appendix A. Rome and Hysteria 2

| | Hysteria 2 | Rome |
|---|---|---|
| Carriers | QUIC only | HTTP/3 over QUIC, and HTTP/2 over TLS over TCP |
| Authentication | Static password in an `Hysteria-Auth` header, success is status 233 | Ed25519 proof bound to the TLS exporter, or a single-use ticket; failure is answered by the real website |
| Post-quantum | Outer TLS if both ends happen to offer it | Required (`X25519MLKEM768`) for every session |
| TCP flow | Stream with type 0x401, address and padding; reply is one status byte | CONNECT; reply is a status code with `Proxy-Status` (refused, unreachable, DNS, timeout, prohibited) |
| UDP flow | Address in every datagram, 8-byte prefix | Address once per flow (one capsule), 2–3-byte prefix; the first datagrams may follow the open at once |
| Connection lost | Every proxied TCP connection is reset | Flows resume on a new connection, any carrier, within the grace |
| Cold connect | TLS, then an auth round trip, then a flow round trip | TLS, then session and flows pipelined in one round trip; 0-RTT with a ticket |
| Lossy paths | Brutal (fixed rate, always on when configured) or BBR | BBR-family by default; turbo only on the user's informed request, with a circuit breaker |
| Server logs | Destination addresses at default settings | None: no client address, key ID or destination is written |
| Multi-user | The server knows each session's user | The same in version 1; unlinkable tokens in phase 2 |
| Exit address | Same as the entrance | MAY differ (entrance and exit separation) |
