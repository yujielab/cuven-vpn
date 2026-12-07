# Envelope v4: a lighter envelope inside an authenticated carrier (design note, wire)

Status: design. Second revision, after the re-review: R1 found it SOUND with minors; R3 asked for two important
changes, folded into §4.1, and minors in §3 and §4.3. §4.1 and the changed parts go back to R3 before any code. Owner: wire. Asked by the lead after hs's measurement of the clean-path gap to
WireGuard.

## 1. Problem

hs measured Solomon's per-packet cost at inner MTU 1280: about 1415 B on the wire, against WireGuard's 1340 B. The 75 B
above WireGuard are the v3 envelope (47 B), the CONNECT-UDP prefix (2 B: quarter stream ID and context ID), the QUIC
DATAGRAM frame (3 B) and the QUIC short header with its AEAD tag (about 23 B). That 5.6 % floor is now most of the
clean-path gap. The envelope is the only part we own outright, so it is where to save.

Reference numbers (hs): Solomon's fixed cost per packet is about 175 B: inner TCP/IP 40, WireGuard 32, Solomon 75
(envelope 47, prefix 2, DATAGRAM 3, QUIC about 23) and outer UDP/IP 28. Payload efficiency at inner MTU 1280 is
87.6 % (1240 of 1415 B), against 93.2 % for WireGuard at MTU 1420 (1380 of 1480 B). Raising the inner MTU is ruled out
(at most +0.4 %, and a persona cost), so the per-packet overhead is the lever.

## 2. What the 47 B of v3 do, and which still need doing inside QUIC or TLS

v3 (`core/cuventransport/envelope_v3.go`): `nonce 24 | AEAD(kind 1 | timestamp 4 | length 2 | payload | padding) |
tag 16`, XChaCha20-Poly1305, random nonce.

| Field | Bytes | Job in v3 | Still needed inside an HTTPS/3 or TCP carrier? |
|---|---|---|---|
| Nonce | 24 | Random, so a static key shared by every client (raw UDP) never repeats a nonce; also makes the first bytes look random (anti-DPI) | Uniqueness yes; randomness no. The envelope travels inside QUIC or TLS encryption, so no observer sees its bytes. The key is per request stream (§4.1), so a counter gives uniqueness in 4 B |
| Kind | 1 | Data, Cover, Split, and so on | Yes |
| Timestamp | 4 | Freshness: with a static key, a replay from anywhere is valid unless it is old | No. A per-stream key makes a replay from another stream or session fail authentication; within the stream QUIC or TLS already stops network replay, and a counter window covers the rest (§4.3) |
| Length | 2 | Separates payload from padding | No: the kind byte marks the end of the payload (§3) |
| Tag | 16 | Integrity under the relay-derived key | Yes (§5: why not truncate it, and why not drop the AEAD) |

The anti-DPI jobs of v3's bytes (random-looking first bytes, hidden kind and length) matter where the envelope is the
outermost layer, that is on raw UDP. Inside QUIC or TLS the observer sees only sizes and timing, so v4 must keep every
size the size policy can ask for (§3, §6).

## 3. Proposal: v4 for the HTTPS/3 and TCP carriers

```
counter 4 (big endian, cleartext inside the carrier) |
AEAD_key( payload | kind 1 | zero padding (0 or more bytes) ) | tag 16
```

- Inner layout (R1): TLS 1.3's inner plaintext (RFC 8446 §5.2). The payload comes first, then the kind byte, then
  any number of zero bytes. The receiver strips trailing zeros; the last non-zero byte is the kind, and everything
  before it is the payload. Kinds start at 1, so the kind byte is never zero. The payload may itself end in zeros,
  because the kind byte sits after it. An authenticated plaintext that is empty or all zeros has no kind byte. It is
  refused as malformed, which is not a failed open for the desync rule (§4.3) (R3). Test: an empty and an all-zero
  plaintext sealed under the right key are refused as malformed.
- Overhead: 4 + 1 + 16 = **21 B**, constant, with any padding from 0 bytes up. There is no length field and no flag,
  so every size from payload + 21 B to MaxDatagramSize can be reached. An earlier draft added 2 B of length only when
  padded, which made payload + 22 unreachable. The codec would then either have left an off-grid size that reveals
  the exact inner length, or jumped a size-policy target (R1).
- AEAD: ChaCha20-Poly1305 (IETF, 12-byte nonce). Nonce = 4 zero bytes ‖ the 64-bit per-direction counter, big endian.
- Counter: 64 bits in memory, the low 4 bytes sent. The receiver rebuilds the full value from the highest counter it
  has authenticated, with QUIC's packet-number decoding (RFC 9000 §A.3). The decode is unambiguous for any reorder or
  loss gap below 2^31 envelopes; together with the desync rule (§4.3) that is enough headroom (R1, R3).
- Scope: the HTTPS/3 carrier (CONNECT-UDP) and the TCP carrier (HTTP/2 stream and h2lite), only under the
  exporter-bound key. Not raw UDP (§5), and not 快速恢复连接's early key (§4.4).
- Negotiation (lead): one NEG bit, 19 `ev4` (a REGISTRY row), granted per carrier session by carrier kind. The relay
  option is `-envelope-v4=h3,tcp`, listing the kinds it grants on, so HTTPS/3 and TCP can ship at different times.
  Without the grant, v3, exactly as today. An old relay never sees the bit.

Per-kind layouts (R1), where v3 kept meaning in the padding or depended on v3's size:

- **Data, Probe, ProbeAck, Split, PQInit/PQAck on HTTPS, SeqData, Repair**: the payload as in v3, unchanged.
- Kind parsers take the codec's version, since DataReport has two layouts (R1).
- **DataReport**: v3 hides its TLV in the padding, but v4's padding must be zeros. v4 carries it in the payload,
  like SeqData: `tlvLen u8 | TLVs | WireGuard message`, with an explicit inner length.
- **Cover**: sealed through the same codec method as every other kind, so the size policy sees v4's overhead and
  cover sizes come out on the same targets.

Every hard-coded v3 overhead on an HTTPS path goes through `codec.Overhead()` and `codec.SplitPiece(room)` (R1):

- the relay hub's send-split decision and its oversized fallback that pads to MaxDatagramSize (`relay_hub.go:305`);
- `SplitPiece`;
- `hubSession.maxDataLen`;
- `SealCover`'s minWire and its as-Data path (`cover_codec.go:22`, `:29`);
- `cover_relay.go:326`;
- the shaper's minWire (`modules/kind_shaper.go:102`), which would otherwise sit 26 B off;
- `wg/obfuscation.go:48` coverOverhead;
- the client's `carriers.go`;
- the client's paddingSent and ledger accounting: `envelopeOverhead` (`wg/tunnel.go:37`, 47 today) becomes per codec,
  or every v4 Data envelope would book −26 B to the ledger;
- LOSSY-1's MaxRepair (≤ 1405 B, derived from v3's overhead today; shield's), coordinated with shield when v4 code
  starts.

`wireGuardMTU` (`wg/tunnel.go:34`) stays fixed.

Boundary tests (R1), so that a leftover constant fails:

- v4: data of room − 21 goes unsplit and seals to exactly room. Data of room − 20 is split; piece 0 carries room − 25
  bytes and seals to exactly room.
- v3: the same at room − 47 and room − 51.

## 4. Security argument

### 4.1 Key and nonce uniqueness

**Invariant: every v4 key is unique per (TLS session, request stream, direction).** Every rule below serves it.

- **HTTPS/3:** `HKDF(relay key, TLS exporter "EXPORTER-Cuven-HTTP3-WireGuard" with the request stream ID as context,
  label cuven/wireguard-envelope/v4)`. This is the derivation of `NewHTTPS3CodecSession` with its own HKDF label, so
  a v3 key and a v4 key are never the same key.
- **TCP carrier (R3, lead's decision):** `NewHTTPS2Codec` derives per request but without per-request context
  (`h2_relay.go:128`, `tcp_carrier.go:195`, `carrierdial.go:75`). The TCP connection already carries side requests
  (PRIV-1's in-carrier rotation, `tcp_carrier.go:619`), so under v4 a second codec on that connection would start at
  counter 0 under the same key: keystream and Poly1305 key reuse.

  Neither end can read the HTTP/2 stream ID today: the relay is a `net/http` handler, the client's `x/net` path does
  not expose it, and only h2lite tracks IDs. So the context is a per-request value both ends know from the
  authenticated request, the same rule on every HTTP/2 stack, never the stream ID and never a constant.

  The carrier request carries no fresh per-request value today: its bearer is `HMAC(relay key, TLS exporter
  "EXPORTER-Cuven-H2-Authorization")`, one value per TLS session. With `ev4` the client therefore sends a 16-byte
  random value r in the bearer, in the shape REL-1b already uses for HTTP/3's early authorization:
  `base64url(r 16 ‖ HMAC-SHA256(relay key, exporter ‖ r) 32)`.

  That bearer is the same length as an existing bearer form (`earlyAuthorizationSize`, 48 B before encoding). It adds
  no header and no new length, so the HEADERS frame stays within today's size distribution, with one more bearer
  length that HTTP/3 early authorizations already show.

  The v4 key is `HKDF(relay key, exporter "EXPORTER-Cuven-H2-WireGuard-v4" with context r, label
  cuven/wireguard-envelope/v4)`. The relay derives from the r it received after verifying the bearer, and refuses a
  repeated r on one connection: it keeps the set of r seen, at most a few per connection. A bearer replayed on another
  connection already fails, because the HMAC binds the exporter. "One carrier stream per connection" stays as a
  second layer.

  Tests, through the real request path: two carrier requests on one connection get different keys; a replayed request
  value is refused by the request authorization, on the same connection and on another.

- **Directions:** `keys[client→server]` and `keys[server→client]` are derived separately and differ.

Tests before merge:

- two codecs on one connection with different streams or requests get different keys (HTTPS/3 and TCP);
- the two directions' keys differ;
- a v3 and a v4 codec of the same stream have different keys.

Sender-state rules (R3), each with a test:

- (a) The counter is taken by one atomic add inside Seal. Every Seal consumes one value, whatever happens to the send.
- (b) A re-send reuses the sealed bytes and never re-seals with the same counter: the oversized and capsule fallback
  paths resend the same bytes, and LOSSY-E copies are sealed as new envelopes.
- (c) **Copies share one counter (R3).** The codebase copies codecs by value on purpose:
  - `Codec.WithSizePolicy` (`copied := *c`, `codec.go:165`);
  - `Upgrade` (`n := *session`, `connect_udp.go:149`);
  - the TCP carrier, which seals the coalesced initiation via one WithSizePolicy copy (`tcp_carrier.go:201`) and later
    seals via others (`:303`, `:387`);
  - `relay_hub.go:314` and `wg/https3.go:386`.

  A by-value counter would restart at 0 in every copy: keystream and Poly1305 key reuse. So all v4 sender state (the
  64-bit counter) and receiver state (decode reference and window) live in one heap-allocated object per (key,
  direction), which every copy points to. WithSizePolicy and Upgrade copy the pointer.

  Tests:
  - Seal through the original and two WithSizePolicy copies of one v4 codec: every counter is distinct and
    increasing.
  - Upgrade's lazy path and its goroutine path give one session codec per (session, stream); `upgradeWhenConfirmed`
    keeps its `sync.Once`.
- (d) The two directions' keys differ (above).
- (e) The receiver's decode reference and window move only after a successful open.

Then:

- Within one codec the sender's counter only increases, from 0, in memory, and is never persisted. Nonces never
  repeat.
- Reconnect, a new request on the same connection, a carrier switch: each has a new exporter value or stream ID, so a
  new key, and the counter may start at 0 again.
- QUIC connection migration (address change): same connection, same stream, same codec. The counter continues.
- Counter exhaustion: at 2^62 the codec refuses to seal, and the carrier opens a new request. This is unreachable in
  practice.
- AEAD limits: ChaCha20-Poly1305 has no practical confidentiality limit. The integrity bound of 2^36 failed opens
  (RFC 9001 §6.6) is never approached, because of the desync rule (§4.3).

### 4.1a AEAD choice (owner's plan D7/D16/S15)

v4's AEAD is AES-256-GCM, with the 96-bit nonce = 4 zero bytes ‖ the 64-bit counter; direction is separated by key,
under the same uniqueness rules as §4.1. Go's AES-GCM runs about 3.7 GB/s on Apple silicon against about 0.75 GB/s for
XChaCha20-Poly1305 (M1), and relays have AES-NI.

AES-GCM's confidentiality limit is lower than ChaCha20's: about 2^23 envelopes per key (RFC 9001 §6.6), which a busy
stream reaches in minutes. Each key therefore rolls to a subkey at every 2^23 envelopes:

- subkey = HKDF(stream key, label "cuven/v4/epoch", counter >> 23);
- both ends compute the subkey from the counter they already decode, so there is no message and no new state beyond
  a cached current and previous subkey for reordering across the boundary.

ChaCha20-Poly1305 (no epochs needed) is used instead only when the client lacks hardware AES:

- the client decides once, at derivation, and says so in its v4 request (a flag carried with the `ev4` ask, both
  ends deriving the AEAD from it);
- the relay supports both; never chosen per packet.

The integrity limit (2^52 forgeries for AES-GCM) stays far beyond the desync rule (§4.3). R3 checks this with the v4
code.

### 4.2 Authentication

- Every envelope is still authenticated under a key only the relay-key holder and the TLS endpoints can derive.
- The kind and the padding are inside the AEAD.
- The counter is in the clear only within QUIC or TLS, and is bound by the nonce: altering it makes authentication
  fail.

### 4.3 Replay and reordering

- Network replay into the stream is already impossible: QUIC packet protection or the TLS record layer authenticates
  and de-duplicates.
- Replay from another stream or session fails authentication under a different key.
- What remains is duplication or reordering by an endpoint or by the path inside QUIC's own rules.
- **HTTPS/3 (lead's decision):** a sliding window of at least 8192 envelopes above the highest authenticated counter,
  the size of WireGuard's own window. That gives bounded behaviour under Split and LOSSY-E reordering (R1) and is never
  stricter than the WireGuard inside (R3). Below the window, or a repeat inside it, the envelope is dropped. Tests:
  FEC-recovered sources (LOSSY-1, which arrive late) and Split pieces (two envelopes, possibly reordered) pass at
  reorder distances up to the window; a repeat is dropped.
- **TCP:** in order, so the receiver requires each counter to exceed the highest so far; a repeat or an older
  counter is a replay, dropped and not counted as a failure. Gaps are allowed: both TCP senders seal before
  queueing, and a full queue drops sealed envelopes (R3). There is no window.
- **Desync rule (R3):** after 1024 consecutive failed opens on one stream (a decode gone wrong after a gap, or
  garbage), the receiver closes the request, and the carrier opens a new one with a fresh key and counter.
  - A failed open is an envelope that fails authentication under every key currently valid for the stream.
  - These do not count: window drops (too old, or repeated), malformed plaintexts (§3), and envelopes opened under
    the early key during REL-1b's grace.
  - The count resets on any successful open.
  - Reopens back off, doubling from 1 s and capped at 60 s, and are counted in the stats.
  - Tests: the threshold, the reset, that drops do not count, and the backoff.
- LOSSY-E copies are separate envelopes with their own counters, so the window does not drop them; WireGuard does.
- The v3 timestamp and its 90 s MaxClockSkew are not needed in v4, and v4 does not depend on the two ends' clocks.

### 4.4 Transition and downgrade

- 快速恢复连接's early key (before the TLS exporter exists) keeps v3 under its existing rule (10 s, until the first
  envelope under the exporter-bound key). Its data is replayable 0-RTT data, so the timestamp and random nonce stay
  right there.
- With `ev4` granted, the exporter-bound key opens v4 only and never tries v3 (R1).
- No downgrade is therefore possible, by key, not by arrival order. A reordered early datagram opens under the early
  key while that key is open (as in v3), and none can be opened as v3 under the exporter-bound key (R1).
- The grant is bound to the authenticated request, so an on-path party cannot force v3 without breaking QUIC or TLS.
- **The single, bounded exception (lead, option A).** The client seals its request flight (the probe and, with
  握手合并, the initiation) before it reads the response that grants ev4. So the relay accepts at most 2 envelopes
  under the v3 exporter-bound key of the same request, only as capsules on the request stream, and only before the
  first v4 envelope has opened.
  - A third v3 envelope, any v3 envelope after the first v4 one, and any v3 datagram are refused.
  - The v3 and v4 keys are distinct derivations, so no key or nonce is shared.
  - "Before the response" is enforced by stream order: the client writes v4 only after it reads the response, so
    any v3 capsule after the first v4 one comes after the response.
  - A relay that did not grant ev4 has no allowance and opens v3 as always.
  - Tests: `TestV4RequestFlight` (two accepted, the third refused, v3 after v4 refused, a v3 datagram refused, an old
    relay unaffected).

### 4.5 Relay key lookup

- Unchanged and free: on HTTPS carriers the relay picks the key from the request path (`KeyRing.lookupH3`) before any
  envelope arrives.
- v4 adds no trial decryption: each key opens one version.

## 5. Alternatives rejected

- **Length only when padded (the first draft).** It saves nothing over the TLS 1.3 layout and leaves sizes the size
  policy cannot reach (§3).
- **Truncated tag (8 B).** It would save 8 B more, but Poly1305 has no standard truncation, and a 64-bit tag lets an
  attacker who holds the relay key forge with probability 2^-64 per try instead of 2^-128. It gives up a margin the
  owner rules (高安全 never weaker) do not let us give up.
- **No inner AEAD, a "null envelope" (kind plus padding: about 1 B, saving about 45 B, 3.2 %).** It relies on QUIC or
  TLS alone, and the loss is real in two cases:
  - a TLS-intercepting middlebox (a corporate CA installed on the device) on a profile without a certificate pin
    would see bare WireGuard messages, which v3 hides;
  - the relay could tell an authorized client's datagrams from those of anyone who completed the TLS handshake only
    by stream bookkeeping, no longer by cryptography.

  If ever, it would be an operator option for pinned profiles only, never in 高安全. It is not proposed here.
- **v4 on raw UDP.** Raw UDP has no handshake, so there is no per-session key: the key is the static relay key shared
  by every client, and the relay must trial-decrypt under up to 32 keys. A counter nonce under a shared key is unsafe
  without per-client nonce space, and the random first bytes and the timestamp are exactly what raw UDP needs against
  DPI and replay. A raw v4 would need an in-band key exchange; that is a separate design, not this one.

## 6. Wire shape and tells

- Inside QUIC or TLS the envelope's bytes are invisible, so no byte-level tell changes.
- The size policy (`SizePolicy`, the bucket policy) stays as it is, and every target it picks is reachable for every
  payload length (§3). Test: for every payload length and every target the policy can return, the sealed size equals
  the target.
- Ship with the inner MTU fixed at 1280 (R1). Where the policy does not pad (full-size data), every datagram is 26 B
  smaller than with v3; where it pads, sizes are the same targets as with v3, with more payload and less padding. The
  datagram size distribution stays a constant offset from WireGuard's sizes, the same class of tell as today with a
  different constant.
- The classifier cell compares v3 and v4 at the same inner MTU (R1). v4 stays off by default (实验性) until that cell
  shows it is no worse than v3, as with LOSSY-E.
- Split (option C): pieces carry v4 overhead too, and `codec.SplitPiece(room)` is room − 21 − 4. More inner messages
  fit unsplit, and paths just under 1446 B need splitting less often. Each piece takes its own counter (rule (a)).

## 7. Expected saving

At inner MTU 1280, full-size packets, hs's figures:

| | Envelope | Wire | Over WireGuard (1340 B) | Throughput vs v3 |
|---|---|---|---|---|
| v3 | 47 B | 1415 B | +75 B, +5.60 % | — |
| v4 | 21 B | 1389 B | +49 B, +3.66 % | +1.87 % |
| hs's minimal alternative: 12-byte random nonce, 3-byte metadata | 31 B | 1399 B | +59 B, +4.40 % | +1.14 % |

Payload efficiency at inner MTU 1280 (1240 B of TCP payload per packet): v3 87.6 %, v4 89.3 %, the minimal
alternative 88.6 %; WireGuard at MTU 1420 93.2 %.

- The minimal alternative is the stateless fallback. Under a per-stream key, a 96-bit random nonce stays far inside its
  collision bound (2^48 envelopes per key). It drops the timestamp and the 24-byte XChaCha nonce but keeps a nonce on
  every envelope, so it saves 16 B, against v4's 26 B.
- The remaining 49 B are the CONNECT-UDP prefix (2), the DATAGRAM frame (3) and QUIC itself (about 23, plus IP/UDP),
  which an HTTP/3 look requires.
- These are byte counts, not measurements. The claim waits for hs's cell with v4 on (same 20 Mbit/s, 80 ms, n = 6).
- CPU: one AEAD per envelope as today. HChaCha20, the extended-nonce subkey step of XChaCha20, goes away, so v4 is
  slightly cheaper per envelope; the trailing-zero scan adds work proportional to the padding. To be measured in the
  §11.2 ledger, not assumed.

## 8. Storage, logging and modes

- Nothing is stored: counters and windows (1 KiB for 8192 bits) live in the per-(key, direction) state object in
  memory and die with the stream. The TCP relay's set of request values r lives with the connection.
  Nothing is logged per packet.
- 高安全: v4 is not weaker (same AEAD strength, a per-stream key, replay protection no longer dependent on clocks).
  It may be allowed there once the classifier cell is in.
- 智能: follows the default.

## 9. Review outcome

| Question | Outcome |
|---|---|
| Inner layout | TLS 1.3 inner plaintext, a constant 21 B (R1) |
| Counter width | 4 bytes plus the desync rule (R3, lead) |
| Window | HTTPS/3: at least 8192, WireGuard's size (lead, between R1's bounded window and R3's no window); TCP: strictly increasing, gaps allowed |
| TCP key | exporter `EXPORTER-Cuven-H2-WireGuard-v4` with the stream ID as context; one stream per connection as a second layer (R1, R3) |
| Transition | the early key keeps v3; the exporter-bound key opens v4 only (R1) |
| Grant | one NEG bit 19 `ev4`, granted per carrier kind (`-envelope-v4=h3,tcp`) (lead) |
| Kinds in v3 padding | DataReport: `tlvLen \| TLVs \| message`; Cover sealed through the same codec method (R1) |
| Overhead constants | `codec.Overhead()` and `codec.SplitPiece` everywhere on HTTPS paths (R1) |
| Tell | inner MTU fixed at 1280; the classifier compares v3 and v4 at the same MTU (R1) |
| Codec copies (R3, second round) | one heap-allocated state object per (key, direction) shared by every copy; test through WithSizePolicy copies and Upgrade |
| TCP context (R3, lead) | a 16-byte per-request r in the bearer, in REL-1b's early-authorization shape, never the stream ID; repeated r refused per connection |
| Desync detail (R3) | what counts as a failed open; reset on success; 1 s to 60 s backoff, counted |
| Empty or all-zero plaintext (R3) | malformed, refused, not a failed open |
| Call sites (R1) | the full list in §3, including the ledger's envelopeOverhead and shield's MaxRepair; wireGuardMTU fixed |

Synthetic traffic models stay v3 (lead): `modules/kind_shaper.go` and `shaping/train` use v3's overhead only to
generate synthetic v3 traffic for module acceptance and the lab trainer, never to seal. The runtime size policy gets
minWire from the codec. They change when v4 becomes a default candidate; that is shape's decision.

Order of work once R1 and R3 agree:

1. Reservation: REGISTRY rows for NEG bit 19 and the v4 envelope.
2. The codec, with the tests of §3, §4.1, §4.3 and §6.
3. The carriers.
4. hs's measurement cell and the classifier cell, before any default.
