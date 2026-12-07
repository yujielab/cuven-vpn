# Envelope v4: a lighter envelope inside an authenticated carrier (design note, wire)

Status: design, revised after R3's review (folded in below); R1's integration review pending. No code. Owner: wire. Asked by the lead after hs's measurement of the clean-path
gap to WireGuard.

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
| Nonce | 24 | Random, so a static key shared by every client (raw UDP) never repeats a nonce; also makes the first bytes look random (anti-DPI) | Uniqueness yes; randomness no. The envelope travels inside QUIC or TLS encryption, so no observer sees its bytes. The HTTPS codec's key is already per request stream (§4), so a counter gives uniqueness in 4 B |
| Kind | 1 | Data, Cover, Split, and so on | Yes |
| Timestamp | 4 | Freshness: with a static key, a replay from anywhere is valid unless it is old | No. A per-stream key makes a replay from another stream or session fail authentication; within the stream QUIC or TLS already stops network replay, and a counter window covers the rest (§4.3) |
| Length | 2 | Separates payload from padding | Only when padding is present (§3) |
| Tag | 16 | Integrity under the relay-derived key | Yes (§5: why not truncate it, and why not drop the AEAD) |

The anti-DPI jobs of v3's bytes (random-looking first bytes, hidden kind and length) matter where the envelope is the
outermost layer, that is on raw UDP. Inside QUIC or TLS the observer sees only sizes and timing, and v4 leaves the size
policy as it is (§6).

## 3. Proposal: v4 for the HTTPS/3 and TCP carriers

```
counter 4 (big endian, cleartext inside the carrier) |
AEAD_key( kindflags 1 | [length 2, only if padded] | payload | [padding] ) | tag 16
```

- AEAD: ChaCha20-Poly1305 (IETF, 12-byte nonce). Nonce = 4 zero bytes ‖ the 64-bit per-direction counter, big endian.
  The two directions use separate keys, as the codec already does (`keys[direction]`).
- The counter is 64 bits in memory. The low 32 bits are sent; the receiver rebuilds the full value from the highest
  counter it has authenticated, with QUIC's packet-number decoding (RFC 9000 §A.3). With 32 explicit bits the decode
  is unambiguous for a reorder or loss gap below 2^31 envelopes, which no path reaches.
- kindflags: the low 7 bits are the kind. The high bit means padded: a 2-byte payload length follows, and bytes after
  the payload are padding. Without it, the payload runs to the tag. All kinds today are below 128, and REGISTRY §2
  reserves kinds of 128 and above when `ev4` is reserved, so the padded bit cannot collide with a kind (R3).
- Overhead: 4 + 1 + 16 = **21 B** unpadded, **23 B** padded (v3: 47 B). Both are under the 32 B target.
- Scope: the HTTPS/3 carrier (CONNECT-UDP) and the TCP carrier (HTTP/2 stream and h2lite), after the exporter-bound
  codec exists. Not raw UDP (§7), and not the early codec of 快速恢复连接 (§4.4).
- Negotiation: a new NEG bit, proposed 19 `ev4`. The client asks; the relay grants it per carrier kind (HTTPS/3 and
  TCP separately), so the two can ship at different times (R3). Without the grant, v3, exactly as today. An old relay
  never sees the bit.
- Counter width: 4 bytes (R3). A 3-byte counter would save one byte but leave less headroom for the decode and the
  desync rule (§4.3).

## 4. Security argument

### 4.1 Key and nonce uniqueness

**Invariant: every v4 key is unique per (TLS session, request stream, direction).** Every rule below serves it.

- HTTPS/3: the envelope key is already `HKDF(relay key, TLS exporter "EXPORTER-Cuven-HTTP3-WireGuard" with the
  request stream ID as context)` (`NewHTTPS3CodecSession`). v4 reuses it with its own HKDF label
  (`cuven/wireguard-envelope/v4`), so a v3 key and a v4 key are never the same key.
- TCP carrier (R3, important): `NewHTTPS2Codec` derives per request but without stream context (`h2_relay.go:128`,
  `tcp_carrier.go:195`, `carrierdial.go:75`), and the TCP connection already carries side requests (PRIV-1's in-carrier
  rotation, `tcp_carrier.go:619`). Under v4 a second codec on that connection would start at counter 0 under the same
  key: keystream and Poly1305 key reuse. So v4 on TCP derives `HKDF(relay key, exporter "EXPORTER-Cuven-H2-WireGuard"
  with the HTTP/2 stream ID as context, label cuven/wireguard-envelope/v4)`, mirroring HTTPS/3. "One carrier stream
  per connection" stays as defence in depth.
- Directions: `keys[client→server]` and `keys[server→client]` are derived separately and differ.

Tests before merge: two codecs on one connection with different streams get different keys (HTTPS/3 and TCP); the two
directions' keys differ; a v3 and a v4 codec of the same stream have different keys.

Sender-state rules (R3), each with a test:

- (a) The counter is taken by one atomic add inside Seal. Every Seal consumes one value, whatever happens to the send.
- (b) A re-send reuses the sealed bytes and never re-seals with the same counter. This applies to the oversized and
  capsule fallback paths and to LOSSY-E copies, which are sealed as new envelopes.
- (c) The codec cannot be copied (a `noCopy` field, checked by vet), so no copy can carry a counter that runs in
  parallel.
- (d) The two directions' keys differ (above).
- (e) The receiver's decode reference (the highest authenticated counter) moves only after a successful open.

Then:

- Within one codec the sender's counter only increases, from 0, in memory, and is never persisted. Nonces never
  repeat.
- Reconnect, a new request on the same connection, a carrier switch: each has a new exporter value or stream ID, so a
  new key, and the counter may start at 0 again.
- QUIC connection migration (address change): same connection, same stream, same codec. The counter continues.
- Counter exhaustion: at 2^62 the codec refuses to seal, and the carrier opens a new request. This is unreachable in
  practice.
- AEAD limits: ChaCha20-Poly1305 has no practical confidentiality limit. For integrity the bound of 2^36 failed opens
  (RFC 9001 §6.6) is never approached, because of the desync rule in §4.3.

### 4.2 Authentication

- Every envelope is still authenticated under a key only the relay-key holder and the TLS endpoints can derive.
- The kind and the padding flag are inside the AEAD. The counter is in the clear only within QUIC or TLS, and is
  bound by the nonce: altering it makes authentication fail.

### 4.3 Replay

- Network replay into the stream is already impossible: QUIC packet protection or the TLS record layer authenticates
  and de-duplicates.
- Replay from another stream or session fails authentication under a different key.
- What remains is duplication by an endpoint itself, which is harmless to the tunnel: WireGuard drops duplicates.
- HTTPS/3 has no receive window (R3). The receiver only decodes, and refuses an envelope whose decoded counter is
  below the highest authenticated counter minus 2^31. A window of 2048 would be stricter than the WireGuard it carries
  (8128), and would cut off about 31 ms of reordering at 65,000 envelopes per second, while security inside QUIC does
  not need it. Tests: FEC-recovered sources (LOSSY-1, which arrive late) and Split pieces (two envelopes, possibly
  reordered) pass the decode at large reorder distances.
- TCP is in order and reliable, so there the receiver requires exactly the previous counter plus one; any other value
  fails.
- Desync rule (R3): after 1024 consecutive failed opens on one stream (a decode gone wrong after a gap, or garbage),
  the receiver closes the request, and the carrier opens a new one with a fresh key and counter. This replaces waiting
  for 2^36 failures.
- LOSSY-E copies are separate envelopes with their own counters, so they are unaffected.
- The v3 timestamp, and its 90 s MaxClockSkew, are therefore not needed in v4. v4 also stops depending on the two
  ends' clocks.

### 4.4 Transition and downgrade

- 快速恢复连接's early codec (before the TLS exporter exists) stays v3: its data is replayable 0-RTT data, so the
  timestamp and random nonce remain right there.
- After `Upgrade`, and with `ev4` granted, the sender uses v4 for every envelope.
- The receiver accepts v3 on that stream only until the first v4 envelope authenticates, then refuses v3 for the rest
  of the stream. During the switch an envelope costs at most two trial opens, v4 first.
- The grant and the version are bound to the authenticated request, so an on-path party cannot force v3 without
  breaking QUIC or TLS.

### 4.5 Relay key lookup

- Unchanged and free: on HTTPS carriers the relay picks the key from the request path (`KeyRing.lookupH3`) before any
  envelope arrives.
- v4 adds no trial decryption, apart from the bounded v3/v4 switch in §4.4.

## 5. Alternatives rejected

- **Truncated tag (8 B).** It would save 8 B more, but Poly1305 has no standard truncation, and a 64-bit tag lets an
  attacker who holds the relay key forge with probability 2^-64 per try instead of 2^-128. It gives up a margin the
  owner rules (高安全 never weaker) do not let us give up.
- **No inner AEAD, a "null envelope" (kindflags plus optional length: 1–3 B, saving about 45 B, 3.2 %).** It relies on
  QUIC or TLS alone. The loss is real in two cases:
  - A TLS-intercepting middlebox (a corporate CA installed on the device) on a profile without a certificate pin
    would see bare WireGuard messages, which v3 hides.
  - The relay could no longer tell an authorized client's datagrams from those of anyone who completed the TLS
    handshake but not the request authorization. Today the stream's authorization covers this, but only by stream
    bookkeeping, not by cryptography.

  If ever, it would be an operator option for pinned profiles only, never in 高安全. It is not proposed here.
- **v4 on raw UDP.** Raw UDP has no handshake, so there is no per-session key. The key is the static relay key shared
  by every client, and the relay must trial-decrypt under up to 32 keys. A counter nonce under a shared key is unsafe
  without per-client nonce space, and the random first bytes and the timestamp are exactly what raw UDP needs against
  DPI and replay. A raw v4 would need an in-band key exchange; that is a separate design, not this one.

## 6. Wire shape and tells

- Inside QUIC or TLS the envelope's bytes are invisible, so no byte-level tell changes.
- The size policy (`SizePolicy`, the bucket policy) stays as it is. Where it pads, the datagram sizes are the same
  targets as with v3, with fewer padding bytes and more payload.
- Where it does not pad (full-size data), every datagram shrinks by 26 B. The datagram size distribution moves
  closer to the inner MTU plus a constant. That is the same class of tell as today (a constant offset from WireGuard
  sizes), just a different constant.
- A classifier trained on v3 offsets would see a shift. It is neither a new feature nor a removed one.
- v4 stays off by default (实验性) until a §5 classifier cell shows it is no worse than v3, as with LOSSY-E.
- Split (option C): pieces carry v4 overhead too. `SplitPiece(room)` becomes a codec method (room minus that codec's
  overhead), so more inner messages fit unsplit, and paths just under 1446 B need splitting less often. Each piece
  takes its own counter (rule (a)).

## 7. Expected saving

At inner MTU 1280, full-size packets, hs's figures:

| | Envelope | Wire | Over WireGuard (1340 B) | Throughput vs v3 |
|---|---|---|---|---|
| v3 | 47 B | 1415 B | +75 B, +5.60 % | — |
| v4, unpadded | 21 B | 1389 B | +49 B, +3.66 % | +1.87 % |
| v4, padded | 23 B | 1391 B | +51 B, +3.81 % | +1.73 % |
| v4, 3-byte counter, unpadded | 20 B | 1388 B | +48 B, +3.58 % | +1.95 % |
| hs's minimal alternative: 12-byte random nonce, 3-byte metadata | 31 B | 1399 B | +59 B, +4.40 % | +1.14 % |

Payload efficiency at inner MTU 1280 (1240 B of TCP payload per packet): v3 87.6 %; v4 89.3 % unpadded (89.1 %
padded); the minimal alternative 88.6 %; WireGuard at MTU 1420 93.2 %.

The minimal alternative is the fallback if R3 prefers to keep stateless random nonces. Under a per-stream key, a
96-bit random nonce stays far inside its collision bound (2^48 envelopes per key). It drops the timestamp and the
24-byte XChaCha nonce but keeps a nonce on every envelope, so it saves 16 B, against v4's 26 B.

- The remaining 49 B are the CONNECT-UDP prefix (2), the DATAGRAM frame (3) and QUIC itself (about 23 + IP/UDP),
  which an HTTP/3 look requires.
- These are byte counts, not measurements. The claim waits for hs's cell with v4 on (same 20 Mbit/s, 80 ms, n = 6).
- CPU: one AEAD per envelope as today. HChaCha20, the extended-nonce subkey step of XChaCha20, goes away, so v4 is
  slightly cheaper per envelope. To be measured in the §11.2 ledger, not assumed.

## 8. Storage, logging and modes

- Nothing is stored: counters and windows live in the codec in memory and die with the stream. Nothing is logged
  per packet.
- 高安全: v4 is not weaker (same AEAD strength, a per-stream key, replay protection no longer dependent on clocks).
  It may be allowed there once the classifier cell is in.
- 智能: follows the default.

## 9. Resolved by R3, and what remains

1. Counter width: 4 bytes, plus the desync rule (§4.3).
2. Window: none on HTTPS/3, only the decode bound; strict +1 on TCP (§4.3).
3. TCP: the HTTP/2 stream goes into the v4 key's exporter context (§4.1), with "one carrier stream per connection"
   kept as defence in depth.
4. Grant: per carrier kind (§3).
5. Kinds of 128 and above are reserved in REGISTRY §2 when `ev4` is reserved (§3).

Remaining: R1's integration review. After both, the reservation (REGISTRY rows, NEG bit 19, kinds ≥ 128) comes first,
then the codec with the tests listed in §4.1 and §4.3, then the carriers, then hs's measurement cell and the
classifier cell before any default.
