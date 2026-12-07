# Envelope v4: a lighter envelope inside an authenticated carrier (design note, wire)

Status: design, revised after R1's and R3's reviews and the lead's decisions where they differed (§9). R1 and R3
re-check it together before any code. Owner: wire. Asked by the lead after hs's measurement of the clean-path gap to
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
  because the kind byte sits after it.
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

- **Data, Split, PQInit/PQAck on HTTPS, SeqData, Repair**: the payload as in v3, unchanged.
- **DataReport**: v3 hides its TLV in the padding, but v4's padding must be zeros. v4 carries it in the payload,
  like SeqData: `tlvLen u8 | TLVs | WireGuard message`, with an explicit inner length.
- **Cover**: sealed through the same codec method as every other kind, so the size policy sees v4's overhead and
  cover sizes come out on the same targets.

Every hard-coded `v3Overhead` on HTTPS paths becomes `codec.Overhead()` and `codec.SplitPiece(room)` (R1):

- the relay hub's send-split decision;
- `SplitPiece`;
- `hubSession.maxDataLen`;
- the client's `carriers.go`.

Test: a v4 session splits at room − 21 − 4.

## 4. Security argument

### 4.1 Key and nonce uniqueness

**Invariant: every v4 key is unique per (TLS session, request stream, direction).** Every rule below serves it.

- **HTTPS/3:** `HKDF(relay key, TLS exporter "EXPORTER-Cuven-HTTP3-WireGuard" with the request stream ID as context,
  label cuven/wireguard-envelope/v4)`. This is the derivation of `NewHTTPS3CodecSession` with its own HKDF label, so
  a v3 key and a v4 key are never the same key.
- **TCP carrier (R1, R3):** `NewHTTPS2Codec` derives per request but without stream context (`h2_relay.go:128`,
  `tcp_carrier.go:195`, `carrierdial.go:75`). The TCP connection already carries side requests (PRIV-1's in-carrier
  rotation, `tcp_carrier.go:619`), so under v4 a second codec on that connection would start at counter 0 under the
  same key: keystream and Poly1305 key reuse. v4 on TCP therefore derives from the exporter
  `"EXPORTER-Cuven-H2-WireGuard-v4"` with the HTTP/2 stream ID (u64, big endian) as context, then HKDF with label
  `cuven/wireguard-envelope/v4`, mirroring HTTPS/3. "One carrier stream per connection" stays as a second layer.
- **Directions:** `keys[client→server]` and `keys[server→client]` are derived separately and differ.

Tests before merge:

- two codecs on one connection with different streams get different keys (HTTPS/3 and TCP);
- the two directions' keys differ;
- a v3 and a v4 codec of the same stream have different keys.

Sender-state rules (R3), each with a test:

- (a) The counter is taken by one atomic add inside Seal. Every Seal consumes one value, whatever happens to the send.
- (b) A re-send reuses the sealed bytes and never re-seals with the same counter: the oversized and capsule fallback
  paths resend the same bytes, and LOSSY-E copies are sealed as new envelopes.
- (c) The codec cannot be copied (a `noCopy` field, checked by vet), so no copy can carry a counter that runs in
  parallel.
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
- **TCP:** in order and reliable, so the receiver requires exactly the previous counter plus one; any other value
  fails, and there is no window.
- **Desync rule (R3):** after 1024 consecutive failed opens on one stream (a decode gone wrong after a gap, or
  garbage), the receiver closes the request, and the carrier opens a new one with a fresh key and counter.
- LOSSY-E copies are separate envelopes with their own counters, so the window does not drop them; WireGuard does.
- The v3 timestamp and its 90 s MaxClockSkew are not needed in v4, and v4 does not depend on the two ends' clocks.

### 4.4 Transition and downgrade

- 快速恢复连接's early key (before the TLS exporter exists) keeps v3 under its existing rule (10 s, until the first
  envelope under the exporter-bound key). Its data is replayable 0-RTT data, so the timestamp and random nonce stay
  right there.
- With `ev4` granted, the exporter-bound key opens v4 only and never tries v3 (R1).
- No downgrade is therefore possible by key, not by arrival order: a reordered early datagram still opens under the
  early key and is not dropped, and nothing under the exporter-bound key can be v3.
- The grant is bound to the authenticated request, so an on-path party cannot force v3 without breaking QUIC or TLS.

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

- Nothing is stored: counters and windows (1 KiB for 8192 bits) live in the codec in memory and die with the stream.
  Nothing is logged per packet.
- 高安全: v4 is not weaker (same AEAD strength, a per-stream key, replay protection no longer dependent on clocks).
  It may be allowed there once the classifier cell is in.
- 智能: follows the default.

## 9. Review outcome

| Question | Outcome |
|---|---|
| Inner layout | TLS 1.3 inner plaintext, a constant 21 B (R1) |
| Counter width | 4 bytes plus the desync rule (R3, lead) |
| Window | HTTPS/3: at least 8192, WireGuard's size (lead, between R1's bounded window and R3's no window); TCP: strict +1 |
| TCP key | exporter `EXPORTER-Cuven-H2-WireGuard-v4` with the stream ID as context; one stream per connection as a second layer (R1, R3) |
| Transition | the early key keeps v3; the exporter-bound key opens v4 only (R1) |
| Grant | one NEG bit 19 `ev4`, granted per carrier kind (`-envelope-v4=h3,tcp`) (lead) |
| Kinds in v3 padding | DataReport: `tlvLen \| TLVs \| message`; Cover sealed through the same codec method (R1) |
| Overhead constants | `codec.Overhead()` and `codec.SplitPiece` everywhere on HTTPS paths (R1) |
| Tell | inner MTU fixed at 1280; the classifier compares v3 and v4 at the same MTU (R1) |

Order of work once R1 and R3 agree:

1. Reservation: REGISTRY rows for NEG bit 19 and the v4 envelope.
2. The codec, with the tests of §3, §4.1, §4.3 and §6.
3. The carriers.
4. hs's measurement cell and the classifier cell, before any default.
