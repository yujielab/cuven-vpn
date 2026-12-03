# DESIGN14 v2 — detection resistance (anti-DPI), built in-house

Lead transport engineer. Owner request (verbatim): 「内建反深度包检测和对前沿检测技术的针对性防御组件」. Revised under
PRINCIPLES.md (2026-12-02): build it ourselves, choose the better option even when it is far more work, attempt what
nobody has built, but never weaken fail-closed, 高安全模式, compatibility, privacy, the ~50 MB Network Extension (NE)
budget or honest claims, and prove every gain with an oracle. v1 selected for least effort; that criterion is
withdrawn. Every hazard found by v1's critique and by the rule check on the ambitious revision still binds.
Inputs: v1 and its workflow journal (obfuscation and threats maps; the levers map was an empty placeholder and is
re-derived in §2; three proposals; critique; synthesis), the ambitious revision P0–P9 and its rule check, SPEC11 §3,
DESIGN12 (neural v2), DESIGN13 (privacy suite) and DESIGN15 v2, which hands five items (I1, I3, I4, I10, I11) to this
document. Code read at `caa0d38` (paths under `core/` unless noted); the repository was not touched.

Tags: **ON** = default-on once its oracle passes, with a parity- or latency-only claim · **EXP** = 实验性, off by default
(or an operator opt-in) · **NEG** negotiated · **MOD** a SPEC11 module version · ew = engineer-weeks.

---

## 0. Changes from v1

| v1 | v2 | Status | Default |
|---|---|---|---|
| WP-ORACLE: byte-diff against one golden Chrome capture | **P0** fingerprint and probe suites inside the shared Adversary Lab: distributional tests, Initial decryptor, censor emulators, active probe-diff | UPGRADED | developer only |
| A1 uQUIC from utls presets | **P1** personas compiled from captures (utls engine, then in-house `cuventls`, DESIGN15 I3) + **P2** Chrome-faithful QUIC engine in the fork (transport-parameter program, CIDs, Initial packetization, choreography) | UPGRADED (v1 would have shipped a half profile, C1) | ON after oracle, all levels and modes |
| A2 User-Agent | a persona field and an input to first-flight lengths (P5c) | KEPT, claim withdrawn (C3) | with P1 |
| A3 decoy warning and docs | **P4** server persona: warning (now), pre-authorization normalization (DESIGN15 I10), length-coherent chain | UPGRADED | warning ON now; normalization ON after oracle; chain EXP |
| — | **P3 Mirage**: server identity chosen from an authenticated ClientHello; same endpoint (compat/strict) or twin endpoint (DESIGN15 I11) | NEW | client token ON after oracle; relay EXP, opt-in |
| A4 `fingerprint` module | carries compiled personas in a closed declarative grammar; required on-device loopback case | UPGRADED | built-in v1 ON |
| A5 H2 SETTINGS at 强 | dropped as specified (invisible, costs throughput, C3); replaced by **h2lite** (DESIGN15 I1): exact first flight, announce-then-raise windows | DROPPED → UPGRADED | client ON after oracle; relay EXP |
| — | **P5** shape the unit the observer sees: QUIC packer hook (a), TCP record parity (b), first flights (c) | NEW | (b) ON after oracle; (a), (c) EXP |
| — | **P6** connection lifetimes: make-before-break rotation with careful resume | NEW | EXP (强 first) |
| — | **P7** inner ACK thinning before encryption | NEW | ON after oracle |
| — | **P8** WireGuard rekey-rhythm masking, specified here, built as a DESIGN15 cover machine | NEW, conditional | EXP, only if the baseline shows the rhythm |
| — | **P9** Apple-native HTTP/3 carrier (Network.framework) | NEW | spike, then EXP |
| — | **R1** QUIC handshake hiding (DESIGN15 I4) | ADOPTED as research | hard-gated EXP |
| — | SNI-straddling Initial layouts (knob q inside P2) | NEW | EXP, q = 0 |
| §6 rejections | still rejected, for hazards only (§8) | KEPT | — |

**Corrections found in the code (they change the plan).**
- **C1** Swapping the TLS library does not give Chrome parity. quic-go pads client Initials to 1280 B (`internal/
  protocol/params.go:6`), draws an 8–20 B initial DCID (`connection_id.go:66-72`), uses an 8 B SCID that `AddPath`
  forces non-zero (`netpath/quic.go:21`, `transport.go:418-421`, `connection.go:3281`) and its own transport-parameter
  order and GREASE (`internal/wire/transport_parameters.go:357-476`). Chrome's values (believed: 1250 B Initials,
  8 B DCID, empty SCID, chaos-protected CRYPTO layout) stay unverified until P0's captures.
- **C2** Chrome randomises extension order, GREASE, the GREASE-ECH length (144/176/208/240, utls `u_ech.go:296-306`)
  and the CRYPTO layout per handshake. A byte-diff against one capture fails forever or freezes a field, which is
  itself a tell. Byte equality only for deterministic fields; everything else is tested by distribution.
- **C3** Client H2 SETTINGS, User-Agent and H3 SETTINGS travel inside pinned TLS or QUIC 1-RTT (`chrometls.go:56-71`,
  `wg/https3.go:115-123`) and leak only through lengths. The passively visible TCP divergence v1 missed is Go's dynamic
  record sizing, which chrometls never disables: under TLS 1.3 records ramp 1208, 2394, 3580 … B over the first
  128 KiB (`vendor/.../utls/conn.go:896-937`; the switch exists, `common.go:839`).
- **C4** The H3 codec and authorization take a `crypto/tls.ConnectionState` and call `ExportKeyingMaterial`
  (`cuventransport/connect_udp.go:59-82`); utls's QUIC returns its own type (`u_quic.go:155`). The H3 path moves to
  the `TLSSession` abstraction the H2 path already uses (`h2_carrier.go:36-45`); a nil exporter fails closed.
- **C5** On QUIC the ClientHello session ID must be empty (RFC 9001 §8.4; utls leaves it unset, `u_parrots.go:2832`),
  so REALITY-style session-ID authentication cannot work there. `client_random` is the one field both carriers carry,
  uniformly random by specification.
- **C6** QR keys are strict (`cuvenpayload/payload.go:42-47, 464`). Nothing new goes in the QR: reuse `rk`, `k`,
  `sni`, `pin` or in-band negotiation. `sni` and `pin` may coexist.
- **C7** TLS 1.3 encrypts the certificate, not its length: the server's first flight separates a lone self-signed
  P-256 leaf from a CA chain. The pin is SHA-256 of the leaf DER (`chrometls.go:35,65`), so any chain change must
  keep the leaf byte-identical.
- **C8** Server QUIC transport parameters (EncryptedExtensions) and server H2/H3 SETTINGS are invisible to a passive
  observer; only a prober that completes a handshake sees them. Today they are fleet-wide Go values (DESIGN15 C2:
  h2 `MaxConcurrentStreams=16` and 8 MiB windows; QUIC 16 streams, 64/128 KiB windows, `https3_relay.go:172-183`).
- **C9** quic-go's server `GetConfigForClient` sees only `ClientInfo` (addresses; `interface.go:107-109`,
  `server.go:785`), never the ClientHello: choosing a server identity from the hello on QUIC needs patch #10.

**Items received from DESIGN15.** I1 → P5b (h2lite); I3 → P1 stages A and B; I4 → R1; I10 → P4b; I11 → P3 shape T,
its authenticator moved into `client_random` on both carriers. Nothing returns to DESIGN15. **Handed to DESIGN15:** P8
as a built-in machine for WP-CMR; the flow-level is-VPN battery stays DESIGN15's (WP-LAB) and P0 consumes it.

---

## 1. Product statement (plain words)

Cuven runs the real protocols and tunnels WireGuard inside them ("run, don't parrot", Houmansadr et al., IEEE S&P
2013). v2 makes every layer an observer can measure match a **named, captured population chosen by data**, and makes
a prober without a device key reach an ordinary website.

**Resists by design (structural, from code, not a field measurement):** the GFW fully-encrypted-traffic rule (the TCP
carrier starts with a real ClientHello, exemption Ex5; Wu et al., USENIX Sec 2023); the encapsulated-TLS-handshake
detector (WireGuard inside, no nested ClientHello; Xue et al., USENIX Sec 2024; principled, unmeasured); content DPI
(v3 envelope, no plaintext); replay and simple probing (decoy, exporter binding, replay cache).

**Will claim, each only once its oracle passes:** handshake parity ("our classifier separates Cuven's TLS and QUIC
handshakes from captured Chrome N with AUC x"); probe parity on deterministic fields with a named reference server;
with Mirage strict, "without a device key a prober reaches an ordinary website"; fewer upstream bytes (P7).

**Will not claim:** undetectability; defeat of any real censor or throttling (unmeasured); hiding the server IP, total
volume, session duration or connection times (always visible). Anything new that is untested in the field ships
实验性. The default bare-IP QR sends no SNI (`chrometls.go:34`, `wg/https3.go:104-106`), so the QUIC SNI blocklist the
GFW runs since April 2024 has no name to read there; what remains is the fingerprint, which P1/P2 remove.

---

## 2. Levers (re-derived; replaces the empty map)

- **L1 Negotiation.** `Cuven-Client` is fixed-length; unknown keys are ignored (`features.go:14-27, 110-130`); an old
  relay counts as level 0. DESIGN15 WP-NEG adds `x=<16 hex>` capability bits and `Cuven-Relay-X` (≤ 512 B;
  `Cuven-Relay` stays frozen because > 256 B makes old clients drop every feature, `features.go:27`). DESIGN14 asks
  for two bits: `wsh` (relay pads downstream QUIC packets, P5a) and `rot` (rotation-aware takeover ledger, P6).
  `takeover=1` + `sid` give make-before-break (`relay_hub.go:21-35`: ≤ 3 per minute, then 10 min suspended; 2 s
  overlap). No negotiation needed for standard layers: QUIC PADDING, several DATAGRAMs per packet
  (`packet_packer.go:693-730`), H2 PADDED frames (RFC 9113 §6.1), the content of `client_random`, record boundaries.
- **L2 Size.** Envelope: `SizePolicy.TargetSize` (`policy.go:14-57`, `codec.go:147-182`; limit `wg/carriers.go:387-399`).
  QUIC packet: the packer (Initial padding `packet_packer.go:297-320, 458`, coalescing `:834-909`). TLS record:
  `writeLoop` coalesces ≤ 16 KiB (`wg/tcp_carrier.go:77, 288-309`), then utls dynamic sizing (C3).
- **L3 Timing.** Client: `sendDue` (`wg/obfuscation.go:456-518`, yields when queued or congested, `:479`), keepers
  (`:406-451`), blunting (`mobile/flowstart.go`), 强-only delay line (`cover/delay.go`), CoDel `sendq`, quic-go pacing.
  Relay: `cover_relay.go` (dummies only when idle, `:282`), keepalive delay ≤ 2.5 s.
- **L4 Relay hooks.** `serveTCP` (`decoy.go:399-443`: one crypto/tls identity, `Alt-Svc ... ma=86400` at `:401`,
  timeouts `:37-50`); `serveHTTP3` (`https3_relay.go:157-206`: `ListenEarly`, Retry); unauthenticated hold ≤ 1 h.
- **L5 Oracles that exist.** `wg/perf_test.go` (`TestPerfMatrix` rtt × loss × rate, every carrier and level, JSONL);
  `shaping/train` (in-house pcap reader, size-only discriminators). Planned: DESIGN15 Adversary Lab, DESIGN12 recorder
  and leak metric H(unpadded length | wire size) on outer packets.
- **L6 Module fit.** SPEC11 §3 kinds plus `fingerprint`; everything wire- or crypto-level stays a fixed built-in (§4).

---

## 3. Components

**Kept unchanged (verified guardrails).** Real ClientHello first on TCP; WireGuard inside, no nested TLS; no
first-byte, entropy or salt obfuscation. Fail-closed exporter and pin checks; once a persona is ON, a persona dial
failure falls back to the TCP carrier, never to a non-persona QUIC handshake. Alt-Svc stays truthful (`h3`); only
`ma` becomes a persona value. Cover yields under load and there is no delay line at 平衡 (DESIGN7 Stage 1 hazard).
GREASE-ECH stays as persona data. QUIC→TCP failover stays the remedy for blanket UDP/443 throttling. The speed test
and module fetches stay exempt from cover and the delay line. The neural shaper is DESIGN12 U1's and stays EXP.

### P0 — Fingerprint and probe suites in the Adversary Lab · UPGRADED · developer only · 5 ew

- **What.** DESIGN14's suites inside DESIGN15's `core/internal/advlab` (build tag `advlab`, never linked into the NE):
  - *Passive view:* ClientHello/ServerHello parser (the shared `core/internal/tlshello` after DESIGN13's SEAM move,
    plus a new raw-extension-span file), QUIC v1/v2 Initial opener (RFC 9001 §5; one implementation with DESIGN13's,
    RFC 9001 A.2 vectors), CRYPTO reassembly, transport-parameter decoder, CID lengths, UDP lengths, TLS record
    headers, server first-flight lengths, first-flight record and packet sequences.
  - *Tests:* exact for deterministic fields; χ², KS and permutation tests for randomised ones; an in-house classifier
    (logistic regression and boosted stumps) with 5-fold CV and bootstrap AUC intervals. JA4 (BSD) only; JA4S/H/X
    carry a different licence, so own features instead.
  - *Censor emulators:* QUIC SNI extractor in two modes (first datagram only; full reassembly), default picked after
    re-reading the USENIX Sec 2025 GFW QUIC paper; OONI quicping and version-negotiation probes. Ex1–Ex5 live in
    DESIGN15's passive battery.
  - *`cuven-probe`* (~40 probes): TCP idle connect, random-length payloads (Alice et al. 2020), replayed and
    byte-flipped first records, ten JARM-style hellos, Chrome hellos with no/random/decoy SNI, HTTP/1.1 and H2 to `/`,
    random and carrier-shaped paths without auth, slowloris; QUIC replayed Initial, quicping, version negotiation,
    garbage CRYPTO, 0-RTT attempt, Retry-forcing flood. Deterministic-field diff and timing KS against a reference.
  - *`cuven-fpc`:* the persona compiler (P1).
- **Capture protocol (privacy).** Lab devices and fresh browser profiles only; scripted visits to a published list of
  public sites and the owner's lab domains. Before committing: SNI rewritten to a same-length reserved name (`.test`)
  with lengths recomputed, or the decrypted CRYPTO stream plus packet metadata kept instead of raw datagrams;
  resumed handshakes dropped or PSK identities zeroed; relative times only; addresses become roles. SSLKEYLOGFILE
  output is never committed and is deleted after use. Real-app captures (Cronet apps, Private Relay) are committed
  only as derived statistics from scripted lab accounts. Fixtures: `core/testdata/personas/<persona>/<build>/`.
- **Statistics, pre-registered.** Every scorecard row names its metric, tolerance and one-sided test; Holm correction
  per gate; fixed seeds; results per commit as CI artifacts (DESIGN15 scorecard). "No metric worsens" means this.
- **Oracle of the oracle.** Stock quic-go Initial vs Chrome: AUC ≥ 0.99 (known different). Two disjoint halves of one
  Chrome set: AUC ≤ 0.53 (known same). Emulators reproduce the papers' published example packets.
- **Rules.** Never user traffic, no telemetry; every figure is labelled 「我们自己的分类器，不代表审查系统」.

### P1 — Personas compiled from captures, one hello pipeline · UPGRADED (+ DESIGN15 I3) · ON after oracle · 4 + 6 ew

- **What.** A versioned persona spec in a **closed declarative grammar** (weighted enumerations, fixed-position
  constraints, bounded sizes; no expressions, loops or branches, so it stays SPEC11 data):
  - TLS templates for TCP and QUIC: extension set and shuffle constraints, GREASE draws, GREASE-ECH length set,
    padding rule; record policy (dynamic sizing on or off, first-flight cut points);
  - QUIC: transport-parameter order, GREASE-parameter rule, opaque Google parameters; CID policy; Initial datagram
    size; packetization distribution (fragment count, permutation, PING/PADDING interleave);
  - H2 first flight (frames and lengths), H3 first-flight length targets, User-Agent;
  - carrier behaviour: race delay and "alternative protocol broken" backoff, inside the throttle bounds.
- **Persona choice by data.** Candidates: chrome-desktop (default until the data says otherwise), cronet-ios (Google
  apps on iPhone, where long high-volume QUIC is normal; to confirm by capture), safari-ios (P9). Pick the one with the
  lowest is-VPN TPR at 1 % FPR between "Cuven wearing X" and "real X" (DESIGN15 battery); it must fit the device.
- **Stage A (engine = vendored utls v1.8.2, already linked):** `chromeSpec()` (`chrometls.go:111-128`) becomes
  `persona.TLSSpec()`, keeping `RenegotiateNever` and the appended PSK (exporter-preserving). utls exposes
  `ClientHelloSpec`, `SetClientRandom` (`u_conn.go:257`) and `UQUICConn`, so no new dependency.
- **Stage B (DESIGN15 I3 stage 2): `core/third_party/cuventls`,** our fork of Go 1.26 crypto/tls (standard-library
  exception; reason: one auditable state machine for client and relay, and uTLS's ~29k lines of third-party presets
  go away). fips/boring/godebug internals replaced by public `crypto/*` packages; adds the persona template hook,
  record cut and record padding control, an explicit exporter, and the server hooks P4 needs (ticket count). EXP per
  carrier; ON only after byte parity, the full crypto/tls test suite, BoGo-style interop, a CUVEN.md-style update
  procedure and a CI check against Go security releases. Then utls is removed.
- **Why better.** Hand-maintained presets drift (Frolov & Wustrow, NDSS 2019). Compiling from captures under a
  distributional gate also covers the QUIC, record and first-flight layers utls never modelled.
- **Oracle.** Per feature group AUC ≤ 0.55 (upper 95 % bound ≤ 0.58), N ≥ 2000 handshakes per side; deterministic
  fields byte-equal; a required on-device loopback case (module): handshakes against in-process crypto/tls and quic-go
  servers, exporter equal, pin mismatch refused, resumed session with a wrong stored leaf refused.
- **Rules.** TLS 1.3 only; X25519MLKEM768 offered first and never removed; no 0-RTT; `psk_dhe_ke` only; ALPN h2 (TCP)
  and h3 (QUIC) only; exporter and pin behaviour unchanged; 高安全 unchanged. **QUIC ships all-or-nothing:** TLS
  template, transport parameters, CIDs, packetization and choreography under one version.

### P2 — Chrome-faithful QUIC engine in the fork · UPGRADED (A1 done properly) · ON after oracle, all levels and modes · 6 ew

- **Fork patches** (`// Cuven:`, CUVEN.md; X2 is the fork steward):
  - **#7 client TLS driver** over `tls.QUICConn` / `utls.UQUICConn` (later cuventls): Start, NextEvent, HandleData,
    SetTransportParameters, session cache, and a fork `ConnectionState` with an explicit `ExportKeyingMaterial` (C4).
    Selected by `Config.ClientTLSDriver` in `internal/handshake/crypto_setup.go:66-97`.
  - **#8 transport-parameter program.** `Config.ClientTransportParameters` supplies only order, GREASE and opaque
    parameters. Every semantic parameter (initial_max_data, stream windows and limits, ack_delay_exponent,
    max_ack_delay, active_connection_id_limit, max_idle_timeout, max_udp_payload_size,
    initial_source_connection_id, max_datagram_frame_size) is written from the live `quic.Config`, and the validator
    enforces equality: advertising Chrome's windows while enforcing 64–256 KiB invites FLOW_CONTROL_ERROR, and a
    wrong ack_delay_exponent corrupts the relay's RTT estimate.
  - **#9 CIDs and Initial shape.** Persona DCID length; persona Initial size (`Config.InitialPacketSize` exists,
    `config.go:26-50`); packetization program on the Initial path (`packet_packer.go:297-320, 458`). A zero-length
    client SCID needs per-socket demux (each netpath socket carries one connection): decided by test; if migration
    breaks, keep 8 B and state the residual.
  - **#9b choreography.** ACK timing in the Initial and Handshake spaces, Handshake + 1-RTT coalescing, PADDING on
    the first 1-RTT packets (H3 SETTINGS, CONNECT-UDP request, early-probe capsule) to persona targets.
- **Client.** `wg/https3.go:99-140` builds the persona configuration; `cuvenenroll/enrollclient/dial.go:123-157`
  follows; `connect_udp.go` and `https3.go` move to `TLSSession` (C4); CID policy via a hook to `netpath/quic.go`.
- **Windows and ceiling, stated honestly.** No throughput claim: DATAGRAMs are not flow-controlled and only the
  capsule fallback uses stream windows. An NE memory oracle runs the capsule fallback with persona windows under
  1–5 % loss (the frame sorter can hold out-of-order data up to the window); if peak memory rises measurably, the
  advertised **and** enforced window is capped and the residual recorded.
- **Gates P0 must settle first.** (i) Does Chrome advertise max_datagram_frame_size? Cuven cannot drop it; if Chrome
  does not, switch persona (cronet-ios, safari-ios) rather than ship half. (ii) Chrome's packet size: if parity needs
  ≤ 1350 B, the envelope ceiling (1452, `protocol.go:112`, `codec.go:37`) shrinks; the perf matrix decides, and the
  persona fixes only the Initial size if Chrome itself grows later packets.
- **EXP knob: SNI-straddling layouts.** With probability q, rejection-sample packetization layouts whose fragment
  boundary splits the SNI bytes (domain SNIs only). P0 reports how many handshakes a censor needs for a binomial
  test at 95 % power (p_S vs q + (1 − q)·p_S). Default q = 0 (pure parity); raised only against a specific censor that
  the emulator reproduces, with field evidence.
- **Oracle.** P0 AUC ≤ 0.55 per group (hello, transport parameters, Initial packetization, choreography) against
  chrome-desktop under clean, 1 % loss and 200 ms RTT; SNI extraction within ±2 points of Chrome's in both emulator
  modes (parity, not "better"); no perf cell worse by > 2 %, handshake p50/p95 not worse. Fail-closed tests: nil
  exporter, pin mismatch, resumed session with a stored leaf, driver error → TCP carrier, never stock QUIC.
- **Rules.** No new dependency; 高安全 uses persona QUIC or TCP once ON (before that, today's path, never weaker).

### P3 — Mirage: server identity chosen from an authenticated ClientHello · NEW (+ DESIGN15 I11) · 8 ew

- **Client authenticator** (both carriers, every persona, every relay-facing path): `client_random = n ‖ t`.
  - `k_dev = HKDF(rk, "cuven/mirage/v1")` (enrollment: from the code secret `k`); two subkeys `k_pf`, `k_mac`. No new
    QR key, nothing stored (C6).
  - `n` (16 B): `n[0] = AES_{k_pf}(n[1..15] ‖ 0)[0]`, the rest random. A per-key prefilter that stays uniform to
    anyone without the key.
  - `t` = first 16 B of `HMAC-SHA256(k_mac, "t" ‖ minute ‖ n ‖ SHA-256(ClientHello with client_random zeroed,
    truncated before the PSK binders))`: binds the whole hello, key shares included, so a valid token cannot be grafted
    onto a modified hello; binders are excluded because they depend on the random.
  - Chosen over the GREASE-ECH payload (ambitious P3): `client_random` is in every hello on both carriers and uniform
    by specification, while the ECH slot needs an unverified capture (does Chrome's QUIC hello carry 0xfe0d?) and a
    valid-point `enc` distribution. GREASE-ECH stays untouched persona data. Every relay without Mirage ignores the
    random's content, so the token is a no-op for old relays.
- **Relay router (before TLS).**
  - TCP: bounded peek (≤ 16 KiB, timeout) in `serveTCP`'s listener (`decoy.go:437`), parsed by `core/internal/tlshello`
    (fuzzed). Prefilter one AES block per key over the ≤ 256 keyring entries (`keyring.go:13`) and open enrollment
    codes, then the HMAC for survivors over minute ±2. Measured by the rule check: 2.4 µs per 256 AES blocks against
    61 µs for 256 HMACs.
  - QUIC: patch #10 taps Initial-level CRYPTO data in the server crypto setup before `tls.QUICConn` sees it (C9),
    decides once, then selects the `tls.Config` **and** the server transport parameters for that connection.
  - Valid and in-window → Cuven identity, **replayed or not**: routing never depends on replay state, so a forwarded
    captured hello cannot make the real client fail. The replayer still cannot finish TLS, and exporter-bound
    authorization, envelope keys and the replay cache stay mandatory after TLS. Anything else, including any parse
    error → decoy identity.
- **Shape S (same endpoint, one address).** The decoy identity is an in-process crypto/tls + h2/h3 server with the
  operator's ACME certificate for the decoy domain, serving the decoy; its QUIC side offers no datagrams, so probers
  never see C8's fixed residuals. Relay modes `-mirage off|compat|strict`. compat routes nothing and counts in memory,
  since start, which keyring keys were seen with a valid token. strict is offered by the installer (never a default)
  only when compat shows every key covered, both identities use the same key type (ECDSA P-256 today, `cert.go:55`,
  `acme.go:113-122`) and their encrypted first flights have equal length distributions: P4c on TCP and QUIC, plus
  Handshake-packet PADDING (patch #10) for the few EncryptedExtensions bytes the datagram parameter adds. While an
  enrollment code is open, strict behaves as compat, so a pre-Mirage app can still enroll during those minutes.
- **Shape T (twin endpoint, DESIGN15 I11).** A second address (IPv4, or IPv6 announced in `Cuven-Relay-X`) that the
  domain's DNS points to. Unauthenticated → raw 4-tuple splice to the owner's own origin web server, accepted only if
  at startup the origin's certificate covers the relay's configured ACME domain (no third-party origins). Authenticated
  → Cuven identity presenting the **same** ACME certificate, so flight lengths match by construction; the client
  checks the WebPKI name plus exporter-bound auth (never "a certificate vouched for by an rk MAC"). Reached by new
  domain QR codes only; the classic front on the QR address stays for saved codes. `acme-tls/1` is answered only while
  an order is pending.
- **Pin mismatch against a Mirage relay (EXP).** Finish TLS, send an ordinary `GET /`, close, retry with a fresh hello
  a bounded number of times, then the existing hard pin error; never an alert, nothing Cuven-specific before the pin
  succeeds. Setting the QR's `sni` to the decoy domain on a bare-IP code is an explicit installer choice with its
  trade-off stated (a blockable name where none was sent), never a default.
- **Coverage before strict:** TCP and QUIC carriers, enrollment over TCP (`enrollclient/dial.go:185`) and QUIC, the
  cuvenenroll router and mailbox routes, the relay speed-test routes.
- **Oracle.** (1) 10^5 tokens vs 10^5 captured Chrome randoms: byte uniformity, `n[0]` χ², discriminator AUC ≤ 0.51. (2)
  cuven-probe against strict relay, in-process decoy origin and a reference server: transcripts equal except `Date`,
  same close behaviour, timing KS p > 0.01 (n = 200 per probe). (3) Replayed vs fresh authentic hello: identically
  distributed server flights; the real client never fails because of a replay. (4) Forged, byte-flipped, stale
  (> ±2 min) and grafted hellos reach the decoy 100 %; flipping any hello byte changes nothing a prober sees in S strict.
  (5) ≤ 10 µs per hello with 256 keys; `go test -fuzz` on hello and Initial parsers, 10^8 executions, bounded
  allocation. (6) Compat gate: new client × old relay and old client × compat unchanged; old client × strict → decoy,
  documented; skew beyond ±2 min shows 「设备时间不准确」 (the envelope already allows only 90 s, `codec.go:45`).
- **Rules.** The pin (WebPKI in shape T) stays the client's only trust anchor; Mirage never authenticates the server.
  Separate session-ticket keys per identity; HelloRetryRequest tested; counters and replay cache in memory, bounded,
  never logged; 高安全 unchanged.

### P4 — Server persona: pre-authorization normalization and a length-coherent chain · UPGRADED (+ DESIGN15 I10) · 2.5 ew

- **(a) Decoy warning** at relay start when neither `-decoy-url` nor `-decoy-dir` is set (v1 A3). **ON now.**
- **(b) Stack persona (ON after oracle).** The relay runs Go crypto/tls + x/net + quic-go http3, the Caddy stack.
  Capture a reference Caddy built with the relay's Go version (learn only, no Caddy code) and align `Alt-Svc ma`,
  404 and static responses, idle and header timeouts, ALPN, curve preferences, the NewSessionTicket count (h3 via
  `QUICConn.SendSessionTicket`; TCP via the cuventls server hook, else a stated residual) and **pre-authorization**
  h2 SETTINGS and QUIC stream limits. Windows are raised only after authorization (QUIC MAX_DATA/MAX_STREAM_DATA; h2
  WINDOW_UPDATE through the h2lite server, P5b). Bound: unauthenticated connections × windows × streams ≤ today
  (`https3_relay.go:181`, `decoy.go:57-75`), else the unauthenticated cap drops. Fixed residuals stay (extended
  CONNECT, H3_DATAGRAM, max_datagram_frame_size; old clients need them), compared against a MASQUE-capable reference
  and hidden from probers only by Mirage. Retry under pressure stays (`https3_relay.go:160-162`). Carriers stay TLS
  1.3-only; only the decoy may offer 1.2. `Server: Caddy` only if the whole probe suite matches; otherwise Go's
  truthful default (no header).
- **(c) Length-coherent chain (EXP, with Mirage S).** Keep the pinned leaf byte-identical and append well-formed
  padding certificates after it (neutral names, ephemeral key, no SCT OID or any fabricated attestation), sized in
  memory at start and on renewal from the live ACME chain or a captured typical length. The client pins only
  `PeerCertificates[0]`: no regeneration, no re-scan, no stored data.
- **Oracle.** JARM-equivalent hash equal to the reference; zero differing deterministic fields in probe transcripts;
  padded chain DER length equal to the ACME chain's to the byte, and server first-flight lengths of both identities
  equally distributed on TCP and QUIC (KS p > 0.01, 1000 handshakes each); worst-case unauthenticated fill ≤ today;
  BENCH7 unchanged.

### P5 — Shape the unit the observer sees · NEW (+ DESIGN15 I1) · 8 ew

- **(a) QUIC packets (EXP, client flag `wire-shaping`, NEG `wsh` downstream).** Patch #11 `Config.PacketSizePolicy`
  pads 1-RTT packets with PADDING frames to persona or bucket targets on the datagram; several envelopes share a packet
  today (`packet_packer.go:693-730`), so per-envelope padding is partly invisible. Rules: targets quantize at least as
  coarsely as the 11 buckets, shown as H(payload | wire) ≥ today per direction (DESIGN12 §2.7 leak metric on outer
  packets); per-packet fallback to envelope buckets for the capsule path and any packet the hook cannot pad. Stage 1
  keeps DESIGN12 U1's envelope floor (shape benefit measured alone); stage 2 drops envelope padding only where the
  leak metric proves no loss. Honest floor: during downloads the smallest upstream packet is a tunnelled inner ACK
  (~170 B and up) against Chrome's ~40–60 B QUIC ACKs, and padding only grows packets, so the gate is "better than
  today" per direction and workload, never absolute parity (P7 attacks this floor).
- **(b) TCP records (ON after oracle).** `DynamicRecordSizingDisabled` from the persona: one line in chrometls, ON once
  P0 confirms Chrome writes full records; the relay keeps Go's ramp (what Caddy does). **h2lite** (`core/h2lite`,
  DESIGN15 I1): in-house HTTP/2 (SETTINGS, WINDOW_UPDATE, PING, GOAWAY, HPACK, CONTINUATION, PADDED) replacing
  `chrometls.NewHTTP2ClientConn` (`:157`) and the request in `wg/tcp_carrier.go:165-235`. The client sends the
  persona's exact first flight, controls record cuts through its writes, announces the persona's windows and raises
  the stream window with WINDOW_UPDATE once data flows (values matter only to a TLS-terminating observer, C3, and now
  cost nothing: DESIGN7's 8 MiB is kept). Relay h2lite
  server (EXP): one server for carrier and decoy so their first flights are identical, and announce-then-raise for
  P4b; x/net stays the fallback until green; under Mirage strict it only ever faces token-bearing hellos.
- **(c) First flights (EXP).** Pad the client's first flight (preface + SETTINGS + WINDOW_UPDATE + HEADERS;
  CONNECT-UDP HEADERS; early-probe capsule) to persona lengths with PADDED frames and QUIC PADDING; the relay's first
  response carries a random-length response header (stdlib, old clients ignore it). Scheduled by DESIGN15's single
  opening scheduler (`wg/opening.go`, I2), so it never stacks with morph, coalescing or cover startup.
- **Oracle.** P0 AUC ≤ 0.55 for the TLS-record-sequence group (first 64 KiB) and the first-flight group; QUIC
  packet-size group better than today with intervals; overhead per MB ≤ today's 3.96 % mean (shaping baseline) at
  equal leak; no perf cell worse by > 1 %; property tests (every wire unit in the target set, per-packet fallback).
  h2lite: interop matrix new × old at both ends, HPACK and CONTINUATION-flood fuzzing, unauthenticated memory ≤ today,
  throughput ≥ x/net in the BENCH7 cells.
- **Rules.** Envelope v3 unchanged. 高安全 and 智能: (a) only where its leak metric holds for that carrier and direction.

### P6 — Realistic connection lifetimes · NEW · EXP (强 first; 平衡 once perf-neutral; never at 关闭) · 3.5 ew

- **What.** Rotate the carrier connection (new source port, new CIDs, resumed TLS with a single-use ticket) at
  lifetimes drawn from the persona's distribution, preferably in idle gaps; under sustained load at most once per M
  minutes. Reuses install/retire (`wg/carriers.go:561-645`) and relay takeover (2 s overlap). **Patch #12 careful
  resume** (draft-ietf-tsvwg-careful-resume): seed cwnd and pacing from the retiring connection's measured BDP, in
  memory only; RTT differing > 2× → slow start. A client-side ledger keeps rotations, throttle trials and swaps under
  the relay damper so genuine recovery takeovers keep working. One scheduler with DESIGN15 I8 (a hop is the same
  connection on a new path; a rotation is a new connection); they never fire in the same minute.
- **Why.** An hours-long single UDP/443 flow is the clearest non-browser flow statistic (README 流量混淆 admits it).
- **Oracle.** Perf cell `rotate` (every 30 s under bulk): 60 s goodput ≥ 97 % of no rotation, no inner-TCP timeouts
  caused by swaps, reorder count 0. Lab: lifetime and volume KS against the persona; **cross-connection features**
  (concurrent connections to one IP:port, volume continuity across boundaries) added to the is-VPN battery, and
  rotation must not raise its score. The takeover damper never trips.
- **Rules.** Full pin and exporter authentication on every connection; no persistent state; 高安全 never changes
  carrier kind because of a rotation. "Per-flow policers lose state" is claimed only as experimental and unmeasured.

### P7 — Inner ACK thinning before encryption · NEW · ON after oracle (no crypto effect) · 1.5 ew

- **What.** In `mobile/engine.go` `writePackets` (`:515-540`), after `recordOutbound` and `flows.outbound`, before
  `tunnel.WritePacket`: drop a pure TCP ACK only if a later pure ACK of the same flow **in the same batch** (≤ 64
  packets) supersedes it, so nothing is delayed. Conservative: no payload; flags exactly ACK; no SACK and no option
  change except timestamps; same window; strictly lower ack in serial arithmetic; skip IP options, IPv6 extension
  headers, fragments and ECN-CE. In-house; the idea is learned from CAKE's ack-filter, no GPL code. Also called from
  `core/wg`'s memory-TUN path so the perf harness measures it.
- **Why.** Every inner ACK is a ≥ 192 B envelope today. Thinning cuts upstream packets and bytes on asymmetric
  cellular uplinks and moves the up/down packet ratio toward native QUIC.
- **Oracle.** Fuzz and property tests (never drops anything but a strictly superseded pure ACK, never reorders); perf
  down cells including new asymmetric-uplink cells: goodput ≥ baseline − 1 %, upstream packets −30 % in bulk download,
  inner retransmissions unchanged; validated against gVisor and a real Linux sender (CUBIC and BBR).
- **Rules.** Connection tracking and the 高安全 inbound filter keep their semantics; non-TCP is never touched.

### P8 — WireGuard rekey-rhythm masking · NEW, conditional · EXP · 1 ew (specified here, built by DESIGN15 WP-CMR)

- **Measure first.** DESIGN12's cover bench and the Lab periodogram on light and bulk traces; the bucket policy
  already lifts 1 in 4 of the 192 B envelopes to 256 B (`policy.go:43-52`). Build only if the Lomb–Scargle
  false-alarm probability of the 1/120 Hz peak is < 0.01 on either trace.
- **Machine.** Poisson-timed pairs (λ ≈ 1–2 per minute): one upstream envelope sized like an initiation, one downstream
  sized like a response, requested through a new cover Mix value (old relays clamp it to MixSmall, `cover/request.go`).
  Exempt from yield under load (rekeys happen under load), still inside the level caps. A built-in machine; cover stays
  a fixed component.
- **Oracle.** False-alarm probability > 0.05 afterwards; ≤ 2 KiB per minute.

### P9 — Apple-native HTTP/3 carrier · NEW · spike 2 ew, then EXP (build 8–12 ew)

- **What.** `NWConnectionGroup` QUIC (ALPN h3, datagram flow); pin in the verify block; exporter from
  `sec_protocol_metadata_create_secret_with_context` (label `EXPORTER-Cuven-HTTP3-WireGuard`, stream ID context,
  `connect_udp.go:65`); a minimal in-house H3 in Go (SETTINGS with extended CONNECT and datagrams, QPACK static table
  and literals, capsules, quarter-stream-ID datagrams) over batched byte pipes. The TCP fallback wears the safari-ios
  persona. The relay is unchanged. **Why:** the one iPhone fingerprint the OS keeps current; may lower NE memory.
- **Go/no-go.** Exporter bytes equal the relay's; pin mismatch fails closed; datagrams on iOS 17; X25519MLKEM768
  negotiated (else not used on that iOS); no OS persistence of tickets or NEW_TOKEN across launches (else resumption
  off); throughput within −10 % on a matrix subset; energy ≤ +10 %; NE peak memory ≤ today; P0 against safari-ios
  AUC ≈ 0.5. Transport parameters must match Safari per iOS release (a capture per release). It loses fork-only
  signals (patch 5 PacketsMissing, BBR); the throttle controller falls back to relay-reported loss.
- **Landing.** `CarrierHTTPS3Native`, explicit choice only; never in 高安全 until promoted; automatic only after the
  is-VPN battery shows it less separable than P2 on iPhone traces.

### R1 — QUIC handshake hiding (DESIGN15 I4) · research · hard-gated EXP · 4 ew

Bootstrap the Initial and Handshake packets as capsules over the open TCP carrier, inject them into the relay's quic-go
through a PacketConn wrapper under a unique synthetic address per authorized carrier (exempt from per-IP and Retry
admission), then migrate to UDP so only short-header packets appear there. **Hard gate, else dropped:** the bootstrap,
scheduled inside DESIGN15 I2, must show an encapsulated-handshake TPR no higher than today's TCP opening (it nests a
handshake inside TLS), and an allow-list emulator must not rate the Initial-less UDP flow worse than today. It hides
the QUIC fingerprint, not the SNI. Lands after P1, P2 and I2.

---

## 4. Module fit (SPEC11 §3: data only, signed, bounds never weaker, evaluated on device)

| Module | Payload | Bounds (refuse activation otherwise) | Evaluation |
|---|---|---|---|
| `fingerprint` (kind `params`) | persona spec: TLS and QUIC templates, transport-parameter order, CID and Initial policy, packetization, H2 first flight, UA, P5a size tables | closed grammar; TLS 1.3 only, AEAD suites only; X25519MLKEM768 first; no early_data; `psk_dhe_ke` only; ALPN h2/h3 only; extension allowlist (no record_size_limit, max_fragment_length …); semantic transport parameters equal the live config (#8); max_datagram_frame_size ≥ 1452 + framing; flow control ≥ Cuven's minimums; race delay and backoff in fixed ranges; size tables inside [min, max packet] and no finer than the buckets; ≤ 64 KiB | required: on-device loopback (exporter equal, pin mismatch refused, wrong stored leaf refused); descriptive: P0 scores as non-required cases |
| P8 machine | DESIGN15 `cover-machine` kind | DESIGN15 §5 | DESIGN15 |

- Built-in v1 of `fingerprint` = the first compiled chrome-desktop persona; with no module, behaviour is that build.
  In 高安全 an unverified module never runs. A persona holds no site, address or key.
- Fixed, never modules: the engines (fork patches, h2lite, cuventls), the Mirage authenticator and router, pinning,
  exporter binding, envelope v3, cover. Relay-side choices (Mirage mode, server persona) are relay flags.

---

## 5. Measurement

- **Lab scorecard rows (P0, pre-registered):** handshake groups (P1, P2), SNI-extraction parity (P2), token
  uniformity (P3), probe-diff and timing KS (P3, P4), server first-flight length (P4), record sequence and first flight
  (P5b/c), packet sizes with the leak metric (P5a), lifetime and cross-connection features (P6), up/down ratio (P7),
  rekey periodogram (P8), safari-ios parity (P9), encapsulated-handshake TPR (R1).
- **Perf** (`TestPerfMatrix`): every WP against the X0 baseline; new cells `rotate`, asymmetric uplink, capsule loss.
- **Compatibility gate (every WP):** the new client against relay binaries built from `caa0d38` and the last two
  release tags; old clients against the new relay; saved-QR enrollment; `wg/e2e_test.go`, `wg/failover_test.go`,
  `wg/enroll_e2e_test.go`.
- **Combined NE gate (with DESIGN12 and DESIGN15):** dirty memory, idle wakeups and CPU per MB with every EXP feature
  on at once and during two-stack transitions (utls + cuventls, x/net + h2lite): ≤ +4 MB dirty in total, zero new
  wakeups with features off, ≤ +5 % CPU per MB at 平衡.
- **Default-on rule.** Parity items proved offline (P1, P2, P4b, P5b, P7, the P3 client token) may go ON after their
  oracle with parity- or latency-only claims. Items whose evidence is a lab classifier or emulator (P3 relay modes,
  P5a, P5c, P6, P8, P9, R1, the q knob) stay EXP until an owner-run field A/B: on device, alternating arms, results
  shown locally and copied by hand. No telemetry.

---

## 6. Work packages (disjoint ownership) and order

Each shared file has one **steward**; other WPs put their logic in new files and send the steward a hook patch of a
few lines (the DESIGN15 §7 convention). DESIGN14 stewards `chrometls`, `wg/https3.go`, `wg/tcp_carrier.go`,
`h2_relay.go`, `https3_relay.go`, `decoy.go`, `replay.go`, `third_party/cuventls` and `third_party/quic-go`.

| WP | Items | Owns (steward of) | Hook patches sent to | Needs |
|---|---|---|---|---|
| **X0 LAB-FP** | P0 | `core/internal/advlab/{fingerprint,probe}/**`, `core/cmd/cuven-fpc`, `core/cmd/cuven-probe`, `core/testdata/personas/**`, new `core/internal/tlshello/extensions.go` | — | DESIGN15 WP-LAB core; DESIGN13 SEAM (tlshello move) |
| **X1 TLS** | P1 A/B, P5b record line, UA, `client_random` hook | `core/chrometls/**` (new `persona*.go`), `core/third_party/cuventls/**` | — | X0 captures |
| **X2 QUIC** | P2; fork steward (#7–#12, plus DESIGN12 N3's clock pin and DESIGN15 WP-CC's patch) | `core/third_party/quic-go/**` + `CUVEN.md` + `go mod vendor`, `wg/https3.go`, `cuventransport/connect_udp.go`, `cuvenenroll/enrollclient/dial.go` | `netpath/quic.go` (DESIGN15 WP-HOP): CID policy, per-socket demux | X0, X1 |
| **X3 H2** | P5b h2lite, P5c on TCP | new `core/h2lite/**`; `wg/tcp_carrier.go`, `cuventransport/h2_carrier.go`, `h2_relay.go`, `cuvenenroll/enrollclient/client.go` | `wg/opening_h2.go` (DESIGN15 WP-OPEN) | X0, X1 |
| **X4 MIRAGE** | P3 | new `core/mirage/**`; `cuventransport/decoy.go`, `https3_relay.go`, `https_relay.go`, `replay.go`; `cmd/cuven-wg-relay/flags_mirage.go` | `Cuven-Relay-X` items (WP-NEG); installer (WP-OPS); relay wiring in `main.go` (X5) | X1 hook, X2 #10, X0 probe suite |
| **X5 SERVER** | P4 | new `cuventransport/persona.go`; `cmd/cuven-wg-relay/cert.go`, `main.go`, `flags_persona.go` | `decoy.go`, `https3_relay.go` lines (X4); installer and README (WP-OPS, docs steward) | X0 |
| **X6 WIRE** | P5a, P5c on QUIC | new `cuventransport/wirepolicy.go`, `wg/wireshape.go` | #11 and the `https3.go` policy line (X2); `policy.go` (DESIGN12 N5); `wsh` bit (WP-NEG) | X2 #11 |
| **X7 LIFE** | P6 | new `wg/rotate.go`, `wg/rotate_ledger.go` | `carriers_race.go`, `carriers_supervise.go`, `netpath/quic.go` (WP-HOP); `carriers.go` (DESIGN12 N7); #12 (X2); single-use tickets (X1); `rot` bit (WP-NEG) | X2 #12 |
| **X8 ACK** | P7 | new `core/internal/ackthin/**` | `mobile/engine.go` (DESIGN13 SEAM); memory-TUN perf path (DESIGN12 N2) | — |
| **X9 NATIVE** | P9 | new `ios/Tunnel/NativeQUIC*.swift`, `core/wg/native_h3.go`, `core/mobile/native.go` | carrier switch in `PacketTunnelProvider.swift` (DESIGN13 EXT) | X2's `TLSSession` move |
| **X10 MOD** | `fingerprint` kind | new `core/modules/kind_fingerprint.go`, `modules/packages/fingerprint-*` | — | SPEC11 task #22 |
| **X11 BOOT** | R1 | new `wg/bootstrap_h3.go`, `cuventransport/bootstrap_relay.go` | opening scheduler (WP-OPEN) | P1, P2, DESIGN15 I2 |
| (DESIGN15 WP-CMR) | P8 | builds the machine from §3 | — | DESIGN12 cover bench |

**Order.** **Phase 0:** X0 (captures, baselines, oracle of the oracle); X5 warning; X1 record-sizing decision.
**Phase 1 (parallel):** X1 stage A, X2 #7–#9b, X3 client, X5 normalization (QUIC first), X8, X9 spike, X10 once task
#22 lands. **Phase 2:** X4 compat then strict (shape S), X6 (#11), X7 (#12), X3 relay server, P8 if gated in.
**Phase 3:** X1 stage B (cuventls), X4 shape T, X11 gate, X9 full build if go. Every item lands behind
ON-after-oracle, NEG, a relay flag, MOD or EXP; a failed experiment falls back to today's behaviour.

**Per-WP verification** (from `core/`): `gofmt -l .`; `go vet ./...`; `go test -race -count=3` on touched packages and
once `./...`; `go test -tags advlab ./internal/advlab/...` with the WP's scorecard rows; `CUVEN_PERF=1 go test -run
Perf ./wg`; the compatibility gate; for X2 also `go mod vendor && git diff --exit-code vendor`; for X3/X4
`go test -run '^$' -fuzz` on every parser (h2 frames, HPACK, ClientHello, Initial); for X9 the Swift harness (BRIEF8)
and an XCTest on device. **Effort:** ≈ 51.5 ew (P0 5, P1 10, P2 6, P3 8, P4 2.5, P5 8, P6 3.5, P7 1.5, P8 1, P9 spike
2, R1 4), plus 8–12 ew if P9 goes ahead; about 23 ew of it covers DESIGN15's handed items (I1, I3, I4, I10, I11).

---

## 7. Risks, field experiments, default states

- **Lab ≠ censor.** Every classifier figure is ours. Owner-run field A/B (persona QUIC vs stock on the owner's
  throttled network; Mirage strict on a probed network) before any lab-only item goes ON. **Half profile:** a Chrome
  hello on quic-go packets matches no population, so P1/P2 ship all-or-nothing per version.
- **Persona staleness.** Module updates outrun the App Store, not the censor; a 120-day drift alarm is a release
  checklist item, not a failing test. A signed bad persona is still bad: the loopback case and P0 gate it.
- **Fork maintenance.** quic-go grows to 12 patches; cuventls tracks Go; govulncheck is blind to both. `// Cuven:`
  markers, CUVEN.md procedures, a CI advisory check, a Go security-release watch.
- **Throughput.** Chrome's packet size may shrink the envelope ceiling (P2 gate ii); capsule windows may cost NE
  memory (P2 oracle); rotation costs a handshake (careful resume, perf cell).
- **Mirage.** Parser attack surface and CPU (bounded peek, prefilter, fuzzing; any parse error → decoy); old-client
  lockout in strict (coverage gate, enrollment window falls back to compat); clock skew (hint, ±2 min).
- **h2lite on the relay** is an internet-facing parser: EXP, fuzzed, flood-tested, x/net fallback; under Mirage strict
  only authenticated hellos reach it. **Stacked opening shapes:** one opening scheduler (DESIGN15 I2) and a gate on
  the composition. **Parroting:** `Server: Caddy` only with full probe parity. **Fixtures:** P0's capture rules, SNI
  rewrite and keylog absence checked per commit. **Coupling across four designs:** stewards and hook patches (§6).

| Item | State at release |
|---|---|
| P0 | developer only |
| P1 built-in v1 (chrome-desktop) | **ON** after oracle, all levels and modes; other personas EXP |
| P1 stage B (cuventls) | EXP per carrier → ON after its gates → utls removed |
| P2 QUIC engine | **ON** after oracle, all-or-nothing; SNI-straddling q **EXP**, default 0 |
| P3 client token | **ON** after oracle (1) (a no-op for old relays) |
| P3 relay compat / strict (S), twin (T), pin-mismatch browsing | **EXP**, operator opt-in; strict never a default |
| P4a warning / P4b normalization / P4c chain | **ON now** / **ON** after oracle / **EXP** with Mirage S |
| P5a packet shaping / P5c first flights | **EXP** |
| P5b record sizing, h2lite client / h2lite relay server | **ON** after oracle / **EXP** |
| P6 rotation | **EXP** (强, then 平衡) |
| P7 ACK thinning | **ON** after oracle |
| P8 rekey masking | built only if the baseline gate fires; **EXP** |
| P9 native carrier | spike → **EXP**, explicit choice |
| R1 handshake hiding | research; dropped unless its hard gate passes |

---

## 8. Still rejected (hazards, never effort)

- **Real ECH for inner-SNI privacy:** a single relay's `public_name` and IP expose the same information, it needs a
  shared CDN anonymity set the owner lacks, and real ECH is a rare-feature tell (the GFW blocked ESNI wholesale in
  2020). GREASE-ECH stays persona data; Mirage does not use the ECH slot (P3).
- **A standalone fragmenter, a junk datagram before the Initial, QUIC v2 to dodge v1 decryptors:** each sits outside
  the browser population. Only P2's parity packetization and the measured q knob remain.
- **A delay line at 平衡, cover under congestion** (the DESIGN7 throughput hazard; P5–P8 add no latency instead) and
  **constant-rate cover implied by 高安全** (battery and data hazard; DESIGN15 keeps a separate opt-in switch).
- **A5 as specified; salts, entropy and first-byte tricks, nested TLS (except R1 behind its gate), parrot gadgets,
  domain fronting, Conjure, Brutal, randomising the server's JARM; per-session random buckets outside DESIGN12's seam.**
- **Borrowing a third-party site, or splicing to a non-owner origin; SCT-like fabricated extensions; regenerating the
  certificate chain** (changes the pin and breaks saved QR codes).

---

## 9. README and privacy text (drafts; new paragraphs, figures filled at release)

- **握手特征:** 「HTTPS/3 和 TCP 通道的握手按实验室采集的 Chrome（版本 N）编译而成。我们自己的分类器区分它与真实 Chrome
  的结果为 AUC x。这只说明握手特征一致，未在真实审查或限速网络上验证，也不能应对按 UDP/443 整体限速，此时请使用 TCP 备用
  通道。默认的裸 IP 二维码不发送服务器名称。」
- **探测防护（实验性，服务器可选）:** 「开启 Mirage 后，没有设备密钥的探测者只会看到你配置的普通网站。严格模式下，不支持
  此功能的旧版 App 无法连接，所以只有在所有设备都已用新版连接过之后，安装脚本才会提供严格模式；有效的注册码存在期间仍按
  兼容模式处理。」
- **报文与时序（实验性）:** 「在 QUIC 包和 TLS 记录这一层调整大小，定期更换连接，并精简隧道内的纯确认包。只用我们自己的
  分类器测量过，对真实流量识别系统的效果未经验证。」 (ACK thinning, once ON: 「减少上行包数，测得结果见性能表。」)
- **服务器:** 「证书链长度对齐（实验性）：在原证书之后附加中性的填充证书，证书指纹不变，已保存的二维码继续有效。」;
  「主动探测多的网络推荐使用域名和真实证书，裸 IP 加指纹仍受支持；未配置伪装网站时服务器启动会提示。」
- **始终可见:** 「服务器 IP、总流量、每次会话时长和连接时间仍然可见。」
- **隐私页:** 「这些功能不保存网站、地址、密钥或流量内容：连接轮换、拥塞状态、Mirage 计数和重放缓存只在内存中。指纹模块只
  包含握手参数。实验室数据只来自开发设备访问公开网站，从不使用用户流量，也没有遥测。」
- **Never write:** undetectable, defeats the GFW or throttling, anonymous, "first VPN to …". Novelty wording stays in
  design documents. Recalled-from-memory facts (Chrome's QUIC values and chaos protection, ECH in Chrome's QUIC hello,
  max_datagram_frame_size, the GFW's QUIC reassembly mode, Russian ECH reports) stay out of the README until a P0
  capture or a paper re-read confirms them.

---

## Errata W0 (2026-12-02, ROADMAP16 wave W0, branch `wf16/w1-w0-contracts`)

ROADMAP16 §1 and `core/REGISTRY.md` win where they disagree with this design. File:line anchors below are re-based on
the W0 head `dd4623b` (stage 11 `9827cba` plus W0); every anchor of this document not listed here was checked and still points
at the same code.

**E1. Anchors re-based.**

| In the text | Now | What |
|---|---|---|
| `connection.go:3281` (C-list, quic-go) | `third_party/quic-go/connection.go:3290` | stage 11's patch 18 moved it |
| `https3_relay.go:172-183` (C8) and `:181` (P4) | `cuventransport/https3_relay.go:190` (`ListenEarly`) and `https3QUICConfig`, `:215-241`; the 128 KiB initial connection window is `:225`, constant `https3InitialConnectionWindow` `:65` | stage 11 moved the QUIC config into a function; with `-speed` windows grow only for an authorized upload (`allowStreamWindowIncrease`) |
| `https3_relay.go:157-206` (`serveHTTP3`) and `:160-162` (Retry) | `:175-212` (`serveHTTP3`), its QUIC config `:215-241`, and `:178-182` (the transport with `VerifySourceAddress`) | |
| `features.go:14-27, 110-130` and `:27` (L1) | `cuventransport/features.go:14-30`, `:168-188`, `:30` | stage 11 added the `speed` item; W0 the `NegBit` positions |
| `codec.go:147-182` (L2) | `cuventransport/codec.go:157-192` | W0 reserved kinds 5–7 above it |
| `decoy.go:399-443`, `:401`, `:437` (L4, P3) | `cuventransport/decoy.go:400-444`, `:402`, `:438` | |
| `mobile/engine.go` `writePackets` `:515-540` (P7) | `mobile/engine.go:641-681` (`writeFrom`) | P7's slot: see E2 |
| `core/exempt/internal/tlshello` (P0, P3) | `core/internal/tlshello` | moved by D13-SEAM in W0, as planned |

**E2. W0 seams this design hooks into.**
- **X8 / P7.** The ACK-thinning slot sits in `writeFrom` after `recordOutbound` and `flows.outbound`, before
  `tunnel.WritePacket` (ROADMAP16 decision 7), as `session.ackthin *ackThinner`, an empty placeholder type (now replaced: `*ackthin.Thinner`, landed off by default,
  实验性). Replace it
  with a **concrete** type from `core/internal/ackthin`: calling an interface with the batch moves `WriteBatch`'s
  packet array to the heap (one allocation per batch); `TestWriteBatchDoesNotAllocate` guards it.
- **X0.** `core/internal/tlshello/extensions.go` goes next to `Parse` and the new `ParseHandshake` (the handshake layer
  of QUIC CRYPTO data, shared with D13-QUICINIT).

**E3. Registry values and decisions that change this text.**
- quic-go patch numbers (`core/REGISTRY.md` §5): 7 client TLS driver, 8 transport-parameter program, 9 CID and Initial
  shape, 10 server CRYPTO tap, 11 PacketSizePolicy, 12 careful resume, **13 choreography (this text's "#9b")**, 14
  monotime pin (tag `sim`), 15 congestion-control bypass, 16 server TLS driver for cuventls, 17 fork log silence
  (landed in W0). Stage 11's stream-window hook, numbered 7 in CUVEN.md before W0, is **18**. "The fork grows to 12
  patches" (§7) is 18 or more.
- NEG bits: `boot` = 5 (R1), `wsh` = 9 (P5a), `rot` = 10 (P6). `Cuven-Relay` stays frozen (`v`, `tcp`, `takeover`,
  `cover`, `speed`); relay items only in `Cuven-Relay-X` (≤ 512 B); P5c's random-length header is `Cuven-Relay-P`.
- Labels: `cuven/mirage/v1` (P3's `k_dev`) is reserved; flip it to landed in the commit that first uses it.
- Module `fingerprint`: order 60, kind params, site both, cap 64 KiB.
- Matrix row `mirage` (Mirage) is reserved.
- Ledgers: DESIGN14's memory line 0.75 MiB; CPU 0.5 µs per packet at 平衡 (patch 11, wire policy, ackthin).
- Item ids carry the prefix: D14-P0…P9, D14-R1; D15-I1 = P5b (X3), I3 = P1 (X1, X10), I4 = R1 (X11), I10 = P4b (X5),
  I11 = P3 shape T (X4). The Mirage/Twin authenticator is P3's `client_random` token on both carriers; routing never
  depends on replay state.
- Owner decisions (DECISIONS.md): no lab devices, no second address or relay. Every item gated on a device check ships
  off or 实验性; Origin Twin (D-30) and chain mode are built only behind experimental flags with in-process tests.
  Local captures may use the container's Chromium (Playwright), described as Chromium, never as branded Chrome.
