# DESIGN15 v2 — Learning from Private Relay, MASQUE and modern proxy protocols, built in-house

Owner's ask (verbatim): 「学习Relay和其他代理协议的优点和长处」. Revised under PRINCIPLES.md (2026-12-02):
build it ourselves, choose the better option even when it is far more work, attempt what nobody has built, but never
weaken fail-closed, 高安全模式, compatibility, privacy, the ~50 MB Network Extension (NE) budget or honest claims, and
prove every gain with an oracle. v1 selected for least effort; that criterion is withdrawn. Hazards found by the v1
studies and by the rule check (things that break connectivity, leak, weaken security, backfire against detection or
cannot be measured) still bind. Code references are to `/home/user/cuven-vpn` at `caa0d38` (paths under `core/`
unless noted). DESIGN12 and DESIGN13 do not exist yet; DESIGN14 v1 and SPEC11 §3 were read.

Tags. **NEG** negotiated (Cuven-Client / Cuven-Relay-X) · **MODE** a user or relay setting · **MOD** a SPEC11 module
version · **EXP** labelled 实验性, off by default. **ON** = default-on once its oracle passes. ew = engineer-weeks.

---

## 0. Changes from v1

| v1 | v2 | Status |
|---|---|---|
| A1 naiveproxy padding with copied constants | **I1** in-house HTTP/2 engine (h2lite, handed to DESIGN14) + **I2** flight morphing to the relay's own decoy and inner-handshake coalescing | UPGRADED |
| A2 cover machine "because the shaper is near-useless" | **I5** Cuven Machine Runtime on client *and* relay, **I6** adversarial machine search on VPN-detection objectives, **I7** on-device stealth self-check. The premise is corrected (C1) | UPGRADED + NEW |
| A3 port hopping via a new QR field and a port-range listener | **I8** key-derived IPv6 AnyIP + IPv4 REDIRECT hopping, a new connection ID per hop, mechanism-inferring controller; no QR field, no new socket | UPGRADED (v1 broke two product rules) |
| A4 ACME by default; REALITY as research | **I10** pre-authorization server normalization (ON) + **I11** Origin Twin, owner-origin REALITY-class borrowing for TCP and QUIC (EXP). ACME is recommended, never forced | UPGRADED |
| A5 uTLS refresh cadence | **I3** signed `fingerprint` module + in-house `cuventls` stage 2 (handed to DESIGN14) | UPGRADED |
| "Two-hop: skip (owner = operator)" | **I13** split-provider chain mode, zero client change | REVERSED (rejected only for effort) |
| "PQ inner WireGuard: skip" | **I12** PQ forward secrecy per layer: hybrid envelope KEM on raw UDP, in-house WireGuard PSK rotation | REVERSED |
| "Endpoint diversity: research" | **I8** + **I9** sealed endpoint bulletin | REVERSED |
| — | **WP0** Adversary Lab (one harness with DESIGN14's WP-ORACLE); **I4** QUIC handshake hiding (hard-gated); **I14** circuit-breaker tunnel congestion control | NEW |

Dropped from the ambitious proposals after the rule check (rule violations or false premises, never effort): DATAGRAM
packing patch (quic-go v0.66 already packs, `third_party/quic-go/packet_packer.go:693-740`); `-twin-classic=false`
(breaks old clients); a length-padded twin certificate (the pin is the leaf DER hash, `chrometls.go:36`, so it breaks
saved QR codes); "PQ mandatory in 高安全" (智能 is default and contains 高安全, README:335-341); per-device hop
addresses (a cross-network device identifier); per-day bulletin names, git-hosted bulletins and rk-only bulletin
sealing; a once-a-minute self-check timer; owner browsing traces as lab references.

Factual corrections to v1 (verified in code):
- **C1** The shaper eval was misread: lower accuracy is better, 0.5 = indistinguishable (`shaping/README.md:27-31`).
  Neural 0.6847 beat bucket 0.9993 against size-only classifiers on a synthetic target. True limit: size-only,
  synthetic, untested against timing/flow classifiers. The cover machine is justified by timing and volume.
- **C2** "Parity on active probing" was overstated: before authorization the relay shows fleet-wide values: h2
  `MaxConcurrentStreams=16` and 8 MiB windows (`h2_relay.go:40-45`, `decoy.go:40`), QUIC 16 bidi streams / 64 KiB /
  128 KiB (`https3_relay.go:172-183`), Go's single NewSessionTicket.
- **C3** Inner WireGuard is already PQ-resistant while the per-client PSK stays secret (`scripts/vps/cuvenctl:557-582`,
  `wg/tunnel.go:502`). The gap is PQ *forward secrecy* after a later QR, keychain or VPS-disk compromise.
- **C4–C7** QR parser rejects unknown keys (`cuvenpayload/payload.go:464`); `Cuven-Relay` > 256 B makes old clients
  drop all features (`features.go:27,110-130`); the QUIC Initial carries Go/quic-go fingerprints decryptable by any
  observer (`wg/https3.go:108-138`, RFC 9001 §5.2); migrated sockets stay open (`netpath/quic.go:17`, MaxPaths=6).

---

## 1. Product statement (plain words)

Cuven runs **WireGuard end-to-end** inside a metadata-free XChaCha20-Poly1305 **v3 envelope** (`codec.go`,
`envelope_v3.go`), carried by **HTTP/3 CONNECT-UDP** (RFC 9298) or **TLS 1.3 + HTTP/2 on TCP-443** with a Chrome
ClientHello, to the owner's own relay with a probe-resistant decoy, a client-budgeted bidirectional cover engine, a
measured QUIC-throttle controller and key-blind enrollment. This plan takes the strengths of Private Relay (knowledge
separation), MASQUE (standard wire shape), REALITY/Trojan (real-origin probe answers), Hysteria (endpoint agility, and a
congestion-control lesson), naiveproxy (opening-flight padding), DAITA/maybenot (machine-driven cover), Mullvad and
Rosenpass (PQ PSK rotation) and Tor PTs/Psiphon (endpoint churn), and rebuilds each in Cuven's own code.

**What it will claim, once each oracle passes:** byte-level parity of handshake and server fields with named
references (offline-provable); fewer setup round trips; PQ forward secrecy on each layer under one PQ assumption
(ML-KEM-768); split hosting-provider visibility in chain mode. **What it will not claim:** undetectability, defeat of a
real censor, or anonymity. Everything whose only evidence is a lab classifier or an emulator ships **实验性**, off by
default, until an owner-run field A/B exists. Novelty wording ("first", "nobody does") stays in design documents.

| System | Operator sees | Probe answer | TA defence | Endpoint agility | PQ |
|---|---|---|---|---|---|
| **Cuven today** | IP + dest (one VPS) | decoy; Go-stack pre-auth fields (C2) | cover engine + size policy | TCP failover, source-port move | hybrid outer TLS; static PSK |
| **Cuven after v2** | split across two providers (I13, EXP) | normalized (I10) / real origin (I11) | CMR machines, searched against is-VPN (I5-I7) | key-derived hops, bulletin (I8-I9) | PQ-FS PSK rotation (I12) |
| Private Relay | split ingress/egress | n/a | shared egress IP | Apple fleet | hybrid TLS |
| REALITY / Trojan | server sees dest | real (borrowed) site | none (Vision trims TLS-in-TLS) | none | per TLS |
| Hysteria 2 | server sees dest | auth-gated masquerade | none (Brutal is a tell) | blind 30 s port hops | per TLS |
| naiveproxy | server sees dest | real Caddy | first-flight random padding | none | per TLS |
| Mullvad DAITA/PQ | server sees dest | silent WG | maybenot machines | multihop | ML-KEM+McEliece PSK |
| Tor PTs | 3 hops | obfs4 silence / churn | padding + circuit mixing | bridges, Snowflake | per transport |

---

## 2. What Cuven already does at or above the field (kept, corrected)

- **Wire metadata:** no cleartext version/type/length; 90 s in-AEAD timestamp, kind byte, replay cache, per-IP and
  per-prefix admission (`codec.go:43-45`, `replay.go`, `relay.go:146-160`). Strict superset of SS-2022. Kept.
- **Session binding:** path `HMAC(key)[:12]`, bearer `HMAC(key, exporter)`, envelope key `HKDF(key, EKM)`
  (`keyring.go`, `connect_udp.go:43-82`). Kept; every new item below keeps the exporter binding.
- **Probe resistance:** decoy with ~1 h unauthenticated hold and bounded memory (`decoy.go:57-75`). Kept, but C2 is a
  real residual that I10/I11 remove.
- **Carrier agility and congestion control:** measured QUIC→TCP failover (`carriers_throttle.go`); NewReno default,
  BBR opt-in, Brutal rejected (`third_party/quic-go/CUVEN.md` patch 4). Kept; I14 is a new opt-in candidate, BBR
  stays as its comparator.
- **No 0-RTT.** Kept; I2(b) saves the round trip without replayable early data.
- **Enrollment:** key-blind, exporter-bound (`cuvenenroll`). Kept; I12b and I13 reuse its helper.
- **Clean-room HY2 client** (`hy2/`). Kept; HY2 port hopping stays low priority.

---

## 3. Components

Ownership follows the split proposed by the rule check: **DESIGN15 owns traffic analysis and mechanics** (I2, I5-I9,
I12-I14 and the Lab core); **DESIGN14 owns fingerprint and probe resistance** (I1, I3, I4, I10, I11). Items handed to
DESIGN14 are specified here because they are this topic's lessons; if DESIGN14 v2 does not adopt one, it returns to
this document's work-package list unchanged. No code is written for a handed item until the split is confirmed.

### 3.1 Carrier padding and the opening flight

**I1 — h2lite: in-house HTTP/2 engine for the TCP carrier** · UPGRADED · ON after oracle · owner DESIGN14 · 4 ew
- *Learned from* naiveproxy (padding needs control of every frame). x/net cannot pad from a Transport/Handler, control
  record coalescing (`chrometls.go:150-156` already fights it) or announce one window before authorization and raise
  it after. RFC 9113 §6.1 PADDED frames are standard, so client→relay padding works against old relays.
- *Build* `core/h2lite`: SETTINGS, WINDOW_UPDATE, PING, GOAWAY, HPACK, CONTINUATION, PADDED. Relay: either a full
  server that also serves the decoy, or peek-and-replay of the client's first flight into h2lite or net/http.
- *Integration* replaces `chrometls.NewHTTP2ClientConn` (:157), `wg/tcp_carrier.go` request (165-235), the carrier
  path in `h2_relay.go` serveStream (:65). x/net stays as fallback until green; both count in the NE gate.
- *Oracle* interop matrix new×old both ends; Chrome first-flight frame parity (SETTINGS, WINDOW_UPDATE, flags);
  **carrier and decoy connections indistinguishable by the server's first flight**; HPACK/CONTINUATION-flood fuzzing;
  unauthenticated memory ≤ today under a maximal load; throughput ≥ x/net in the BENCH7 matrix.
- *Supersedes DESIGN14 A5:* announce Chrome's exact SETTINGS/WINDOW_UPDATE, then raise the stream window with a normal
  WINDOW_UPDATE once data flows: full parity at every level without giving up DESIGN7's 8 MiB throughput.
- *Not claimed:* pseudo-header order (encrypted, unmeasurable); only record lengths are wire-visible.

**I2 — Flight morphing and inner-handshake coalescing** · NEW · (b) ON, (a) EXP · owner DESIGN15 WP-OPEN · 4 ew
- *(a) Morph.* For the first N records / ~2 s, shape record sizes and directions toward "Chrome loads this relay's
  decoy". The relay measures its own decoy (or, in I11, its origin) at start and sends a compact size template (≤2 KB)
  in a capsule after authorization, memory only. Before the first template, the built-in `flight-profile` module is
  used, varied per relay by `HMAC(pin || host, "cuven/flight")` so the fleet shares no single template. The relay
  advertises `morph` only when it has a plausible target (a configured decoy and a WebPKI or twin certificate); a
  bare-IP self-signed relay with an empty 404 gets no morph, and the UI says so. At cover level 关闭 the budget is
  zero and morph is off.
- *(b) Coalescing.* Put the WireGuard initiation in the same flight as the request: on HTTP/3 behind today's early
  Probe capsule (RFC 9298 §5 optimistic body, `wg/https3.go:189-272`); on h2 in the request body (today nothing is
  written before the response headers). Relay order stays *authorize → read body → forward*; it may hold the 200 for
  the WireGuard response at most 5 ms, never longer (cookie load or revoked keys must not stall authorization).
  Coalescing is RFC-legal client behaviour; it is sent to any relay only if the interop matrix proves old relays
  (caa0d38 and the last two releases) accept it exactly as today, otherwise only to relays remembered in memory as
  `cw=1`.
- *One opening scheduler* (`wg/opening.go`) owns the first seconds of every carrier: morph, coalescing, cover startup
  (`cover/params.go` StartupPeriod 1 s), I4 bootstrap and I12 KEM placement go through it, so they never stack into a
  new shape. All morph bytes are charged to the cover credit budget (`cover/budget.go`).
- *Integration* new `wg/opening.go`, `opening_h3.go`, `opening_h2.go`; `wg/bind.go` (hand the pending initiation to
  the carrier writer); relay `cuventransport/flight.go` (template measurement, bounded hold); hook lines in
  `https3.go`, `tcp_carrier.go`, `https3_relay.go`, `h2_relay.go` are landed by those files' stewards (§7).
- *Oracle (Lab)* opening-classifier AUC, Cuven vs Chrome→decoy: today ≈1.0, target ≤0.65; encapsulated-handshake
  detector (Xue et al. 2024) TPR lower than today; `open_ms` drops by ≥1 RTT (BENCH7: 5.5 RTT h3, 4.5 RTT TCP);
  EMD of the opening size histogram to real HTTP/3 references.
- *Landing* NEG `morph`, `cw`; MOD `flight-profile` v1 built in. (b) ON after interop + perf oracle, claimed only as
  "one fewer round trip". (a) EXP until an owner-run field A/B.

### 3.2 Cover machines

**I5 — Cuven Machine Runtime (CMR)** · UPGRADED · built-in v1 ON, new machines EXP · WP-CMR · 5 ew
- *Learned from* DAITA/maybenot (machines as data). Our own Go interpreter, not their Rust.
- *Build* a bounded machine language in `core/cover`: ≤32 states, events (data sent/received, timer, burst start/end,
  carrier up, cover sent), actions (pad to size, inject cover from a distribution, delay ≤20 ms only at 强, block until
  event), distributions (Rayleigh, uniform, log-normal, geometric, ≤256-bin empirical), counters. Today's FRONT
  (`front.go`), AGF/WTF-PAD (`agf.go`), blunting (`blunt.go`) and keepers become **built-in machines v1**. The neural
  size policy (DESIGN12) becomes one "size source" a machine may call; its "never run unshaped" rule stays.
- *Relay half:* the client sends the machine definition in-band (≤4 KB) in a Cover envelope with a **new flag bit**
  (the existing request bit stays clear, so old relays drop it instead of misparsing); the relay validates it with the
  same validator and spends **only credit the client granted** in-band, capped by `-cover-max-mbps`. "The client holds
  the only budget" (README:386-388, `cover/budget.go`) stays true.
- *Constant-rate regime:* burst-quantized (pad each active burst to a multiple of L packets at one of a few rates),
  a **separate opt-in switch** 「恒定速率掩护（实验性）」, never implied by 高安全 or 智能; under load it steps up a rate
  level at once and never queues >20 ms (DESIGN7 removed queueing; cover yields under load, `obfuscation.go:479`).
- *Integration* new `cover/interp.go`, `machine.go`, `validate.go`, `builtin_v1.go`; hooks in `wg/obfuscation.go`
  (234-300); `cuventransport/cover_relay.go`, `cover_codec.go`; `cm=<16 hex>` digest in Cuven-Client; MOD
  `cover-machine`.
- *Oracle* **golden-trace equivalence:** with one seed, built-in v1 reproduces today's FRONT/AGF/blunting schedules
  byte for byte. New machines: Lab attacker accuracy (CUMUL, k-FP, DF, is-VPN) against bytes, latency p50/p99 and CPU
  per MB; a replacement must Pareto-dominate the built-in level it replaces on held-out data; the constant-rate regime
  must show a stated WF-accuracy cut with **no is-VPN increase** under a throughput and battery ceiling.
- *Honest limit* 「实验性流量分析缓解（纵深防御，非绝对）」. Machines are public; the adversary can adapt.

**I6 — Adversarial machine search on VPN objectives** · NEW · candidates EXP · WP-SEARCH · 5 ew + compute
- *Build* `core/cmd/cuven-machine-train`: trace-driven simulation plus in-house evolutionary multi-objective search
  (NSGA-II style) over CMR machines against the Lab battery. Objectives: (i) is-VPN (HTTP/3 browsing vs Cuven flows),
  (ii) app-activity class, (iii) website fingerprinting, (iv) the idle ~120 s WireGuard rekey cadence README:398
  admits. **Hard constraint: (i) never worsens**, whatever the other gains. Shares `shaping/train`,
  `shaping/internal/detmath`; outputs `cover-machine` packages whose eval cases are held-out attacker scores (SPEC11
  CompareCard).
- *Oracle* deltas with seeds and confidence intervals (a gain inside the noise is not "better"); a meta-attacker trained
  on traces with machine switching gains nothing; on-device battery/CPU gate.
- *Rules* inputs are public datasets (licences recorded; some WF corpora are research-only) and lab traces, never user
  or owner traffic; machine choice is per network or session, **never per activity**, with a test that the choice is not
  a function of activity class.

**I7 — On-device stealth self-check** · NEW · EXP, display only · WP-SELFCHECK · 1.5 ew
- *Build* a ~30-float feature vector from aggregates `wg/stats.go` already keeps, scored by the Lab's is-VPN
  classifier shipped as a small `selfcheck` model module (≤64 KB, DESIGN12 format). Computed **only while 诊断与安全 is
  open**, on the app's request; no NE timer. The vector stays in NE memory and is dropped when the page closes; only the
  score is shown or copied.
- *Oracle* score correlation ≥0.9 with the Lab on replayed traces (agreement with our model, nothing more); ≤1 ms per
  evaluation; a test asserts zero wakeups while the page is closed.
- *UI* 「流量特征自检」: score, trend for this page session, active machine; 「本机分类器的估计，不代表审查系统的判断」.

### 3.3 Endpoint agility

**I8 — Endpoint hopping with mechanism inference** · UPGRADED · EXP, MODE default off · WP-HOP · 5 ew
- *Learned from* Hysteria (hop the endpoint) and RESEARCH7 (blind hopping fails against per-IP cuts; users want
  "check before hopping").
- *(a) IPv6 AnyIP:* the installer adds `ip -6 route add local <prefix>/64 dev lo`; the existing `[::]:443` UDP/TCP
  sockets accept on the whole /64. Hop address i = prefix ‖ `HMAC(hs_epoch, "hop" ‖ i)[:8]`, where `hs_epoch =
  HKDF(relay TLS private key, "cuven/hop" ‖ UTC-day)`: relay-wide (all devices share it, so it identifies no device),
  stable across restarts with no new storage, sent in Cuven-Relay-X, kept in client memory only. Traffic stays on
  UDP/443, where HTTP/3 is plausible.
- *(b) IPv4 range:* iptables/ufw/firewalld (the backends the installer supports, `cuven-install.sh:1175`, not nftables)
  `REDIRECT` of an opt-in UDP range to :443, never 51820; advertised as `hr=a-b`. Cloud security groups are opened by
  hand (stated).
- *(c) Scanner silence:* firewall rules on non-primary addresses and range ports drop ICMPv6 echo, TCP, other UDP ports
  and long-header QUIC (first-byte bit match before the redirect); short-header packets with unknown connection IDs are
  dropped by quic-go silently (no StatelessResetKey is set). A scan finds only 443 on the QR address.
- *(d) Client:* each hop is a real QUIC path via netpath AddPath/Probe/Switch, so **every hop has a fresh DCID**
  (RFC 9000 §9.5). Hop sockets keep `SyscallConn` (DF, PMTUD, GSO, ECN, PKTINFO), unlike `SwapConn` (`netpath/swap.go`,
  1280 B cap). Abandoned paths release their OS socket through a releasable conn per Transport, which lifts the
  MaxPaths cap (C7). Each hop address is tested and disabled for the session if it fails (on-link /64s without NDP
  proxy break AnyIP silently; the installer warns).
- *(e) Controller:* hopping becomes a remedy tier in `carriers_throttle.go` between the source-port change and the
  TCP A/B. Which remedy helped yields an in-memory per-network estimate: per-flow / per-port / per-address / QUIC-only /
  none, which picks the minimal remedy next time and shows as 「限速方式推断（估计）」.
- *Integration* new `netpath/hop.go`, `netpath/release.go`, steward of `netpath/quic.go`; `wg/carriers_throttle.go`,
  `carriers_supervise.go`, `carriers_race.go`; `cmd/cuven-wg-relay/flags_hop.go`; installer and cuvenctl via WP-OPS;
  MOD `throttle` v2 (hop interval 60-600 s, ≤5 hops per carrier).
- *Oracle* emulator per mechanism (per-5-tuple bucket, per-port, per-destination-IP, QUIC-only): correct minimal
  remedy in ≥95/100 randomized runs within 60 s (an emulator figure, described as such); clean paths lose ≤5 %
  goodput; pcap: no DCID on two 4-tuples, secondary addresses silent to a scanner; max datagram 1452 kept; CPU/MB not
  worse.
- *Honest limit* no help against whole-IP or whole-/64 blocking; a hop pattern can itself be observed.

**I9 — Sealed endpoint bulletin (endpoint churn)** · REVERSED · EXP, MODE default off · WP-BULLETIN · 3 ew
- *Learned from* Psiphon obfuscated server lists, Snowflake churn. The only real answer to IP blocklisting.
- *Build* `cuvenctl endpoint add|rotate` **on the VPS** (which holds the per-device rks, N5) emits one sealed object per
  device: AEAD under `HKDF(rk, "cuven/bulletin")`, listing endpoints, `seq`, `issued`, `expires` (≤30 days), padded to
  1 KiB. The owner's computer **signs** each object with the offline Ed25519 module key (SPEC11 §3.2 trust; rks never
  leave the VPS) and **uploads** it, overwriting in place, to the R2 module source (not git: history would keep the
  relay's address history forever). Object name `HMAC(rk, "cuven/bulletin-name")[:16]`, fixed per device.
- *Client* fetches only when every endpoint has failed for N minutes **and** 「失联时获取新地址」 is on; resolves the
  host only through the built-in DoH preset at built-in addresses (never system DNS; 高安全 forbids plaintext lookups
  before connecting, README:329); verifies signature, expiry and `seq` (in-memory highest), decrypts in memory, races
  the endpoints. The pin plus rk still authenticate the relay, so a new endpoint must present the same certificate.
  It may offer a user-confirmed update of the stored server address (replaces, adds no storage).
- *Integration* new `core/bulletin`, `cuventransport/keyring_bulletin.go`, `wg/endpoints.go` (an endpoint source
  hooked into `carriers_race.go` by WP-HOP), `core/mobile` via WP-APP, cuvenctl via WP-OPS, `modules/README.md`.
- *Oracle* netns: block the QR IP, the client reaches the new IP within T s; tampered, replayed, expired, unsigned and
  rollback bulletins rejected; a network-call audit test proves no fetch while the switch is off.
- *Honest limit* defeats static blocklists, not a censor watching the user's own traffic; R2 sees the fetching IP
  (named on the privacy page). Requires the R2 source (SPEC11 "later").

### 3.4 Real-origin borrowing and the server fingerprint (handed to DESIGN14)

**I10 — Pre-authorization server normalization** · NEW · ON after oracle · owner DESIGN14 · 1.5 ew
- Announce a declared mainstream target's h2 SETTINGS and QUIC stream limits before authorization; raise windows only
  after (h2 WINDOW_UPDATE via I1; QUIC MAX_DATA/MAX_STREAM_DATA). Match the NewSessionTicket count (h3:
  `QUICConn.SendSessionTicket`; TCP needs the cuventls server hook or stays a stated residual).
- **Bound:** (unauthenticated connections × windows × streams) ≤ today (`https3_relay.go:181`, `decoy.go:57-75`), or
  lower the unauthorized cap; h2 at 100 streams keeps `decoyBodyBudget`.
- **Fixed residuals:** extended CONNECT, H3_DATAGRAM, `max_datagram_frame_size` stay (old clients need them); compare
  against a MASQUE-capable reference, not "zero diffs vs nginx".
- ACME is **recommended where the network actively probes, never forced**; bare IP + pin stays first-class.
- *Oracle* probe-diff: zero differences on declared fields; worst-case unauthenticated fill test; BENCH7 unchanged.

**I11 — Origin Twin: owner-origin REALITY-class borrowing for TCP and QUIC** · UPGRADED · EXP · DESIGN14 · 6 ew
- *Learned from* REALITY/Trojan, rebuilt without borrowing third-party sites and extended to QUIC.
- ClientHello authentication: TCP `legacy_session_id = nonce16 ‖ HMAC(k_ch, nonce ‖ minute ‖ client_random ‖ SNI)[:16]`,
  QUIC in the client random (needs I3 stage 2); `k_ch` from rk; ±2 min window; replay cache (`replay.go`).
  The relay peeks the first record/Initial with an in-house parser: valid → Cuven TLS; anything else → the raw 4-tuple
  is spliced to the owner's origin.
- **Separate endpoint only** (a second IPv4, or an IPv6 learned in-band), announced in Cuven-Relay-X; the classic
  front on the QR address stays. Reached only by new domain QR codes with WebPKI (the twin presents the same ACME
  certificate as the origin, so flight lengths match without padding and no pin breaks). Never accept a certificate
  "authenticated by an rk MAC" (any device holder could impersonate the relay).
- **Owner only:** `-twin-origin` accepted only when its SNI equals the relay's own ACME domain; the origin is a
  mainstream web server on loopback or an owner server (third-party exception, reason: the point is a genuine
  mainstream stack). `acme-tls/1` answered only while an order is pending. Replay race: the twin's ServerHello and record
  pattern must equal the origin's for the same ClientHello (cuventls server hook). A skewed-clock client is spliced,
  fails closed on the certificate, retries the classic front.
- *Oracle* probe-diff relay vs origin over all probes (timing KS p>0.05), including "replayed authenticated hello vs
  the origin's reply to the same hello"; splice limits under load; bounded like the decoy, no logging.
- *Honest limit* while the classic address answers, it still shows the Go stack; full benefit needs a new address
  and new QR codes.

### 3.5 Handshake fingerprint (handed to DESIGN14)

**I3 — One in-house hello pipeline and a signed `fingerprint` module** · UPGRADED · DESIGN14 · 2 + 6 ew
- *Stage 1 (ON after oracle):* merged with DESIGN14 A4 into one atomic `fingerprint` module from one captured Chrome
  build: TLS hello, QUIC transport parameters/version list/Initial packetization, h2 opening frames, User-Agent.
  Validator: TLS 1.3, ExportKeyingMaterial works, pin enforced, ALPN h2/h3, X25519MLKEM768 offered first, no suite or
  group outside an allowlist. Capture from a fresh profile against a lab server; strip tickets and PSK identities.
  The 120-day drift alarm is a release-checklist warning, not a calendar-failing test.
- *Stage 2 (EXP per carrier, then ON):* `core/third_party/cuventls`, an in-house fork of Go 1.26 crypto/tls (~20k
  lines) with the `crypto/internal/fips140/*`, boring, godebug and `internal/cpu` imports replaced by public
  `crypto/hkdf`, `crypto/mlkem`, `crypto/ecdh`, `crypto/cipher`, `crypto/aes`, plus a ClientHello template hook and the
  **server hooks I10/I11 need** (ticket count, ServerHello parity), which a client-only uTLS cannot give. Ships only
  after DESIGN14 A1 (uTLS UQUIC) and once byte parity, the full crypto/tls suite, BoGo-style interop and a Go-release
  security watch exist; uTLS (~29k vendored lines) is then removed.

**I4 — QUIC handshake hiding (QUICstep-style)** · NEW · hard-gated research, EXP · DESIGN14 · 4 ew
- Bootstrap the HTTP/3 carrier's Initial/Handshake packets as capsules over the open TCP carrier, inject them into the
  relay's quic-go through a PacketConn wrapper under a **unique synthetic address per authorized carrier** (exempt from
  per-IP and Retry admission), then migrate to UDP so only short-header packets appear there.
- **Hard gate, else drop:** the bootstrap, scheduled inside I2's morph, must show an encapsulated-handshake TPR no
  higher than today's TCP opening (it nests a TLS handshake inside TLS, the critique's hazard), and an allow-list
  emulator must not classify the Initial-less UDP flow worse than today. It removes the QUIC Initial fingerprint only,
  **not SNI** (the TCP hello still carries it), so after I3 its marginal value is small. Lands after I2 and I3.

### 3.6 Post-quantum forward secrecy (one PQ assumption, every layer)

On HTTPS carriers the envelope key already inherits PQ forward secrecy from the hybrid TLS exporter, so no envelope
change is made there (it would only add a ~1.2 KB/1.1 KB opening signature). The gaps are raw UDP (static envelope
key, no forward secrecy at all) and the inner WireGuard against anyone who records *inside* the outer TLS (a relay
front's hosting provider, hop A in I13) and later obtains the static PSK.

**I12a — Hybrid envelope key schedule v4 on raw UDP** · REVERSED · EXP (part of the PQ mode) · WP-PQ · 2 ew
- New envelope kinds `PQInit`/`PQAck` (old relays reject unknown kinds, `codec.go:237-251`; **never** inside
  Probe/ProbeAck, whose payload must equal TokenSize, `codec.go:241-244`): X25519 + ML-KEM-768 from the Go standard
  library (allowed exception; FIPS 203). `k = HKDF(rk ‖ ss_x25519 ‖ ss_mlkem, "cuven/v4")`; 1216 B / 1120 B fit one
  envelope each. Gives raw UDP forward secrecy for the first time. 智能 does not use raw UDP (README:338).
- *Integration* `codec.go`, `envelope_v3.go` (v4 schedule), new `cuventransport/pq_raw.go`, hook in `relay.go`.
- *Oracle* KATs for the combiner; codec fuzzing; interop with old relays: a rejected `PQInit` must not trip their
  admission or replay penalties, and no PQAck → today's behaviour unless the mode demands PQ, then fail closed with a
  clear notice.

**I12b — In-house WireGuard PSK rotation (Rosenpass/Mullvad class)** · REVERSED · EXP MODE · WP-PQ · 4 ew
- Over an HTTPS carrier, on a key-derived relay route (`routes.go` RouteHandler, new `routes_pq.go`; no new socket),
  the client sends an ML-KEM-768 key and a proof `MAC(DH(device static, server static), ek ‖ EKM)`. The relay forwards
  to the root enrollment helper (`cmd/cuven-wg-relay/enroll_helper.go`), which verifies, encapsulates and derives
  `PSK' = HKDF(ss ‖ static PSK ‖ dh, "cuven/pq-psk")` (static PSK = zeros for a peer without one), sets it on that one
  peer **through a pipe** (`/proc/self/fd/3`, as `store/wireguard.go:101-130`), never a temp file, never `showconf`;
  SaveConfig stays absent. The client sets PSK' via IpcSet (`wg/tunnel.go:502`) and re-handshakes. PSK' lives only in
  kernel and NE memory. Rotation per carrier connect and every 2 h; the KEM exchange is placed by the opening scheduler
  inside a cover episode, never as a bare pair.
- *Revert (outside the tunnel being rekeyed):* `pqe=<epoch>` in Cuven-Client; the helper restores the static PSK on a
  mismatch or when the peer's latest handshake is >5 min old; the **client** falls back after two failed handshakes or
  5 s and re-runs rotation; enrollment snapshots `wg show preshared-keys` before every syncconf and re-applies rotated
  keys after (`store/wireguard.go:104` would otherwise revert them). Helper: 1 rotation/min/peer, bounded
  concurrency, fuzzed request parser. One peer per device (two devices on one peer would revert each other).
- *Fail-closed* only when the user turned on 「后量子前向安全（实验性）」: user traffic waits for the PSK' handshake.
  Never made mandatory through 高安全/智能.
- *Oracle* Tamarin/ProVerif model in CI (test tool, not shipped): PSK' secrecy and key confirmation under QR compromise,
  extended for I13; chaos runs killing NE/helper/relay at every step and running syncconf mid-rotation: a working
  handshake ≤10 s after any single fault in 1,000 runs; NE memory/CPU per rotation.

**I12c — HQC (code-based) in-house** · research only. No shipping and no "assumption diversity" claim before FIPS 207,
KATs, constant-time checks and external review; until then an in-house primitive counts as "clearly worse".

### 3.7 Two-hop separation

**I13 — Split-provider chain mode** · REVERSED · EXP, server MODE · WP-CHAIN · 5 ew
- *Learned from* Private Relay: separate who sees the client IP from who sees destinations. The threat is the hosting
  provider (full memory/disk/network visibility, compellable), which v1 missed.
- *Build* relay A (provider/AS X) gets upstream kind "chain": one authenticated, **pinned** Cuven HTTPS carrier per
  client session to relay B (AS Y), using the client's own carrier code through a thin facade `core/carrierdial` (no
  move of DESIGN14-owned files). B forwards to its loopback WireGuard (`relay.go:57` unchanged on B). WireGuard is
  client↔B; A holds no WireGuard keys. QR codes keep pointing at A; migration moves the WireGuard server private key to
  B and deletes it on A, so saved QR codes work; A advertises `hops=2` for display. Enrollment and I12b requests route
  A→B; the helper runs on B and verifies the client↔A exporter A reports.
- *Integration* `cuventransport/relay.go` (upstream kind), `relay_hub.go`, new `cuventransport/chain.go`,
  `cmd/cuven-wg-relay/flags_chain.go`, installer two-host mode via WP-OPS.
- *Same-AS check* against a bundled public prefix-to-AS snapshot, offline (third-party data: registry data cannot be
  built in-house; never query an API with the owner's IPs). On a match, refuse unless overridden; the claim downgrades.
- *Oracle* two netns relays: pcap on A's egress shows only B, on B's ingress only A; a test asserts A holds no
  WireGuard key; a test that a compromised A cannot replay or retarget enrollments; latency ≤ RTT(A,B)+2 ms;
  throughput ≥90 % of single hop. Fail closed: A→B down means nothing egresses.
- *Honest claim* splits provider visibility: A knows the device (rk) and its IP, B knows destinations. It does not
  resist timing correlation by an observer of both hops, and one user has no anonymity set.

### 3.8 The congestion-control lesson from Hysteria

**I14 — Circuit-breaker tunnel congestion control** · NEW · EXP, relay flag + NEG · WP-CC · 4 ew
- Brutal is unfair and detectable (FOCI 2025); the outer controller is the binding limit (BENCH7: 6.6-17 Mbit/s vs
  350-710 inner; 1.47 s probe p99 at 1 % loss / 200 ms). Packets carrying **only inner WireGuard Data DATAGRAMs** skip
  the outer cwnd, are sent Not-ECT and **stay paced**; cover, keeper, probe, capsule and stream traffic stay under
  cwnd. An RFC 8085 §3.1.10 circuit breaker cuts the rate on sustained loss above X % for Y s. Never a fixed rate.
- *Honest:* this deviates from RFC 9298 §6, RFC 9484 §10 and RFC 9221 §5.4 (inner traffic cannot be proven
  congestion-controlled); it behaves like plain WireGuard over UDP plus a circuit breaker.
- *Integration* one new quic-go fork patch (ackhandler/congestion, `// Cuven:`, CUVEN.md), option threaded by the
  `https3_relay.go`/`https3.go` stewards, `flags_cc.go`. NewReno stays default; BBR is the comparator.
- *Oracle* BENCH7 goodput and probe delay; Jain fairness vs a Cubic flow ≥ bare WireGuard's; the FOCI loss-response
  detector labels it responsive; circuit-breaker test with an unresponsive inner flood; the throttle controller makes
  no more false TCP switches or migrations in the thr7-exp scenarios.

---

## 4. Still rejected (rule violations, backfire or unmeasurable; never effort)

- **Brutal or any fixed-rate controller** — unfair and threshold-detectable (FOCI 2025).
- **Salamander / random-looking UDP, first-byte/entropy/salt obfuscation** — fires the GFW fully-encrypted rule (Wu et
  al. 2023, Ex5), drops the decoy, worse under allow-list QoS.
- **AmneziaWG junk** — fights a bare-WireGuard fingerprint Cuven never exposes; adds a meta-signature.
- **A nested TLS layer** — the encapsulated-handshake signature (Xue et al. 2024); I4 survives only behind its gate.
- **Borrowing third-party sites (classic REALITY), domain fronting** — abuse, ethics, SNI/IP mismatch; fronting is dead.
- **Middle-hop "mixing" claims, per-destination IPv6 egress** — no anonymity set; trackers aggregate by /64.
- **Our own Noise/WireGuard replacement, VMess-style bespoke crypto** — clearly worse than audited WireGuard.
- **A generic pluggable-transport framework** — I1-I4 and I8 cover the need inside ~50 MB.
- **TUIC 0-RTT** — replayable. **Per-device hop addresses, rk-only bulletins** — linkable or forgeable (§3.3).

---

## 5. Module fit (SPEC11 §3: data only, signed, bounds never weaker, eval-gated)

| Module kind | Payload | Bounds | Evaluation | Items |
|---|---|---|---|---|
| `cover-machine` (new) | machine definitions | ≤32 states; events/s cap; delay ≤20 ms; padding ≤ level credit cap (`params.go`); ≤64 KB; deterministic per seed | golden v1 equivalence; held-out attacker scores; is-VPN never worse | I5, I6 |
| `flight-profile` (new) | opening size template | ≤ +X % bytes in first N records; each record ≥ unmorphed size; open time ≤ today | opening AUC, open_ms | I2 |
| `throttle` v2 | + hop parameters | interval 60-600 s; ≤5 hops/carrier; SPEC11 ranges unchanged | emulator cases per mechanism | I8 |
| `selfcheck` (new) | small classifier | ≤64 KB; loads in the DESIGN12 runtime | agreement with Lab cases | I7 |
| `fingerprint` (DESIGN14) | hello/QUIC/h2/UA set | complete handshake; PQ group first; exporter + pin work | byte audit | I3 |

Fixed built-ins, never replaceable by a module: envelope v3/v4 schedule, ML-KEM combiners, PSK rotation protocol,
chain mode, ClientHello authentication, the CC patch, pinning, exporter binding, fail-closed. A module can never
remove PQ, the pin or the budget rule. Kind validators live in `core/modules` (WP-MODKINDS, after SPEC11 task #22).

---

## 6. Measurement

**WP0 — Adversary Lab** (`core/internal/advlab`, build tag `advlab`, test-only, never linked into the NE; CLI
`core/cmd/cuven-advlab`). One harness with DESIGN14's WP-ORACLE: DESIGN15 owns the core and the passive battery,
DESIGN14 owns the fingerprint and probe suites inside it. 5 ew.
1. **Traces:** recording conns in `wg/e2e_test.go` and `perf_*_test.go` (CUVEN_PERF=1): time, direction, wire size,
   TLS record boundaries, QUIC packet type; a netns + tcpdump mode for real wire traces.
2. **Passive battery (in-house Go):** CUMUL, k-FP random forest, a DF-style 1D-CNN on the `shaping/train` code, an
   is-VPN flow classifier (duration, up/down ratio, bursts, idle cadence, rekey autocorrelation), an opening-sequence
   classifier (first 30 records), Xue et al. 2024 encapsulated-handshake detector, GFW fully-encrypted exemption rules
   (`gfwpaper`), the FOCI 2025 loss-response detector, JA4/JA4-QUIC and an RFC 9001 Initial decryptor (DESIGN14 suite).
3. **Active probe-diff (DESIGN14 suite):** ~40 probes vs relay and reference; deterministic-field diff + timing KS.
4. **References:** scripted visits to a **published list of public sites** from a fresh browser profile on a lab
   machine; sizes, directions and relative times only (no IPs, SNI, absolute times, tickets or PSK identities); the
   list is committed next to the traces. The owner's personal traffic is never an input. Public datasets are training
   and evaluation input only, licences recorded.
5. **Emulators:** policer, shaper, loss, blackout (thr7-exp, perf harness), allow-list QoS.
6. **Scorecard:** `advlab/scorecard.json`, a named metric and threshold per component; fixed seeds, thresholds with
   confidence-interval margins, results kept per commit as CI artifacts; CI fails on regression.

**Combined NE gate** (with DESIGN12/14): dirty memory, idle wakeups/s and CPU per MB measured **with every EXP feature
on at once** and during transitions where two stacks are linked (x/net + h2lite, uTLS + cuventls). Targets: ≤ +4 MB
dirty in total, zero new wakeups with features off, ≤ +5 % CPU/MB at 平衡.

**Default-on rule:** parity items proved offline (I1 frames, I3, I10 fields, I5 v1 equivalence, I2(b) round trips)
may go ON after their oracle with parity- or latency-only claims. Items whose evidence is a lab classifier or emulator
(I2a, I4, I5 new machines, I8, I11, I14, I13 performance) stay EXP until an owner-run field A/B: on-device, alternating
arms, results shown locally and copied by hand. No telemetry.

---

## 7. Staged parallel work packages (disjoint file ownership)

Each shared file has exactly one **steward**; other WPs write their logic in new files and send the steward a hook
patch of a few lines. Relay flags go in per-WP files (`cmd/cuven-wg-relay/flags_*.go`) registered once by WP-NEG.

| WP | Items | Owns (steward of) | Depends on |
|---|---|---|---|
| **WP-LAB** | WP0 core + passive battery | `core/internal/advlab/{trace,capture,classify,emulate,scorecard}`, `core/cmd/cuven-advlab`, `testdata/advlab/` | — |
| **WP-NEG** | negotiation for DESIGN14 and 15 | `cuventransport/features.go`, `features_test.go`, `cmd/cuven-wg-relay/flags.go` registry | — |
| **WP-PQ** | I12a, I12b | `codec.go`, `envelope_v3.go`, `keyring.go`, new `pq_raw.go`, `routes_pq.go`; `wg/tunnel.go`; `cmd/cuven-wg-relay/enroll_helper.go`; `cuvenenroll/store/*` | NEG |
| **WP-CMR** | I5 | `core/cover/**`, `wg/obfuscation.go`, `cuventransport/cover_relay.go`, `cover_codec.go` | LAB (oracle) |
| **WP-HOP** | I8 | `core/netpath/{quic,hop,release}.go`, `wg/carriers_throttle.go`, `carriers_supervise.go`, `carriers_race.go`, `flags_hop.go` | NEG |
| **WP-OPEN** | I2 | new `wg/opening*.go`, `wg/bind.go`, `cuventransport/flight.go` | NEG, LAB; I1 for (a) |
| **WP-SEARCH** | I6 | `core/cmd/cuven-machine-train` | LAB, CMR |
| **WP-SELFCHECK** | I7 | new `wg/selfcheck.go`, `wg/stats.go` | LAB, DESIGN12 runtime |
| **WP-CC** | I14 | its quic-go patch (number assigned by the fork steward), `flags_cc.go` | LAB |
| **WP-CHAIN** | I13 | `cuventransport/relay.go`, `relay_hub.go`, new `chain.go`, `core/carrierdial`, `flags_chain.go` | NEG, PQ (model) |
| **WP-BULLETIN** | I9 | `core/bulletin`, `keyring_bulletin.go`, `wg/endpoints.go` | SPEC11 R2 source |
| **WP-MODKINDS** | §5 kinds | `core/modules/kind_{covermachine,flight,selfcheck,throttle2}.go` | SPEC11 #22 |
| **WP-OPS** | installer/cuvenctl for I8, I9, I13 (+ DESIGN14 docs) | `scripts/vps/cuven-install.sh`, `scripts/vps/cuvenctl` | HOP, BULLETIN, CHAIN |
| **WP-APP** | UI for I7-I9, I12, I13 | new `core/mobile/experimental.go`; Swift 实验性功能 page and 诊断与安全 cards | SPEC11 pages |
| DESIGN14 WPs | I1, I3, I4, I10, I11 | stewards of `chrometls`, `wg/https3.go`, `wg/tcp_carrier.go`, `h2_relay.go`, `https3_relay.go`, `decoy.go`, `replay.go`, `netpath/capsule.go`, `third_party/cuventls` | — |

**Order.**
- **Phase 0 (parallel):** WP-LAB, WP-NEG, WP-PQ (I12a); DESIGN14: I10 QUIC part.
- **Phase 1:** WP-CMR (v1 equivalence first), WP-HOP, WP-OPEN (I2b); DESIGN14: I1, I3 stage 1.
- **Phase 2:** WP-OPEN (I2a), WP-PQ (I12b), WP-CC, WP-SEARCH, WP-SELFCHECK, WP-MODKINDS, WP-APP.
- **Phase 3:** WP-CHAIN, WP-BULLETIN; DESIGN14: I3 stage 2, I11, I4 gate.
- Every item lands behind NEG, MODE, MOD or EXP; a failed experiment falls back to today's behaviour.

**Negotiation budget (WP-NEG).** New clients always send three fixed-width items, so Cuven-Client keeps one length
per client version (~95 B, well under 256): `x=<16 hex>` (capability/request bits: pad, morph, cw, cm, pqr, boot, ch,
hop, tcc), `cm=<16 hex>` (machine digest, zeros = built-in), `pqe=<8 hex>` (PSK epoch). Old relays ignore unknown keys
(`features.go:110-130`). `Cuven-Relay` is frozen; relay items go only in the new `Cuven-Relay-X` (≤512 B, read only
by new clients): `x`, `hs` (hop secret), `he`, `v6p`, `hr`, `hops`, `cg` (cover grant). Anything sent before a relay
header is seen (I2b) needs the interop matrix or an in-memory record.

**Per-WP verification.** `gofmt -l .`, `go vet ./...`, `go test -race -count=1` on touched packages and once
`./...`; `go test -tags advlab ./internal/advlab/...` with the WP's scorecard rows; `CUVEN_PERF=1` matrix for WP-OPEN,
WP-HOP, WP-CC, WP-CMR; old-relay/new-client and new-relay/old-client e2e (`wg/e2e_test.go`, `failover_test.go`,
`enroll_e2e_test.go`); saved-QR enrollment; Swift harness per BRIEF8 for WP-APP. Effort: DESIGN15 ≈ 50 ew, handed to
DESIGN14 ≈ 23.5 ew (I3 stage 2 and I11 dominate), I12c research extra.

---

## 8. Risks and the field experiments required

- **Lab ≠ censor.** Every classifier result is ours. Mitigation: held-out sets, meta-attacks, CI margins, and the
  owner-run field A/B before any default-on of I2a, I4, I5 machines, I8, I11, I14.
- **Stacked new shapes.** Morph, coalescing, cover startup, KEM exchange and bootstrap could compose into a novel
  opening. Mitigation: one scheduler (`wg/opening.go`) and the opening-classifier gate on the composition.
- **Fork maintenance.** quic-go patches and `cuventls` stop receiving upstream fixes automatically; govulncheck is
  blind. Mitigation: `// Cuven:` markers, CUVEN.md, a Go-release security watch as a release checklist item.
- **Root helper surface (I12b).** A new request type to a root process. Mitigation: rate limits, bounded concurrency,
  fuzzing, the formal model, pipe-only key handling.
- **Chain trust (I13).** A compromised A must not retarget enrollments. Mitigation: exporter MAC test, model extension.
- **Provider variance (I8).** On-link /64s and cloud security groups break hops silently. Mitigation: per-hop test,
  installer warning, documented limit.
- **Bulletin exposure (I9).** R2 sees the fetching IP; a forged bulletin could steer the client. Mitigation: opt-in,
  offline signature, pin + rk authentication, DoH preset only.
- **Non-responsive traffic (I14).** Mitigation: circuit breaker, cover/keepers under cwnd, EXP, throttle regression.
- **NE budget.** Two stacks linked during transitions. Mitigation: the combined gate; remove x/net and uTLS on success.
- **Header budget.** Mitigation: fixed widths, `Cuven-Relay-X`, the C6 regression test in WP-NEG.
- **Schedule.** ~75 ew in total. Mitigation: each item is independent behind its own flag; the Lab and negotiation
  come first so every later item is measurable on arrival.

---

## 9. README and privacy text (drafts; new paragraphs, not rewrites unless stated)

- **Rewrite README:341's last sentence:** 「加密仍由标准 TLS 1.3、QUIC 和 WireGuard 完成。开启「后量子前向安全（实验性）」后，
  Cuven Solomon 用标准 ML-KEM-768 密钥封装和标准 HKDF 组合为 WireGuard 定期更换预共享密钥，不使用新的密码学原语。各层的后量子
  保护都基于同一个假设（ML-KEM）。智能模式不隐藏下文列出的可观察信息。」
- **Correct the shaper wording (C1):** 「神经网络整形在合成目标上比桶填充更难被只看长度的判别器区分；它只改变长度，未针对时序和流量
  特征，也未用真实审查系统测量。」
- **实验性功能 (设置 › 隐私与流量 › 实验性功能):**
  - 端点跳跃: 「在服务器的 IPv6 地址段或端口段之间切换，应对按端口或按流限速。不能应对整个 IP 被封锁。跳跃地址只保存在内存中。」
  - 失联时获取新地址: 「所有地址都失败若干分钟后，经内置 HTTPS DNS 从所有者的存储（R2）获取签名的新地址。该存储会看到你的 IP。
    默认关闭。」
  - 后量子前向安全: 「每次连接和每两小时为 WireGuard 更换一次预共享密钥。开启后，在完成更换之前不放行流量。需要服务器支持。」
  - 恒定速率掩护: 「活动期间按固定档位填充流量，耗电和流量更多。不会让流量看起来不像 VPN。」
  - 握手隐藏 (only if I4 passes its gate): 「先经 TCP 完成 QUIC 握手再迁到 UDP。在部分网络上没有握手的 UDP 流本身可能少见。」
- **诊断与安全:** 「流量特征自检」 with 「本机分类器的估计，不代表审查系统的判断」; 「限速方式推断（估计）」; per-layer PQ
  status 「TLS · 信封 · WireGuard」.
- **Server (README deployment):** chain mode 「双供应商链路：入口服务器只知道你的 IP，出口服务器只知道访问目标。两家供应商合谋或
  同时观察两端时仍可关联，单个用户没有匿名集。」; Origin Twin 「仅指向你自己的网站；旧地址在保留期间仍显示原有特征」; ACME
  「主动探测多的网络推荐使用域名和真实证书，裸 IP 加指纹仍受支持」.
- **Privacy page:** nothing new is stored: hop sets, throttle estimates, flight templates, PSK', bulletins and self-check
  vectors live in memory only; the only new outbound host is the bulletin store, contacted only after opt-in and only on
  failure; lab inputs are public datasets and scripted visits to public sites, never user traffic.
- **Claims never to write:** undetectable, defeats the GFW, anonymous, quantum-proof, "first VPN to …".

### Sources
RFC 9000/9001/9113/9221/9298/9484/8085; Apple Private Relay overview (Dec 2021), APNIC 2023-01-25; REALITY
`github.com/XTLS/REALITY`, net4people/bbs#359; Hysteria 2 docs; naiveproxy; maybenot/DAITA; Mullvad quantum-resistant
tunnels; Rosenpass; Psiphon; QUICstep (PoPETs 2026); Xue et al. USENIX Sec 2024; Wu et al. USENIX Sec 2023; FOCI 2025
(Wang, Xue, Kumar); GFW QUIC SNI censorship (USENIX Sec 2025); Elmenhorst IMC 2021; OONI 2022; Panchenko (CUMUL);
Hayes & Danezis (k-FP); Sirinam (DF); Tamaraw. Code: `core/cuventransport/*`, `core/wg/*`, `core/cover/*`,
`core/netpath/*`, `core/shaping/README.md`, `third_party/quic-go/CUVEN.md`, `scripts/vps/*`, BENCH7, RESEARCH7.

---

## Errata W0 and v3 sync (2026-12-02, ROADMAP16 wave W0, branch `wf16/w1-w0-contracts`)

This block is DESIGN15's v3 sync (consistency audit R1): it applies ROADMAP16 §1 to this design. ROADMAP16 and
`core/REGISTRY.md` win wherever the text above disagrees. File:line anchors below are re-based on the W0 head `dd4623b` (stage 11
`9827cba` plus W0); every anchor of this document not listed here was checked and still points at the same code.

**E1. Anchors re-based.**

| In the text | Now | What |
|---|---|---|
| `https3_relay.go:172-183` (§2) and `:181` (I10 bound) | `cuventransport/https3_relay.go:190` (`ListenEarly`) and `https3QUICConfig` `:215-241`; the initial connection window is `:225`, constant `:65` | stage 11 moved the QUIC config into a function |
| `wg/tunnel.go:502` (§2, I12b `IpcSet`) | `wg/tunnel.go:521` | `preshared_key` line of the IPC config |
| `features.go:27, 110-130` (§2, §7) | `cuventransport/features.go:30`, `:168-188` | stage 11 added `speed`; W0 the `NegBit` positions |
| `codec.go:237-251` and `:241-244` (I12a) | `cuventransport/codec.go:247-261` and `:251-254` | W0 reserved kinds 5–7 above them |
| `obfuscation.go:479` | `wg/obfuscation.go:479` (unchanged) | |

**E2. v3 sync: names and handed items** (ROADMAP16 §1.1).
- Item ids carry the prefix: D15-I1…I14. Packages keep their names; **WP-MODKINDS is WP-KINDS** and owns
  `kind_{covermachine,flight,selfcheck}.go`. `kind_throttle2.go` is dropped: one `kind_throttle.go` (N8) gains
  optional fields (DESIGN12's minLost, plan and classifier; this design's hop parameters).
- Handed to DESIGN14, under DESIGN14's names: I1 = P5b (X3), I3 = P1 (X1, X10), I4 = D14-R1 (X11), I10 = P4b (X5),
  I11 = P3 shape T (X4, relay flag `-twin-origin`). "Twin" means only that shape.
- **I11's ClientHello authentication is void** (`legacy_session_id = nonce16 ‖ HMAC(k_ch, …)` and the QUIC variant).
  The Mirage/Twin authenticator is D14-P3's `client_random` token (`k_dev = HKDF(rk, "cuven/mirage/v1")`) on both
  carriers, and routing never depends on replay state.
- 「流量特征自检」 (I7) and DESIGN13's 「DNS 路径自检」 are separate items. With owner decision D-02 accepted, I7 ships as
  实验性, display only, with its interval and disclaimer, never a gate, on an integer sketch (site row ≤ 32 inputs,
  ≤ 2 layers, ≤ 1 ms, ≤ 64 KiB) in the extension's integer runtime (`core/tinynn`).
- README:362 (the 0.68 sentence) belongs to DESIGN12 §9: this design drops its rewrite. The lead is the one docs
  steward.

**E3. v3 sync: wire values** (`core/REGISTRY.md`; constants reserved in W0).
- `x=<16 hex>` bits: 0 never assigned (**`pad` is dropped**: padding is `shp` or `wsh`), 1 `morph`, 2 `cw`, 3 `cmr`
  (the bit; `cm=<16 hex>` stays the machine digest), 4 `pqr`, 5 `boot`, 6 `ch`, 7 `hop`, 8 `tcc`, 9 `wsh`, 10 `rot`,
  11 `shp`, 12 `prs`, 13 `rel`; 14–63 free (`cuventransport.NegBit`). `Cuven-Relay-X` items: `x`, `hs`, `he`, `v6p`,
  `hr`, `hops`, `cg`, `tw` (twin address). Anything sent before a relay header is seen (I2b coalescing, the P3 token)
  ships only after the matrix proves relays from `caa0d38` and the last two tags unaffected, else only to relays
  remembered in memory.
- Envelope kinds: `PQInit` = 5 (client → relay) and `PQAck` = 6 (relay → client), split so each fits a 1232-byte
  path; 7 is DESIGN12's `DataReport`. Today `validPayload` refuses all three in every version
  (`TestReservedKindsAreRefused`).
- Cover body flags: 0x01 request (today), 0x02 cover-machine definition fragment (seq/total header, ≤ 4 KiB
  reassembled; `cover.FlagMachineFragment`). No new Mix value: DESIGN14 P8 is a built-in CMR machine, and old relays
  simply never answer a fragment.
- Capsule types: 0x00 DATAGRAM only; flight-template and bootstrap capsules get values from X2 in the registry before
  first use; the TCP carrier carries the same capsules on its stream.
- quic-go patches: 15 is I14's congestion-control bypass and lands after 12 (careful resume); 4 (BBR) and 5
  (`PacketsMissing`) are unchanged; 17 (fork log silence) landed in W0; stage 11's stream-window hook is 18.
- Labels reserved: `cuven/flight`, `cuven/hop`, `cuven/bulletin`, `cuven/bulletin-name`, `cuven/bulletin-sig/v1`
  (with its own key id), `cuven/v4`, `cuven/pq-psk`. A literal that is not registered fails `TestLabelsRegistered`.

**E4. v3 sync: one owner per mechanism** (ROADMAP16 §1.5–1.7).
- **Cover** is a fixed engine (client-only budget, yield under load, caps, 20 ms delay cap, the CMR interpreter and
  its compiled validator); only machine definitions are a module (`cover-machine`: order 70, params, ext, 64 KiB). A
  client sends machines to the relay only as CMR data the compiled validator checks; they name DESIGN12 U1/U6/U7
  sources by built-in id and never carry tinynn files. `flight-profile`: order 80, 16 KiB; `selfcheck`: order 90,
  model, 64 KiB.
- **Delay**: one decision in `cover/delay.go` (`ReleaseSource`, WP-CMR), ≤ 20 ms, 强 only.
- **Carrier changes**: one arbiter in `wg/carriers_throttle.go` (WP-HOP); I8e's estimate is one of its inputs; the
  relay takeover damper (≤ 3 per minute) is a hard budget; a hop and a rotation never share a minute.
- **Openings**: one scheduler, `wg/opening.go`, for morph, coalescing, cover startup, D14-R1 bootstrap, the I12 KEM
  exchange and P5c first flights.
- **PQ demand**: only the new 「后量子前向安全（实验性）」 switch fails closed; 后量子加密 never fails against an old
  relay. I12a's "unless the mode demands PQ, then fail closed" means that switch.
- **Bulletin**: `core/bulletin` owns its outside-tunnel transport over `core/doh`'s dial-free framing; its URL derives
  from `ModulesSourceDefault`. Owner decision 5: module updates and bulletins come from GitHub for now; the R2 path is
  built but is not the default.
- **Not deployed** (owner decisions 3 and D-26/D-30): no second address, second relay or lab device. Chain mode (I13)
  and Origin Twin are built only behind experimental flags with in-process multi-relay tests, or deferred by the W6
  planner; device-gated items ship off or 实验性.
- **Ledgers**: DESIGN15's memory line 0.75 MiB; CPU 0.4 µs per packet at 平衡 (CMR events). One per-direction data
  report in `cover/budget.go` tags every non-payload byte by source; caps over today 关闭 0, 平衡 ≤ +4 %, 强 ≤ +12 %;
  Low Data Mode turns off morph, new machines, P6, P8 and hop probing.
- Matrix rows reserved: `pq-forward-secrecy` (后量子前向安全), `chain-mode` (链路模式), `tunnel-cc` (隧道拥塞控制); module
  row `cover-machine` joins when it registers. Every 实验性 switch lives on the 实验性功能 page (D-05).
