# Handoff from the edge track (anti-DPI relay and TCP carrier)

## X8 / D14-P7 — ACK thinning (精简确认包)

**State:** built, wired into the engine's slot, **off by default** (实验性). Its W2 gate (upstream packets −30 % in bulk
download, goodput ≥ −1 %) was not met everywhere in the container's labs (figures below), and the iOS-side batch size,
which decides the gain, can only be measured on a device.

**Go API (for `core/mobile/experimental.go`, WP-APP, same package `mobile`):**

```go
ackThinning.Store(on) // takes effect from the next connection (session); WireGuard carriers only, never HY2
```

No exported function is added by the edge track; the app track owns the exported switch it puts on the page.

**UI (实验性功能 page, one row):**

- Title: 「精简确认包（实验性）」
- Footnote: 「下载时把同一批里被后一个确认包覆盖的纯 TCP 确认包去掉，减少上行包数。不延迟、不改变顺序、不影响加密。只在
  实验室用 Linux 和 gVisor 测过：上行包数减少 0–34%，下载速度不变；对真实网络和识别系统的效果未经验证。下次连接时生效。」
- Default: off. Not offered for HY2 profiles (no effect there).
- Low Data Mode: no change (it only removes packets).

**Measured (container, not a device):**

| Lab | Cells | Goodput | Upstream packets per MB |
|---|---|---|---|
| Linux kernel sender and receiver, CUBIC and BBR (`internal/ackthin/lab_linux_test.go`, tag `ackthinlab`), median of 3 pairs, 8 s | 20 ms/100 Mbit, 60 ms/50 Mbit, 60 ms 5↑/50↓, each also with 200 µs per-batch service time | unchanged (−0.3 % … +0.0 %) | −4 % … −34 % (mean batch 1.3–2.3 packets) |
| gVisor client in the BENCH7 harness (`wg/ackthin_perf_test.go`) | HTTPS/3 clean, 60 ms/50 Mbit, asymmetric, 1 % loss | unchanged within noise | ≈ 0 %: gVisor already sends few ACKs and the batches are single packets |

**CPU (DESIGN14's 0.5 µs/packet line):** `Thin` costs 127 ns per packet typically and 353 ns in the worst case
measured, a batch of 64 flows (the scan is quadratic within a 64-packet window), on the 2.1 GHz build VM; both under
the line.

**Device gate (not run):** on the oldest supported iPhone, a 30 s download with the row on and off: 「本次连接」 upstream
packets and download speed; also the batch size the extension receives from `readPackets` during a download.

## X7 / D14-P6 — connection rotation (连接轮换)

**State:** built and wired, **off** (实验性). The supervisor's rotation timer (`core/wg/rotate.go`, hooked into
`carriers_supervise.go`) asks WP-HOP's arbiter for each rotation (`remedyRotate` / `causeRotation`: within the
relay's takeover damper, never in a hop's minute) and records it. **Gate not met:** the oracle (`TestPerfRotate`,
`CUVEN_PERF=1`) keeps 94.5 % (HTTPS/3) and 73.5 % (TCP) of no-rotation goodput against the 97 % line, with inner
retransmission timeouts at the swaps; it needs hs's quic-go patch 12 (careful resume) and a relay takeover that keeps
the old connection's in-flight data. The row stays unlisted until the gate passes.

**Go API (package `wg`, set from `core/mobile/experimental.go` through a one-line exported setter the app track adds
in `core/wg` or by asking edge for one):** `carrierRotation.Store(on)`; applies to tunnels started afterwards.

**UI row (实验性功能):**
- Title: 「连接轮换（实验性）」
- Footnote: 「隔一段时间（通常几分钟到几十分钟，优先在空闲时）换一条新的加密连接，避免一条连接持续数小时。每次轮换都重新完成
  完整的证书校验。只在实验室测过，对真实识别系统的效果未经验证；可能偶尔多一次握手的耗时。」
- Default off. Runs at 混淆强度 强 only (the core ignores the switch at 关闭 and 平衡 until the gate passes) and waits
  on a constrained path (Low Data Mode). Only the HTTPS/3 and TCP carriers rotate; never changes the carrier kind
  (高安全 unaffected). A failed rotation backs off from 30 s, doubling, up to 45 min.

## D14-P5c — first-flight padding (TCP carrier)

Part of the one switch 「报文与时序整形」 (ROADMAP16 decision 30): when that switch is on, also
`tcpFirstFlightPadding.Store(true)` (package `wg`); the relay side is the operator flag `-first-flight-padding`.

## X3 — h2lite on the TCP carrier

No UI. `tcpCarrierH2lite` (package `wg`) selects Cuven's own HTTP/2 for the TCP carrier (the wire bytes equal
x/net's, so it is not an experimental feature).

**Rule:** `tcpCarrierH2lite` and the relay's `-h2lite-relay` stay off until h2lite's TCP-carrier throughput is at
least x/net's in every BENCH7 TCP cell (`wg/perf_*_test.go` with `CUVEN_TCP_H2LITE=1` / `CUVEN_H2LITE_RELAY=1`
against the same run without), median of 3. Last run (edge, build VM): bulk download −6 % … +4 % against x/net across
the clean, 60 ms/50 Mbit, asymmetric and 1 % loss cells, within run-to-run noise but not yet ≥ in every cell; the
200 ms/20 Mbit cell is bimodal on both stacks (pre-existing), so it decides nothing until that is fixed.

## Relay operator flags (for WP-OPS, the installer)

- `-server-persona` (default on; `=false` restores the old stack values). Old-client change, for the lead to
  record: the relay's QUIC idle timeout becomes 30 s, so clients older than v0.2.0 (which announce 60 s) negotiate
  30 s instead of 60 s. quic-go halves their 25 s keepalive to 15 s against the 30 s idle, so an idle tunnel holds
  but tolerates about 15 s of lost keepalives instead of about 35 s. The gate `TestPersonaOldClientsHoldTheTunnel`
  (CUVEN_COMPAT=1, both released clients' QUIC parameters against the new relay, 45 s idle after the first WireGuard
  frame, clean path) passes. Run with the parameters, not the old binaries; no lossy-path variant was run.
- `-mirage off|compat|strict` (default off). Offer strict only after compat's log line
  「Mirage: N of M relay keys seen with a device token since start」 shows N = M, and say: 「严格模式下，不支持此功能的旧版
  App 无法通过 TCP 连接，但仍可用注册码注册新设备。」 QUIC is not covered until quic-go patch 10.
- `-pad-chain N` (实验性, `-tls-cert` relays only): N = the DER length of the decoy domain's CA chain.
- `-first-flight-padding` (实验性).
- `-h2lite-relay` (实验性): the relay's TCP carrier is served by Cuven's own HTTP/2 server (same SETTINGS as the
  persona reference).
- `-twin-listen ADDR -twin-origin HOST:PORT` (实验性, Origin Twin, needs `-acme-domain`): a second address the
  domain's DNS points to; devices with a Mirage token reach the relay there and everyone else reaches the operator's
  own website unchanged. The relay refuses to start unless the origin's certificate covers the domain, and unless
  the origin is a public address: every visitor reaches the origin from the relay's address, so a loopback or
  private origin would treat them as local (admin pages, localhost-only locations, per-address limits).
  `-twin-origin-private` accepts one anyway; `-twin-proxy-protocol` sends each visitor's address in a PROXY v2
  header (the origin must expect it). Installer copy: 「孪生模式：访客看到的是你自己的网站，设备照常连接。需要你已有一个
  使用同一域名证书、可从公网访问的网站；网站会看到所有访客都来自本服务器的地址，请勿把本服务器的地址加入网站的白名单或管理入口。」

## D17-A5 — TCP segments fitted to the carrier (TCP 分段适配)

**State:** the editor is built (`core/internal/synedit`, `*synedit.Editor`), **off**: nothing calls it until decide
wires the engine's `synedit` slot (REGISTRY §10) and its `Limits` accessor in `wg/carriers.go` over hs's patch 20
(`Conn.MaxDatagramPayload`). The perf gate (DatagramTooLarge injected at 1250/1300/1350 B, a download-only cell, a
netns cell) runs once those land; LEDGER with the switch on is a device gate (not run).

**UI row (实验性功能, 标准 only):**
- Row: 「TCP 分段适配」 — 「当前网络放不下完整的 HTTP/3 数据报时，新 TCP 连接改用较小的固定分段。网站可能因此看出你的网络允许的包长较小，并可能看出你在使用本功能。」
- What it covers (for the ⓘ): paths of at least 1280 bytes; when QUIC falls back to 1200-byte packets it cannot help.
- Locked in 高安全 and 智能: 「高安全模式和智能模式下不可用：网站可能从分段大小看出你的网络特征。」
- The privacy page says the same while the switch is on. Default off; promotion to on in 标准 only after one field
  A/B (D-31).

## DESIGN19 PROBE-E — operator counters and the operator A/B procedure

Relay features cannot use the app's 对比测试 (it compares client arms on one device). Before any relay feature is
promoted (persona options, Mirage strict, Origin Twin, `-h2lite-relay`, the PROBE-1 splice), the operator runs this
A/B on their own relay. D-31: no promotion without it.

**Counters.** `-operator-counters 127.0.0.1:9471` (with `-https3`; loopback only, off by default) serves totals since
the relay started, one `name value` line each, in memory only, with no addresses, keys or times:
`carrier_capsule_dropped`, `carrier_refused`, `carrier_relayed`, `carrier_sessions`, `carrier_too_early`,
`carrier_window_budget_full`, `decoy_requests`,
`mirage_valid`, `mirage_misses`,
`mirage_replays`, `twin_splices`, `twin_refused`. Read them with `curl -s 127.0.0.1:9471` (GET or HEAD only; at
most 4 connections at once, 5 s timeouts, no keep-alive, headers up to about 8 KiB: MaxHeaderBytes 4 KiB plus
net/http's 4 KiB slack). A restart resets them.

- `carrier_relayed`: sessions that passed at least one WireGuard frame each way, counted once per session (both
  carriers).
- `carrier_refused`: authorized carrier requests the relay refused: 409 (a second stream on a connection), 503
  (relay busy), a failed join or a codec error (both carriers).
- `carrier_sessions`: authorized sessions started (a session can start and never relay). An early (0-RTT) session
  counts once its handshake completes; a 425 counts in `carrier_too_early`, not `carrier_refused`. A TCP session
  counts once its 200 is flushed; a stream the client cancels before then is neither a session nor refused.
- `carrier_too_early`: early (0-RTT) carrier requests answered 425 (a nonce already admitted, or no room without
  evicting); the client redoes them in 1-RTT. Descriptive: whoever captured a device's early flight can drive it
  (R2), so it is kept out of `carrier_refused`.
- `carrier_capsule_dropped`: downstream DATAGRAM capsules the relay dropped because the client's stream window had
  no room, or because the capsule would have left more than max(64 KiB, 50 ms at cwnd/srtt) unsent on the stream
  (the backlog bound, lead decision 3; on once quic-go patch 22 is on dev) (HTTPS/3; an envelope too large for a
  DATAGRAM goes as a capsule). Descriptive: the throughput lab's
  measure of the PMTUD-phase loss, not an A/B decision metric.
- `carrier_window_budget_full`: HTTPS/3 connections (carrier sessions or speed test uploads) refused a receive
  window growth past today's 512 KiB because the relay's window budget was spent; once per connection. The budget
  is a quarter of GOMEMLIMIT when it is set, otherwise an eighth of the host's memory (the relay's cgroup limit,
  else physical memory: 64 MiB on a 512 MiB VPS, 128 MiB on 1 GiB), at most 256 MiB (R2; hostmem.go). Such a
  connection keeps what it has (at least today's 512 KiB) and may grow again once budget is freed. Non-zero means
  the budget is short for the carriers' bursts: more memory (or a GOMEMLIMIT) raises it, up to 256 MiB; a lower
  -max-peers only means fewer connections share it.

**Procedure.**
1. Arms: A is the relay as it runs today; B is A plus the one feature under test. Nothing else changes between
   arms (same host, version, keys, decoy, flags).
2. Before day 1, write down and never change: the margin δ, the largest loss of availability B may cost, as a
   fraction (for example δ = 0.02), and n, the number of day pairs (n ≥ 7). For Mirage features also δ_v, the
   margin for the valid share (for example δ_v = 0.02). For Mirage features, A runs `-mirage compat`: it counts
   tokens exactly as B does but routes nothing differently.
3. Schedule: n pairs of whole days, with one A day and one B day in each pair, in an order drawn by a coin flip per
   pair before day 1. Weekday effects and gradual trends then fall on both arms. Switch arms with a relay restart
   at the same local time each day.
4. Record: read the counters just before each daily restart (they reset with it) and write down every number with
   the date and arm. Nothing else is recorded.
5. Per day compute the availability share `s = carrier_relayed / (carrier_sessions + carrier_refused)`: of every
   authorized request, the share that relayed both ways (a session that starts and never relays counts against
   it).
   - A **B day** with no authorized request at all is a **failed day**: B stays off, whatever the other days show.
     B may have broken every device.
   - An A day with no authorized request is a dropped pair; extend the run by a pair, so n pairs are complete.
6. Per pair i compute `d_i = s_B,i − s_A,i`. Over the n pairs, take the mean d̄ and the standard deviation sd.
   Compute the one-sided 95 % lower bound `L = d̄ − t(0.95, n−1) · sd / √n`, where t(0.95, n−1) is Student's t
   (1.943 for n = 7, 1.895 for n = 8, 1.833 for n = 10, 1.761 for n = 15). Beside it, report the exact one-sided
   sign test on d_i + δ (H0: the median of d is at most −δ): the count k of pairs with d_i + δ > 0 out of the
   n' pairs where it is not 0, and the exact binomial p = P(K ≥ k) for K ~ Binomial(n', 1/2). It is a check that
   does not assume normal differences.
7. For Mirage strict and the Mirage origin, also per day the valid share
   `v = mirage_valid / (mirage_valid + mirage_misses)`, paired the same way into `L_v`. A B that sends devices to
   the decoy shows up here, while s, which counts only the devices that reached the relay, would not show it.
   Outsiders can raise `mirage_misses` on either arm; the random pairing spreads that over both.
   Origin Twin has no L_v. Its B arm counts every tokenless hello on the twin address in `mirage_misses` (site
   visitors, ACME, probers), which A, with no twin, never sees, so v is not comparable between the arms. Twin is
   decided on s, the `mirage_valid > 0` floor, and `twin_refused`.
8. Decide. B may be promoted only if:
   - `L ≥ −δ`;
   - for Mirage features: `mirage_valid > 0` on every B day, and `L_v ≥ −δ_v` (not for Origin Twin, step 7);
   - for Origin Twin or the Mirage origin: `twin_refused` is 0 on every B day (the splice bounds were never
     reached).
   Otherwise B stays off.
9. Descriptive only, never part of the decision: `decoy_requests`, `mirage_replays`, `twin_splices` and
   `carrier_too_early`.
   Outsiders can drive these. Report them beside the result as context (probe pressure, replays seen).

The counters count sessions and requests, not devices: one device that reconnects often weighs more. A result is
a claim about that relay's own traffic only. The write-up states δ (and δ_v), n, the dates, the arms, every daily
number, d̄, sd, L (and L_v) and the sign test.

The procedure measures availability for the operator's own devices; it does not measure resistance to blocking,
which PROBE-6's lab cells do.

## DESIGN19 PROBE-A — one-shot Mirage tokens (relay only)

No UI and no flag: with Mirage (`-mirage compat|strict`) or Origin Twin on, a ClientHello whose client_random already
passed verification, on either address of the relay, is treated as one without a token. In strict mode it goes to
the decoy-only server (or the origin, with `-mirage-origin`); on the twin address it is spliced to the origin. In
compat mode the TCP port routes nothing differently, so a replay there still reaches the relay and is only counted.
Resources: one cache per relay, a 2 MiB ring (65536 × 32 bytes) allocated when Mirage or Twin is
on and about 10 MiB of heap when full (65536 verified hellos in 6 minutes, about 180 a second); nothing written.
The operator counter `mirage_replays` (PROBE-E) counts them.

## DESIGN19 PROBE-2 — default-install hygiene

- Without a decoy site the relay answers as a stock Go server that serves nothing (http.NotFound's 404, nosniff),
  persona on or off; `TestRelayProbeParity/no decoy` holds it to that.
- New installs (`-generate-cert`) no longer name `localhost`: the subject CN is the first `-cert-dns` name, else the
  first `-cert-ip`, else none; ECDSA P-256, serverAuth, a random 128-bit serial, ten years (the QR pin must outlive
  the install). Existing certificates are never regenerated (their pins are in every QR code).
- Claim, stated: a bare-IP self-signed certificate has no real server to match. This removes the one-rule
  `localhost` tell; it does not claim parity with WebPKI (FP-3's domain path). `TestNewInstallCertificate` (advlab)
  captures a fresh install's leaf parameters through the probe suite.
- The start warning for a relay without a decoy site stays (warn, do not refuse).

## DESIGN19 PROBE-1 — Mirage 直通 (Mirage pass-through on the primary address, TCP)

实验性, an operator opt-in, off by default (D-20). `-mirage strict -mirage-origin HOST:PORT`: connections to the
relay's TCP port without a valid token, replays included, are spliced byte for byte to the operator's own origin
(Caddy in the installer's plan) instead of the decoy-only server. `-twin-origin-private` and `-twin-proxy-protocol`
apply to it as to shape T; the bounds are shape T's (32 per IPv4 address or IPv6 /64, 128 per /24 or /48, 1024 in
all, 5 min idle, never evicting).

- Domain relays only. The domain is `-acme-domain`, or else the first DNS name of `-tls-cert`; the start check
  verifies the origin's chain for it against the system roots, so the origin must hold a WebPKI certificate.
- The splice runs only while the origin presents the relay's very certificate chain, byte for byte. Give both the
  same certificate files: `-tls-cert`/`-tls-key` pointing at the origin's certificate.
  - The relay checks at start, one minute later, then every 5 minutes while all is well, and every minute after a
    failed or mismatched check. An early dial that cannot reach the origin takes the route down at once, with a
    check a minute later.
  - While the chains differ or the origin is unreachable, connections without a token get the decoy-only server,
    and the log says so. No early dial is made then, so a slow device hello is never cut.
  - An origin that is down at start does not stop the relay: devices are served, and everyone else gets the
    decoy-only server until a check succeeds. A configuration the relay can never use (not host:port, a private
    origin without `-twin-origin-private`, the relay's own port) still refuses to start.
  - The relay does not reload `-tls-cert`, so restart it after the origin renews; until then the decoy-only
    server answers. Residual: up to 5 minutes can pass between a renewal and the check that notices it.
- The origin is dialled when a connection is accepted, during the ClientHello peek, for every connection. A device's
  connection discards that dial, closing it without a byte. With `-twin-proxy-protocol` the PROXY header is written
  only when the connection is spliced, so a device's address never reaches the origin, except for a device
  spliced under the residual below (a late hello, or a token that fails to verify). The origin's
  own timeouts therefore run from the moment the visitor connected. If the origin sends, closes, resets or refuses
  first, for example a silent client hitting its handshake timeout, the peek ends and the client sees what the
  origin did. The peek never ends sooner than 1 s after the accept, so an origin that closes everything at once
  (overloaded, restarting) cannot cut the peek of a device whose hello is still on its way. Residual: a device
  whose hello comes more than 1 s after its connect, while the origin has already closed, goes to the origin. A
  connection whose splice the bounds would refuse gets no early dial, so the bounds also bound the dials.
  Shape T gets the same change, which removes its "dialled after the peek" residual.
- The splice passes the origin's TCP reset to the client, and the client's reset to the origin, whether a read or
  a write sees it. A refused origin connection becomes a reset to the client. After the client's
  FIN the origin's answer still flows. Before this fix shape T sent the client a FIN as soon as the client half-closed.
- The peek reads whatever the kernel holds (up to one TLS record) and replays it as one prefix. The origin therefore
  reads a garbage first flight in the same chunk as when reached directly, where before it got the parser's
  5 bytes first and then reset instead of sending a FIN. The peek's buffer is released once replayed.
- The pass line (advlab `TestMirageOriginProbeParity`; the origin is a plain Go server, Caddy not run): every TCP
  probe of the suite (35 of them) gives the same transcript through the relay as from the origin itself.
- First-byte timing, measured on loopback (n = 300 each):
  - The relay adds about 230 µs at the median: origin about 440 µs, relay about 670 µs.
  - KS p ≈ 1e-55, so the §5 line "KS p > 0.05" is **not** met on loopback.
  - No splice can meet it there: a bare pre-dialled TCP proxy adds about 90 µs, and the early dial (about 90 µs on
    loopback) is still in flight when the hello arrives.
  - With independent Gaussian path jitter σ added to every sample, KS tells the two apart in 100 % of trials at
    σ = 0.5 ms, about 70 % at 1 ms, about 25 % at 2 ms and about 6 % at 5 ms (the 5 % false-positive floor).
  - The test fails only above 2 ms at the median: a regression guard (lead note, DESIGN19 §5).
- How the timing line applies (DESIGN19 §5, lead note): KS p > 0.05 is the **promotion** bar, measured from a
  prober on a real path to a real relay + origin, n = 300 each way, never on loopback. Until it is met PROBE-1 stays
  实验性 and off. A second row compares relay + origin with REALITY + its target on the same lab path (median added
  first-byte delay; we win only with a lower median and non-overlapping intervals).
- **Operator text** (also in the flag's help): "Experimental: a prober close to the relay, with sub-millisecond
  jitter, can tell the splice by its timing. Put the origin on the same host; the round trip to it is added to
  every probe."
- QUIC is not covered: the UDP port is the relay's own, and the demultiplexer is later work.
- Cost: every TCP connection, a device's included, opens one connection to the origin. Nothing new is persisted or
  logged; the logs name no addresses.

## DESIGN19 PROBE-6 — the blocking lab (core/internal/fieldlab/probe)

Lab only (tags fieldlab and advlab). It contains:
- a censor engine that plugs into the field lab's bridge as a packet filter (`Censor.Filter`);
- the probe-suite additions (additions.go);
- profiles with their published basis and every departure stated (rules.go).

**First results, without the bridge (shapes_test.go).** These two lines always go together.

- **Lab conformance prober, synthetic flights.** It probes four shapes after a TLS flow and after a QUIC flow:
  - bare IP + pin with no decoy;
  - own domain with decoy and persona;
  - Mirage strict;
  - Mirage origin.

  All 8 verdicts: "answers like a web server to a fresh hello". The replayed hellos are built by the test, not a real
  Solomon client's flight. So this says nothing about replay resistance.
- **Real client flights, replayed (TestSolomonRealFlights).** The real client core (fieldlab.SolomonClient,
  core/wg.Open) connects over the TCP carrier and over HTTPS/3 to three shapes: no decoy, decoy with persona, and
  Mirage compat. Its genuine first flights are captured and replayed through the same prober and FlightReplay.
  - Result: 6 of 6 answer as a TLS or HTTP/3 server.
  - The TCP flight is a 3.8–4.2 KB ClientHello naming the relay.
  - The QUIC ClientHello spans three 1280-byte Initials, because of the post-quantum key share. A censor that reads
    only the first datagram (as Zohaib et al. found the GFW to be) decrypts the Initial but reads no SNI. **A
    reassembling censor would read the relay's name:** the labelled upper-bound variant GFWReassembling
    (Rules.QUICReassemble, the first 4 Initial datagrams) reads "fieldlab.test" from the real flight and drops it on
    a QUIC block of that name; the GFW model passes it (checked in the test).
  - The replayed Initial is recorded but not judged. Measured (TestQUICReplayConditions, a quic-go client's flight,
    each condition on fresh servers): while the client's connection is open, stock quic-go and the relay both stay
    silent to the first datagram and to the whole flight; after it closes (3 s later) or on a server that never saw
    it, both answer the first datagram with an Initial ACK and the whole flight with a full handshake. The relay
    answers as stock quic-go in all 6 rows (asserted). In TestSolomonRealFlights the two replays run after the client
    closed, one after the other on the same connection ID, which is why FlightReplay sees an Initial ACK and the
    prober silence.
  - Not yet covered: 0-RTT flights. The first connection holds no ticket, and REL-1b's early data is not on dev.
  - Mirage strict is absent because today's client core sends no Mirage token (no caller sets chrometls'
    ClientRandom): strict refuses its TCP carrier with a 404.
- **Upper bound (ReferenceProber, advlab's suite against a plain Go HTTPS + HTTP/3 file server).** It tells every
  shape apart: persona 72 TCP and 26 QUIC differences, no persona 34 and 9, Mirage strict 73 and 26. The persona
  answers as its Caddy reference by design, so its fair upper bound needs Caddy as the reference.

**Triage of the no-persona differences.** All 43 fall into the three classes advlab's
TestRelayProbeParity/stock already lists, each with its reason:

1. **Alt-Svc lifetime: `ma=86400` against quic-go's `ma=2592000`, 11 fields.** Kept as it is: the persona-off mode is
   defined as "everything a prober sees equals the relay before the persona" (TestServerPersonaOff, captures in
   testdata/persona/off*.json). It is a compatibility mode for operators who opt out, not a claim to be a stock Go
   server. The default (persona on) sends 2592000, the reference's value. **Residual, by the lead's decision
   (2026-12-06):** persona-off stays pinned to the pre-persona relay; the persona is on by default and in the
   installer.
2. **The static decoy's POST (405 with Allow) and CONNECT (an empty 404), 31 fields.** net/http.FileServer serves
   the file for any method; the decoy refuses, as common static file servers do. Acceptable: the reference is not
   the target. The persona answers as its Caddy reference.
3. **QUIC DATAGRAM offered on every connection, 1 field.** A residual. The transport parameter is sent in the
   handshake, before any authorization, so it cannot be enabled for authorized connections only. Listed in
   advlab's known differences as a finding.

## TCP carrier window (R4's relay-surface audit, lead)

**The client's download window is now 4 MiB.** `TCPCarrierWindow` was 8 MiB; it is the largest buffer a relay can
fill in the iOS extension. The relay's own receive window is unchanged at 8 MiB (`relayCarrierWindow`). It is
announced to every connection when the persona is off, which the off*.json captures pin, and it does not count
against the extension's memory.

**Measured:** wg perf harness, TCP carrier, downstream W2 on a warmed-up carrier, 50 ms bottleneck queue, three
runs each, both ends at the same window. Goodput in Mbit/s, median, with the range in brackets:

| Path | 8 MiB | 4 MiB | 2 MiB |
|---|---|---|---|
| 20 Mbit/s, 80 ms | 16.45 (16.1–16.5) | 16.42 (16.1–16.5) | 16.40 (16.4–16.5) |
| 20 Mbit/s, 200 ms | 2.92 (2.8–14.4) | 3.03 (3.0–9.6) | 2.99 (2.9–7.5) |
| 100 Mbit/s, 80 ms | 56.4 (54.8–63.5) | 75.6 (59.7–76.7) | 75.0 (73.4–76.0) |
| 100 Mbit/s, 200 ms | 26.6 (24.9–29.9) | 29.6 (27.3–46.7) | 46.2 (25.2–50.7) |

- No smaller window lowered goodput on any path. The 20 Mbit/s, 200 ms path is bimodal at every window, so
  something other than the window limits it there (likely the harness or the inner TCP over the 50 ms queue).
- 2 MiB is under the 100 Mbit/s × 200 ms bandwidth-delay product (2.5 MB), which would cap that path near
  84 Mbit/s. The harness reached about 50 Mbit/s at most there.
- So the measurement cannot separate 2, 4 and 8 MiB. 4 MiB is chosen on the BDP margin (2.5 MB at 100 Mbit/s ×
  200 ms) and the extension's memory, not on a measured difference.
- TCP clients outside the iOS extension's memory keep 8 MiB (`HostTCPWindow`, chrometls.NewHTTP2ClientConnWindow):
  the speed test, so its own window does not limit what it measures, and chain mode's relay-to-relay carrier
  (carrierdial). The extension's TCP carrier, enrollment and the PQ side request keep 4 MiB (NewHTTP2ClientConn).
  Lead's decisions on R3's and R2's findings; pinned by speedtest TestRelayTCPWindow, carrierdial TestDialWindow and
  chrometls TestHTTP2ClientWindow.
- n = 3 per cell; this is a sizing check, not a scorecard row.

## DESIGN19 PROBE-D — admission parity (cuventransport admission, fieldlab TestAdmissionParity)

**Measured before** (59c121d5, loopback, one address opening and holding unauthenticated connections): the relay
sent QUIC Retry from the 11th connection and CONNECTION_REFUSED from the 17th, and refused TCP TLS handshakes (EOF)
from the 33rd; stock quic-go's HTTP/3 server and a Go TLS server accepted every one.

**Changed** (the lead's decisions 1–4 and the CGNAT decision):
- QUIC: one address's unauthorized connections are bounded by its share, min(-max-peers-per-ip, (room/2 − 1)/2),
  just under a quarter of the unauthorized room so that the share plus as many handshakes in flight stay below the
  Retry threshold (the review's M1) — 16 at the installer's settings (-max-peers 512, room 96; 15 at -max-peers 256). Over it, a validated newcomer takes
  the place of the address's own oldest idle unauthorized connection, at any age, closed with H3_NO_ERROR (as an
  idle close); another address's connections only after preAuthEvictAfter (1 s); authorized ones never.
- Retry on global load only, at half the unauthorized room, which one address never reaches alone while carriers
  leave room (TestShareAndBurstBelowRetry at every -max-peers). **The one sanctioned exception** (R4): Retry is also
  required of an address whose in-flight unvalidated handshakes fill its share (a parallel burst, or Initials
  spoofed with the address). Do not turn it into a refusal or a silent drop: spoofed Initials would then lock the
  victim address out, while Retry costs the real client one round trip and an off-path spoofer never receives the
  token (TestHTTPS3AdmissionAccounting).
- An early (0-RTT) request's promotion never evicts (R4): with no room it gets 425 and redoes in 1-RTT.
- Unfinished handshakes (the lead's review, MAJOR): a token proves an address once and is replayable for its
  lifetime (quic-go skips Retry for a valid token, and checks only address, version and age), so a token-validated
  Initial is an unfinished handshake until HTTP/3 serves it, like any other: counted per address (validated ones
  apart from unvalidated ones, so spoofed Initials never keep an address's validated handshakes out), in the total
  and among the unauthorized, never among the served connections, and admission evicts no served connection for
  it. Its place among the served is made when its handshake completes: a handshake admitted within the budget has
  its place; only an overflow slot (admitted beyond a full room) takes a served connection's place then, counted
  without the other overflow slots, so handshakes that are never accepted cost nothing to those that complete
  (TestOverflowCostsNoInBudgetHandshake). Once HTTP/3 has accepted it (0.5-RTT), an unfinished handshake stalled for
  max(3 s, HandshakeIdleTimeout/2) (counted from its first Initial, so a Retry and a retransmitted first flight are
  included; the lead's decision: a live handshake on a satellite or congested mobile path takes 1.5–3 s) can be
  closed by a validated newcomer: of its own address over the share, of any address at the room limit; a live
  handshake never is (TestUnfinishedHandshakes (a)–(d); TestSlowHandshakeIsNotStalled: a 600 ms RTT handshake with
  its first Initial lost took 0.8 s). Admission decides before it closes anything (counting the stalled handshakes it
  would need), so a refused newcomer has closed nothing, and admission never evicts a served connection: at a full room a validated newcomer closes a stalled
  handshake or enters a small overflow (at most the share, so at most budget + share connections in all) and takes a
  served unauthorized connection's place (or a stalled handshake's) when its handshake completes, so only a newcomer
  that finishes its handshake displaces anyone (TestAdmissionRefusesBeforeClosing). Spoofed Initials meet Retry at
  half the room left, so they never fill the budget's last places (TestSpoofedHandshakesKeepNoCarrierOut, MaxPeers −
  1 carriers). Evicted and closed QUIC connections close as quic-go's HTTP/3 idle close: H3_NO_ERROR and the reason
  "idle timeout" (TestAdmissionParity asserts it). An overflow slot never takes another overflow handshake's place
  (that frees none in the room), and a newcomer that closes one takes its place in the overflow
  (TestOverflowNeverPaysWithOverflow). Residual (R3): in a full room any validated newcomer may close an unserved
  handshake of 3 s or more, so genuinely slow honest handshakes (high loss, satellite) are the exposed ones; under
  such an attack the honest share of the room follows the honest clients' Initial rate against the attacker's.
- TCP: 64 unauthorized connections per address (was 32), the /24 bound 128 and the total 512 unchanged; over it the
  address's own oldest idle connection is closed. Shape T's twin address keeps the 1 s guard for an address's own
  connections too (newTwinAdmission): they leave the admission when spliced, and a newcomer evicting one still on its
  way to the origin cut the splices short (TestTwinBoundsSplicesPerAddress failed 6 of 16 stressed runs without it).
- CGNAT: authorized carriers are not counted per address on QUIC or TCP; they are bounded by -max-peers, the budget
  and -max-sessions-per-key. 70 devices with distinct keys behind one address all connect over both carriers at the
  installer's settings (TestCGNATDevices). The raw UDP relay's per-IP session cap (relay.go, wire's) is unchanged:
  proposed to wire.

**Measured after** (TestAdmissionParity, gated): 40 QUIC connections opened one after another from one address meet
no Retry and no refusal, 16 stay open (the oldest closed as idle); 40 at once: 8–12 meet Retry, none refused. 80 TCP
connections: 80 handshakes, no refusal, 64 stay open; 8 held from another address meanwhile all stay open. Stock
servers keep everything. DoS gates: TestSingleAddressBounds (one address never above its share, never evicts another
address, never triggers Retry, never keeps a carrier out), TestManyAddressFlood (Retry at half the room; the
unauthorized room and the budget hold under 2000 addresses; carriers still admitted).

**Residual tells** (what a prober can still find):
- one address keeps at most its share of unauthorized QUIC connections (16 at the installer's settings) and 64 TCP
  connections; beyond that its oldest are closed: QUIC as quic-go's idle close (H3_NO_ERROR, "idle timeout"); TCP
  with a bare FIN, without the TLS close_notify and HTTP/2 GOAWAY Go's own idle close sends (the admission holds the
  raw connection, not the TLS one);
- a burst of more than the share of parallel QUIC handshakes from one address meets Retry;
- Retry under global load (half the unauthorized room), which includes a relay whose budget is nearly all
  authorized carriers (then even one address's share can reach half of the little room left);
- an idle unauthenticated connection is closed at the HTTP idle timeout, a busy one at the pre-auth maximum age.
  Measured (TestHoldCell, CUVEN_HOLD_CELL=75m, loopback, client keep-alives every 10 s, one run): the relay closed
  the idle one after 1m0s with H3_NO_ERROR and reason "idle timeout" (upstream quic-go's http3 idle close, the same
  any quic-go server with an idle timeout sends, Caddy's included, whose default is 5 min) and the busy one (a decoy
  request every 10 s) after 1h2m33s with H3_NO_ERROR, within 1 h ± 10 %; stock quic-go's HTTP/3 server (no idle
  timeout by default) closed neither within 75 min. The tells are the 60 s idle close (against Caddy's 5 min) and a
  busy visitor's close near 1 h;
- behind one shared address (CGNAT), another user of the address can evict a device's connection in the moment
  between its handshake and its CONNECT if it is the address's oldest idle one (own-address eviction has no age
  guard); the device reconnects;
- a /24 (or /48) filled by other addresses: a newcomer there evicts a neighbour's connection served at least 1 s (the
  network limit, 4 × share, as before); one IPv6 subscriber spread over several /64s of its /48 can reach the global
  Retry threshold;
- a burst of parallel handshakes from one address over a real RTT: Retry-validated connections that are not served
  yet count in the address's share, so a burst larger than the share can meet a refusal (loopback showed none);
- (resolved by quic-go patch 23) an unfinished handshake that HTTP/3 never accepts (a ClientHello split over
  Initials, only the first sent) used to be unclosable for its 5–10 s: quic-go gave no handle before the 0.5-RTT
  accept. Patch 23 (Hook into hs's fork: cancelling ConnContext's context closes the connection, silently before the
  handshake completes) lets admission close any unfinished handshake from its first Initial, so a token holder's
  never-accepted handshakes are closed like any other stalled one (after max(3 s, HandshakeIdleTimeout/2)).

## Open items

- **Who sets chrometls' ClientRandom in the client core.** Today no caller in core/wg sets it, so the client sends
  no Mirage device token, and Mirage strict refuses its TCP carrier (README: 目前的应用都不发送设备令牌…).
  Found by PROBE-6's real-flight test. Mirage compat routes nothing differently and stays usable.
- **HTTPS/3 relay stream window (item 1 of the throughput fix).** The lead's decision (A): the transport
  parameters keep today's initial windows (the unauthenticated bound); at authorization, before the 200, the relay
  raises the CONNECT-UDP stream to 2 MiB and its connection to 2.5 MiB (RaiseReceiveWindow, hs's quic-go patch 22;
  MAX_STREAM_DATA / MAX_DATA in 1-RTT packets, invisible to probers, who never authorize), and auto-tuning may grow
  them to 4 / 5 MiB. What carrier and speed test connections grow past 512 KiB comes out of one budget,
  min(256 MiB, GOMEMLIMIT/4, or host memory/8 without GOMEMLIMIT) (`carrier_window_budget_full`); N unread
  connections hold at most the budget plus
  N × 512 KiB (TestCarrierWindowBudget). Patch 22 is on dev: the raise is a direct call, and a compile-time
  assertion pins the request stream's RaiseReceiveWindow and UnsentBytes, so a fork without them fails the build
  (TestCarrierRaisedAtAuthorization runs). The end-to-end check is hs's TestHTTPS3CapsuleBurst at 0 drops.