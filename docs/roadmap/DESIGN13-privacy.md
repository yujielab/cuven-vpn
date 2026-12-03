# DESIGN13 v2 — built-in privacy protection suite, built in-house

Lead privacy engineer. Owner's request (verbatim): 「整个应用从设计之初就为隐私保护而考量，内建多个反追踪器组件和其他地方的全方位
防护」. Revised under PRINCIPLES.md (2026-12-02): build it ourselves, choose the better option even when it costs far more, attempt
what nobody has built, but never weaken fail-closed, 高安全模式, compatibility, privacy (on device, no telemetry, no new persistent
storage of sites, addresses, keys or traffic), the ~50 MB Network Extension (NE) budget or honest claims, and prove every gain with
an oracle. v1 selected for least risk, effort and component count; that criterion is withdrawn. Every REVIEW13 hazard and every
finding of the rule check on the ambitious revision still binds. Inputs: v1 and its workflow journal (three maps, three proposals,
REVIEW13, synthesis), the ambitious revision and its rule check, SPEC11 §3 with `wf11/modules` (`f49f86e`), DESIGN12, DESIGN14 v2,
DESIGN15 v2. Code read at `caa0d38`; the repository was not touched. Nothing ran on a device; figures are Linux amd64 prototypes
(`scratchpad/eng13`, `suite13`, `map13/bench`, `amb13`), some on go1.24.7; the repo pins go 1.26.11 and every oracle re-runs on it.

Tags: **ON** default-on once its oracle passes · **EXP** labelled 实验性, off by default, on the shared 实验性功能 page (DESIGN15
WP-APP) · **MODE** a user setting · **MOD** a SPEC11 module version · **NEG** negotiated (none needed: nothing here changes the
wire, the relay or the QR code) · ew = engineer-weeks.

## 0. Changes from v1

| v1 | v2 | Status | Default |
|---|---|---|---|
| C1 本机加固 H1–H10 | H1–H10; **H11** rules leave the VPN configuration; **H12** storage self-audit; **名称卫生** in extension memory (§3.11) | KEPT + UPGRADED + NEW | ON, fixed |
| C2 list from vendor docs (≈ 2 days); `cname.txt` from AdGuard (MIT) | **Cuven Tracker Lab** (evidence verifier, CT miner, SDK harness, collector probe, ranking classifier, never-block mining); in-house `cloak.json`; bounds v2 | UPGRADED + NEW | built-in ON; updates MOD |
| C3 TLS + QUIC gate; no Host parser; any ECH = 未核对 | **连接层 v2**: QUIC opener shared with DESIGN14 X0 (chaos layouts, Retry, v2), out-of-order reassembly, HTTP/1 Host, corrected ECH rule | UPGRADED | ON with the switch |
| C4 DNS only where the core sees it; in-core DoH deferred | **核内加密解析**: filter-only resolver over in-core DoH inside the tunnel, staged R1–R5 into every mode | REVERSED | per stage (§3.4) |
| C5 CNAME, 标准 / 例外网络 only | **伪装识别 v2**: in-house targets, CNAME + HTTPS/SVCB alias walk wherever the resolver serves; fan-in signal | UPGRADED | walk ON; fan-in EXP |
| C6 report + counter-delta probe | **报告 v2**: per-layer coverage, measured deferred-upload hint, **authenticated** DNS-path probe | UPGRADED | ON |
| v1 §4.5 "needs its own design" | **C7 未列名追踪信号**: name scorer corroborated by traffic shape or fan-in | NEW | counts ON; block EXP |
| dropped: blocking app DoH/DoT/HTTPDNS | **C8 应用自带加密 DNS 引导**: counts; probe-armed, self-disarming steering by name and port | REVERSED | counts ON; steering EXP |
| dropped: look-alike blocking | **C9 仿冒域名防护**: IDN homographs of listed brands; personal skeleton shield | REVERSED | EXP → ON; personal EXP |
| a limit sentence | **C10 接收即丢弃** for plaintext collectors + **deferred-upload meter** | NEW | EXP per entry; meter ON |
| SPEC11 §3.5: one keychain item | **C11 KTX**: chunked, A/B, streamed, capped, signed deltas | NEW | ON with module release |
| — | 局域网重绑定防护, 分散解析 (optional, §3.13) | NEW | count ON / EXP |

**Corrections found in the code (they change the plan).**
- **C-a ECH.** A GREASE-ECH hello carries the real name in the outer SNI, which tlshello returns (`core/exempt/internal/tlshello/
  tlshello.go:76-110` reads extension 0 only): v1's "ECH → 未核对" over-reports, and a "skip" would pass listed names. Fixed in §3.3.
- **C-b keychain size.** wf11 `Export` builds one JSON blob of base64 packages up to `MaxExportSize = 32 << 20` (`core/modules/
  export.go:10`), which SPEC11 §3.5 writes as one keychain item (no Swift writer yet). Apple documents no item limit; community
  guidance is a few KB; DESIGN12 alone allows 256 KiB of model files. Fixed by KTX (§3.12).
- **C-c resolver.arpa.** A local NODATA (RFC 9462: no designated resolver) is right **only with an encrypted upstream**; with a
  plain one it suppresses an upgrade (REVIEW13 finding 4 stands there).
- **C-d resolver leak.** 198.19.0.0/16 is not always-blocked (`core/tunnel/policy.go:22-37`, `core/exempt/pool.go:19-21`): in
  标准 an unintercepted query would cross the VPS in clear. Fixed by I7.
- **C-e order.** DESIGN14 P7 thins ACKs after `recordOutbound` and `flows.outbound`; v2 uses that order. **C-f** Go does not zero
  freed memory, so names handled as strings leave copies in the extension heap (§3.11).

**Dropped after the rule check** (hazards, never effort): user-visible typo and random-name counts (≈ 0.18 precision; lab metric
only); refusing HTTPDNS by IP; a session-keyed sharding hash (over many sessions each resolver sees nearly everything); citing E1's
counts as a property of today's code (they came from 200 append-and-reslice conversions); calling E2 a model check.

**Evidence** (`scratchpad/amb13`, go1.24.7). **E1** a canary handled as Go strings leaves hundreds of copies in freed heap after
GC; fixed `[255]byte` slots hashed with `maphash.Bytes` and zeroed leave 0 (44 ns, 0 allocations). **E2** chunked A/B keychain
transfer, 786,432 enumerated schedules (12 crash points × 65,536 interleavings): 0 mixed blobs, 0 needless fallbacks. **E3** QUIC
Initial opener on fixed buffers: 3.6 µs, 5 allocations (v1 prototype 6.4–6.8 µs, 54); client key matches RFC 9001 A.1.

## 1. Product statement (plain words)

Cuven Solomon already protects the path: traffic to your own server is encrypted and pinned, nothing leaves the tunnel when it
drops, DNS, IPv6 and LAN leaks are closed, and the app has no account, analytics or telemetry. This suite adds protection against
**who your apps talk to**, at the DNS answer and at the first bytes of every connection, and against **what the app itself could
give away**. Name resolution moves inside Cuven and is encrypted to your DNS provider, so neither the network, nor your server, nor
anyone between it and the provider reads names. Everything runs on the device; no list lookup, count or name leaves it.

| # | Component | Protects against | Default |
|---|---|---|---|
| C1 | 本机加固 | The app's own traces: logs, rules in backups and the VPN configuration, keys in a shared group, app switcher, recordings, clipboard, keyboards, names left in extension memory | ON, fixed |
| C2 | 追踪器名单 (`tracker-core`) | Supplies the judgement: an evidence-verified catalogue of third-party collection endpoints, plus a never-block list | built-in ON |
| C3 | 连接层拦截 v2 | TLS, QUIC and plain-HTTP connections naming a listed server, in all modes, also from apps with their own DNS | ON with switch ¹ |
| C4 | 核内加密解析 + DNS 层 | Listed names get an empty answer before any connection; all other DNS is encrypted to the provider | staged R1–R5 |
| C5 | 伪装识别 v2 | A site's own subdomain aliased (CNAME or HTTPS record) to a tracker vendor | ON where C4 serves |
| C6 | 隐私报告 v2 + 自检 | Not knowing what was blocked, how much was checked, whether system DNS really passes through Cuven | ON |
| C7 | 未列名追踪信号 | Collectors not yet on the list | counts ON; block EXP |
| C8 | 应用自带加密 DNS 引导 | Apps bypassing the DNS layer with their own DoH, DoT or HTTPDNS | counts ON; steering EXP |
| C9 | 仿冒域名防护 | IDN look-alikes of banks, payment, government and well-known services, and of sites you use | EXP → ON; personal EXP |
| C10 | 接收即丢弃 | SDKs uploading blocked events later from your real address | EXP per entry |
| C11 | KTX 模块传递 | (infrastructure) signed module data reaching the extension safely at any size | ON |

**What it honestly cannot do.** See inside HTTPS or stop first-party collection (own servers, server-side forwarding,
fingerprinting). Block what it cannot name: real ECH (the inner name), protocols other than TLS, QUIC and plain HTTP, fixed IPs,
unlisted servers; unreadable handshakes pass as 未核对. Until R4 and R5 pass their gates, 智能模式 without 例外网络 and 高安全模式
get the connection layer only (the matrix says so per release). Protect while the VPN is off (blocked events may be uploaded
later, §3.10). Tell which app sent a request, count "trackers stopped", block still screenshots, or remove keychain items at
uninstall. Signals and personal look-alike checks are probabilistic: 实验性, measured precision, never blocking by default.

## 2. Shared design

### 2.1 Seat and order
One session-scoped `shield.Shield` (pure-Go `core/shield`) lives like `Bypass` across engine swaps and owns the set, gates,
resolver intake, counters and a 256-packet queue toward the device. `Engine.writePackets` (`core/mobile/engine.go:515`) becomes:
`shield.Intercept` (resolver addresses, §3.4) → packet policy (`allowsForwarded`, `:546`, which now also drops r4/r6, I7) →
`Shield.Outbound` (gates, in-place DNS) → `recordOutbound` → `flows.outbound` → DESIGN14 P7 ACK thinning → `tunnel.WritePacket`.
The resolver's own client stack enters through a new `writeCore` (flag `coreOrigin`: policy and conntrack apply, gates do not).
`ReadBatch` (`:569-611`, both read sites): `admit` → divert core-stack replies by exact 4-tuple → `flows.inbound` →
`Shield.Inbound` (CNAME on still-forwarded replies) → `rewriteInbound`. The shield's RSTs are never pure ACKs (tested against P7).
`Shield.ReadBatch` (RST, ICMP, DNS answers, TCP terminator) feeds `packetFlow`; `Shield.StatsJSON` feeds `StatsSource`.

### 2.2 Invariants (each with a test)
- **I1 remove-only (tightened).** `core/shield/...` can drop a device packet or hand the device one; never open a socket, read a
  file or send outside the tunnel. `TestShieldImports` allows the standard library without `net`, `net/http`, `crypto/tls`,
  `os/exec`, plus `dnsmessage` and `core/internal/{tlshello,quicinitial}`. The resolver holds only an `Upstream` interface;
  `core/doh` and the client stack are wired in `core/mobile`. `TestResolverNoDial` (go/ast over `core/shield/...`, `core/doh`, `core/tunnel/client.go`): no
  `net.Dial*`, `net.Listen*`, `net.Resolver`, `syscall`. The resolver's dialer is a type only the inner client stack can build,
  never a `func(...) (net.Conn, error)`, so DESIGN15 I9 may share `core/doh` without its reach; `TestDialerOnlyInTunnel`.
- **I2 doubt passes** for gates and signals: unparsed, out-of-order, oversized or over-bound input is forwarded and counted
  `unchecked`; a panic in a slow path moves the shield to `fault`, reported, never silent.
- **I3** DNS settings change only where a resolver stage serves (§3.4), back to today's at the next connection when the switch is
  off or the stage rolled back; 高安全模式's DNS untouched before R5 and D6. **I4** both floors are code. **I5** no user name kept;
  nothing persisted. **I6** one `Decide(name)`: never-block floor and overlay (plus this session's DoH, relay, module-source and
  speed-test hosts) → pass; pause → pass; 放行 → pass; catalogue hit → block; `Listed(name)` feeds the 例外网络 carve-out.
- **I7 the resolver fails closed (NEW).** "Doubt passes" never applies to packets for resolver addresses: on a resolver fault they
  are dropped, the extension re-applies today's DNS settings (`networkSettings` without the resolver) and reports `fault`. The
  policy drops r4/r6 as destinations after the intercept in every mode, so a panic or a missed `SetShield` cannot send a query
  past the VPS. `TestNoResolverEgress` (every mode; injected panic, missed `SetShield`, DoH down, TLS error, stack full, engine
  detached): 0 packets to r4/r6 at `tunnel.WritePacket`, and in strict modes 0 to port 53 or 853.
- **I8 session memory (NEW).** Names on resolver, gate, CNAME and look-alike paths exist only in fixed slots zeroed after the
  verdict (§3.11). Session sets of keyed hashes are age-bounded: ≤ 10 min sliding (C5 fan-in, C7 decisions, ECH public names),
  ≤ 24 h LRU (C9 personal shield, opt-in); wiped by 「清除」 and at `Close`; disclosed in the README.

### 2.3 Defaults per mode

| Component | 标准 | 智能模式 | 高安全模式 | Undo |
|---|---|---|---|---|
| C1, C2 | ON; built-in v1 | same | same | 「仍然显示」 (one screen); 「恢复内置版本」 |
| C3 连接层 v2 | ON ¹ | ON | ON; same switch, never weaker | 「暂停 10 分钟」, 「放行」 a service |
| C4 解析 + DNS 层 | in place now; R2 (例外网络: R3) | 例外网络: R3 (any switch state); else R4 | R5, EXP until D6; none before | same; ≈ 1 min (G5) |
| C5 伪装识别 v2 | where C4 serves | where C4 serves | from R5 | 「放行」 the vendor |
| C6 报告 v2 + 自检 | ON | ON | no pause; 放行 this connection only | 「恢复」, 「清除」 |
| C7 / C8 | counts; block / steering EXP | same | counts; block not offered; steering EXP from R5 | session 放行; opt-in off |
| C9 仿冒 | homograph EXP → ON; personal EXP | same | same | 放行 the brand for the session |
| C10 接收即丢弃 | EXP per entry | EXP per entry | never (reset only) | per entry |

¹ Until G1 passes, the switch is labelled 实验 and defaults **off** in profiles with 防止应用绕过 VPN off (标准 only): a blocked
name might make iOS 27 retry outside the tunnel. The switch is a staged VPN edit (SaveBar); pause and 放行 apply live. **Blocked
answer (v1):** NOERROR, no records, the synthetic SOA of `dnsQuery.reply` (`core/exempt/dns.go:39`), every type; plan B behind
`shield.AnswerShape`: an A record for a sink the shield resets. Never NXDOMAIN, REFUSED, 0.0.0.0 or silence; G1 decides.

## 3. Components

### 3.1 C1 本机加固: fixed, no switch, no mode difference; the hardening table is §4, 名称卫生 is §3.11

### 3.2 C2 追踪器名单 and the Cuven Tracker Lab
- **Catalogue (v1 shape).** Endpoint granularity (`inapps.appsflyer.com`, not `appsflyer.com`); append-only `uint16` service ids;
  categories 广告, 统计分析, 归因, 指纹与数据平台 (+ `cloaked` for hits); `evidence` and `breaks` per service; compiled floors
  (≈ 20 must-block names, never-block); churn ≥ 90 %. No Apple domain or super-app first-party telemetry (under qq.com, baidu.com,
  alipay.com … only documented SDK endpoints such as `gdt.qq.com`). Built-in v1: 120–200 services, 1,000–1,500 suffixes, Lab-verified.
- **Lab (NEW; maintainer only, build tag `trackerlab`; CI `go list -deps` proves no framework links it).**
  1. *Evidence verifier*: fetches each evidence URL, requires the suffix or documented pattern on it, records SHA-256, date, quote.
  2. *Candidate miners*: (a) Certificate Transparency enumeration of vendor zones; (b) *SDK harness*: maintainer-built iOS host apps,
     one per vendor SDK version from the vendor's SPM or CocoaPods (lockfile only, no binary committed; only where terms permit
     evaluation; test or sandbox ad units; never clicks), scripted on the macOS CI simulator, names extracted by our own `tlshello`,
     `quicinitial` and HTTP/1 parsers; (c) permissive lists (AdAway CC BY, AdGuard cname MIT) as candidates, each re-derived.
  3. *Collector probe* (rate-limited GET / and OPTIONS): status, body size, 1×1 GIF, CORS, cache headers. 4. *Ranking classifier*
     (sparse integer linear, `core/tinynn/train`, over name tokens, CT fan-out, CNAME and probe features): orders candidates for
     human review, never adds an entry. 5. *Never-block mining*: what sign-in, payment, push and captcha SDKs need (WeChat, Alipay,
     Sign in with Apple, Google Sign-In, Stripe …) becomes never-block with evidence. 6. *Deferred-upload meter*, `ack` tests (§3.10).
- **Why better / novel.** Machine-verified evidence per entry; endpoints and never-block hosts observed from instrumented SDKs, where
  public lists are crowd-curated or crawled; it reaches SDK endpoints lists miss (18 of 25 probed absent from HaGeZi Light, e.g.
  `app.adjust.com`, `tongji.baidu.com`, `sensorsdata.cn`). **Licences.** HaGeZi, OISD, AdGuard DNS filter (GPL-3.0): private
  evaluation only, never committed, agreement published as counts. Disconnect, DuckDuckGo, Ghostery (non-commercial), Peter Lowe
  (no licence): never used. CT data and probe results are facts; Majestic Million (CC BY 3.0, credited) gives negatives. Model
  labels come only from lab evidence, permissive candidates and Majestic negatives.
- **Oracle (per release; required module cases).** (i) recall ≥ 95 % of harness-observed collection flows of **held-out vendors**
  (held-out versions reported apart); (ii) 0 sign-in or payment flows blocked; (iii) ≥ 99.5 % of 5,000 well-known apex domains
  reachable (99.76 % today), no never-block name covered; (iv) 100 % of evidence verifies; (v) HaGeZi Light / OISD agreement (counts).
- **Integration.** `core/cmd/cuven-trackers/{lint,oracle,lab,evidence,ct,probe,harness}.go`, `core/internal/trackerlab/**`,
  `tools/sdkharness/` (outside `project.yml`); output enters `core/shield/trackerdata/data/` by reviewed PR. **Effort** 10–12 ew.

### 3.3 C3 连接层 v2 (fixed code; ON with the switch)
- **Seat (v1).** `Engine.SetShield` stores an `atomic.Pointer` next to `inbound` (`engine.go:122`); `PacketTunnelProvider.swift`
  `begin` (`:205-250`) creates `MobileNewShield(config)`, the engine creation site (`:389`) calls `setShield`, `readFromShield`
  mirrors `readFromBypass` (`:631`), `stopTunnel` (`:70-96`) closes it; the snapshot says `on` only when the engine holds it.
- **TLS.** Any port, both families, 256 slots keyed by a keyed 5-tuple hash. One-segment hellos parse in place with the new
  zero-copy `tlshello.ParseInto(data, *[255]byte)`; longer ones (X25519MLKEM768 at MTU 1280) are placed **by sequence offset, ≤ 4
  segments, out of order** in 16 stashes × 6 KiB for 2 s. Blocked: drop the completing segment (the server never holds a complete
  ClientHello, early data or PSK), remember the flow 10 s in a 256-entry ring, RST both ways. No packet is held; a reordered hello
  is safe because the server's TLS never reads a hello with a hole.
- **ECH (fixes C-a).** Always match the outer SNI; count `unchecked.ech` only when it equals an ECH `public_name` seen this session
  in an HTTPS record the resolver handled (≤ 64 keyed hashes, I8) or on a compiled list.
- **QUIC.** One opener, `core/internal/quicinitial`, shared with DESIGN14 X0: fixed-buffer HKDF/HMAC (unexported; public Initial
  keys only, never for a secret MAC — C6 uses `crypto/hmac`); v1 and v2 (RFC 9001, 9369); keys re-derived after Retry; CRYPTO
  reassembled by offset across ≤ 4 datagrams including Chrome-style chaos layouts (out-of-order CRYPTO, PING/PADDING interleaved,
  split across Initials). Blocked: drop the completing datagram, mark 10 s, ICMP/ICMPv6 unreachable; the client falls back to TCP.
- **HTTP/1 Host (NEW).** First TCP payload, any port: request line and Host in the first segment, ≤ 2 KiB, headers only. Feeds C8
  (HTTPDNS `/d?dn=`) and C10.
- **Oracle.** Non-ECH unchecked ≤ 2 % on lab corpora with 5 % reordering; a GREASE-ECH hello for a listed SNI is blocked; RFC 9001
  A.1/A.2, RFC 9369 vectors, DESIGN14 P0's chaos captures; in-process relay on both carriers: the server never reads a complete
  ClientHello for a listed name and a real `crypto/tls` client is reset within 100 ms; injected RST/ICMP parse with gVisor; fast
  path ≤ 100 ns, 0 alloc; ≤ 4 µs per Initial; `FuzzGate`, `FuzzQUICInitial`, `FuzzHTTP1`; `TestPerf*` within noise. The QUIC
  detail text stays 实验性 until the device unchecked share is measured. **Effort** 3 ew on top of v1.

### 3.4 C4 核内加密解析 and the DNS layer (REVERSED; staged)
- **What.** A filter-only resolver in `core/shield/resolve`: no address pool, no direct stack, no socket. When a stage serves,
  system DNS is r4 (random 198.19.255.R in `ResolverPrefix`) and r6 (new, in the tunnel's fdxx::/48 placeholder prefix; closes the
  IPv4-only gap). With 例外网络 the Director's IPv4 resolver stays and its `forward` (`core/exempt/director.go:446-482`) hands
  non-exempt queries, **UDP and TCP**, to the same `Upstream` instead of NATing them in clear. Local answers: blocked names, the
  probe (C6), `resolver.arpa` only with an encrypted upstream (C-c), local-only names. Everything else goes upstream.
- **In-house DoH (`core/doh`).** HTTP/2 POST `application/dns-message`, ID 0, RFC 8467 128-byte padding, no ECS; TLS 1.3 only,
  system trust (Go 1.26 `root_darwin` → SecTrust), X25519MLKEM768 offered; bootstrap by the preset's fixed addresses; one
  connection, 4 s per query; TLS 1.3 resumption without early data; kept open while tunnel flows were active in the last 60 s,
  checked on events, never a timer. Our own framer; HPACK decoding via `x/net/http2/hpack` (Go team) until DESIGN14's h2lite.
- **Fidelity.** Restore the client's EDNS state (strip padding we added and the server's); TC=1 with the question only when the
  answer exceeds the client's limit (512 B without EDNS); otherwise only the ID differs; HTTPS/SVCB `ech` never edited; no cache.
- **Transport.** Inner gVisor client stack (DESIGN6-B §4.3 `tunnel.Client`), no NDP/DAD/MLD timers, small fixed TCP buffers;
  source ports 20000–20999 free of live device flows; out via `writeCore`, replies diverted by 4-tuple; one path for WireGuard
  and Hysteria 2. DNS over TCP to r4/r6: an in-house device-facing **TCP terminator** (`core/shield/tcpterm`; loss-free local
  link, ≤ 16 connections, ≤ 64 KiB per answer, RFC 7766 framing), shared with C10.
- **Upstream per profile.** 标准 presets → the same provider's DoH (1.1.1.1 → cloudflare-dns.com, 9.9.9.9 → dns.quad9.net, 8.8.8.8
  → dns.google); custom plain servers → RFC 9462 *verified* discovery (DoH or DoT whose certificate covers the IP), else plain in
  the tunnel as today (`core-plain`). 标准 falls back to plain in the tunnel on DoH failure (not weaker than today; reported) unless
  G2+ shows iOS upgrades that preset by DDR today. Strict modes: encrypted only; on failure no answer until G1 clears SERVFAIL.
- **Why better / novel.** Today 高安全模式 and 智能模式 without 例外网络 have no DNS layer or CNAME check, and 智能模式 with 例外网络
  forwards DNS in clear past the VPS (README:321), a downgrade R3 removes; 标准 becomes encrypted past the VPS; C5, the ECH rule and
  C9 become possible. A local DoH proxy is not new (AdGuard for iOS); new are a resolver proven unable to dial, an upstream inside a
  fail-closed tunnel (neither the network nor our relay reads names), no plaintext in strict modes, and a shadow oracle first.
- **Integration.** New `core/shield/resolve/{intake,answer,edns}.go`, `core/doh/{client,h2,ddr}.go`, `core/tunnel/client.go`,
  `core/mobile/resolver.go`; `engine.go` hooks (SEAM); `director.go:448` `Upstream` hook (CORE-INT). Swift: `networkSettings`
  (`:521-530`) installs `NEDNSSettings(servers: [r4, r6])` when a stage serves; `makeBypass` (`:272`) gets the shield; `begin`
  builds `{stage, mode, dohURL, bootstrap, addresses}`; `TunnelStats.dnsPath` = os-doh | core-doh | core-dot | core-plain | plain.
- **Oracle.** (a) `TestNoResolverEgress` (I7); (b) `TestResolverNoDial`, `TestDialerOnlyInTunnel`; (c) fidelity on 10,000
  lab-recorded answers with and without EDNS, > 512 B to a non-EDNS client, TCP including 例外网络, HTTPS/SVCB with `ech`; (d)
  **shadow (R1)**: each system query is also resolved over core DoH at the same provider, comparing RCODE and record-type presence
  (never addresses): agreement ≥ 99.9 %, warm p50 ≤ +5 ms, warm p95 ≤ +20 ms, **cold start reported separately** (expected ≈ two
  extra tunnel RTTs, 300–500 ms China→VPS, before resumption), figures in the snapshot; (e) heap ≤ 1 MiB for resolver, stack and
  terminator at 64 queries in flight; (f) G9, G9+.
- **Stages.** **R1** shadow in 标准 (EXP, count only). **R2** serves in 标准 with the switch on (ON after G2+ and the shadow
  figures; without `includeAllNetworks` only after G1, as iOS 17–25 lack `allowFailover = false`, `:531-535`). **R3** replaces the
  plaintext forwarding with 例外网络 (ON after its oracle, **independent of the tracker switch**: it fixes a downgrade). **R4**
  智能模式 without 例外网络, switch on (ON after G9). **R5** 高安全模式 (EXP until G1, G4, G9 and D6; then ON); until then it keeps
  OS DoH. Switching off or rolling back restores today's DNS settings at the next connection.
- **v1 mechanisms stay.** A: in 标准, port-53 UDP queries apps send to other servers are answered in place as that server. B: with
  例外网络, `resolverPacket` (`:323`) asks `Filter.Verdict` before `d.match` (`:348`) and `match` (`:210`) refuses `Listed` names.
- **Hard rules.** No plaintext in strict modes; never NXDOMAIN, REFUSED, 0.0.0.0; resolver addresses never leave the device; no cache,
  no stored names; relay and QR unchanged; ≤ 1 MiB. **Effort** ≈ 8.5 ew.

### 3.5 C5 伪装识别 v2
- **Targets.** `cloak.json` replaces `cname.txt`, written from each vendor's own first-party-collection docs (the CNAME target it
  tells customers to create), with evidence; AdGuard's `cloaked-trackers.json` (MIT) is a Lab recall reference. A gap at release may
  ship AdGuard-derived with the MIT notice (in-house is worse there for now), until no entry's evidence says "derived from AdGuard".
- **Walk.** CNAME chains and HTTPS/SVCB AliasMode targets (RFC 9460), ≤ 8 links, read in place (§3.11), on the resolver's answer
  path and in `ReadBatch` for still-forwarded replies (v1: drop the reply, build a new NODATA). Truncated, looping, > 4 KiB: pass.
- **Fan-in (EXP, count only).** 512 keyed-hash slots count distinct registrable domains aliasing into one target zone; fan-in ≥ 3,
  not a never-block content network, per-customer-id label shape → `cloak.suspect`. Never blocks; 10-min age (I8); kept out of the
  user report until lab precision ≥ 0.9 is shown (SaaS custom domains — Shopify, Zendesk, HubSpot — all have fan-in).
- **Oracle.** In-house targets cover ≥ 90 % of AdGuard's tracker and ad types (78 suffixes), gaps re-derived or documented; chains
  of 1, 3, 8 links, loops, alias mode, 4 KiB; property: CDN families never match; fan-in precision/recall on lab sessions with
  cloakers and SaaS domains; `FuzzDNSAnswer`. **Default** list and walk ON with the switch; fan-in EXP. **Effort** 3 ew.

### 3.6 C6 隐私报告 v2 and 自检
- **Counters (v1)**, per session, gone at disconnect or Jetsam: `blocked`/`checked` per gate, `unchecked`, per category and
  service id, `ownDNS`, `probe`. **Added:** coverage per layer (checked ÷ (checked + unchecked)), `ownDNS` by kind, `suspect` per
  category, look-alike count by category, `dnsPath`, shadow agreement, `modules` status. Fixed codes and ids only (walker test).
- **Transport and control (v1).** Optional `privacy` field in `TunnelStatsSnapshot`; `TunnelMailbox.payload()` seals the same reply,
  so provider messages and the 统计中转 carry it unchanged. Control `{rev, pause, allowed, session, clear}` via `cuven.privacy.v1`
  or an optional `privacy` value in `MailboxRequest`; revision echo and 「未送达，下次连接生效」; pause ≤ 600 s on the extension's
  clock; strict mode ignores pause and remembered `allowed` (service ids in `TrackerSettings`, providerConfiguration key
  `Trackers`). Optional ring (D5): ≤ 32 matched entries, 10 min, provider message only.
- **Authenticated probe (UPGRADED).** On 「自检」 (one surface with DESIGN15 WP-SELFCHECK), on enabling C8, or when the report opens
  with C8 on, and only when `dnsPath` is core-*: the app asks TXT `<nonce‖tag>.<ns>.<zone>` via `DNSServiceQueryRecord` (libSystem);
  `Kp = HKDF(K, "cuven/dns-probe")` from the mailbox key in providerConfiguration, `tag = HMAC(Kp, nonce)[:8]`, `<ns>` derived from
  Kp (no product name), `<zone>` chosen by G12. The shield answers `HMAC(Kp, "ok"‖nonce)[:8]` for a valid tag, never forwards;
  anything else gets what a standard resolver returns there (G12+). A valid MAC proves system DNS reaches this tunnel's resolver,
  on the re-signed device too; a counter delta could not tell our resolver from any NODATA resolver.
- **App (v1).** 监控 card 「隐私报告」 (count, category line, 「暂停 10 分钟」; tap → services with 「放行」, lines for 未核对, coverage,
  应用自带加密 DNS, ⓘ limits); 「本机保存的内容」 (H12); row 「系统 DNS 经本机解析」 (是 / 否（另有 DNS 配置优先）/ 不适用); states
  disconnected, off, zero, fault. Hint 「被拦截的上报可能在 VPN 断开后补传；开启「始终开启」可大幅减少」 when something was blocked
  and 始终开启 is off (「可避免」 only if §3.10 measures 0). 设置: one `PanelToggleRow` 「追踪器拦截」; EXP items on 实验性功能.
- **Truth fix (ship first).** `dnsOverHTTPS: current.plan.dnsOverHTTPSURL != nil` (`PacketTunnelProvider.swift:1241`) is wrong
  when `:522-523` installs the plain resolver; take it from the DNS actually installed (later from `dnsPath`).
- **Oracle.** v1 tests (counters under `-race`, ring wipe, pause cap, higher `rev` wins; Linux XCTest for snapshot, mailbox,
  acknowledgement machine); MAC vectors; probe names never forwarded; unauthenticated answers match a reference resolver's. 1.5 ew.

### 3.7 C7 未列名追踪信号 (NEW; counts ON after oracle, block EXP)
- **(a) Name scorer.** One artifact `tracker.cvnn` shared with DESIGN12 U2 (same bytes in `domain-risk` for the app and
  `tracker-core` for the extension; a case checks the digest), two thresholds. Sparse int8 linear model, 4,096 rows, ≤ 64 hashed
  features, `core/tinynn`, trained by the Lab under DESIGN12 rule R.
- **(b) Beacon shape** on post-handshake TLS record sizes (a fresh server flight carries the certificate chain): for names past a
  pre-threshold, 64 keyed-tuple entries sum application-data records for 10 s; beacon = server ≤ 2 KiB, client ≥ server, ≤ 3
  exchanges; longer flows count as pooled. Inbound probe gated by an atomic "non-empty" check (≈ 1 ns otherwise). An ablation must
  show (b) adds precision, or it is dropped. **(c)** C5's fan-in.
- **EXP 「实验：拦截高置信度未列名追踪」.** Blocks only when (a) reaches the threshold set for precision ≥ 0.995 **and** (b) or (c)
  agrees; never a never-block, well-known or brand name; from the next connection to that name, so one beacon per name and session
  gets through (said in the copy); decided set 256 keyed hashes, 10-min age.
- **Oracle.** Rule R (beats the token rule and a re-tuned hand rule beyond the 95 % interval); held-out precision ≥ 0.995 on harness
  flows, 5,000 well-known names and a curated Chinese set; the ablation; `FuzzScorer`; 0 alloc; ≤ 16 KiB; ≤ 5 µs per name. Raises
  DESIGN12's extension model total from < 8 KB to < 16 KB (request to N8). **Effort** 3.5 ew.

### 3.8 C8 应用自带加密 DNS 引导 (REVERSED; counts ON, steering EXP)
- **Counts** `ownDNS` by kind: `doh-known`, `dot-853`, `httpdns-plain`, `httpdns-ip` (the last only ever counted). **EXP
  「让应用的 DNS 也经过拦截」** refuses by name or port, never by IP: port 853; known DoH hosts by SNI (`resolvers.txt` of
  `exemption-guard`); HTTPDNS endpoints by SNI or Host (`httpdns.txt`, from Alibaba's and Tencent's docs); plain `/d?dn=` requests
  are decoded by C3, counted, and with the opt-in reset so the SDK falls back to system DNS.
- **Armed only while** C4 serves, the authenticated probe passed this session, and system queries keep arriving. Disarms on every
  network change; the valve (no system query for 30 s while ≥ 5 new flows start) disarms, reports `valve`, and stays tripped for
  the session. Never touches `mask.icloud.com` and other Private Relay names, the session resolver or the profile's DoH host.
- **Oracle.** Core DoH never refused (three presets); valve trips and stays; device: Firefox and Chrome for iOS with secure DNS, an
  AdGuard and a NextDNS profile, WeChat, Taobao, Douyin fall back within 5 s, or the entry goes. **Effort** 2 ew.

### 3.9 C9 仿冒域名防护 (REVERSED)
- **(1) IDN homograph block.** A punycode label whose UTS #39 skeleton equals a brand label, on a registrable domain the brand does
  not own, is blocked at DNS and at the gate. Brands: one source with DESIGN12 N4's `brandowned.txt` (≤ 1,024: banks, payments,
  government, top Chinese and global services, with owner domains), generated byte-identical into `domain-risk` and `tracker-core`.
  Skeleton tables ≈ 0.25 MiB from Unicode's confusables (Unicode Licence v3, notice shipped; the standard beats an in-house table).
- **(2) Personal skeleton shield (EXP opt-in, D9).** 1,024 truncated keyed hashes of skeletons of registrable domains reached, ≤ 24 h
  LRU; a later IDN or mixed-script name with the same skeleton on another registrable domain is blocked (your bank, your school).
  Disclosed: a memory dump could test a guessed domain, not list visits. **(3)** Typo and random names: lab metric only.
- **Reporting.** 统计中转: category only (「仿冒域名 1 次」); brand by provider message only (D11); never the spoof. Undo: 放行 brand.
- **Oracle.** All 3,508 synthetic one-letter spoofs caught; false positives ≤ 0.25 % on 1,429 benign IDNs (0.21 % measured); 0 of
  300 on DESIGN12's curated bank, payment and government set; personal shield 0 FP over synthetic sessions (100 visited × 1,000
  benign); G13; ≤ 0.3 MiB; ≤ 3 µs per new registrable domain. **Default** (1) EXP, ON after oracle and G13; (2) EXP. **Effort** 3 ew.

### 3.10 C10 接收即丢弃 and the deferred-upload meter (NEW)
- **Meter (ON once measured).** Lab, per SDK: share of blocked events uploaded later with the VPN off, ≥ 30 runs with a confidence
  interval; the README quotes the range; the report shows the hint. 0.5 ew.
- **Accept-and-discard (EXP per entry; 标准 and 智能模式; D8).** Only for entries flagged `ack:true` (Lab-verified: the SDK deletes
  queued events on any 2xx, does not read 204 as remote config, does not break). On a plaintext HTTP/1 flow naming such a Host,
  `tcpterm` takes the device side: drops each request segment, ACKs every body segment up to Content-Length (or chunked end), then
  injects `HTTP/1.1 204 No Content`, `Content-Length: 0`, `Connection: close` with FIN; the server side is reset. TLS and QUIC are
  only reset, a TLS response is never forged, 高安全模式 keeps the reset. Blocking mostly delays (REVIEW13 #7); a 2xx drains the queue.
- **Oracle.** Flagged SDKs show 0 deferred events against the reset baseline; 50 scripted runs per SDK without crash or visible
  error (G11); injected segments accepted by gVisor and `net/http` in an in-process relay; multi-segment POSTs fully acknowledged;
  headers never stored. **Effort** 3 ew.

### 3.11 名称卫生 in extension memory (NEW, part of C1; ON with C4)
- Names on resolver, gate, CNAME and look-alike paths live only in fixed `[255]byte` slots from a pool of 64, hashed as bytes and
  zeroed after the verdict; DNS is read in place by an in-house zero-copy reader (question, CNAME/HTTPS targets, compression ≤ 8
  hops); DoH buffers zeroed; no Go string from a name; packet buffers the shield identified as name-carrying (resolver queries and
  answers, hello segments) zeroed after hand-off (cost benchmarked); with `cuventls` (DESIGN14/15) a hook zeroes record buffers.
- **Honest scope.** gomobile batch copies, `ReadBatch` output, Swift `Data` and `NEPacketTunnelFlow` buffers still hold names briefly;
  the claim is "the core keeps no plaintext names after a verdict", with I8's hashed sets disclosed.
- **Oracle.** `TestNoResidualNames` (Linux CI): 10,000 canary queries and hellos through the real `WriteBatch` path, intercept,
  gate, CNAME and an in-process DoH server; GC; scan of anonymous rw mappings via `/proc/self/mem`; residue ≤ live `crypto/tls`
  record buffers (≤ 2) before `cuventls`, 0 after; `AllocsPerRun == 0`. Go 1.26 `runtime/secret` only if verified on darwin. 2 ew.

### 3.12 C11 KTX: in-house keychain transfer of module payloads (NEW; fixes C-b)
- **Container CVMX2**: length-prefixed indexes, signatures and raw packages (no base64), DEFLATE (`compress/flate`), inflation
  capped. **Extension caps**: ≤ 2 MiB compressed, ≤ 4 MiB inflated (real content ≈ 1 MiB under bounds v2 plus DESIGN12's 256 KiB);
  `ModulesActivate` refuses a version that would exceed them (required case).
- **Ruleset deltas**: a signed delta against built-in v1, named by its SHA-256; the index entry also carries the reconstructed
  payload's SHA-256, checked after applying; op and output caps; base mismatch → built-in + notice. A tracker-core update: a few KB.
- **A/B slots**: service `dev.cuven.vpn.module`, accounts `A.0…A.n`, `B.0…B.n`, a manifest per slot `{gen, chunk SHA-256s, total
  SHA-256, size}`, a small `head {gen, slot}`; the writer fills the other slot, writes its manifest, flips head. 16 KiB chunks
  (calibration optional, never persisted; the reader trusts only the manifest). `ThisDeviceOnly`, not synchronizable, signed data.
- **Reader (extension start)**: attributes-only query; `head` and manifest; size check before any allocation; one chunk per
  `SecItemCopyMatching`, handed to Go one at a time (`ModulesImportBegin/Chunk/Commit`) with a streaming SHA-256, so the blob exists
  once, in Go; ≤ 3 retries from head, then built-in with `fallback:transfer`; `ModulesImport` re-verifies everything. Peak ≤ 6 MiB,
  transient, freed before the engine starts. No head → the v1 single item; v1 JSON still imports (old app blobs load).
- **Status, deletion**: snapshot `modules:[{id, version, status}]` (closes audit gap 11); 「删除配置和密钥」 removes all module items
  as `KeychainMailboxStore.removeAll` does (`MailboxKeychain.swift:60`); before first unlock: built-ins, status `locked`. Not KTX's,
  pre-existing: the extension does not enforce SPEC11's `seq` anti-rollback (DESIGN12 N8).
- **Oracle.** Go round trip, v1 compatibility, inflation-bomb cap, `FuzzDelta`, delta digest equality; Linux XCTest: the E2
  enumeration ported to the real `KeychainChunkStore` with a crash after every SecItem call; device G10. **Effort** 4.5 ew.

### 3.13 Optional, lower priority (NEW)
- **局域网重绑定防护.** A public name whose answer holds only RFC 1918, ULA or link-local addresses gets NODATA (loopback excluded:
  in-app local servers, and the policy blocks loopback anyway), except `.local`, `home.arpa`, exempt names and a compiled allow
  list (`routerlogin.net`, `plex.direct` …); 标准 with LAN allowed only. Oracle: a rebinding lab (answer flips to private after the
  first) is blocked; FP on split-horizon and self-hosted names ≤ 0.5 %. Count ON; block EXP MODE. 1 ew.
- **分散解析.** Queries spread over the presets the user enabled by `SHA-256(registrable domain) mod k`: fixed, unkeyed, no stored
  seed. Oracle: replay of many sessions, accumulated share per resolver ≤ 1/k + 0.05; latency parity. Claim: 「每家服务商只看到约
  1/k 的域名」. EXP MODE in 标准 and 智能模式; off in 高安全模式; chosen presets only. 1.5 ew.

## 4. App-side hardening (C1; fixed, no switch, one matrix row 「本机加固」)

| # | Gap | Change | Files |
|---|---|---|---|
| H1 | gomobile sends Go's logger to os_log; gVisor's logger prints addresses (`tcp/dispatcher.go:307`) | `quiet()` under `sync.Once` at every exported entry: `log.SetOutput(io.Discard)`, gVisor `log.SetTarget` to a discard emitter; an AST test forbids `log`, `fmt.Print*`, `os.Stdout/Stderr` writes in linked packages | new `core/mobile/quiet.go`; each exported entry in `core/mobile`, `core/mobileenroll`, `core/mobileexempt` |
| H2 | The cover misses alerts, dialogs, popovers; one alert title holds a captured domain | One cover `UIWindow` per scene above `.alert` on resign-active; drop per-sheet modifiers | new `ios/App/Shell/PrivacyCoverWindow.swift`; `AppDelegate.swift`, `CuvenApp.swift:14-51`, `RootView.swift:93`, `QRScannerView.swift:93`, `CaptureReviewSheet.swift:61-63,75`, `RuleEditorSheet.swift:89` |
| H3 | Nothing reacts to recording or mirroring | `.sensitive()` on `isSceneCaptured`: hide camera preview, redact endpoint, pin, domains; 「仍然显示」 | new `ios/App/DesignSystem/Redaction.swift`; `QRScannerView.swift:117-141`, `HomeView.swift:187`, `ServerCard.swift:58-61,111-112`, `CaptureReviewSheet.swift:149` |
| H4 | Address and pin reach the synced pasteboard | No `.textSelection`; 「拷贝」 `.localOnly`, 10-min expiry | `ServerCard.swift:61,195` |
| H5 | Third-party keyboards allowed | refuse `.keyboard` in `shouldAllowExtensionPointIdentifier` | `AppDelegate.swift` |
| H6 | 例外规则 (visited sites) in two backed-up plists; the extension's copy survives delete | One sealed keychain item (ChaChaPoly, key in providerConfiguration, this device only), read at start and with the mailbox poll | new `ios/Shared/SealedStore.swift`; `ExemptionSettings.swift:152-167`, `VPNController.swift:882-927`, `PacketTunnelProvider.swift:243-248,304-309`, `TunnelMailbox.swift` |
| H7 | Credential and device key unsealed in a group re-signing can share | Sealed the same way; legacy plaintext resealed; wrong key = no credential | `KeychainCredential.swift:63-114`, `DeviceRegistration.swift:95-117` |
| H8 | No privacy manifest | `PrivacyInfo.xcprivacy`: no tracking, no data, CA92.1, 35F9.1, C617.1; H10 derives the reason set from the binary and requires equality | new `ios/Shared/PrivacyInfo.xcprivacy` |
| H9 | Modules directory unprotected | Complete protection, backup exclusion after every atomic replace; fixed Accept-Language, no credential or validator storage | SPEC11 `ModuleUpdater` (requirement) |
| H10 | Nothing stops a regression | CI gate on built bundles: framework, required-reason and Info.plist allowlists; greps (no logging, URLSession only in speed test and updater, local pasteboard, UserDefaults keys from `StorageManifest`) | new `scripts/privacy-gate.sh`; `.github/workflows/ci.yml:329-375` |
| **H11** UP | v1 caveat: a copy of the rules stays in the system VPN configuration | After H6 it keeps only `{enabled, revision, key id}`; before first unlock no exemptions (all tunnelled, the safe direction), rules applied live via `Bypass.SetRules` once the poll reads the item; unreadable → 「例外规则未能读取」, never silence | `ExemptionSettings.swift:152-167,195-218`, `VPNController.swift:882-927`, `PacketTunnelProvider.swift:243-248,304-309` |
| **H12** NEW | 「本机保存的内容」 shows what the app *thinks* it stores | At card open, enumerate UserDefaults keys, container files (protection class, backup flag) and keychain items per service (attributes only); compare with a compiled `StorageManifest`; show 「与声明一致」 or unknown entries by kind, never content; every app-written file uses complete protection (no background mode) | new `ios/App/State/StorageAudit.swift`, `ios/Shared/StorageManifest.swift` |

H6, H7, H11 sit on the tunnel-start path: two-phase (the old copy goes only after the extension read the new item at a start),
`AfterFirstUnlockThisDeviceOnly`, one commit each, none before G6. H8 is a checkable statement, not a protection (a re-signed IPA is
never checked). Tests: `log.Writer() == io.Discard` after every entry; Linux XCTest with memory stores (seal/open, legacy migration,
wrong key, delete removes every item, no canary domain in the encoded providerConfiguration); fixtures that must fail (extra key,
unprotected file, extra framework, `print`, new plist key); device G6 and G14. **Effort** H11 + H12: 2 ew.

## 5. Interaction with existing features
1. **例外网络.** A catalogue name is **never exempt** (no pool address, always in the VPN); block beats any rule. With R3 the
   Director's non-exempt UDP and TCP queries go over core DoH; it parses IPv4 only, so no r6 then. **智能模式's OS DoH** is
   unchanged until R4; the presets are never-block and the profile's DoH host is added per session.
2. **高安全模式, never weaker.** Before R5 its DNS is unchanged; gate, report and C1 apply with the same switch. R5 swaps OS DoH for
   core DoH to the same provider inside the tunnel, no plaintext path, EXP until G1, G4, G9, D6. No pause; 放行 per connection; C10
   never; C7 blocking not offered; 分散解析 off. **includeAllNetworks**: off-profiles default the switch off and get R2 only after G1
   (and G9+); `markBlocking` (`PacketTunnelProvider.swift:325`) is untouched.
3. **DESIGN12.** No model blocks by default; C7 uses U2's `tracker.cvnn` under rule R; brand data is N4's one source;
   `TestCatalogCoveredByRisk`; U2's covering-rule note gains 「其中在追踪器名单上的仍走 VPN」. **DESIGN14/15.** SEAM moves `tlshello`
   to `core/internal/tlshello` (X0 adds `extensions.go`, NAMES `into.go`); QUICINIT owns `quicinitial`; P7 after `flows.outbound`;
   `core/doh` shareable with I9 under I1; 自检 shares WP-SELFCHECK. Wire, relay and QR unchanged: detection is unaffected.
4. **Speed test, modules, capture.** `speed.cloudflare.com`, relay hosts, `raw.githubusercontent.com` and the R2 zones are
   never-block in code, so a bad `tracker-core` cannot block its own fix. Capture, cover traffic and conntrack are untouched.

## 6. Module fit
- **`tracker-core`** (sixth id): kind `ruleset`, 「追踪器名单」, `extension: true`, built-in v1 via `go:embed` in
  `core/shield/trackerdata`. Files: `catalog.json` (`{"v":1,"services":[{"id":17,"name":"AppsFlyer","cat":"attribution",
  "suffixes":[…],"evidence":"https://…","breaks":"…","ack":false}]}`), `allow.txt`, `cloak.json`, `httpdns.txt`, generated brand
  data, optional `tracker.cvnn`, `notice.txt` (+ `license-adguard-cname.txt` only while §3.5 needs it).
- **Bounds** (`trackerdata.Load`, app and extension; refusal = built-in + notice): must-block floor stays; never-block only grows,
  never covered; names only (`names.Normalize`, ≥ 2 labels, no IP literal, wildcard, public suffix, special-use, multi- or
  path-tenant host); append-only ids; churn ≥ 90 %; ≤ 4,096 suffixes, 256 services, 256 cloak targets until KTX ships. **Bounds
  v2** (D10): ≤ 16,384 suffixes (128 KiB of hashes), ≤ 1,024 services and cloak targets, `ack` only with HTTP evidence and a lab
  id, `tracker.cvnn` under DESIGN12 caps (≤ 4,096 rows, ≤ 16 KiB, ≤ 5 µs), deltas allowed; `minCore` keeps older apps on v1.
- **Cases (CompareCard).** Required: must-block probes block; never-break suite (sign-in incl. WeChat and Alipay, payment, captcha,
  push, crash reporting, deep links, Apple, DoH presets, module source, speed test); alias chains; Lab oracles (i)–(iv); brand
  digest equals `domain-risk`'s. Scored: vendor-documented corpus coverage. **Requests to N8** (steward of `core/modules/**`):
  BoundsVersion 2 optional files, KTX hook and extension cap, `tracker-core` registration. Shows: card 「追踪器名单」 in 模型.

## 7. Measurement

### 7.1 Budgets (NE: 32 MiB Go soft limit under about 50 MiB)

| Part | Memory | CPU |
|---|---|---|
| Shield base (set, TLS/QUIC gates, queue, report) | bound 0.6 MiB, typical < 64 KiB | fast path ≤ 100 ns, 0 alloc; lookup ≤ 124 ns; ≤ 4 µs per Initial |
| Resolver (intake, client stack, TCP terminator, DoH) | ≤ 1 MiB at 64 queries in flight | ≈ 2 µs per query + DoH round trip |
| Name slots; C7 and C5 signal tables | 16 KiB; ≤ 48 KiB | 44 ns per name; ≤ 5 µs per scored name |
| C9 look-alike tables | ≤ 0.3 MiB | ≤ 3 µs per new registrable domain |
| KTX import | ≤ 6 MiB transient, before engine start | ≤ 50 ms |
| **Total steady** | **≤ 2 MiB** inside DESIGN15's combined NE gate (D12); G4 fails above 2.5 MiB | no idle timer; one DoH connection |

### 7.2 Device gates
- **G1** iOS 27, Connectivity Assist on, Wi-Fi + cellular, 防止应用绕过 VPN off and on: a blocked name (NODATA; reset; strict-mode
  no-answer) causes no query or connection outside the tunnel (router capture); decides default-on, R2 in off-profiles, SERVFAIL.
  **G2 / G2+** 标准 really sends readable port-53 queries, with and without a DNS profile; does iOS upgrade the in-tunnel preset or
  a custom server by DDR today? **G3** apps fail fast on RST and ICMP; no retry storm.
- **G4** Instruments with the shield **and every EXP feature of DESIGN12–15 on**, against the combined gate. **G5** time from 放行
  to working (copy 「约一分钟内生效」 until measured). **G6** H6/H7/H11 migrations under re-signing; an on-demand start before first
  unlock tunnels everything. **G7** control over the 统计中转. **G8** the owner's sign-in, payment and Chinese apps with the list.
- **G9** core DoH vs OS DoH per strict mode: 200-name scripted run, 1 h idle wake-ups, Connectivity Assist with DoH failing (nothing
  outside the tunnel). **G9+** cold start on the owner's China→VPS path; router capture of trustd AIA/OCSP during DoH checks.
- **G10** KTX: 1 MiB blob, 100 activate/rollback cycles with starts, 0 mixed imports, ≤ 50 ms. **G11** accept-and-discard per SDK.
  **G12 / G12+** probe zone reaches the shield; unauthenticated labels look standard. **G13** look-alike FP on scripted browsing.
  **G14 (NEW)** log silence: a 30-min Console capture, every feature on: nothing from `org.golang.mobile`, no address or name.

### 7.3 Owner decisions
**D1** strict modes ship with the connection layer only until R4/R5 (recommended). **D2** service ids cross the 统计中转
(recommended). **D3** lock the switch in 高安全模式 only after G1–G4 and G9. **D4** before G1: footnote ¹ or off everywhere; ad
networks in the default set. **D5** the 10-min ring. **D6** core DoH in 高安全模式 after G9 (recommended). **D7** with the switch
on, 标准 resolves over DoH (recommended: stronger for privacy, not faster — a cold query costs ≈ two tunnel RTTs more); D7b later,
also with the switch off. **D8** accept-and-discard per SDK, EXP. **D9** personal look-alike shield opt-in (recommended). **D10**
bounds v2. **D11** look-alike brand ids over the 统计中转 (recommended: no). **D12** the ≤ 2 MiB allotment, set with DESIGN15.

### 7.4 Verification
```
cd core && gofmt -l . && go vet ./... && go test -race -count=1 ./shield/... ./doh ./internal/... ./exempt/... ./mobile ./modules
for f in FuzzGate FuzzQUICInitial FuzzHTTP1 FuzzDNSQuery FuzzDNSAnswer FuzzScorer FuzzCatalog FuzzDelta; do go test -run '^$' -fuzz=$f -fuzztime=60s ./shield/... ./modules; done
go test -run 'TestShieldImports|TestResolverNoDial|TestDialerOnlyInTunnel|TestNoResolverEgress|TestNoResidualNames' ./shield/... ./mobile
go test -run '^$' -bench 'Outbound|Inbound|Decide|Intercept|Initial' -benchmem ./shield/...   # fast path <= 100 ns, 0 allocs
go test -race -run Shield ./wg ./tunnel && CUVEN_PERF=1 CUVEN_SHIELD=1 go test ./wg -run '^TestPerf' -count=1 -timeout 0 -v
go run ./cmd/cuven-trackers lint && go run ./cmd/cuven-module verify && ! go list -deps ./mobile ./mobileenroll ./mobileexempt | grep -q trackerlab
go test -race -count=1 ./... && bash scripts/privacy-gate.sh <built ipa>        # privacy gate in CI after the Release build
```
Swift: Linux XCTest (snapshot, mailbox, control machine, SealedStore, KTX enumeration, StorageAudit), then the macOS `ios` job, which
also runs the shield and quicinitial tests on arm64.

## 8. Work packages (disjoint file ownership)

| WP | Owns | Needs |
|---|---|---|
| **SEAM** (lead, one commit) | `tlshello` → `core/internal/tlshello` (+ `ParseHandshake`; import lines of `exempt/guard.go`, `exempt/capture/stash.go`); `core/shield/api.go`; in `core/mobile/engine.go` only: shield field, `SetShield`, `Intercept`, the r4/r6 drop in `allowsForwarded`, `Outbound`/`Inbound`, `writeCore`/`coreOrigin`, the `ReadBatch` divert, `quiet()`; `core/mobile/quiet.go` | — (`engine.go` steward DESIGN12 N8; DESIGN14 X8 adds ackthin after `flows.outbound`) |
| **LAB** | `core/cmd/cuven-trackers/**`, `core/internal/trackerlab/**`, `tools/sdkharness/**` | none: start now |
| **DATA** | `core/shield/trackerdata/**` | LAB, SEAM |
| **GATE** | `core/shield/{set,decide,gate,http1,packet,inject,tcpterm,ack}.go` + tests | SEAM |
| **QUICINIT** | `core/internal/quicinitial/**`, `core/shield/quic.go`, `core/shield/testdata/quic/**` | SEAM; DESIGN14 X0 imports |
| **NAMES** | `core/shield/{nameslot,dnsread}.go`, `core/internal/tlshello/into.go`, `core/shield/memscan_linux_test.go` | SEAM |
| **DNS** | `core/shield/{dns,cname,rebind}.go` + tests | NAMES |
| **RESOLVE** | `core/shield/resolve/**`, `core/doh/**`, `core/tunnel/client.go`, `core/mobile/resolver.go` | SEAM, NAMES, GATE |
| **SIGNALS** | `core/shield/{suspect,lookalike,bypassdns}.go` + tests | DATA, NAMES |
| **REPORT** | `core/shield/{report,control,probe}.go` + tests | SEAM |
| **CORE-INT** | new `core/mobile/shield.go`; `core/mobile/bypass.go`; `core/exempt/director.go` (Filter, Upstream) + `director_filter_test.go`; `quiet()` lines in `core/mobileenroll`, `core/mobileexempt`; `core/wg/integration_shield_test.go`, `core/tunnel/shield_relay_test.go` | the core WPs |
| **KTX** | new `core/modules/{export_v2,delta}.go` (+ `export.go` hook via N8); new `ios/Shared/ModuleTransfer.swift` (`KeychainChunkStore`, modelled on `MailboxKeychain.swift`) + Linux XCTest | `wf11/modules` merged |
| **MODULE** | new `core/modules/kind_tracker.go`; the `definitions`, `moduleOrder`, `fixedComponents` lines; `modules/` package and index | KTX, DATA |
| **EXT** | `ios/Tunnel/{PacketTunnelProvider,StatsBoard,SessionStatistics,TunnelMailbox}.swift`, new `PrivacyBoard.swift`; `ios/Shared/{TunnelStats,Mailbox,AppMessageRoute}.swift`, new `TrackerSettings.swift`; the KTX reader call | CORE-INT (stubs first) |
| **UI** | new `ios/App/Screens/Monitor/{PrivacyReportCard,PrivacyReportView,StoredDataCard}.swift`, `State/PrivacyReportModel.swift`, `Settings/TrackerShieldRow.swift`, rows on the 实验性功能 page; `VPNController.swift` staging; `HomeView.swift` callout | EXT; SPEC11 UI; DESIGN15 WP-APP |
| **HARDEN** | the H1–H5, H8, H10, H12 files | H5, H8, H10 now; UI files after SPEC11's UI merge |
| **STORE** | the H6, H7, H11 files | after EXT and UI; ships after G6 |
| **DOCS** | §10 in `README.md`, `PrivacyView.swift`; `dataNotices`; `OpenSourceLicenses.json` | last |

Other plans' files: `core/mobile/engine.go`, `core/modules/**`, `modules/**` → DESIGN12 N8 (named lines; the later package rebases);
`core/mobileexempt/**` → N6; `core/cmd/cuven-licenses/**` → N4; `ios/**`, `README.md` → N9, which rebases on EXT, UI, HARDEN, STORE,
DOCS. EXT is sequenced with SPEC11's module import and DESIGN14 X9 in the provider file.

**Order.** **Phase 0:** SEAM; truth fix; H1, H5, H8, H10; KTX (SPEC11 needs it); LAB and QUICINIT start. **Phase 1:** GATE, NAMES,
DNS (in place, 标准), REPORT, DATA (Lab-verified built-in), RESOLVE to R1, CORE-INT, EXT. **Phase 2:** C5 v2; R2, R3; SIGNALS
count-only; C8 counts; C9 (1) EXP; UI; rest of HARDEN; MODULE. **Phase 3:** R4; R5 after G9 and D6; C7 and C10 EXP; §3.13; STORE
after G6; tracker-core v2 (MOD). Each item lands behind ON-after-oracle, MODE, MOD or EXP; a failed experiment returns to today's
behaviour at the next connection. **Effort** ≈ 51 ew on top of the v1 suite; the Lab (≈ 11) and the resolver (≈ 8.5) dominate.

## 9. Risks

| Risk | Mitigation |
|---|---|
| The resolver becomes a single point of failure, or leaks | R1 shadow agreement first; staged per mode; 标准 plain fallback; per-stage rollback; I7 drop of r4/r6 and `TestNoResolverEgress` |
| Cold encrypted DNS is slower | resumption, activity-tied idle, cold start measured (G9+); D7 promises privacy, not speed |
| A blocked answer makes iOS retry outside the tunnel | G1 before default-on and before R2 in off-profiles; NODATA first, plan B behind one constant |
| DDR suppressed; trustd fetches outside the tunnel | C-c and the core's verified discovery; G2+; G9+ (else R2 needs `includeAllNetworks`) |
| Memory (two stacks, tables, KTX) | ≤ 2 MiB allotment; G4 with every EXP feature on; KTX peak before engine start |
| The list, a forged 204 or app-DNS steering breaks apps | floors, Lab never-block mining, required cases, G8, 放行, pause; lab-qualified `ack` entries, whole request acknowledged, G11; probe arming, disarm on network change, sticky valve; EXP |
| Probe as a product fingerprint; hashed sets confirming visits | authenticated labels, `<ns>` from Kp, core-* only; age bounds, wipes, opt-in, truncation, README disclosure |
| Module transfer corrupt or oversized | A/B, manifests, streamed hashing, caps before allocation, E2 port, G10 |
| Licence or SDK-terms contamination | GPL lists private, counts only; NC lists never; evidence per entry; lockfiles, test ad units, no clicks, rate limits |

## 10. Text

### 10.1 README (new section 「隐私防护」; existing sentences stay; the bracket changes at R4/R5; storage sentences ship with STORE)

> **追踪器拦截（实验）**　「设置 › 隐私与流量 › 追踪器拦截」开启后，VPN 连接期间按服务器名称拦截名单内的第三方广告、统计分析、归因和指纹服务器，对手机上所有应用和网站生效，全部在本机完成。
> - **连接层**（三种模式都有）：隧道扩展读取每个新连接里未加密的服务器名称（TLS 的 SNI、QUIC 的首个握手、明文 HTTP 的 Host）。名称在名单上时，握手的最后一段不会发出，连接立即被重置。对方最多收到握手的前半段，收不到任何请求。
> - **DNS 层**：系统的 DNS 查询交给隧道扩展里的解析器。名单内的域名直接得到“无记录”的回答；其余查询用 DNS over HTTPS 加密，经隧道发给你所选 DNS 服务，网络和你的服务器都读不到域名。解析器不缓存、不保存域名，也不能自行联网。[目前用于普通模式和开启例外网络的智能模式；其他情况在真机验证后分阶段启用，在此之前由系统自行加密 DNS，只有连接层。]
> - **伪装识别**（范围同 DNS 层）：网站把自己的子域名用 CNAME 或 HTTPS 记录指向追踪服务商时，按该服务商拦截。
> - 名单由本项目整理：每条都附服务商自己的公开文档并经工具逐条核对，精确到上报用的主机名；不拦截登录、支付、验证码、推送、崩溃上报、深度链接和 Apple 的域名。“在名单上”只表示它是已知的第三方收集地址，不表示该服务有害。名单更新只在你点「检查更新」时下载，是带签名的数据，不是代码。
>
> 须知：
> - VPN 看不到 HTTPS 的内容。网站或应用经自己的服务器收集数据（第一方追踪、服务器端转发、设备指纹），拦不住。
> - 外层名称不在名单上的加密客户端问候（ECH）连接、TLS/QUIC/HTTP 以外的协议、直接连固定 IP 的连接和名单之外的服务器不会被拦截；读不出名称的握手一律放行，计入“未核对”。应用自带加密 DNS 或 HTTPDNS 时会绕过 DNS 层，连接层仍然有效。QUIC 的识别是实验性的。
> - 只在 VPN 连接期间有效。实测中，被拦截的统计事件有 X–Y%（因组件而异）会在 VPN 断开后用真实地址补传（发布时填入实测值）；开启「始终开启」可大幅减少。
> - 普通模式改用加密 DNS 后，较长时间没有网络活动后的第一次查询会慢一些。
> - 游戏的激励广告和部分带广告的视频可能无法播放。可在隐私报告里按服务商「放行」或「暂停 10 分钟」，约一分钟内生效。高安全模式没有暂停，放行只对本次连接有效。
> - 关闭「防止应用绕过 VPN」的配置默认不开启：被拦截后 iOS 是否会改走蜂窝网络重试，尚未在真机验证。
> - 例外网络：名单内的域名永远不会直连，即使被例外规则覆盖也只走 VPN。开启例外网络时，其余查询同样加密发出，不再以明文经过服务器。
>
> **仿冒域名防护（实验）**　用 Unicode 标准的易混淆字符表比对国际化域名与银行、支付、政府及常用服务的名称，冒充者被拦截。报告只显示“仿冒域名 N 次”。
>
> **实验性功能**（「设置 › 实验性功能」，默认全部关闭，每项注明它在内存里保留什么）：拦截高置信度的未列名追踪（模型打分并有流量特征佐证，从同一名称的下一次连接起生效）；让应用自带的加密 DNS 也经过拦截（按名称和 853 端口拒绝，系统查询中断或切换网络时自动停用）；个人仿冒防护（内存里保留 24 小时内访问过的网站的截短散列）；对少数经实验室验证的明文统计地址回复“已收到”，让它们不再补传；局域网重绑定防护；分散解析（按域名固定分给你所选的几家 DNS 服务，每家只看到约 1/k）。
>
> **隐私报告**　「诊断与安全 › 监控 › 隐私报告」按类别和服务商显示本次连接的拦截次数和各层的核对比例。数字只在隧道扩展的内存里，断开即清零，不写入磁盘，也不记录你访问的域名。次数是被重置的连接和被拒绝的查询的次数：应用重试会多计，系统缓存会少计；它不是“被阻止的追踪器数量”，零次也不代表没有追踪。应用无法知道请求来自哪个 App。「自检」发出一次带签名的查询，确认系统 DNS 确实经过本机解析器，别的解析器无法伪造这个结果。经统计中转读取时，转交的内容增加拦截状态、名单版本、各类次数和服务商编号，仍然没有域名、地址或密钥。
>
> **本机加固**　核心引擎不向系统日志写入任何内容。隧道扩展判定后不保留明文域名：域名只在固定缓冲区里处理，判定后清零；仅有的会话集合是带密钥的散列，最长保留 10 分钟（个人仿冒防护为 24 小时，需手动开启），断开或点「清除」即删除；系统转交数据包的缓冲区不在此列。应用切到后台时整个窗口（包括弹窗）被遮盖；录屏或镜像时隐藏扫码画面、服务器地址、证书指纹和域名。服务器地址只能用「拷贝」按钮复制，只留在本机剪贴板，10 分钟后失效。规则输入框不接受第三方键盘。连接密钥、设备密钥和例外规则在钥匙串中再加一层加密；例外规则不再写入偏好设置文件和系统 VPN 配置。「本机保存的内容」逐项核对应用实际保存的数据是否与声明一致。限制：iOS 没有阻止静态截屏的公开接口；卸载应用不会删除钥匙串中的密钥，请先用「删除配置和密钥」；隐私清单在重签安装时不被系统检查，只是一份可核对的声明。

### 10.2 In-app 隐私说明 (`PrivacyView`) and licence page
- **追踪器拦截**：「开启后，VPN 连接期间按名称拦截名单内的第三方广告、统计、归因和指纹服务器，并把系统 DNS 加密后经隧道发出，全部在本机完成。它看不到 HTTPS 的内容，拦不住网站或应用经自己的服务器进行的追踪；使用 ECH、固定 IP 或名单之外的服务器的连接不会被拦截。VPN 断开后不再生效。」
- **隐私报告**：「拦截次数只保存在隧道扩展的内存里，按类别和服务商汇总，不记录你访问的域名，断开即清零。经统计中转读取时只多出拦截状态、名单版本、次数和服务商编号。」
- **应用自己会联系谁**：「你的服务器（隧道和设备登记）；所选的 DNS 服务（经隧道）；Cloudflare（仅在你滑动启动测速时）；模块来源 GitHub（仅在你点「检查更新」时）。它们能看到连接的 IP 地址和时间。除此之外，应用不联系任何服务器。」 **本机保存**, added: 「卸载应用不会删除钥匙串中的密钥；设备备份包含界面偏好文件。」 (second half goes with H6). The `privacy` field sentence also goes into `ios/Shared/Mailbox.swift:8-13` and `ios/Shared/TunnelStats.swift:3-6`.
- **Licence page** (`dataNotices`, via N4): (1) `cuven/tracker-core`, 「Cuven 追踪器名单」, 「项目自有」: "Compiled by the project from
  each vendor's public documentation and the project's own measurements; every entry cites and verifies its source; no third-party
  blocklist is included; a listed name is a known third-party collection endpoint, not a statement that the service is malicious."
  (2) Unicode confusables (UTS #39), Unicode Licence v3, shared with N4's entry. (3) `AdguardTeam/cname-trackers` (MIT, 「Copyright
  2021 Adguard Software Ltd」, LICENSE verbatim) **only while** an entry derives from it. (4) No entry for HaGeZi, OISD or AdGuard
  DNS filter (never distributed); README maintainer note: 「维护工具只在维护者本机用这三份公开名单（GPL-3.0）统计重合数，不复制其中
  的条目，也不随应用分发。」

## 11. Still rejected (hazards, never effort)
TLS interception. ECH stripping or editing HTTPS records. An in-tunnel listening channel (any app can reach it). Names or list
indices in the 统计中转 (service and brand ids are catalogue codes, D2, D11). A persisted per-name 放行, lifetime totals, a resolver
cache or stored names. Per-app attribution claims. Notifications with names. Automatic list updates. Shipping GPL or non-commercial
lists. Blocking public DoH, or a model-only block, by default. The still-screenshot hack. Blocking by IP (HTTPDNS included). A
session-keyed sharding hash. User-visible typo counts. "Observe, then cut" (early data would reach the tracker).

---

## Errata W0 (2026-12-02, ROADMAP16 wave W0, branch `wf16/w1-w0-contracts`)

ROADMAP16 §1 and `core/REGISTRY.md` win where they disagree with this design. File:line anchors below are re-based on
the W0 head `dd4623b` (stage 11 `9827cba` plus W0); every anchor of this document not listed here was checked and still points
at the same code.

**E1. Anchors re-based.**

| In the text | Now | What |
|---|---|---|
| `core/exempt/internal/tlshello/tlshello.go:76-110` (C-a) | `core/internal/tlshello/tlshello.go:85-119` (`serverName` from `:80`) | moved by SEAM; still reads extension 0 only |
| `core/modules/export.go:10` (C-b) | unchanged | `MaxExportSize` |
| `core/mobile/engine.go:515` (`writePackets`) | `engine.go:618` `writePackets` → `:641` `writeFrom` (`:641-681`) | the outbound slots |
| `engine.go:546` (`allowsForwarded`) | `engine.go:686` | now also drops the resolver's addresses (`resolverAddresses`, `:214-251`) |
| `engine.go:569-611` (`ReadBatch`) | `engine.go:711-750`; slots in `deliver`, `:758` | the inbound slots |
| `engine.go:122` (`inbound`) | `engine.go:124`; the shield's pointer is `:127` | |
| `PacketTunnelProvider.swift` `begin` `:205-250`, engine creation `:389`, `readFromBypass` `:631` | `:221-268`, `:407`, `:649` | `stopTunnel` `:70-96` unchanged |
| `PacketTunnelProvider.swift:243-248, 304-309` (H6, H11) | `:261-266`, `:322-327` | |
| `PacketTunnelProvider.swift:325` (`markBlocking`) | `:343` | |
| `PacketTunnelProvider.swift:1241` (`dnsOverHTTPS`) and `:522-523` (C6) | `:1259`, `:540-541` | |
| `networkSettings` `:521-530`, `allowFailover` `:531-535`, `makeBypass` `:272` (§3.4; the text after `director.go:448` means the provider file) | `:539-548`, `:549-553`, `:290` | |
| `RootView.swift:93` (H2) | `ios/App/Shell/RootView.swift:108` | |
| `CaptureReviewSheet.swift:61-63, 75` (H2) and `:149` (H3) | `:87-89` (the alert whose title holds a captured domain), `:100`; `:196` | |
| `RuleEditorSheet.swift:89` (H2) | `:111` | |
| `HomeView.swift:187` (H3: endpoint on the home screen) | gone | stage 11's 主屏幕 shows `ServerSummaryCard` (`ios/App/Screens/Home/ServerSummaryCard.swift:18-45`): name and transport only, no address or pin |
| `ServerCard.swift:58-61, 111-112` (H3) | `ios/App/Screens/Servers/ServerSheet.swift:332-339` | `ServerCard.swift` no longer exists; the details rows 地址, 端口, 证书指纹, 隧道地址 of `ServerSheet` |
| `ServerCard.swift:61, 195` (H4: `.textSelection`) | `ServerSheet.swift:333, 336, 339` | address, pin and tunnel addresses are selectable there; also `DiagnosticsView.swift:268` writes `UIPasteboard.general` (诊断 拷贝) and needs the same `.localOnly` + expiry |
| `VPNController.swift:882-927` (H6, H11) | `:922-970` (`deleteConfiguration`) | |
| §6 "Cases (CompareCard)" | `ios/App/DesignSystem/Panels/CompareCard.swift` | stage 11's comparison card; case outputs are `.textSelection` at `:311` (module case text only, never user data) |

**E2. What W0 landed of SEAM (and how it differs from §8's row).**
- `tlshello` lives in `core/internal/tlshello` with `ParseHandshake` (the handshake layer of QUIC CRYPTO data; `Parse`
  delegates to it; `FuzzParseHandshake`). NAMES adds `into.go`, X0 `extensions.go`.
- `core/shield/api.go` holds `Verdict` (`Forward`, `Drop`), `Hooks` (`Intercept`, `Outbound`, `Divert`, `Inbound`)
  and the sketch's verdict-time and flow-close hooks (`FlowVerdict`, `FlowClose`, `FlowObserver`, `FlowSource`):
  integers only (keyed flow and name hashes, ≤ 64 hashed name features, first-flight and byte counts). D13-GATE
  stewards it from W3.
- `TestShieldImports` (`core/shield/imports_test.go`) allows, besides the standard library without `net`, `net/*`
  (except `net/netip`), `os`, `os/exec`, `syscall`, `unsafe`, `crypto/tls`, `crypto/x509`, `log`, `log/slog`:
  `golang.org/x/net/dns/dnsmessage`, `core/internal/{tlshello,quicinitial,namefeat}` and `core/tinynn` (ROADMAP16
  decision 23). No package in the closure may be `net`, `net/http`, `crypto/tls`, `os/exec`, `crypto/x509`.
- `engine.go`: the slots of ROADMAP16 decision 7 exist and are empty. `Engine.setShield` (unexported) holds the
  hooks; the exported `SetShield` that takes the gomobile `Shield` is CORE-INT's, in `core/mobile/shield.go`.
  `writeCore` sends the core stack's packets (policy and connection tracking, no gates). The r4/r6 drop is
  `packetPolicy.resolver`, empty until CORE-INT sets it, and covers r4 written as `::ffff:r4`.
- **H1 is stronger than §4 says:** `quiet()` is not under `sync.Once`. `core/internal/quiet.Silence` runs at every
  exported entry of `core/mobile`, `mobileenroll`, `mobileexempt`, `mobilespeed` and `mobilemodules` and re-silences
  if anything pointed a logger elsewhere (an uncontended mutex and two atomic loads). It also silences the quic-go
  fork (patch 17, `quic.SilenceLogs`). `TestQuietAtEveryEntry` per package proves `log.Writer() == io.Discard` after
  every entry. The AST test over first-party code (no `log`, `fmt.Print*`, stdout or stderr writes) stays HARDEN-CORE's,
  W1.

**E3. Decisions that change this text.**
- Statuses (ROADMAP16 decision 19): KTX's `fallback:transfer` (§3.12) is status `fallback` with `reason` `transfer`;
  "before first unlock: built-ins, status `locked`" is status `builtin` with `reason` `locked`. The `reason` field
  exists since W0 (refusal codes; `locked` and `transfer` reserved).
- KTX keychain service (decision 28): `TunnelConfiguration.moduleService` (`dev.cuven.vpn.modules`), not
  `dev.cuven.vpn.module`; accounts `A.n`, `B.n`, `head`; account `active` stays readable as the v1 fallback.
- `tracker-core`: module slot order 50, kind ruleset, site both, extension cap 1024 KiB (`core/REGISTRY.md` §7).
- Labels: `cuven/dns-probe` (C6's `Kp`) and the licence id `cuven/tracker-core` are reserved in the registry; flip
  them to landed in the commit that first uses them, or `TestLabelsRegistered` fails.
- Matrix rows reserved: `local-hardening` (本机加固), `tracker-shield` (追踪器拦截), `encrypted-resolver` (加密解析).
- Ledgers: DESIGN13's memory line is 2.0 MiB and fails at 2.0 (§7.1's "G4 fails above 2.5 MiB" is superseded); CPU
  0.5 µs per packet at 平衡, U9b counting inside (`core/REGISTRY.md` §11).
- Item ids carry the prefix: D13-C1…C11, D13-H1…H12, D13-I1…I8, D13-G1…G14, D13-D1…D12; resolver stages are
  RS1–RS5 (this text's R1–R5).
