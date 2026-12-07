# Handoff: shield track → app (D13-EXT, 隐私报告 UI) and lead (docs)

Track **shield**, branch `claude/r16-shield`. Go API landed in `core/mobile/shield.go`; everything below is what the
extension and the app need to wire 追踪器拦截 (DESIGN13 C3–C6) and its report. Nothing here changes the wire, the relay
or the QR code.

## 1. Extension wiring (D13-EXT, `ios/Tunnel/PacketTunnelProvider.swift`)

| When | Call | Notes |
|---|---|---|
| `begin`, switch on | `MobileNewShield(configJSON)` | JSON below; keep the object for the whole session, like `Bypass` |
| each engine creation, before `start…` | `engine.setShield(shield)` | the shield outlives engines |
| `makeBypass` (例外网络 on) | `bypass.setShield(shield)` | a listed name is never exempt; the layer's resolver answers blocked names |
| always while running | a reader loop `shield.readBatch()` → `packetFlow.writePackets` | mirrors `readFromBypass`; returns an error once closed |
| provider message / 统计中转 | `shield.statsJSON()` into `TunnelStatsSnapshot.privacy` | counts and catalogue service ids only (D-09) |
| provider message only | `shield.recentJSON()` | D-12 ring: ≤ 32 blocks, ≤ 10 min; never over the 统计中转 |
| app control | `shield.control(json)` → `Bool` applied | `{rev, pause, allowed, session, clear, allowExperimental}` (shape below); higher `rev` wins; `allowExperimental` 放行s the experimental blocks (仿冒域名, 未列名追踪) for this connection, also in 高安全模式 |
| `stopTunnel` | `engine.setShield(nil)`, `bypass.setShield(nil)`, `shield.close()` | wipes counters and session sets |

Control JSON (≤ 128 KiB, ≤ 1024 `allowed` pairs and ≤ 1024 `session` entries; over a cap that list is dropped):

```json
{"rev":12,"pause":0,"allowed":[{"id":17,"name":"AppsFlyer"}],"session":[{"id":54,"name":"Mixpanel"}],"clear":false,"allowExperimental":false}
```

- `allowed`: the remembered 放行s as **(id, name) pairs**, the name exactly as `servicesJSON()` gave it when the user
  allowed it. The extension honours a pair only while the catalogue it runs with names that id the same (also
  re-checked when a module update swaps the catalogue); a mismatched or unknown pair keeps the service blocked. The
  old bare-id form (`"allowed":[17]`) still parses for one release but **放行s nothing** (fail closed). Ignored in
  高安全模式.
- `session`: this connection's 放行s, as (id, name) pairs checked the same way (send these). Bare ids from this
  shield's own report (`statsJSON`, `recentJSON`) are still accepted, but only until a catalogue is swapped in live.

`configJSON`:

```json
{"mode":"standard|smart|strict","dnsInPlace":true,"cname":true,"sessionHosts":["relay host","DoH host","raw.githubusercontent.com"]}
```

- `mode`: `strict` = 高安全模式 (no pause, remembered 放行 ignored, only `session` 放行 applies).
- `dnsInPlace`: only honoured in `standard` (v1 mechanism A: port-53 queries for listed names answered NODATA).
- `cname`: ignored in `strict`. Set it where the in-place layer serves (标准).
- `personalLookalike` (optional, default false): 「个人仿冒防护（实验性）」 on 实验性功能. Copy: 「记住 24 小时内访问过的网站
  （只保留截短的散列），拦截看起来与它们一样的国际化域名。内存里的散列无法列出你访问过的网站，但可以用来核对一个猜测的网址。」
- `sessionHosts`: ≤ 64; the relay host(s), the profile's DoH host, the module source and the speed-test host. They are
  never blocked even if a catalogue update listed them.

Default of the switch (D-11, accepted recommendation): ON; **off and labelled 实验 in profiles with 防止应用绕过 VPN off**
until device gate G1 has run. 高安全模式: not locked (D-10 needs G1–G4, G9).

## 2. Report JSON (`statsJSON`)

```json
{"v":1,"state":"on|paused|fault","strict":false,"version":1,"services":117,
 "gates":{"tls":{"checked":0,"blocked":0,"allowed":0,"unchecked":0},"quic":{…},"http":{…},"dns":{…},"cname":{…}},
 "categories":{"ads":0,"analytics":0,"attribution":0,"fingerprint":0,"cloaked":0},
 "byService":[[17,3]],"uncheckedECH":0,"ownDNS":0,"pauseSeconds":0,"revision":0}
```

`recentJSON`: `[{"service":17,"gate":"tls","category":"attribution","agoSeconds":12}]`, newest first.

Service names for ids: `shield.servicesJSON()` (the catalogue this shield judges with) or `MobileTrackerServicesJSON()`
(the catalogue new shields start with: the active `tracker-core` module, else the built-in), each
`[{"id":17,"name":"…","category":"attribution","verified":true}]`.

## 3. 隐私报告 UI (Chinese copy, DESIGN13 §3.6 and §10)

- 监控 card 「隐私报告」: total blocked this connection (sum of `gates.*.blocked`), the category line
  (广告 / 统计分析 / 归因 / 指纹与数据平台 / 伪装), button 「暂停 10 分钟」 (hidden when `strict`).
- Tap → list of services (from `byService`) with 「放行」 (control `allowed`; in 高安全模式 `session`, copy 「仅本次连接」).
- Lines: 「未核对」 = Σ `unchecked`; coverage per layer = checked ÷ (checked + unchecked);
  「疑似 ECH 隐藏」 = `uncheckedECH`.
- States: 未连接, 已关闭, 「本次连接尚未拦截」 (zero), 「已暂停（剩余 N 秒）」, 「出现故障，已全部放行」 (`fault`).
- ⓘ limits text: 「次数是被重置的连接和被拒绝的查询的次数：应用重试会多计，系统缓存会少计；它不是“被阻止的追踪器数量”，零次也不代表没有追踪。」
- 设置 › 隐私与流量: one `PanelToggleRow` 「追踪器拦截」 (staged VPN edit through the SaveBar; pause and 放行 apply live).

## 3a. Evidence tiers and the README numbers (lead)

- Only **verified** services (the Tracker Lab found every name on a pinned source) block. **Documented** services are
  counted only: `gates.*.observed`, shown as 「疑似追踪（未核实）」, never blocked, never exempt.
- Built-in tracker-core v1 after tlab batches 1–5: **46 verified services (84 names) block; 75 documented services and
  the documented names of verified services (299 names) are counted only**; 121 never-block names in `allow.txt` plus a compiled floor of 21; 10 cloak targets: the 3 of Adobe (verified) block
  CNAME cloaking into them, the other 7 belong to documented services and only count. `trackerdata.Catalog.TierCounts()` gives the numbers for any version.
- tracker-core's must-block module cases on the built-in: **3 block** (google-analytics.com, api.mixpanel.com,
  api2.amplitude.com probes) and **10 are counted** (「疑似追踪（未核实），只计数」); pinned in
  `TestTrackerCaseOutputsFollowTiers`.
- A counted-only name (a documented service's suffix, a verified service's documented name) inside a verified zone
  is refused, in `trackerdata.Load` and by an update against the built-in's verified zones: it would make that subtree
  count-only.
- Built-in ids are append-only and a built-in service's name is frozen: an update that reuses a built-in id for another
  name, moves a built-in verified zone to another id, or gives a verified suffix inside one to another id is refused.
  An update's own new ids are not protected across updates, so **放行 is bound to (id, name) on the app side**: store
  both, and drop a remembered 放行 whose id now names another service (`shield.servicesJSON()` or
  `MobileTrackerServicesJSON()`: `[{"id","name","category","verified"}]`).
- No consent, GDPR, purchase-verification or SDK-config host is listed.
- Evidence rule: a source naming `*.zone` (the vendor's own documentation of its SDK's collection domain) verifies the
  zone and every name inside it.
- 隐私报告 copy for observed: 「疑似追踪（未核实）N 次：名单内、但证据尚未经实验室核实的地址，只计数，不拦截。」

## 4. Experimental rows (实验性功能), all off by default

| Row | Go | Copy |
|---|---|---|
| 个人仿冒防护 | `personalLookalike` in `NewShield` | above |
| 拦截高置信度未列名追踪 | lands when the tracker.cvnn scorer (tlab/shape) lands; never in 高安全模式 | 「模型打分并有流量特征佐证时，从同一名称的下一次连接起拦截；每个名称会有一次上报通过。」 |
| 仿冒域名防护 | lands with N4's brand list | 「用 Unicode 标准的易混淆字符表比对国际化域名与银行、支付、政府及常用服务的名称。」 |

`ownDNS` (应用自带加密 DNS) stays 0 until C8's steering (dns track's Steerer) is armed; then it counts refused port-853
flows only. The shield never refuses by name (`Steerer.RefuseListed` is not called) until tracker-core carries the
DoH/HTTPDNS lists of DESIGN13 §3.8 (resolvers.txt, httpdns.txt).

Report: `categories.lookalike` (仿冒域名 N 次, never the brand), `categories.suspect`, and `suspect` (疑似未列名追踪, a count).

## 5. Not run here (device gates)

G1 (blocked answer and iOS retry outside the tunnel), G3 (apps fail fast on RST/ICMP), G4 (memory with every EXP
on), G7 (control over the 统计中转), G8 (owner's sign-in, payment and Chinese apps with the list), G14 (log silence).
The QUIC detail text stays 实验性 until the device unchecked share is measured.

## 6. DESIGN18 §2.2: the fully-encrypted-traffic cell (`core/internal/fieldlab/fet`, build tag `fieldlab`)

「依据公开论文实现的规则，不代表实际审查系统」. Algorithm 1 of Wu et al., USENIX Security 2023 (§4), written from the paper's
text: Ex1 popcount ≤ 3.4 or ≥ 4.6 bits/byte (§4.1), Ex2 first six printable, Ex3 more than half printable, Ex4 more
than 20 contiguous printable (§4.2, printable = 0x20–0x7e), Ex5 TLS `[\x16-\x17]\x03[\x00-\x09]` and `GET␣ PUT␣ POST␣
HEAD␣` in any case (§4.3); TCP only (§4.4); flagged connections blocked with p = 0.263 (§6.3, a parameter).

For **shape's runner** (input): one JSON Line per lab connection, the client's first data packet only:

```json
{"protocol":"solomon","mode":"tcp-carrier","transport":"tcp","payload":"<hex>"}
```

`protocol` and `mode` match `^[a-z0-9][a-z0-9._-]{0,31}$` (mode may be empty); `transport` is `tcp` or `udp`; no other field is accepted (no address, port, name or time). In `-json`, UDP rows have `"applicable": false` and no flagged fields. Lab-generated
connections between lab processes only. Then `go run -tags fieldlab ./internal/fieldlab/fet/cmd/fetreport [-json] <
samples.jsonl` prints per protocol and mode: n, the flagged share (Wilson 95 %), the chance of a block within 10
connections **if the server is in an affected range** (§6: 1 − (1 − flagged·p)^10, a point figure), and the exemption
that saved the rest (first holding in the paper's order; the paper cannot tell the censor's order). UDP rows are
outside the measured system (TCP only, §4.4); a separate sensitivity note applies the TCP rule unchanged to UDP
payloads (not in the paper; it would flag browsers' QUIC Initials too). Keys are matched exactly and one object per line; anything else on a line is refused.

Current results: `results/2026-12-06-fet.{md,json}` (tlab's samples at 00152ed, n = 12 per variant, Solomon
included). Solomon TCP carrier (IP and `--domain`): flagged 0/12 each, saved by Ex5 (Wilson 95 % 0–24.2 %); Solomon
HTTPS/3: UDP, not applicable (the sensitivity note flags its QUIC Initials 12/12, as it does Hysteria 2's, TUIC's and
a browser's). Shadowsocks 2022 12/12 flagged; Trojan and VLESS+REALITY 0/12 (Ex5). `2026-12-03-rivals` is the
earlier run, kept for history (Solomon pending there).

## 7. 泄漏自检 (DESIGN19 PRIV-3): the core half, for **app**

Go: `core/mobile/leakcheck.go` (in CuvenCore). Results are JSON for the screen only: never store, upload or send them
over the 统计中转.

**Run the check from the app process, not the extension.** The extension's own sockets are excluded from the tunnel,
so a check there would test nothing.

| Step | Call | Notes |
|---|---|---|
| prepare | `MobileNewLeakCheck(configJSON)` | contacts nothing; JSON below |
| tunnel **off** | `check.control()` → JSON | the positive controls: a probe not answered here is 「无法判断」 in every verdict |
| tunnel up | `check.test()` → JSON | one round, judged against the control |
| a transition | `check.startTransition("reconnect" \| "network_change")`, then the app drives it (reconnect under 始终开启; the user switches Wi-Fi/cellular), then `check.finishTransition()` → JSON | a round every 0.5 s in between, ≤ 2 min (capped: a pass reads 「无法判断」); the rounds in progress finish before the verdict; any round answered on a non-tunnel address is a leak; after `network_change` a pass reads 「无法判断」: run a new check, with its own control, on the new network |
| done | `check.close()` | wipes the relay key and the readings |

`configJSON`:

```json
{"interfaceIndex":4,"interfaceName":"en0","relay4":"203.0.113.5:443","relay6":"[2001:db8::5]:443",
 "relayKey":"<base64>","sni":"","pin":"<64 hex>","resolver4":"192.168.1.1","resolver6":"fe80::1%en0",
 "gateway":"192.168.1.1","gatewayPort":53,"timeoutMs":3000,"tunnelAddrs":["10.66.66.2","fd66:66::2"]}
```

- `interfaceIndex`: the **physical** interface's index (`if_nametoindex` of the Wi-Fi or cellular interface the
  check is about). The core binds every probe socket to it (`IP_BOUND_IF` / `IPV6_BOUND_IF`); a socket that cannot
  be bound fails, it never takes the default route.
- `relay4`/`relay6`: the relay's **TCP carrier** address (the witness speaks HTTP/2 with the speed test's
  authorization). The relay needs the speed test routes on.
- `resolver4`/`resolver6`/`gateway`: the physical network's own DNS servers and router. No third-party server is
  contacted. Omit a field to skip its probe.

Reading JSON: `{"phase":"control|test|reconnect|network_change","results":[{"probe":"dns4","answered":true}],
"verdicts":[{"probe":"dns4","outcome":"leak|no_leak_observed|undetermined","text":"发现泄漏|本次检查未发现泄漏|无法判断"}],
"beforeUnlock":{"probe":"before_unlock","outcome":"documented","text":"依据文档"}}`. Show `text` as is: the pass
wording is 「本次检查未发现泄漏」, never "no leaks". It is an evidence tool, not a published lead.

Probes: `witness4`/`witness6` (the relay says whether the bound request arrived from outside the tunnel),
`dns4`/`dns6` (any answer from the network's resolver on the bound socket), `lan` (the gateway accepts or refuses a
TCP connection). Before-unlock cannot be tested by software: always 「依据文档」.

**PRIV-3 review findings: all addressed** (the BLOCKER in 6430c40; the rest after LOSSY-1's codec, and the second
review's in the PRIV-3 fix commit after bc70b312):
- Errors: only a blocked path is silence: a timeout, an unreachable network or host, or a send the OS refuses
  (EPERM, EACCES). Any other error, including a bind the system refused or an interface or address that is gone, is
  `"error": true`, and an error in any round makes that probe 「无法判断」.
- Transitions: a round starts every 0.5 s without waiting for the previous one (a silent probe takes its whole
  timeout), and every round runs to completion on its own timeouts, so `finishTransition` never cuts a probe into
  silence; no round starts after it, and a transition with no complete round reads 「无法判断」. The probes stay bound
  to the interface the check was made for, so `network_change` can show a leak on the old network but never certify
  the new one: its pass reads 「无法判断」. A transition that hit the 2-minute cap (`capped: true`) left the rest
  unprobed: its pass reads 「无法判断」 too. `close` cancels the rounds in flight.
- The interface: `control` records the bound interface's addresses; a later round counts only while the interface is
  up and still has one of them, before and after the round. Otherwise (Wi-Fi dropped, the device moved to another
  network) every probe not answered is `"error": true`, so 「无法判断」; a leak still reads 发现泄漏. Reading the
  interface uses Go's `net.InterfaceByIndex` and its addresses: not yet run on a device (实验性); if it fails there,
  every verdict is 「无法判断」, never a pass.
- Tunnel path: pass the tunnel's own addresses as `tunnelAddrs` (the extension's interface addresses). A probe whose
  socket got one went into the tunnel: `"inside": true`, not a leak (the OS kept the bound socket's traffic in the
  tunnel); a control that went inside is 「无法判断」.
- Refusals: a refused TCP connection (LAN, witness) or an ICMP port unreachable to the DNS query (`"refused": true`)
  can be forged by a local firewall or a tunnel netstack (a kill switch that rejects rather than drops): a refusal
  fires the control, but under the tunnel it reads 「无法判断」, never a leak.
- Witness: a TCP connection the relay accepted on a non-tunnel local address already got out, so it is a leak
  whatever the HTTP exchange returns (a 503 from the speed quota, a failed handshake, a wrong key); only the relay's
  "inside" answer or a tunnel local address clears it. The control needs only that connection too.
- Every probe needs at least one reading under the tunnel; a probe without one is 「无法判断」.
- Targets: no port 0, no loopback, unspecified or multicast address, and an IPv6 link-local target needs its zone
  (`fe80::1%en0`); IPv4 link-local (169.254/16) has none and is accepted.
- `capped: true` when a transition's probing hit its 2-minute limit before `finishTransition` (absent otherwise).
- The witness answer must carry this request's nonce: a replayed "inside" answer clears nothing.
- The relay key is copied per run and wiped by `close`; `control` and `test` after `close` run nothing. The witness
  stays behind the speed quota (`TestLeakWitnessQuota`).

## 8. LOSSY-1 隧道丢包修复: the codec and the simulation, for **wire**

Codec `core/internal/fec` (pure Go, fixed memory, no allocation per packet):
- `Config{Window ≤ 32, Step, Repairs, MaxRepair ≤ 1405}`; repairs are `firstSeq u32 | mask u32 | id u8 | symLen u16`
  then the symbol (11-byte header), the payload of envelope kind 9.
- Encoder: `Add(seq, pkt)` (the SeqData payload **without** its 4-byte seq; over 1392 B goes unprotected),
  `Skip(seq)`, `NextRepair(dst)`, `SetSchedule(step, repairs)` (0 = off), `SetMaxRepair(n)`, `Pending()`,
  `ForceBurst(n)`.
- Decoder: `Source`, `Repair` (deliver must not re-enter), `Missing` (only seqs a received repair covered),
  `Expire(before)` (stops reporting, keeps data), counters.
- CPU, measured on an otherwise idle amd64 Xeon 2.3 GHz: encode about 290 MB/s, decode at 3 % loss about 200 MB/s
  (under 1 % of a core at 20 Mbit/s); about 140 KB per decoder, 47 KB per encoder. arm64 under qemu user emulation
  (a relative figure only, emulation is several times slower than hardware): encode about 37 MB/s, decode 43 MB/s.
- Hostile peer (authenticated: repairs ride in the session's sealed envelopes): the worst case found, every source
  missing and every repair full-window, full-size and sliding the window (elimination plus a rebuild each time),
  costs about 29 µs per repair on that amd64 (about 34,000 repairs/s, 48 MB/s of repair input, per core; qemu arm64
  115–128 µs). A relay should bound a session's repair rate (repairs are charged to the outer window anyway) and can
  stop decoding a session whose Refused or Inconsistent counters climb. `BenchmarkDecodeHostile`.
- The 8-bit repair id repeats coefficients only after 256 repairs over the same first seq, which the schedule never
  reaches (bursts follow new sources, ≤ 16 repairs each); a repeated repair is merely redundant
  (`TestRepairIDWrap`).

Recommended setting (the simulation, `core/internal/fec/sim`, `adaptive()`):
- Window 32. The egress keeps a loss EWMA over tunnel seqs (256) and reports it every 50 ms on the reverse path; the
  ingress starts **off** and picks a level with hysteresis both ways (up past 1.25 × the level's ceiling, down under
  70 % of the lower one's): loss < 0.3 % off; < 1.5 % `SetSchedule(32, 2)`; < 4 % `(16, 2)`; < 8 % `(8, 2)`;
  else `(8, 3)`.
- Time bound: `ForceBurst(2)` once a source has waited min RTT/8 (inside Linux RACK's min RTT/4 reordering window;
  one repair is too fragile).
- Step down to the lowest level the hysteresis allows (the review found an all-or-nothing step-down that stayed at
  25 % overhead for a 1.1–1.4 % loss): `adapt` in `core/internal/fec/sim/sim.go` is the reference to port.
- ARQ: NACK a covered gap once, 10 ms after it is seen; retransmit while the source is younger than 2·RTT + 50 ms
  (the bound of the retransmission buffer). At 200 ms RTT the copy arrives about 1.5 RTT after the loss, often after
  the inner sender's RTO (≈ 200–240 ms there) has resent it: the ARQ lowers the tunnel's residual loss, it does not
  beat the inner RTO at long RTTs.

Simulated (inner TCP through the tunnel, 20 Mbit/s, n = 10, 30 s; the model without repair is about 2× more
optimistic than tlab's bridge, so read the ratios, not the absolute figures):

| loss | RTT | inner | no repair | adaptive (95 % CI) | residual % | overhead % |
|---|---|---|---|---|---|---|
| 0 % | 80ms | reno | 19.24 | 19.24 ± 0.00 | 0.0000 | 0.0 |
| 0 % | 80ms | cubic | 19.24 | 19.24 ± 0.00 | 0.0000 | 0.0 |
| 0 % | 200ms | reno | 13.08 | 13.08 ± 0.00 | 0.0000 | 0.0 |
| 0 % | 200ms | cubic | 17.91 | 17.91 ± 0.00 | 0.0000 | 0.0 |
| 1 % | 80ms | reno | 2.25 | 12.76 ± 1.47 | 0.0005 | 12.6 |
| 1 % | 80ms | cubic | 2.05 | 14.26 ± 0.97 | 0.0008 | 12.1 |
| 1 % | 200ms | reno | 2.40 | 5.54 ± 1.09 | 0.0008 | 9.8 |
| 1 % | 200ms | cubic | 3.00 | 7.90 ± 1.78 | 0.0004 | 8.9 |
| 3 % | 80ms | reno | 1.38 | 10.66 ± 1.62 | 0.0008 | 16.6 |
| 3 % | 80ms | cubic | 1.19 | 9.80 ± 1.84 | 0.0011 | 18.4 |
| 3 % | 200ms | reno | 1.19 | 4.56 ± 0.83 | 0.0021 | 17.0 |
| 3 % | 200ms | cubic | 1.23 | 7.63 ± 2.34 | 0.0055 | 16.4 |
| 10 % | 80ms | reno | 0.81 | 4.79 ± 1.16 | 0.0022 | 41.4 |
| 10 % | 80ms | cubic | 0.97 | 3.04 ± 0.38 | 0.0024 | 45.1 |
| 10 % | 200ms | reno | 0.40 | 1.29 ± 0.43 | 0.0122 | 44.3 |
| 10 % | 200ms | cubic | 0.58 | 2.08 ± 1.44 | 0.0026 | 44.4 |
| GE 3 % | 80ms | reno | 1.85 | 3.35 ± 0.29 | 0.0014 | 24.8 |
| GE 3 % | 80ms | cubic | 1.83 | 3.13 ± 0.45 | 0.0031 | 28.8 |
| GE 3 % | 200ms | reno | 1.49 | 1.21 ± 0.30 | 0.0107 | 20.8 |
| GE 3 % | 200ms | cubic | 2.24 | 1.86 ± 0.68 | 0.0238 | 21.5 |

Reading it (the simulation is deterministic per seed; this table reproduces):
- Clean paths: 0 repair bytes, goodput unchanged.
- Residual inner loss ≤ 0.01 % in every cell but three: 10 % at 200 ms with Reno (0.012 %) and Gilbert-Elliott
  bursts at 200 ms (0.011 % Reno, 0.024 % CUBIC).
- Goodput: 4–8× the no-repair figure at 1–3 % and 80 ms; 2–6× at 200 ms.
- Overhead: 9–13 % at 1 %, 16–18 % at 3 %, 41–45 % at 10 %. At 1–3 % the floor comes from the time bound (two repairs
  per RTT/8), not from the loss: at 1 %/80 ms the level is (32, 2), nominally 6.25 %, but repairs are 12 %.
- Not met: the rivals' ~19 Mbit/s at 3 %/80 ms (we reach ~10 here); bursts at 200 ms are no better with repair than
  without (1.2 vs 1.5 Mbit/s Reno, 1.9 ± 0.7 vs 2.2 CUBIC) and still cost 21 %.
- Optimistic in the model, so the bridge must confirm: the time bound and the deadline use the true RTT (a tunnel
  has only its measured min RTT); loss reports cost nothing (the real 20 reports a second are a TLV on the reverse
  path, so a clean path costs that, not 0); the path never reorders (reordering would read as loss in the EWMA);
  a loss at the very end of a run is not counted; overhead's denominator includes inner retransmissions.
The bridge cells (fieldlab/loss) give the real figures.
