# Handoff: dns track (D13-RESOLVE, DESIGN13 §3.4) → app track (D13-EXT) and the lead

Go side landed on `claude/r16-dns`: `core/tunnel/client.go`, `core/doh`, `core/resolver`, `core/mobile/resolver.go`.
Everything below is what the extension and the app need to wire it. Nothing here is on by default: each stage turns
on only where ROADMAP16 says, after its gate.

## 1. Go API (gomobile, package `mobile`)

| Call | When | Notes |
|---|---|---|
| `Engine.SetResolverAddresses(r4, r6)` | on **every** engine, before `Start`/`StartWireGuard`, whenever the DNS settings name r4/r6 | I7: the engine then drops packets to r4/r6 even if no resolver is attached or it faulted. Either may be `""`. |
| `NewResolver(json)` | once per tunnel session, when a stage runs | config below; refuses anything that could send plain DNS in a strict mode |
| `Resolver.Attach(engine)` / `Detach()` | with each engine (like `Bypass.Attach`) | puts the resolver on the packet path; survives engine swaps by re-attaching |
| `Resolver.AttachExemptions(bypass)` | RS3 only, when 例外网络 is on | the 例外网络 layer's non-exempt queries go to the resolver instead of plain past the relay; `nil` restores the plain forward |
| `Resolver.ReadBatch()` | a reader loop like `readFromBypass` | packets toward the system (DNS answers, DNS-over-TCP segments), engine batch format; error after `Close` |
| `Resolver.NetworkChanged()` | on every path change | closes the DoH connection; next query resumes TLS |
| `Resolver.StatsJSON()` | with the other stats | counts only; see §3 |
| `Resolver.Close()` | at `stopTunnel` | |

Config JSON:

```json
{"stage":"serve","mode":"standard|smart|high","doh":"https://cloudflare-dns.com/dns-query",
 "bootstrap":["1.1.1.1","1.0.0.1","2606:4700:4700::1111"],"plain":"1.1.1.1",
 "r4":"198.19.255.R","r6":"<tunnel ULA prefix>::53","exempt":"<例外网络 resolver, RS3 only>",
 "local4":"<tunnel IPv4 address>","local6":"<tunnel IPv6 address>","mtu":1280}
```

- `stage`: `shadow` (RS1, 标准 only, 实验性: DNS settings unchanged, compares) or `serve`.
- `plain`: the preset's plain server; 标准's fallback when DoH fails (never weaker than today). Ignored in strict
  modes. With no `doh`, 标准 serves `core-plain` through it (a custom server, until RFC 9462 discovery lands).
- Presets: 1.1.1.1 → `https://cloudflare-dns.com/dns-query` (bootstrap 1.1.1.1, 1.0.0.1, 2606:4700:4700::1111,
  2606:4700:4700::1001); 9.9.9.9 → `https://dns.quad9.net/dns-query` (9.9.9.9, 149.112.112.112, 2620:fe::fe,
  2620:fe::9); 8.8.8.8 → `https://dns.google/dns-query` (8.8.8.8, 8.8.4.4, 2001:4860:4860::8888,
  2001:4860:4860::8844).
- Optional, each off unless set (all 实验性 rows on 实验性功能 except the probe):
  - `probeKey` (base64 of the mailbox key K) + `probeZone` (chosen by G12): the authenticated 「DNS 路径自检」. The app
    asks TXT `hex(nonce‖tag).ns.zone` through the system resolver and checks the TXT answer; derivation and a test
    vector in `core/resolver/probe.go` / `probe_test.go` (`TestProbeVector`, cross-checked in Python).
  - `rebindBlock`: 「局域网重绑定防护」 blocks instead of only counting. Send it only in 标准 with 「阻止局域网访问」
    off (with the LAN blocked the policy already stops the connection); the core refuses it in 智能模式 and 高安全模式.
  - `steer`: 「让应用的 DNS 也经过拦截」 (C8). It arms only after the probe passed this session; any path change
    disarms it.
  - `discover`: 标准 with a custom plain server: RFC 9462 verified discovery inside the tunnel; `dnsPath` becomes
    `core-doh` once a designation passes.
  - `spread`: `[{"doh","bootstrap"}, …]` up to three more presets for 「分散解析」 (not 高安全模式).
  - `accept`: C10 接收即丢弃 for entries tracker-core flags `ack:true` (not 高安全模式).
- `r4`: one random address 198.19.255.R per session (R 1–254, not the 例外网络 resolver's). `r6`: in the tunnel's ULA
  prefix, not the device's own address.

## 2. Provider changes (`PacketTunnelProvider.swift`, `networkSettings` at :528)

1. When a serve stage runs: `NEDNSSettings(servers: [r4, r6])`, `matchDomains = [""]`, `allowFailover = false` as
   today. With 例外网络 (RS3), keep `[resolver]` (the 例外网络 address) and call `AttachExemptions`.
2. Call `SetResolverAddresses(r4, r6)` on every engine whenever the settings above are installed.
3. `StatsJSON().fault == true` → at the next connection install today's DNS settings (no r4/r6) and report 「加密解析
   出错，已恢复为原来的 DNS」.
4. `TunnelStats.dnsPath`: `core-doh` / `core-plain` from `StatsJSON().dnsPath` while serving; otherwise as today
   (`os-doh` when `NEDNSOverHTTPSSettings` is installed, `plain` else). This also fixes the C6 truth bug at :1259.
5. Stage per mode (ROADMAP16 W3–W6; each line is OFF until its gate):

| Mode | Stage | Gate before ON |
|---|---|---|
| 标准, switch on | RS1 shadow (实验性) → RS2 serve | RS1 figures (agreement ≥ 99.9 %, warm p50 ≤ +5 ms, p95 ≤ +20 ms), G2+; without `includeAllNetworks` also G1 |
| 智能模式 with 例外网络 (any switch state) | RS3 serve + `AttachExemptions` | its oracle (done in Go: `TestResolverExemptionsRS3`); device check G7 |
| 智能模式 without 例外网络, switch on | RS4 serve | G9 |
| 高安全模式 | RS5 serve, 实验性 | G1, G4, G9 and D-13; until then OS DoH as today |

## 3. Stats (`StatsJSON`)

`{"stage","dnsPath","fault","resolver":{Queries,UDP,Local,Blocked,Answered,Failed,Malformed,Busy,Dropped,
UpstreamFailures,Fallback,Truncated,OPTPassed,QueueFull,Faults,Faulted,TCPConns,TCPRefused,TCPQueries,
LatencyP50Ms,LatencyP95Ms},"shadow":{Compared,Agreed,RCodeDiffer,TypeDiffer,SystemUnanswered,DoHFailed,Skipped,
WarmP50Ms,WarmP95Ms,ColdP50Ms,ColdCount},"doh":{Exchanges,Failures,Dials,DialFailures,Resumed,Retries},
"stack":{Sent,Diverted,OutputErrors}}` — integers and fixed words only, never a name or an address.

New counts in `StatsJSON`: `resolver.Probes`, `resolver.Rebind`, `resolver.Adopted`, and `steering`
(`{State: 0 armed, 1 off, 2 unproven, 3 valve; RefusedPort, RefusedName, Valve}`).

## 4. UI (诊断, copy in Chinese)

- 诊断 › 「解析对比」 (RS1, only while the shadow runs): 「对比 N 次，一致 x%」, 「加密解析额外耗时：中位 +a 毫秒，
  95% +b 毫秒（连接已建立）」, 「冷启动 c 次，中位 +d 毫秒」. Footnote: 「只比较应答代码和记录类型，不比较地址，
  不记录域名。」
- 「本次连接」 card: 「DNS：加密（经隧道）」 for `core-doh`; 「DNS：明文（经隧道，加密失败时的后备）」 when
  `Fallback` > 0 in 标准; 「DNS：系统加密」 for `os-doh`.
- 实验性功能 row 「加密解析对比（实验性）」 = RS1 in 标准.
- 实验性功能 rows: 「局域网重绑定防护（实验性）」 (footnote: 「公共域名只解析到局域网地址时不予解析；路由器管理页等常见
  名称除外」), 「让应用的 DNS 也经过拦截（实验性）」 (status line from `steering.State`: 已启用 / 等待自检 / 已自动停用),
  「分散解析（实验性）」 (「每家服务商只看到约 1/k 的域名」), 「对少数明文统计地址回复“已收到”（实验性）」.
- 隐私报告: 「局域网重绑定 N 次」 from `resolver.Rebind`.

## 5. Memory: the resolver's ledger lines

Measured in Go, part by part (`go test -v -run Memory ./resolver ./doh ./tunnel`); there is no device figure yet. Every
row uses the same method: the range over several runs, and the **worst run is counted** (the live heap is noisy). The ranges
include reviewer R3's runs. All figures are in MiB (1 MiB = 1024 KiB).

| Part | Steady (typical) | Bounded peak | Measured (range, worst counted) |
|---|---|---|---|
| Resolver: jobs, the device queue (≤ 0.25 MiB) and the TCP terminator (≤ 0.25 MiB) | 0.19 MiB | 0.78 MiB | `TestResolverMemory`, 64 queries in flight and 16 TCP connections: 156–193 KiB. `TestResolverMemoryLargeAnswers`, 64 KiB answers to 64 clients and nobody reading: 571–801 KiB |
| DoH answers in flight, one budget per resolver: a session ≤ half, the 分散解析 presets together ≤ half | in the session figure | 0.50 MiB | the budget's limit (`TestSharedBudget`, `TestDoHClientsShareBudget`) |
| DoH session state, per provider | 0.13 MiB | 0.13 MiB | `TestSessionMemory`, 64 exchanges in flight: 59–129 KiB |
| Client stack (idle) + one TCP connection per provider | 0.18 + 0.03 MiB | 0.18 + 0.03 MiB per provider | `TestClientMemory` idle: 55–188 KiB; ≤ 32 KiB per open connection |
| **Resolver total, one provider** | **≤ 0.53 MiB** | **≤ 1.62 MiB** | |
| **Resolver total, 分散解析 with three presets** (four providers) | **≤ 1.00 MiB** | **≤ 2.10 MiB** | |

For the ledger: **resolver steady ≤ 0.53 MiB (≤ 1.00 MiB with 分散解析) / peak ≤ 1.62 MiB (≤ 2.10 MiB)**. The steady
figure is above the ledger's 0.49 / 0.97 because the resolver row's worst run is 193 KiB, not 156.

- The steady figure counts against `core/REGISTRY.md`'s 2.0 MiB DESIGN13 line, which is a steady line. With the shield's typical
  base (< 0.06 MiB) and the name slots and tables (≤ 0.06 MiB), the resolver fits there with room for C9.
- The bounded peak counts against the 8.0 MiB peak line.
- To be plain about it: DESIGN13's parts **summed at their bounds do not fit 2.0 MiB**. Resolver 1.62–2.10 + shield base
  0.6 + C9 tables 0.3 + name slots 0.06 ≈ **2.6–3.1 MiB**. The parts fit inside 2.0 MiB only at typical load. The resolver's
  bound is also above DESIGN13 §7.1's 1 MiB resolver row, because it covers 64 KiB answers with a stalled reader, which that
  row did not. Lowering `dohBudget` to 256 KiB would take 0.25 MiB off each peak figure. It stays at 512 KiB (lead's decision).
- The DoH row counts the whole 0.50 MiB, which is conservative. The profile's provider can use at most half of it
  (0.25 MiB, about four 64 KiB answers), and each 分散解析 preset at most a quarter (0.125 MiB). With fewer than three
  presets, part of the budget can never be used. So halving `dohBudget` would also halve every provider's room.
- The device check is LEDGER / D13-G4.

## 6. Not run here (device gates)

G1, G2/G2+, G7, G9/G9+, RS1 shadow figures on a device, and LEDGER. The resolver's lines are measured in Go only: see §5
(steady ≤ 0.53 MiB, bounded peak ≤ 1.62 MiB; ≤ 1.00 / ≤ 2.10 MiB with 分散解析, worst of several runs).

## 7. D17-A2b: Hysteria 2 dial-first (`core/tunnel/relay.go`, `tunnel.go`), 实验性, off by default

- **What it does when on.** `forwardTCP` opens the relayed connection before it answers the device's SYN.
  - If the open fails or times out (`tcpOpenTimeout`, 10 s), the device gets an RST before any handshake.
  - If it succeeds, the endpoint is created and the flow is pumped as before.
  - With the switch off (the default), `forwardTCP` behaves exactly as on dev: accept at once, reset if the open fails.
- **Where it applies.**
  - The Hysteria 2 path.
  - The 例外网络 layer's direct relay (`core/exempt/director.go`), which goes through the same `OpenRelay` → `forwardTCP`.
    When on there, its refusals (TCP 53/853, unmapped, no route) are an RST before the handshake.
  - It is 实验性 and off by default (DESIGN17 owner decision). When the user turns it on, it applies in every mode,
    高安全模式 included, because it only makes connect() stricter. It is client-only and needs no negotiation.
- **Go API (for app).**
  - `Engine.SetDialFirst(on bool)`: takes effect from the next `Start` (Hysteria 2). Call it before `Start`, from the
    row's state.
  - `NewBypass` JSON: `"dialFirst": true|false`, from the same row's state (例外网络).
  - Both are off when absent.
- **App row (实验性功能).** 「连接前先确认目标（实验性）」, off by default. Shown only for Hysteria 2 profiles (the
  WireGuard carriers do not use this path).
  - ⓘ: 「Hysteria 2 模式下，只有目标接受连接后设备上的连接才算建立；目标拒绝、不可达或无应答时都会以重置失败。」
  - Changing it takes effect at the next connection.
- **Forwarder cap: on unconditionally.** The cap on connects gVisor's forwarder holds rises from 32 to `tcpFlowLimit`
  (96), in `tunnel.go`, claimed by dns. This fixes a defect in today's code, whatever the switch says.
  - gVisor holds a forwarder slot from the SYN through the handshake, and with dial-first through the open too.
  - The harness cell `TestPageLoadUnderForwarderCap` (`tunnel/tunneltest`) models 300 ms tunnel RTT plus 20 ms to the
    origin, with bursts of 20, 50 and 80 hosts, in both modes.
  - **Before (cap 32), dial-first off, as on dev:** 50- and 80-host bursts lose SYNs. Those connects take 1.0 s
    (50 hosts) to 3.3 s (80 hosts), the device's SYN retransmits, instead of < 1 ms. It failed 3 of 3 runs.
  - **Cap 32, dial-first on:** 50 hosts → connect 1.0 s, first byte 1.32 s for the SYNs past 32.
  - **After (cap 96), both modes:** every connect completes in one open time or less, and the first byte arrives one
    open time (≈ 0.32 s) after the connect started.
- **Memory.**
  - A pending connect holds no endpoint and no buffers until it is accepted.
  - `TestPendingConnectMemory` (dial-first on): about 6.5–6.9 KiB each in the tunnel (handler goroutine, forwarder
    request with its SYN segment, flow). So ≤ 7 KiB each, ≤ 0.65 MiB at the cap of 96, on the peak line.
  - A Hysteria 2 stream being opened is held as before: opens were never capped by the forwarder.
- **Tests.**
  - `TestClosedPortResets`: dial-first on, RST before the handshake; off, accepted and then reset.
  - `TestConnectWaitsForOrigin`: on.
  - `TestConnectAcceptedAtOnceWithoutDialFirst`: off.
  - All in `tunnel/tunneltest`. Forcing either mode for both fails the other mode's tests.
  - `TestPageLoadUnderForwarderCap` fails with the cap at 32 in both modes.
  - `TestDialFirstOffByDefault` (`mobile`).
- **README sentences** (Hysteria 2 section; the README is the lead's):
  - Dial-first: 「Hysteria 2 模式下可在实验性功能中开启「连接前先确认目标」：只有目标接受连接后，设备上的连接才算建立。目标拒绝、不可达或无应答时，连接都会以重置失败，因为 Hysteria 2 只告诉客户端成功或失败。」
  - Cap: 「同时打开大量连接（例如一次加载几十个域名的网页）时，部分连接不再多等约 1 秒。」
- **Known edge cases** (from review, left as they are):
  - An open that succeeds after the app gave up still sends a SYN-ACK. If the device drops it silently instead of
    answering with an RST, gVisor retries the SYN-ACK for about two minutes (7 SYN-ACKs, measured 127 s by reviewer R3), holding the stream and the flow slot. That
    is bounded by the flow limit.
  - A SYN retransmitted just as the RST goes out starts a second open, which costs at worst one extra open.
- **Reachability grid (harness, `TestReachabilityGrid`).** The app's connect() outcome against plain NAT, over IPv4 and
  IPv6, with origin delay 0 and 150 ms. The Hysteria 2 server is modelled: it dials real loopback ports, and fails as
  its own dial fails for filtered and unreachable ports.

  | Port | Plain NAT | Dial-first on | Dial-first off (default) |
  |---|---|---|---|
  | open | connected after the origin RTT | connected after the origin delay (152 ms at 150 ms) | connected at once (≤ 1 ms), before the origin answered |
  | closed | refused (RST) after the origin RTT | refused (RST) after the origin delay | accepted, then reset |
  | filtered | no answer (the device's SYN timer) | refused (RST) at the server's dial timeout | accepted, then reset at the server's timeout |
  | ICMP unreachable | host unreachable | refused (RST) after the origin delay | accepted, then reset |

  - With dial-first on, open and closed ports match NAT's outcome class and timing, to within the in-process tunnel's
    ≈ 1–2 ms. Filtered and unreachable ports become a reset, because Hysteria 2 reports only success or failure. That
    difference is the one the README sentence states.
  - With dial-first off, every connect() is accepted at once, as on dev.
  - The tunnel's own round trip is not modelled (the pipe is in-process), so times are the origin's share.
- **Not run here.** The same grid on a device or in the A7b lab with a real Hysteria 2 server, and real ICMP and
  filtering, against plain NAT within 1 ms at the median. TTFB in the device harness.

## 8. Lab finding: wireguard-go's UDP GSO on a link smaller than its segment size (possible upstream report; nothing filed)

Found on the speed bridge's access-1400 cell (`core/internal/fieldlab/speed`), where the client's own link has a
1400 B MTU and wireguard-go runs at MTU 1420, so it sends 1480 B datagrams:

- **Kernel:** on a 1400 B link, a plain 1480 B UDP send succeeds (the kernel fragments it locally). A `UDP_SEGMENT`
  (GSO) send of 1480 B segments fails whole with `EMSGSIZE`; at MTU 1500 both succeed. Reproduced in a scratch netns
  with a TUN, and by R5 with strace (33 `sendmmsg` calls failing with `EMSGSIZE`).
- **wireguard-go** (vendored `conn/bind_std.go` Send, `conn/errors_linux.go` `errShouldDisableUDPGSO`): it turns
  GSO off only on `EIO`. On `EMSGSIZE` it keeps GSO on and loses the whole batch; only uncoalesced single
  datagrams get through. Upload crawled at 0.46 Mbit/s with nothing oversize reaching the path.
- **Scope:** Linux senders using UDP GSO with a segment size above their own link's MTU. Not iOS (no UDP GSO), so not
  the app. quic-go caps its GSO segment at its probed packet size. A candidate upstream report: treat `EMSGSIZE` on a
  GSO send like `EIO` (disable GSO and retry), or split the batch.
- **Lab fix:** wireguard-go client rows now use `fieldlab.NoOffloadBind` (one plain socket, one datagram per call, no
  GSO or GRO, as on iOS), and the Solomon client runs with `QUIC_GO_DISABLE_GSO=true`. Servers keep Linux defaults.
  With the bind, the same upload reaches the bridge as locally made fragments (≈ 890 Mbit/s on an unshaped 20 ms
  path).
