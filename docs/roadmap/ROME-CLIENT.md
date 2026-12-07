# ROME-CLIENT: a Cuven Rome client in core for the iOS tunnel extension

Design note, hs track, 2026-12-07. Status: proposal for the lead and the owner. Nothing here is built or measured.
Inputs: the wire specification `docs/protocol/ROME-v1.md` (draft 3), `docs/roadmap/DESIGN20-rome.md`, the protocol
package `core/rome` and the lab client `core/cmd/cuven-rome-labclient` (all on `claude/dazzling-cannon-a8slgc`), and
what the app already runs today: the Hysteria 2 engine and TCP-TERM, both on `core/tunnel`'s netstack.

## 1. Shape

```
packetFlow ─ mobile.Engine ─ core/tunnel (gVisor netstack: terminates the device's TCP and UDP)
                                 │ Relay{OpenTCP, OpenUDP, Done}
                              core/romeclient.Session
                                 ├─ session stream (capsules: settings, tickets, flow acks, UDP open/close, ping)
                                 ├─ TCP flow  = one CONNECT stream (resumable)
                                 ├─ UDP flow  = ROME_UDP_OPEN + HTTP Datagrams / DATAGRAM capsules
                                 └─ attachment = one connection: carrier Q (HTTP/3) or carrier T (HTTP/2 over TLS/TCP)
```

The device-side termination already exists twice and needs nothing new. The Hysteria 2 engine
(`mobile/engine.go`, `Engine.Start`) gives `core/tunnel` a `Relay{OpenTCP, OpenUDP, Done}`. TCP-TERM (`wg/tcpterm.go`)
does the same per CONNECT stream over HTTP/3. Rome is the same contract with a different relay: `OpenTCP` returns
a `net.Conn` over a Rome CONNECT flow, and `OpenUDP` returns a `tunnel.UDPSession` that maps each destination to a
Rome UDP flow. Everything above the relay works for Rome unchanged:
- the netstack and DialFirst (「连接前先确认目标」 maps to waiting for the CONNECT's 200; spec §6.2);
- the shield, the 例外网络 bypass and the packet pipeline;
- the panic guard (`internal/crash`).

The new code is one package, `core/romeclient` (hs), built on the lead's `core/rome` (link, authorization,
capsules, headers, tickets). `mobile` gains a start entry and a few setters (§8).

## 2. What to lift from the lab client, what to rewrite

The lab client (~1,900 lines, `package main`) already implements the protocol end to end against the reference
server and the field lab. It is the right starting point for the protocol logic. It is the wrong shape for a network
extension (SOCKS front, files, an event log).

| Lab client part | Lines | Decision |
|---|---|---|
| `carrier.go`: `dialQ`/`dialT`, TLS config with pin, `X25519MLKEM768` check, exporter, persona dial, sender install (`bbrq`, turbo) | 372 | **Lift**, as `romeclient/carrier.go`. Changes: the quic-go config the Solomon client uses (Initial size 1200, b744f372; patch 25's `IgnoreUnauthenticatedClose`; `RaiseReceiveWindow` sized per §5), a socket per connection (empty SCID, spec §4.4), no turbo in v1 (§9). |
| `session.go`: attach/resume, `raceDial` (Q then T), capsule reader, datagram reader, keepalive (padding when idle, ping when active), ack sending | 592 | **Lift** the state machine. Changes: context-driven lifetime instead of `main`; reconnect triggered by the engine (path change, wake, dead path) as Solomon's is; no events file. |
| `flow.go`: resumable flow (send buffer, offsets, `ROME_FLOW_ACK`, reattach on a new stream, no double delivery) | 386 | **Lift** with one change: per-flow and per-session send-buffer caps sized for the extension's memory (§5), so a flow over its cap loses resumability, not speed (spec §6.5 allows "keep less"). |
| `state.go`: tickets, TLS session cache, remembered SETTINGS, kept in a JSON file | 196 | **Rewrite** as an in-memory store with `Export`/`Import` bytes for the keychain (§4), as `wg/tickets.go` does for Solomon. |
| `main.go`: flags, SOCKS5 server, UDP forwarders, SIGUSR1 | 345 | **Drop**. Replaced by the `tunnel.Relay` adapter (§3) and `mobile`'s API. The lab client stays as it is for the field lab. |

Expected size: about 1,500 lines of lifted code (most of it unchanged), about 600 new (relay adapter, UDP mapping,
ticket store, mobile API), and their tests.

## 3. The relay adapter

- **TCP.** `OpenTCP(ctx, "ip:port")` opens a flow and returns its `net.Conn`.
  - Authority: the host name when the client knows it (spec §6.1 SHOULD), otherwise the IP. The netstack sees only
    IPs. v1 sends the IP, so no device DNS is coupled to flows. Using the name means mapping the resolver's answers
    (the extension's `Resolver` already sees them) to the flow's destination: a measured follow-up, §10.
  - Every flow is requested resumable (`rome-flow`).
  - With DialFirst, `OpenTCP` returns after the 200; otherwise at once, with optimistic data (spec §6.2).
  - Mapping of answers: 403/502 refused → TCP reset; 504 → the netstack's timeout; 429 → reset. With DialFirst,
    `503`/`429` drop the SYN as TCP-TERM's fallback does, so the app retries.
- **UDP.** `OpenUDP` returns a session whose `Send(payload, "ip:port")` keeps one Rome UDP flow per destination.
  - The first datagram sends `ROME_UDP_OPEN` (resumable) and the payload right behind it (spec §7.1).
  - Payloads go as HTTP Datagrams on carrier Q when they fit `MaxDatagramPayload`, otherwise as DATAGRAM capsules on
    carrier T.
  - Port 53 queries are not special in the client: the server's 10 s port-53 idle rule applies.
- **Done.** `Done` closes when the session ends for good: GOAWAY reasons 1 and 2, the key refused, or the resume
  window spent. Then the extension's existing reconnect logic takes over, as for Hysteria 2.

## 4. Login, tickets and 0-RTT; what is stored where

- **Link and key.** The link's seed `k` is the credential.
  - The app stores the whole `ROME1:` link as the profile's secret in the keychain, as the Solomon keys are stored
    (same access class, same 删除配置和密钥 path).
  - The engine receives it at start and keeps it in memory only. It is never logged; `romeclient` never formats a
    `rome.Link` with its seed (`Link.String` already redacts).
- **Type 1 (key) login** on every connection that has no ticket.
- **Tickets.** At most the two newest `ROME_TICKET`s, plus the TLS session state and the server's remembered
  SETTINGS (for 0-RTT), live in memory.
  - `Export()`/`Import()` bytes go to the keychain exactly as `SessionTicketKeychain` does for Solomon: a separate
    item; this device only; never synchronized; bound to a digest of the link's hosts, port, sni, pin and key ID, so
    a changed link imports nothing; never in 高安全; deleted by 删除配置和密钥.
  - Single use across a restart: a ticket is removed from the store before it is sent.
  - The extension saves after each new `ROME_TICKET` and at sleep and stop. A crash between send and save can
    still leave a used ticket in the keychain. The server then answers as the website. The client treats any
    non-200 on a type 2 session request as "ticket spent", drops it and retries once with type 1 on a new
    connection. Cost: one connection, never a lost session.
- **0-RTT** only when every one of these holds:
  - 标准模式, following the owner's 0-RTT ruling for Solomon;
  - the server's `EARLY_DATA` was 1;
  - a ticket is held;
  - the QUIC persona is off (its driver never gives 0-RTT keys, as for Solomon).

  Never in 高安全 or 智能. In 0-RTT the client sends the session request and pipelined flow requests with at most
  16 KiB of optimistic data each (spec §8.3). App text has to say what is not forward-secret, as 快速恢复连接 does.
- **Pipelining.** Flow requests go right behind the session request on every connection (spec §5.4): one round trip
  after the handshake when cold, one in total with 0-RTT.

## 5. Flow resumption and the extension's memory

Resumption is the feature that makes Rome survive what TCP-TERM cannot: a carrier reconnect or switch resets every
TCP-TERM connection today. With Rome the device's TCP connections stay in the netstack while the client re-attaches.
The re-attachment runs on a new connection, either carrier, any entrance address, with a type 2 request that names the
session. Each resumable flow is then re-requested from its acknowledged offset.

The cost is memory.
- The reference server keeps 8 MiB per flow, and up to 32 MiB per session.
- The network extension is killed near 50 MiB, and today runs with a 32 MiB Go heap target.
- The client therefore keeps much less than the server, which the spec allows: "a client MAY keep less and then MUST
  NOT ask to resume past what it kept".

Proposed client caps, to be measured with `扩展资源` before they are fixed:
- **Send buffer:** 256 KiB per flow (upload in flight), at most 4 MiB for all flows together. A flow over either cap
  keeps sending and stops being resumable.
  - **Resumable again** once the server has acknowledged every byte not kept. A sustained upload whose bandwidth-delay
    product exceeds 256 KiB therefore stays non-resumable until it pauses for about a round trip. This is by design
    (spec §6.5 lets a client keep less), not a bug. There is no early "re-keep" past the cap: with a bandwidth-delay
    product above 256 KiB, the bytes in flight alone exceed the cap, so the flow would overflow again at once (R3).
  - **Receive window:** with no `RESUME_BUFFER` in the server's SETTINGS (nothing is resumable), every flow gets the
    full 2 MiB window.
- **Receive window per resumable flow:** at most three quarters of the server's `RESUME_BUFFER` (spec §6.5), and at
  most 2 MiB, so one flow's download is never capped below about 200 Mbit/s at 80 ms.
- **UDP:** kept across a resume (the same flow ID, `flags` bit 1). Datagrams sent meanwhile are lost, as the spec
  says.

Triggers for a resume:
- the engine's existing ones (path change, wake, dead-path probe);
- a dead session: no `ROME_PONG` for about 3 s while flows are active (spec §5.5);
- `ROME_GOAWAY` reason 4 after its `retry_after_ms`.

Liveness on carrier T (R3): a PONG can wait behind a bloated upload queue on TCP, so the 3 s rule could fire
under heavy upload. Every capsule received on the session stream counts as liveness, including the server's
FLOW_ACKs, which keep coming during an upload. Re-attaching backs off from 0.5 s, doubling to 30 s with jitter, so a
fast-failing path does not turn into a handshake burst. The backoff covers the whole cycle (R3): an attachment that
dies before it proved the path is followed by the next wait too, so a path that lets the login through and then kills
the connection never turns into a login per RTT. Only an attachment that lived 30 s starts the backoff over:
traffic it carried proves nothing, since a rule that kills the flow after N seconds would reset it every time. A path change also restarts it and skips the next wait, at most
once per 10 s.

QUIC connection migration stays on for the cases it covers. Rome's resumption is the layer above it.

## 6. Carriers: HTTP/3 first, HTTP/2 fallback

- **Order.** As the link's `c` allows: carrier Q first, carrier T after a head start. Lift the lab client's
  `raceDial`, and use the same `max(300 ms, 3 × RTT)` head start and the per-network memory of a blocked QUIC
  (`netpath`) that Solomon's race uses, so a network that blocks UDP goes straight to T.
- **Several entrance addresses.** `h[]` is tried in order, not raced. Russia's TSPU freezes a name after several
  handshakes in a burst (DESIGN20 §4); the spec says not to race.
- **First flight** (spec §4.4, the privacy rule the owner set). Carrier Q uses the QUIC persona when it is on.
  - Conflict to settle: the persona's Initial is 1250 B (Chromium's), and the 1280-byte cellular path (b744f372)
    drops it. Recommendation: Initial 1200 by default (as Solomon now). The persona path keeps 1250 only where the
    owner accepts that cellular cost; carrier T then covers the failure.
  - Carrier T uses the TLS persona (`chrometls`, stage A), with ALPN `h2, http/1.1` as the spec asks.
- **Controller.** The server already sends with `bbrq`. The client's upload uses the same controller (`ccFor("bbrq")`
  from the lab client, quic-go patch 29, congestion.BBRv1BDPProbe); Rome does not use the Solomon `隧道拥塞控制` picker.

## 7. The link and the QR code

- **Format.** `ROME1:<b64url(JSON)>`, at most 2,048 bytes. Strict decoding (no duplicate or unknown keys) is
  already in `rome.ParseLink`.
- **App.** The QR scanner accepts the `ROME1:` prefix beside today's formats. It shows these fields from a
  secret-free summary the core returns (§8): name, entrance count, port, sni or "pin only", carriers.
- **Storage.** The app saves a profile of a new transport type `rome`.
- **Not in v1.** `spk` (endpoint updates) is accepted and kept but unused until spec §10.6. Turbo is not offered.

## 8. gomobile API (for app)

Kept to what the extension and the app need; the names follow `Engine.StartWireGuard`.

```go
// Link handling (app process)
func RomeLinkSummary(link string) (string, error) // JSON: name, hosts count, port, sni, pinned, carriers. No secret.

// Engine (tunnel extension)
func (e *Engine) StartRome(link string, mtu int64, blockLAN, highSecurity bool) error
func (e *Engine) SetRomeTickets(data []byte)   // before StartRome; ignored in 高安全
func (e *Engine) RomeTickets() []byte          // after the handshake, at sleep and stop; nil in 高安全
// Existing and shared: Stop, ReadBatch/WriteBatch, Wake/Sleep, NetworkChanged, CheckConnection, IdleSeconds,
// SetShield, SetDialFirst, SetTransportPreference (Q only / auto / T first), Stats, LastPanic.
```

New `Stats` fields:
- `romeCarrier` ("q"/"t");
- `romeResumed` (count of sessions resumed);
- `romeFlowsResumed` / `romeFlowsLost` (TCP flows carried across a reconnect, or reset);
- `romeEarly` (this connection used 0-RTT).

These are counters only, with no addresses. App shows them in 监控 and 诊断.

## 9. Mode rules and claims

| | 标准 | 智能 | 高安全 |
|---|---|---|---|
| Rome available | yes | not in v1 (no smart pairing for Rome yet) | yes |
| Tickets kept in the keychain | yes | — | no (memory only, as Solomon) |
| 0-RTT | yes, when the server offers it | — | no |
| Turbo | not in v1 (needs the informed-choice UI the spec demands) | — | never |

Honest claims only after measurements. Rome rows go into the field lab with this core client, next to the lab
client's (§10); until then, app text says what Rome does, not how fast it is.

## 10. Testing

- **Unit:** the relay adapter, UDP mapping, ticket store export/import and single use, memory caps, error mapping.
- **End to end** in `core/romeclient` against the in-repo relay with Rome on (the server's test harness):
  - TCP and UDP;
  - 0-RTT used, counted by `Used0RTT`;
  - a ticket spent before a restart → type 1 retry;
  - resume after a cut connection and after a Q→T switch, with no byte lost or duplicated (sequence-numbered
    streams, as `TestRelayResume*` do);
  - 高安全: no tickets, no 0-RTT.
- **Field lab:** `romelab` rows with `romeclient` in place of the lab client, n=10, clean / 3 % / 10 % loss, and a
  reconnect cell. The lab client's numbers are the reference.
- **Device:** `扩展资源` with 20 flows downloading at once (memory caps), and a carrier switch while downloading.

## 11. Assignment (re-split, lead 2026-12-07)

Lead's decisions:
- Initial 1200 by default, persona included.
- Host names in flow requests in v1.1.
- No smart pairing in v1.
- No turbo in v1.
- Hysteria 2 leaves the client (DECISIONS #8): Rome replaces the HY2 `tunnel.Relay`, and `core/hy2` leaves the bind
  list when Rome lands.

The split rests on one contract, which hs publishes first (task R0, half a day): `romeclient`'s internal interfaces.
Everyone else builds against them in parallel:
- `Carrier`: dial, open a request stream, exporter, datagrams, close;
- `TicketStore`;
- `udpMux`;
- `resumeBuffer`;
- the session's exported surface: `OpenTCP`, `OpenUDP`, `Done`, `Reconnect(reason)`, `Stats`;
- the mobile API of §8.

Branches are `claude/r16-<track>-rome`, each merging `claude/r16-hs-rome`. Nothing goes to dev until the lead takes
the set after the freeze.

| # | Task | Track | Days | Needs |
|---|---|---|---|---|
| R0 | Contract: package skeleton, interfaces above, stub mobile API, e2e harness against the Rome relay | hs | 0.5 | edge E0 (server on a branch hs can merge) |
| E0 | Port the Rome server and `core/rome` onto dev's tree, on a branch (not dev) | edge | (ongoing) | — |
| R1 | Session core: carrier Q dial with the Solomon quic-go config (Initial 1200, patch 25, pin, `X25519MLKEM768`), type 1 login, session capsules, keepalive, GOAWAY | hs | 2 | R0 |
| R2 | TCP flows: CONNECT, pipelining, optimistic data and DialFirst, `Proxy-Status` mapping, the `tunnel.Relay` adapter | hs | 2 | R1 |
| W1 | Link and tickets: `RomeLinkSummary`; TicketStore (≤2 tickets, TLS state, SETTINGS, EARLY_DATA), Export/Import bound to the link digest, take-before-send. Type 2 login, the spent-ticket retry and 0-RTT gating are already in R1's attach | wire | 2 | R0 (store), R1 (login hook) |
| A1 | Carriers: carrier T (HTTP/2, TLS persona, ALPN h2/http1.1), Q→T race with Solomon's head start, blocked-QUIC memory (`netpath`), entrance addresses in order, persona Q at 1200 | agile | 2 | R0 |
| D1 | UDP: per-destination flows, `ROME_UDP_OPEN`/STATUS/CLOSE, HTTP Datagrams with DATAGRAM-capsule fallback, resumable UDP | dns | 1.5 | R0 (udpMux), R1 for e2e |
| S1 | Resumption: lift flow.go's buffers and offsets as `resumeBuffer` (unit-tested alone from R0), memory caps, triggers, re-attach on Q↔T; byte-exact e2e | shield | 3 (1.5 before R2, 1.5 after) | R0, then R2 |
| H1 | mobile: `StartRome`, Set/RomeTickets, Stats fields, mode rules, panic guard, gomobile build; drop the HY2 relay from the engine once app is ready | hs | 1.5 | R2, W1, D1 (stubs from R0) |
| E1 | Relay-side checks for the core client (Initial 1200 and persona on both carriers), a cut-connection test hook, `TestRome*` harness reusable by `romeclient` | edge | 2 | E0 |
| T1 | romelab rows with `romeclient` (n=10: clean, 3 %, 10 %, reconnect cell) | shape/tlab | 1.5 | H1, S1, E1 |
| P1 | App: `ROME1:` QR and the profile type, keychain link storage | app | 2 | R0 (API stub) |
| P2 | App: PacketTunnelProvider start path for `rome`, ticket keychain item, mode rules, HY2 removal | app | 2–3 | H1 |
| P3 | App: 监控 / 诊断 lines, README and PrivacyView texts | app | 2 | R0 (Stats names), T1 for claims |
| S2 | Device memory check (`扩展资源`, 20 flows, carrier switch), cap tuning | shield + app | 1 | P2, S1 |

**Critical path:**

```
E0 → R0 (0.5) → R1 (2) → R2 (2) → S1 second half (1.5) → H1 (1.5) → P2 (2–3) → S2 (1)
```

About 10.5–11.5 days from the server port, against about 25 days on one track. Everything else runs beside it:
- W1, A1 and D1 run from R0;
- S1's first half and P1/P3 run against stubs;
- T1 follows H1.

hs's own load is R0, R1, R2 and H1, plus review of W1, A1, D1 and S1: about 6 days of code and 2 of review.

## 12. Questions for the lead and the owner

1. **First flight.** The 1250-B persona Initial against the 1280-byte path that just broke the owner's 5G handshake
   (§6). Recommendation: 1200 by default, and the persona with 1250 only on request.
2. **Host names in flow requests** (spec §6.1 SHOULD): v1 sends IPs. Do it in v1.1 through the extension's resolver?
3. **Smart mode:** Rome as one side of a smart pair is out of v1. Confirm.
4. **Turbo** in the app: out of v1 until there is an informed-choice screen. Confirm.
5. **Freeze:** this is new work. It is done on `claude/r16-hs-rome` and its own branches, with no dev pushes until
   the lead takes it.

Decided 2026-12-07 (lead): 1 → 1200 by default, persona included; 2 → v1.1; 3 → confirmed; 4 → confirmed.
