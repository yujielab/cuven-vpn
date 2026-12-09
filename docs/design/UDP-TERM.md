# UDP-TERM: the relay terminates UDP in 标准 (design)

Owner decision: SGT 2026-12-09. Every Solomon cell must lead the best rival by 5 % or more, and the owner approved UDP
termination for that. Branch `solomon-udpterm`. Sibling sessions: B (relay egress and abuse limits) and C (FEC on
terminated flows, and the evaluation). Status: implemented on both ends (in-process tests); the lab has not run it. Everything here is 实验性 and off by default on both sides.

## Why

In 标准, Solomon already terminates TCP at the relay (TCP-TERM, docs/roadmap/TCP-TERM.md). UDP still rides
WireGuard, so every inner UDP packet pays for WireGuard (32 B), the v4 envelope (21 B) and the inner IP/UDP header
(28 B). Clean in-tunnel h3 (an app's QUIC) therefore tops out near 17.6–17.8 Mbit/s, which is HY2's ceiling too
(docs/research/solomon-goodput.md, "Larger inner MTU").

Terminated, an inner UDP payload goes as an HTTP/3 datagram. It pays the quarter stream ID (1–2 B) and the context
ID (1 B), and nothing else. Per packet, that saves about 78 B of the 166 B overhead. The goodput session's estimate is
18.7–18.8 Mbit/s: +5–6 % over HY2's ceiling, and +8–10 % over lab HY2 (16.9).

## Negotiation

- **Bit.** NEG bit 24, `utm` (REGISTRY §1; constant `cuventransport.NegUtm`).
- **Client asks** for `utm` only when all of these hold:
  - the effective mode is 标准 (`wg.Mode`, the same core gate as `trm`; 高安全 and 智能 never ask, and a test
    asserts it);
  - `wg.Config.UDPTermination` is set, which the app's switch or the lab's `CUVEN_R18_UDPTERM=1` sets;
  - the carrier is HTTPS/3;
  - the client asks for `trm` in the same request.
- **Relay offers** `utm` only with `-udp-termination` (实验性, off by default), and only where it can offer `trm`: a
  loopback WireGuard upstream and no chain.
- **Grant rules** (relay_hub.go, beside trm's):
  - HTTPS/3 only: the TCP carrier never gets it.
  - Only together with `trm`: a grant without `trm` drops `utm`. The two share the authorization, the session
    binding and the downlink controller.
- **Fallback.** Without the grant, every UDP packet goes through WireGuard as today.

## Wire

Each terminated flow is one RFC 9298 CONNECT-UDP request on the carrier's own HTTP/3 connection. A flow is one
device 4-tuple: source address and port, destination address and port.

- **Request.** Extended CONNECT (RFC 9220):
  - `:protocol` = `connect-udp`;
  - `:authority` = the carrier's authority;
  - `:path` = `/.well-known/masque/udp/{ip}/{port}/` (RFC 9298's default template, the address as a literal, IPv6
    percent-encoded per the RFC; never a name: names were resolved by the tunnel's DNS);
  - `Capsule-Protocol: ?1`;
  - `Authorization`: the session's exporter-bound bearer, the same one TCP-TERM's CONNECT streams carry
    (`wg.https3Carrier.sideAuthorization`).

  Nothing else is added: no Cuven header.
- **Payloads.** HTTP/3 datagrams (RFC 9297): the request stream's quarter stream ID, then context ID 0, then the UDP
  payload. quic-go's http3 already demultiplexes datagrams by quarter stream ID, beside the carrier's own CONNECT-UDP
  stream.
- **Capsule fallback.** A payload goes as a DATAGRAM capsule (type 0x00, RFC 9297 §3.5) on the request stream when:
  - it does not fit the connection's DATAGRAM room (`DatagramTooLargeError`), on either side; or
  - the client sends it before the relay's 200. The client sends the flow's first packets this way, right behind the
    request headers. The relay reads them once it has authorized the request, so they are neither lost nor 1 RTT
    late (a datagram for a stream the relay has not seen yet is dropped by http3).
- **Size.** The client drops downstream payloads larger than its TUN MTU minus the inner IP/UDP header (1252 B for
  IPv4 at 1280). The netstack would otherwise fragment them, and an app's PMTUD probe would succeed falsely.
- **Other context IDs** (≠ 0) are dropped, as RFC 9298 requires, unless session C's hook claims them (below).
- **Relay answers:**
  - 200: the flow's socket is open;
  - 403: the egress policy (the client drops the flow's packets and keeps the flow on the netstack until it idles,
    the same as WireGuard's forward drop would);
  - 503: a limit (the flow falls back to WireGuard for its life);
  - 502: the socket could not be opened.
- **End.** Either side ends a flow with FIN or a stream reset:
  - the client, when the netstack's flow idles (60 s, `tunnel.udpIdleTimeout`) or is evicted;
  - the relay, at its idle timeout (B's: 2 min by default) or a limit;
  - both, when the carrier connection ends.

## Authorization and binding

The rules are TCP-TERM's, and probe-visible behaviour does not change.

- **Same connection only.** A UDP-TERM request is served only on a connection whose carrier session (its
  CONNECT-UDP request) is live and was granted `trm` and `utm` (the connection's `https3Slot.trm`, which records
  `udp`).
- **Bearer check.** The request's `Authorization` must equal the session's bearer (`hmac.Equal`). An early (0-RTT)
  session waits for its bearer exactly as TCP-TERM streams do (`awaitAuthorization`).
- **Unverified means decoy.** Anything else gets the decoy's answer, exactly as today: no session on the connection,
  a session without `utm`, a wrong or missing bearer, a malformed path. A verified request whose session lacks `utm`
  gets 503.
- **After the handshake only.** The handler runs after `awaitHandshake`, so 0-RTT replays are never served.
- **Session end.** A flow lives on its session: when the carrier session ends (request end, connection close or
  relay restart), every flow of the session closes.

## Client routing (wg, in the device's packet path)

The hook is TCP-TERM's: `Tunnel.WritePacket` → `carrierManager.trm.route(packet)`, before WireGuard. The netstack is
TCP-TERM's own (`core/tunnel`, one per tunnel), now with a real `OpenUDP`.

- **Terminated:** a UDP packet whose 4-tuple has no flow yet, when all of these hold:
  - 标准, and `utm` granted on the current carrier with its handshake complete;
  - the destination port is not 53 and the destination is not the tunnel's DNS address;
  - the 4-tuple was not seen on WireGuard in the last 60 s (below).

  Once a flow is terminated, its later packets go to the netstack too.
- **Stays in WireGuard:**
  - DNS (port 53, and anything to the tunnel's DNS address): today's path, including DNS-B.
  - ICMP, fragments, and IPv6 with extension headers.
  - Every UDP packet while `utm` is not granted.
  - Flows that fell back with 503.
  - A flow seen on WireGuard recently. While the switch is on, the client remembers the UDP 4-tuples it sent through
    a working WireGuard path (a carrier installed that does not grant `utm`): at most 4096, each for 60 s after its
    last packet. Such a flow does not move to the relay in the middle of its life, which would change its source port
    as seen by the destination. Packets sent while no carrier is installed (a reconnect) are not remembered.
  - A flow the netstack has not opened 5 s after its first packet (a packet it dropped, a full flow pool): WireGuard
    for its life, so a flow is never black-holed.
- **Opening.** `tunnel.Relay.OpenUDPFlow(ctx, source, destination)`, a new optional hook in core/tunnel (shared
  code). The netstack passes the flow's 4-tuple. `OpenUDP` keeps working for Rome and HY2. The session opens the
  request stream at once, sends the headers and the first payloads as capsules, then datagrams once the 200 arrives.
  - On 503: the flow is marked fallback, and its later packets go through WireGuard. The packets already sent are
    lost, as a UDP loss.
  - On 403 or 502: the flow's payloads are dropped until it idles.
- **Flow pools.** core/tunnel's existing UDP pool applies: 64 flows, of which DNS would take 16 but never comes here,
  with LRU eviction and a 60 s idle. BlockLAN and the always-blocked destinations apply as for TCP-TERM.

## Flow lifecycle across a carrier change

- A terminated flow lives on one carrier connection. When that connection ends (carrier switch, reconnect, relay
  restart, or leaving 标准), the flow's streams end, the netstack closes its UDP endpoint, and its routing entry is
  deleted at once, not lingered as TCP's.
- The app's next packet on that 4-tuple is a new flow:
  - on the new carrier, if it grants `utm`;
  - otherwise through WireGuard.

  Either way, the destination sees a new source port. QUIC apps treat it as a NAT rebinding: the server validates
  the new path and the connection migrates (RFC 9000 §9). Most other UDP protocols (games, VoIP with ICE, DNS over
  QUIC) reconnect or re-bind. This is the same cost Hysteria 2 and TUIC have.
- Leaving 标准 resets every terminated flow (`tcpTerm.reset`), as for TCP.
- The 60 s WireGuard memory does not apply after a carrier change, because these flows were terminated, not on
  WireGuard. So a QUIC flow migrates to the new terminated flow at once.

## Relay (cuventransport/udp_term.go)

- **Route.** `https3Relay.serveConnectUDPTerm`, after `awaitHandshake` and beside `serveConnectTCP`. It parses the
  target from the path and authorizes as above.
- **Egress and limits: session B's module, through this interface:**

  ```go
  // UDPTermEgress opens terminated UDP flows toward destinations (UDP-TERM). Session B owns the relay's
  // implementation; cuventransport has a default (the TCP-TERM egress policy, per-session and global flow caps, a
  // connected UDP socket from the exit address).
  type UDPTermEgress interface {
      // Open admits one flow of session to dst and returns its socket. It refuses with an error wrapping
      // ErrUDPTermPolicy (403) or ErrUDPTermLimit (503); any other error answers 502.
      Open(ctx context.Context, session UDPTermSession, dst netip.AddrPort) (UDPTermFlow, error)
  }

  // UDPTermSession identifies the carrier session a flow belongs to (for per-session limits and accounting).
  type UDPTermSession interface {
      ID() uint64                // unique per carrier session for the relay's life
      Done() <-chan struct{}     // closed when the carrier session ends
  }

  // UDPTermFlow is one flow's socket toward its destination.
  type UDPTermFlow interface {
      // WriteToDestination sends one datagram. A rate limit may drop it (nil error: a UDP loss).
      WriteToDestination(p []byte) error
      // ReadFromDestination reads one datagram from the destination only (other sources are filtered).
      ReadFromDestination(p []byte) (int, error)
      // Close frees the flow's place and its socket.
      Close() error
  }
  ```

  The relay command sets it with `cuventransport.RelayConfig.UDPTermEgress`; nil uses the default. Idle closing is
  the egress's (B: 30 s without a reply, 120 s after one): it closes the socket, `ReadFromDestination` returns
  `net.ErrClosed`, and the handler ends the request with FIN. `UDPTermIdle` (5 min) is only a backstop.
- **Forwarding.** Two loops per flow:
  - client → destination: http3 datagrams (`stream.ReceiveDatagram`) and DATAGRAM capsules from the request body;
  - destination → client: `stream.SendDatagram`, or a DATAGRAM capsule when it does not fit.

  The downstream datagrams go through the connection's send queue like the carrier's, under the session's
  loss-tolerant downlink controller (granted with `trm`).
- **Counters (descriptive).** Session B's, in its egress module: `udp_term_flows`, `udp_term_refused`,
  `udp_term_flow_limited`, `udp_term_dial_failed`, `udp_term_dropped_up`, `udp_term_dropped_down`,
  `udp_term_idle_reaped`. No destination, no address, nothing logged or persisted (internal/nolog).
- **Stream limit.** UDP-TERM streams count against the connection's raised concurrent stream limit (patch 27,
  `TCPTermRaiseStreams`, 128). The client's TCP flows (96) and UDP flows (48) fit within 128 + 16 in practice. A
  refused stream open on the client is a 503-equivalent: fallback to WireGuard.

## What the relay sees (README statement)

- With UDP-TERM (标准, when granted), for UDP other than DNS: the relay process sees each flow's destination address
  and port, and its datagrams, the same content the WireGuard server on the same host saw before. QUIC inside stays
  end to end.
- The destination sees the relay's UDP socket. A relay with a remote upstream never offers it, so no new party.
- Unchanged: DNS, ICMP, TCP outside TCP-TERM, and everything in 高安全 and 智能.

## Hooks for the sibling sessions

- **Session B (relay egress and abuse limits).**
  - Implements `UDPTermEgress`: policy, per-session and global caps, rate limits, port rules, exit addresses and
    socket buffers.
  - Wires it in `cmd/cuven-wg-relay` (`flags_udpterm.go`) via `RelayConfig.UDPTermEgress`, with README lines for any
    new flag.
  - Owns the default egress (`udp_term_egress.go`, replacing this branch's placeholder in `udp_term.go`), the
    flag file `flags_udpterm.go`, and the hub's `relayHub.udpTerm`.
  - Socket buffers set the downstream queue. The relay's downstream send blocks in quic-go's datagram queue (8
    frames, patch-shortened), so a flow's standing queue is its socket's kernel receive buffer: about 200 KiB by
    default, roughly 80 ms at 20 Mbit/s. A smaller SO_RCVBUF (for example 64 KiB) bounds that delay.
  - B's module must not log (internal/nolog) and must return the three error classes above.
- **Session C (FEC on terminated flows, and the evaluation).**
  - Both sides route a flow's datagram I/O through a `UDPTermFlowIO` value:

    ```go
    // UDPTermFlowIO is a terminated flow's datagram path; context is the RFC 9298 context ID.
    type UDPTermFlowIO interface {
        Send(context uint64, payload []byte) error
        Receive(ctx context.Context) (context uint64, payload []byte, err error)
    }
    // UDPTermWrap, nil by default, wraps a flow's datagram path on the relay (cuventransport) and on the client
    // (wg.UDPTermWrap); an implementation may send repair symbols on its own context IDs (client even, relay odd,
    // per RFC 9298 §4) and must pass context 0 through.
    var UDPTermWrap func(flow UDPTermFlowIO) UDPTermFlowIO
    ```

    The `UDPTermFlowIO` given to the wrap also implements `UDPTermFlowPath` (`DatagramRoom`, `RTT`, `Packets`: the
    carrier connection's state, for the loss gate). Base `Receive` returns every context ID, so the wrap sees its
    own; without a wrap, non-zero context IDs are dropped. C's context IDs: client 2 (FEC data) and 4 (repair),
    relay 1 and 3. C negotiates it with NEG bit 25 `ufec` (only with `utm`; lab switch `CUVEN_R18_UDPFEC=1`).
  - The evaluation takes the in-process harness in `wg/udpterm_test.go`: an inner QUIC h3 download through
    terminated flows. C extends it, and also `internal/solomongoodput` for the 17.6 → 18.7 ceiling check.
- **Ports from Rome.** The FEC codec and the gate (`rome_udpfec.go`, `internal/fec`) are reusable through
  `UDPTermWrap` without touching Rome's files.

## Lab switches (final row)

- Client: `env:CUVEN_R18_UDPTERM=1`, which sets `wg.Config.UDPTermination` in 标准 with TCP-TERM.
- Relay: `relay:-udp-termination`.
- Both are off by default. The single final lab run decides.

## Tests (this session)

- In-process end to end: an inner UDP echo and an inner QUIC h3 download through terminated flows (wg, real relay
  handler).
- Grant and refusal: no `-udp-termination`; TCP carrier; no `trm`; 高安全; a wrong bearer gets the decoy; a 503 falls
  back to WireGuard.
- Carrier change: a flow's stream ends with its connection, and the next packet opens a new flow.
- `-race` on cuventransport, wg and tunnel.
