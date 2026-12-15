# TCP-TERM: the relay terminates TCP in 标准模式 (design note)

Owner decision: DECISIONS.md #7 (2026-12-07). Track edge (relay) leads; hs (client) owns the device side. Status:
design, R1 reviewed (CHANGES folded in below; R1 checks them in the code review). Every slice ships 实验性, off,
until its lab gate passes.

## Why

Over WireGuard, an app's TCP runs end to end from the device to the destination. Every carrier loss is an inner
TCP loss, and the inner TCP recovers it across the whole path. That is the −6…−17 % gap to WireGuard under loss, and
the larger gap to Hysteria 2 / TUIC, which terminate TCP at the server. Terminated, an app's TCP ends on the device;
the carrier carries its bytes on a QUIC (or HTTP/2) stream, which recovers carrier loss itself with its own
congestion control; and the relay's own TCP to the destination runs on the server's clean path. The plan predicts
3 % loss: ~10–17 → ~18 Mbit/s. That figure is unmeasured; the lab gate below decides.

## Scope and gating

- **Standard mode only, as a core rule.** `wg.Config` asks for `trm` only when a core-side field says the
  effective mode is 标准. 高安全 and 智能 never set the bit; a test asserts it. When the mode leaves 标准 in the
  middle of a session, new SYNs stop being split at once, and the terminated connections are reset.
- **Negotiated.** A new WP-NEG bit `trm` (REGISTRY §1, Hook → lead). The relay offers it only with
  `-tcp-termination` (实验性, default off) **and** only when its WireGuard upstream is loopback. The relay and the
  WireGuard server must be one host, under one operator: the WireGuard server already sees the device's inner
  traffic there, so termination adds no new party (see "What the relay sees"). A chained relay (remote upstream)
  never offers it.
- **TCP only.** UDP, ICMP, QUIC from apps, and DNS stay inside WireGuard, unchanged.
- **Fallback.** If the relay does not grant `trm`, or the device's mode forbids it, every packet goes over WireGuard
  as today. Per connection: a stream the relay refuses (policy, limits) sends that connection's SYN through WireGuard
  instead, but only for 503 (the relay's limits). A 403 (the egress policy) answers the app with an RST and is never
  re-injected. A destination that refuses or is unreachable gets an RST, as it would over WireGuard.

## Client (hs)

- **Reuse `core/tunnel`.** `tunnel.OpenRelay(ctx, Relay{OpenTCP, OpenUDP, Done}, Options)` is the gVisor netstack
  pipeline the Hysteria 2 path already uses. It terminates TCP and already has flow limits (`tcpFlowLimit` 96),
  forwarder bounds, BlockLAN and `DialFirst`. For TCP-TERM:
  - `OpenTCP` opens a stream on the active Solomon carrier (below).
  - UDP is not given to it: `Owns` / `Deliver` route only TCP.
- **Split at SYN.** On the device's packet path, before WireGuard encryption, a TCP SYN for an eligible flow goes to
  the netstack. Every other packet of an established WireGuard flow keeps going to WireGuard. Eligible: not
  exempted (例外网络 routes never enter the tunnel at all), not to the tunnel's DNS address, and not to LAN when
  BlockLAN is set. The netstack tracks its own 4-tuples (`Owns`). Flows opened before `trm` was granted, or before a
  reconnect, stay WireGuard until they end.
- **DialFirst always.** The SYN is answered only once the relay's stream is open. On 503 (the relay's limits), the
  held SYN is re-injected into WireGuard, so a refused stream costs one RTT and no connection. On 403 (the egress
  policy), the app gets an RST.
- **Hook point (hs).** `Tunnel.WritePacket`, before `tun.inject`, so terminated flows skip DUP; netstack output
  merges into `ReadPacket`. CONNECT streams go beside PRIV-1's side requests on the live connection (h2lite needs a
  CONNECT stream API, hs). Never in 0-RTT data: DialFirst waits for the authorized, confirmed carrier.
- **Carrier switches.** A terminated connection lives on one carrier connection: a carrier switch, a relay
  reconnect or a relay restart resets it. Over WireGuard the inner TCP survives these. This is the main
  user-visible cost, the same as Hysteria 2's. The client therefore keeps `trm` off while the throttle controller
  is switching carriers. The 对比测试 row compares both.
- **IPv6.** It follows the tunnel: a v6 destination is terminated only if the relay has v6 egress (it refuses
  otherwise, and the SYN falls back).

## Wire

- **HTTP/3 carrier.** Each terminated connection is one HTTP/3 request stream: `CONNECT` (RFC 9114 §4.4) with
  `:authority` = the destination `ip:port` (an address, never a name: names were resolved by the tunnel's DNS) and
  the carrier's per-connection authorization header (exporter-bound, as CONNECT-UDP's). Then come 200 and the bytes,
  and stream FIN for TCP FIN; RST_STREAM for an RST.
  - On a connection without an authorized carrier session, CONNECT gets the decoy's answer (the persona's 308),
    exactly as today.
  - A browser's connection also opens many request streams, so an observer sees no new shape. Stream sizes and
    timings follow the app's TCP, which the WireGuard path's envelopes already reveal in aggregate.
- **TCP carrier (HTTP/2): not terminated.** Sessions on the TCP carrier keep every packet in WireGuard. The relay's
  net/http HTTP/2 server cannot half-close: a CONNECT handler that ends its response also resets the request body,
  so one direction's FIN could not pass while the other runs. The gain there is small anyway: the outer TCP already
  recovers carrier loss, so the inner TCP sees delay, not loss. The relay strips `trm` from TCP-carrier grants.
- **Stream limit (a fork patch, hs; it takes the next free number when it lands).** The persona sends
  `initial_max_streams_bidi` 16, and an unauthenticated connection must keep it (P4b). Authorization raises the
  connection's concurrent stream limit to 128: a server-side `Conn.RaiseMaxIncomingStreams`, in the same way as
  patch 22's window raise. HTTP/2 already allows 250.
- **A separate route.** CONNECT-TCP is its own route. It needs a live, authorized carrier session on the same
  connection; on HTTP/2 that connection's one admitted carrier stream. CONNECT streams carry no envelopes, so
  ENVELOPE-V4's TCP key context is unaffected.

## Relay (edge)

- **Dial.** `net.Dialer` from the relay process: MPTCP off (C32), TCP_NODELAY and BBR as the TCP carrier uses
  them, a 10 s connect timeout. On a refused or timed-out dial, the stream is answered 502 and the device sends an
  RST.
  - Egress policy (403): exactly the forward rules, as one table. That table is tested against cuvenctl's
    CUVEN-FORWARD drops (169.254.0.0/16, the WireGuard subnet), plus what forwarding can never reach: loopback,
    link-local (fe80::/10), multicast, unspecified, and the relay's own addresses. Everything else is allowed, with
    the same reach the WireGuard path's forwarding has (no new SSRF surface).
- **Bounds.**
  - Per session: at most 128 concurrent streams (the client's flow limit is 96).
  - Per stream: the QUIC receive window starts at 256 KiB, grows to 2 MiB, and counts against
    `carrierWindowBudget()` (hostmem.go), the global bound that patch 22 already uses. When the budget is spent, a
    stream gets no growth, never a refusal.
  - Global: at most min(`-max-peers` × 128, `carrierWindowBudget()` / 64 KiB) streams. 64 KiB is the copy buffers
    (32 KiB per direction, pooled). At the cap the relay refuses with 503, and the SYN falls back to WireGuard (tested).
  - A per-session share of the global cap (relay v0.2.2). Without it, five or six busy devices could hold every place,
    and every other device's new connections got 503.
    - The share is the cap divided among the sessions holding streams, the asking session included.
    - Below the cap, a session may hold more than its share.
    - At the cap, a session below its share is not refused. The session holding the most streams, which is above its
      share, has its longest-idle stream closed, and the newcomer takes that place.
    - At the cap, a session already holding its share is refused with 503.
  - A session whose 128 slots are all held by idle streams gets its longest-idle stream closed, not a refusal.
  - Kernel socket buffers stay within the existing 16 MiB sysctl limits.
- **Backpressure.** Every hop is flow controlled, and the relay writes only what the next hop accepts:
  - Toward the device: the relay reads from the destination only while the QUIC stream has send credit (no
    unbounded buffering), so the destination's window closes. The same backlog rule as capsules
    (`CapsuleBacklog`).
  - Toward the destination: the stream's receive window closes when the destination socket does not drain.
- **Timeouts.** Idle streams close after 2 h, with TCP keepalive on the destination side. A device-side stream
  closes when its carrier session ends.
- **Downlink controller.** A session granted `trm` gets a loss-tolerant downlink controller on its QUIC connection
  (patch 19): BBRv1 until BBRv3 passes agile's experimental gate (the lead's decision on hs's smoke: BBR at both
  ends holds Hysteria 2's band at 1–3 % loss, NewReno does not). It applies only to `trm` sessions without a `tcc`
  or `bb3` grant of their own, and never to others. A failed switch keeps the relay-wide controller. Counted in
  `carrier_cc_bbr1`.
- **Counters (descriptive).** `carrier_tcp_streams`, `carrier_tcp_refused`, `carrier_tcp_dial_failed`, and the high-water mark `carrier_tcp_session_peak` (the most connections one session had terminated at once). No
  destination, no address, nothing logged or persisted.

## What the relay sees (plain statement for the README)

- **Today**, in every mode: the relay passes WireGuard ciphertext. The WireGuard server on the same host decrypts
  it and sees each inner packet (destination address and port, and the payload, which is usually TLS). The kernel
  NATs it.
- **With TCP-TERM** (标准模式, when granted): for TCP, the relay process itself sees each connection's destination
  address and port and its byte stream (the same content), and it opens the connection to the destination. That
  plaintext TCP content now sits in the relay process's user-space memory, where before it was in the WireGuard
  server's kernel. The relay's unit keeps `LimitCORE=0`, so no core dump can capture it. There
  is no new party: the relay is the WireGuard server's host, under the same operator, and a relay with a remote
  upstream never offers it.
- **What changes outside:** the destination sees the server's Linux TCP instead of the device's TCP stack. TCP
  timing and the TCP fingerprint no longer pass through, which hides a tell. TCP never reaches the destination as
  the device sent it.
- **Unchanged:** UDP, ICMP, DNS and app QUIC. In 高安全 and 智能 nothing changes at all.

## Slices (each READY on its own)

1. **Relay:** `trm` NEG bit (REGISTRY Hook); CONNECT on authorized HTTP/3 carrier connections (landed: 49ee071d); the dial and
   egress policy; bounds; counters. Unit tests plus a relay-side race test. Flag off.
2. **Fork patch, next free number** (hs): per-connection raise of the stream limit after authorization, with the persona test
   unchanged for unauthenticated connections.
3. **Client** (hs): the netstack branch with split at SYN, DialFirst and fallback, gated to 标准模式.
4. **Lab gate** (n=3): sim and fieldlab, 1 % and 3 % loss, 20 Mbit/s, 80 ms, against WireGuard and Hysteria 2:
   goodput, page load, and resets on a carrier switch. Default on in 标准模式 only if it beats WireGuard-path
   Solomon at 1 % and 3 % with no regression at 0 %.

## R1's answers

- **Refused SYNs:** re-injected into WireGuard only on 503; on 403, an RST.
- **Idle timeout:** 2 h is kept. A session full of idle streams closes the longest-idle one.

## Default in 标准 (r17)

- **Client:** shield's `pushTCPTerm` (core/mobile/push_defaults.go) asks for `trm` in 标准 on HTTPS/3; 高安全 and
  智能 never ask. The BBRv1 `trm` uplink is unchanged.
- **Relay:** unchanged: `-tcp-termination` offers `trm` to every client that asks (loopback upstream, HTTPS/3).
- **Installer:** `TCP_TERM_NEW_DEFAULT` (1; env `CUVEN_TCP_TERM_NEW_DEFAULT`) adds `-tcp-termination` on a new
  installation unless `--no-tcp-termination`; an existing installation keeps its stored setting. A relay build
  without the flag, or a unit without `-https3` and a loopback upstream, drops the default with a warning.
- The final measurement sets the shipped values.
