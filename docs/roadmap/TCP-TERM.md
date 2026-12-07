# TCP-TERM: the relay terminates TCP in 标准模式 (design note)

Owner decision: DECISIONS.md #7 (2026-12-07). Track edge (relay) leads; hs (client) owns the device side. Status:
design, for R1's review. Nothing here is implemented; every slice ships 实验性, off, until its lab gate passes.

## Why

Over WireGuard, an app's TCP runs end to end from the device to the destination. Every carrier loss is an inner
TCP loss, and the inner TCP recovers it across the whole path. That is the −6…−17 % gap to WireGuard under loss, and
the larger gap to Hysteria 2 / TUIC, which terminate TCP at the server. Terminated, an app's TCP ends on the device;
the carrier carries its bytes on a QUIC (or HTTP/2) stream, which recovers carrier loss itself with its own
congestion control; and the relay's own TCP to the destination runs on the server's clean path. The plan predicts
3 % loss: ~10–17 → ~18 Mbit/s. That figure is unmeasured; the lab gate below decides.

## Scope and gating

- **Standard mode only.** The app turns it on only in 标准模式. 高安全 and 智能 never send the request, and the
  client library refuses it in those modes (as `ExperimentalSet` does for other 标准-only rows).
- **Negotiated.** A new WP-NEG bit `trm` (REGISTRY §1, Hook → lead). The relay offers it only with
  `-tcp-termination` (实验性, default off) **and** only when its WireGuard upstream is loopback. The relay and the
  WireGuard server must be one host, under one operator: the WireGuard server already sees the device's inner
  traffic there, so termination adds no new party (see "What the relay sees"). A chained relay (remote upstream)
  never offers it.
- **TCP only.** UDP, ICMP, QUIC from apps, and DNS stay inside WireGuard, unchanged.
- **Fallback.** If the relay does not grant `trm`, or the device's mode forbids it, every packet goes over WireGuard
  as today. Per connection: a stream the relay refuses (policy, limits) sends that connection's SYN through WireGuard
  instead (see "Client"). A destination that refuses or is unreachable gets an RST, as it would over WireGuard.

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
- **DialFirst always.** The SYN is answered only once the relay's stream is open. If the relay refuses the stream
  (403 policy, 503 limit), the held SYN is re-injected into WireGuard, so a refused stream costs one RTT and no
  connection.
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
- **TCP carrier (HTTP/2).** The same CONNECT, on an HTTP/2 stream.
- **Stream limit (fork patch 24, hs).** The persona sends `initial_max_streams_bidi` 16, and an unauthenticated
  connection must keep it (P4b). Authorization raises the connection's concurrent stream limit to 128 through a
  `Conn.RaiseMaxIncomingStreams`, in the same way as patch 22's window raise. HTTP/2 already allows 250.

## Relay (edge)

- **Dial.** `net.Dialer` from the relay process: MPTCP off (C32), TCP_NODELAY and BBR as the TCP carrier uses
  them, a 10 s connect timeout. On a refused or timed-out dial, the stream is answered 502 and the device sends an
  RST.
  - Egress policy, checked on the resolved address: never loopback, link-local (including 169.254.169.254), multicast,
    unspecified, or the relay's own addresses. Never the WireGuard subnet (clients reaching each other, which
    CUVEN-FORWARD drops). Everything else is allowed, with the same reach the WireGuard path's forwarding has (no
    new SSRF surface).
- **Bounds.**
  - Per session: at most 128 concurrent streams (the client's flow limit is 96).
  - Per stream: the QUIC receive window starts at 256 KiB, grows to 2 MiB, and counts against
    `carrierWindowBudget()` (hostmem.go), the global bound that patch 22 already uses. When the budget is spent, a
    stream gets no growth, never a refusal.
  - Global: at most `-max-peers` × 128 streams. Copy buffers are 32 KiB per direction, pooled.
  - Kernel socket buffers stay within the existing 16 MiB sysctl limits.
- **Backpressure.** Every hop is flow controlled, and the relay writes only what the next hop accepts:
  - Toward the device: the relay reads from the destination only while the QUIC stream has send credit (no
    unbounded buffering), so the destination's window closes. The same backlog rule as capsules
    (`CapsuleBacklog`).
  - Toward the destination: the stream's receive window closes when the destination socket does not drain.
- **Timeouts.** Idle streams close after 2 h, with TCP keepalive on the destination side. A device-side stream
  closes when its carrier session ends.
- **Counters (descriptive).** `carrier_tcp_streams`, `carrier_tcp_refused`, `carrier_tcp_dial_failed`. No
  destination, no address, nothing logged or persisted.

## What the relay sees (plain statement for the README)

- **Today**, in every mode: the relay passes WireGuard ciphertext. The WireGuard server on the same host decrypts
  it and sees each inner packet (destination address and port, and the payload, which is usually TLS). The kernel
  NATs it.
- **With TCP-TERM** (标准模式, when granted): for TCP, the relay process itself sees each connection's destination
  address and port and its byte stream (the same content), and it opens the connection to the destination. There
  is no new party: the relay is the WireGuard server's host, under the same operator, and a relay with a remote
  upstream never offers it.
- **What changes outside:** the destination sees the server's Linux TCP instead of the device's TCP stack. TCP
  timing and the TCP fingerprint no longer pass through, which hides a tell. TCP never reaches the destination as
  the device sent it.
- **Unchanged:** UDP, ICMP, DNS and app QUIC. In 高安全 and 智能 nothing changes at all.

## Slices (each READY on its own)

1. **Relay:** `trm` NEG bit (REGISTRY Hook); CONNECT on authorized HTTP/3 and HTTP/2 carrier connections; the dial and
   egress policy; bounds; counters. Unit tests plus a relay-side race test. Flag off.
2. **Fork patch 24** (hs): per-connection raise of the stream limit after authorization, with the persona test
   unchanged for unauthenticated connections.
3. **Client** (hs): the netstack branch with split at SYN, DialFirst and fallback, gated to 标准模式.
4. **Lab gate** (n=3): sim and fieldlab, 1 % and 3 % loss, 20 Mbit/s, 80 ms, against WireGuard and Hysteria 2:
   goodput, page load, and resets on a carrier switch. Default on in 标准模式 only if it beats WireGuard-path
   Solomon at 1 % and 3 % with no regression at 0 %.

## Open questions for R1

- **Re-injecting a refused SYN into WireGuard:** a refusal shows the relay a destination it then sees again over
  WireGuard. Is that acceptable, or should a refusal end in an RST?
- **The 2 h idle timeout:** is it right, against NAT-typical values (5–15 min) that a destination-side observer
  would expect from a server?
