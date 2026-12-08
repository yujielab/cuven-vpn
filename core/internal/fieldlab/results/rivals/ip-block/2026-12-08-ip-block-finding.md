# R18 stealth — IP-block resilience (area 2): no lead today; mechanism exists but unwired

Baseline `314acd61`, branch `claude/r18-fable-stealth`. Container note: no `ip`/`tc` (no netns/netem), and
`HopAddress` derives IPv6 /64 addresses the container cannot route, so the real routed-/64 + netem measurement is
NOT runnable here. Findings are code- and unit-test-grounded, with the loopback mechanism test.

## Finding: Solomon has NO IP-block-recovery lead today

Under an IP block of the relay's address (both the QUIC/UDP and TCP carriers go to that one IP), Solomon's carrier
manager re-dials the SAME address and cannot recover — the same outcome as a single-server rival. Reasons:

1. **Client auto-hop is unwired.** `core/wg/carriers_throttle.go:692`: "Not wired yet, on purpose: the plan offers
   a hop only when arbiterInput.hopPort or hopAddress is set, … netpath.QUICConn.Hop is wired here. Until then
   端点跳跃 is off and today's order runs." So nothing in the client decides to hop to a new address under a block.
2. **Address hopping needs a routed IPv6 /64.** `netpath.HopAddress` derives addresses only in an IPv6 /64
   (rejects IPv4/4in6; `hop.go`), which the relay serves via a routed /64 + AnyIP (`cuven-wg-relay -hop-prefix`).
   The app does not request hopping today (no `-hop-prefix`/`-hop-ports` in the default install path).
3. **Port hopping does not escape an IP block.** `netpath.HopPort` hops ports on ONE address — like Hysteria 2's
   port hopping, it does not move IP, so an IP block of that address kills it.

## The mechanism exists and works (so a FUTURE lead is possible, not a current one)

`netpath.QUICConn.Hop(ctx, hint, target)` migrates a live QUIC connection to a new target address
(AddPath → Probe → Switch, with `hopRaw` rewriting dest/source so quic-go's path state stays on the QR remote).
`TestQUICConnHop` (PASS) drives a real hop 127.0.0.1 → 127.0.0.2 on a server bound to 0.0.0.0 and confirms the
server sees the new path and the hop socket writes only to the hop address; `TestHopDerivation`,
`TestHopSecret`, `TestHopRefusesAnotherFamily` also pass. So the capability is built and tested at the netpath
level — what is missing is the client logic to TRIGGER it under a block, a routed /64 on the relay, and an app
that requests it.

## Rival comparison (the fair best rival)

- Single-server rivals (one relay IP: plain HY2, TUIC, VLESS-Reality, NaiveProxy, WireGuard with one endpoint) and
  **HY2 port hopping** (hops ports on one IP) all die under an IP block of that IP — same as Solomon today.
- A **multi-server client group** (sing-box urltest / mihomo fallback across ≥2 server IPs) SURVIVES an IP block
  of one server by selecting the other. So the fair best rival survives where Solomon (today) does not → Solomon
  is BEHIND on IP-block resilience today, not ahead.

## Path to a lead (cross-track), and the tells it would add

Realizing the lead needs: (a) wire the arbiter to trigger `QUICConn.Hop` under an address block (the
`carriers_throttle.go` plumbing is present but unset); (b) a relay with a routed IPv6 /64 or REDIRECT port range
(`-hop-prefix`/`-hop-ports`); (c) the app to request hopping. Once wired, Solomon would tie a 2-server group and
beat single-server rivals. New tells to state then: the client's destination address churns within the relay's
/64 (a hop cadence/pattern an on-path observer sees — distinctive if the /64 carries little other traffic), and
the hop timing. These need measuring once the feature is wired, on a rig with a routed /64 and netem — not this
container.
