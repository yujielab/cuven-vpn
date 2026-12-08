# R18 — Solomon multi-address failover under an IP blackhole (lab)

Baseline `314acd61`. `TestIPBlockMultiAddrRecovery` (`core/wg`, no build tag). A relay hostname resolves (via the
test's `lookupNetIP` override) to two addresses, 127.0.0.1 and 127.0.0.2 on one shared port, both forwarding to the
one HTTPS/3 relay through UDP drop proxies. After the tunnel is up and inner packets round-trip, the address in use
is **blackholed** (drop datagrams both ways, no RST — a faithful UDP IP block); we time the first inner round-trip
afterwards.

## Result (n=12)

**Recovery = 2.4 s, 12/12 runs** (endpoint moved 127.0.0.1 → 127.0.0.2). The recovery is the carrier's stall
detection noticing the dead path plus a reconnect whose `connectAnyOn`/`freezeOrder` (carriers_race.go)
deprioritises the just-frozen address and reaches the live one. Tight and repeatable.

## The lead, measured both sides, same lab (loopback blackhole)

| under a real IP block (blackhole) of the address in use | recovery |
|---|---|
| **Solomon**, relay hostname with 2 live addresses (shipped multi-address failover) | **2.4 s** (n=12) |
| sing-box **urltest** group over 2 servers (defaults) | **did not recover in 120 s** — probe-interval-bound (~3 min default) |

Seconds vs minutes — a large lead (~75× at the 3-minute default), because Solomon reacts on its own stall
detection (~2 s) while a urltest group only re-routes new flows when its periodic probe re-evaluates. The client
failover is **shipped** (carriers_race.go), not the unwired /64 hopping (§2b).

## But it is NOT realized in the default deployment — it needs ≥2 relay endpoints

The 2.4 s lead requires the client to HAVE a second relay address to move to. Today it does not, by deployment:
- The default install is a **single relay** (DECISIONS.md: "no second relay"); its hostname resolves to one
  address.
- Alternate endpoints can be supplied two ways, neither on by default: ≥2 DNS A/AAAA records for the relay
  hostname (needs a 2nd relay instance sharing the WG key), or the sealed **endpoint bulletins** (`core/bulletin`,
  DESIGN15 I9 — built, 实验性/off; the default module source is GitHub, so no bulletin until it moves to R2).

So this is a **realizable large lead gated on a deployment/resourcing decision (a second relay endpoint), not on
client code** — the failover ships and recovers in 2.4 s the moment a second address exists. The owner's current
"no second relay" decision precludes it today.

## Caveats

- Loopback addresses stand in for a routed pair; a real deployment's second address adds its own RTT to the
  reconnect (small vs the 2 s stall detection).
- The blackhole is a UDP datagram drop (faithful: no RST/ICMP); a real block that also drops the SYN is no faster
  to detect, so it does not flatter Solomon.
- Both sides measured on loopback with the in-process path; field RTT/loss (netem) not applied here (no ip/tc in
  the container). The 2 s is dominated by stall detection, which is RTT-insensitive at these scales.

## Addendum: the /64 hop mechanism latency (task i) — why it is NOT needed for this lead

`TestHopMigrationLatency` (`core/netpath`): a live `QUICConn.Hop` migration to a second loopback address
(AddPath → Probe → Switch, no new handshake) takes **mean 341 µs, n=10** (291–427 µs). So the migration itself is
effectively free. BUT it excludes the detection that would trigger it (the unwired part), which is the carrier's
stall detection (~2 s) — the same detection that drives the shipped multi-address reconnect. Since detection
dominates both paths, wiring the /64 endpoint-hopping would save only the reconnect handshake (sub-ms vs a
handshake), not the ~2 s detection. **Conclusion: the shipped multi-address RECONNECT failover (2.4 s) already
delivers the IP-block lead; the unwired /64 hopping is not needed for it.** The lead is the ~2 s-vs-~3 min gap,
available today on the shipped path the moment a second relay endpoint is deployed — no /64 routing, no arbiter
wiring.
