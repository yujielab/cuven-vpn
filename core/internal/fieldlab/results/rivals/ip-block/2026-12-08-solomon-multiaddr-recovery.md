# R18 — Solomon multi-address failover under an IP blackhole (lab, mechanism corrected)

Baseline `314acd61`. Two `core/wg` tests, no build tag:

- `TestIPBlockMultiAddrRecovery` — a relay **hostname** resolves (test `lookupNetIP` override) to two addresses
  (127.0.0.1 / 127.0.0.2, shared port), both reaching the one HTTPS/3 relay through UDP drop proxies.
- `TestIPBlockPinnedAlternateRecovery` — a **numeric** primary endpoint (one ip:port, no DNS) plus one **pinned
  alternate** via `Config.AlternateEndpoints` (the multi-pinned-IP prototype). This is the path the shipped app
  actually takes in 标准模式, and — because the endpoints stay numeric — in 高安全/智能 too.

After the tunnel is up and inner packets round-trip, the address in use is **blackholed** (drop datagrams, no RST —
a faithful UDP IP block); we time the first inner round-trip afterwards.

## Result

| harness | recovery | runs |
|---|---|---|
| hostname → 2 resolved addresses (`TestIPBlockMultiAddrRecovery`) | **2.4 s** | 12/12 |
| numeric primary + 1 pinned alternate (`TestIPBlockPinnedAlternateRecovery`) | **2.4 s** (median; min=max=2.4 s) | 5/5 |

Both are **grid-limited** by the test's 1 s + 200 ms polling; fine timing puts the true recovery at ~2.1–2.4 s.

## Mechanism: the default-on REL-A address race (corrected)

Per the lead's independent re-check (86b4abf6), the driver is **not** `freezeOrder` but the **REL-A address race**
(`core/wg/address_race.go`, `Config.AddressRace`), which is **on by default** in the Solomon push
(`addressRaceOff` defaults false; `tunnel.go` sets `m.addressRace` unless `SequentialCarriers`). Evidence:

- a mature (~12 s) session recovers in **2.4 s with no IP-freeze recorded**, so freezeOrder is not what delivers it;
- with the address race **off**, the same scenario takes **6.01 s** (sequential carrier/address fallback).

freezeOrder still helps (it sorts a recently-frozen address last across reconnects), but the headline 2.4 s is the
RFC-8305-style staggered race over the relay's addresses picking the live one.

## The multi-pinned-IP prototype makes the app take this path in every mode

The shipped app is single-endpoint today: a CUVEN1 code's `h` is a numeric IP (`cuvenpayload.validHost`), so
`PacketTunnelProvider.resolve()` hands the core one `ip:port`, and 高安全/智能 require a numeric host anyway. One
endpoint ⇒ the REL-A race has nothing to race ⇒ no fast recovery. The prototype (default-off, nothing changes when
no alternate is configured):

- **code**: optional `ha` field in CUVEN1 codes (`cuvenpayload`), 1–2 numeric alternates, backward-compatible;
- **core**: `Config.AlternateEndpoints` → `m.endpoints` (merged, de-duplicated, capped) → the REL-A race;
- **mobile**: `Engine.SetAlternateEndpoints` carries the list to the core;
- **Swift**: the resolve seam adds the pinned alternates to `session.endpoints` and hands the full list to the core
  in every mode.

`TestIPBlockPinnedAlternateRecovery` measures exactly this core path with a numeric primary (no DNS) and proves the
2.4 s recovery, 5/5 — i.e. the lead is available to a single-pinned-IP (标准/高安全/智能) client once it carries ≥2
addresses.

## The lead, measured both sides, same lab (real IP block = blackhole)

| under a blackhole of the in-use address | recovery |
|---|---|
| **Solomon**, 2 relay addresses (REL-A race) | **~2.1–2.4 s** (5/5, 12/12) |
| sing-box **urltest** (defaults) | median ~97 s (random block timing), bound ~187 s — probe-interval-bound |

Seconds vs ~1.5–3 minutes: **~40× at the rival's expected median, ~78× at its bound** — a large lead, not a single
"75×". See `2026-12-08-urltest-recovery.md` for the rival detail and the best-config analysis.

## DNS hardening (lead re-check (3))

On a reconnect, strict/hostname paths re-resolve the primary and previously **replaced** `m.endpoints`, so a
poisoned, empty or hanging lookup during a block could wipe the good alternate. Fixed: `resolveAndMerge`
(`carriers_race.go`) now **merges** the freshly resolved set with the pinned alternates and the last-known-good
set (never replaces), and **bounds the lookup** (5 s) so a hanging answer cannot stall failover.
`TestResolveAndMergeDNSHardening` covers empty, poisoned, hanging and fresh lookups.

## Caveats (unchanged, honest)

- Loopback stands in for a routed pair; a real second address adds its own RTT to the reconnect (small vs the ~2 s
  stall detection).
- The blackhole is a datagram drop (no RST/ICMP); a real block that also drops the SYN is no faster to detect, so
  it does not flatter Solomon.
- No `tc`/netem in this container (only `nft`), so no RTT/loss shaping; the ~2 s is dominated by stall detection,
  which is RTT-insensitive at these scales.
- **Core path only.** This is `core/wg` + the mobile seam, not the iOS app end to end (no Xcode here). The Swift
  resolve-seam change is written but unbuilt; what is measured is the core's behaviour once it holds 2 endpoints.
- A **multi-homed relay replying from the dialed source address on every carrier** is a separate assumption; see
  the reply-source test note.

## Addendum: the /64 hop mechanism latency — still not needed for this lead

`TestHopMigrationLatency` (`core/netpath`): a live `QUICConn.Hop` to a second loopback address (AddPath → Probe →
Switch, no new handshake) takes mean 341 µs, n=10. The migration is effectively free, but it excludes the detection
that triggers it (~2 s stall), which dominates both the hop and the shipped reconnect. So wiring /64 hopping would
save only a sub-ms handshake, not the ~2 s detection: the shipped REL-A reconnect (2.4 s) already delivers the
IP-block lead; /64 hopping is not needed for it.
