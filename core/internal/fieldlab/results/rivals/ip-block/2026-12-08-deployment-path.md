# IP-block lead — deployment path (code-grounded)

Baseline dev 314acd61 (Cuven 0.2.1 build 327). All line refs at that tree.

> **CORRECTION (supersedes the TL;DR table below).** The "domain install → A+AAAA
> → two endpoints for free" path in the table does **not** exist: a CUVEN1 code's
> host (`h`) is a **numeric IP** (`cuvenpayload.validHost`), never a domain, so the
> iOS resolver (`TunnelEndpoint.resolve(host: profile.host)`) gets one IP literal
> and returns **one** endpoint in every mode — a relay domain is only ever the TLS
> `sni`, not the dialed name. So **every shipped client is single-endpoint today**,
> not just the IP-only/enroll and high-security rows. The realization is therefore
> **not** "use a domain with ≥2 DNS records" but the **multi-pinned-IP change**
> (code `ha` field → `Config.AlternateEndpoints` → the REL-A race), now prototyped
> on `claude/r18-fable-stealth` and measured at 2.4 s for a numeric-primary client
> (`TestIPBlockPinnedAlternateRecovery`). An operator realizes it by deploying a
> second relay endpoint and reissuing codes with `cuven-install.sh --extra-address`.
> The rest of this note (relay bind, iOS resolver mechanics, freezeOrder/REL-A, the
> security-mode numeric-IP rule) is still accurate and explains *why* the change is
> shaped as pinned numeric alternates.

This answers: what must an operator deploy so the ~2.4 s multi-address IP-block
recovery (§2b) is actually available to a user, and what blocks it.

## TL;DR for the owner

The 2.4s recovery is real **only when the client holds ≥2 relay endpoints**.
Whether it does depends on the install path AND the security mode:

| Install / mode | Endpoints the client gets | 2.4s lead available? |
|---|---|---|
| Domain install, standard mode, dual-stack VPS (A+AAAA) | up to 3 (v4+v6, family-diverse) | **YES, zero code** |
| Domain install, standard mode, IPv4-only VPS (1 A) | 1 | no (need a 2nd A record) |
| Domain install + 高安全模式 or 智能模式 | **rejected at config time** | **NO (hostname forbidden)** |
| IP-only / enroll-QR install (any mode) | 1 (single pinned IP) | **NO (payload carries one IP)** |

The catch: **高安全模式 (highSecurity) and 智能模式 (smartMode) — the modes a
censorship user turns on — forbid a hostname and demand a single numeric IP.**
So the "use a domain, get A+AAAA for free" path is unavailable precisely for
the users who need the lead most. For those users the only route is a payload
that carries **multiple pinned IPs**, which does not exist today.

## (1) Domain installs — resolution + relay bind

- **iOS resolves all A+AAAA.** `ios/Tunnel/TunnelEndpoint.swift:5` `resolve(host:port:)`
  calls `getaddrinfo` with `AF_UNSPEC`, keeps both `AF_INET` and `AF_INET6`,
  dedups, and **reorders so an alternate-family endpoint is forced to index 1**
  (lines 33–37) — i.e. a v4+v6 result is deliberately made family-diverse.
  Returns up to 3. `PacketTunnelProvider.swift:507,515` caps at
  `endpointLimit = 3` (`:1436`) and sets `session.endpoints`.
- **Relay binds all local addresses.** `core/cmd/cuven-wg-relay/main.go:209`
  `-listen` default `":51821"` → empty host → `net.ResolveUDPAddr` binds
  `0.0.0.0` + `::` (`:492`), and with `-tcp-decoy` (default **true**, `:232`)
  the TCP decoy binds the same host:port (`:596,601`). So one relay process on
  a dual-stack VPS already answers on both its v4 and v6 address.
  NOTE: the **installer** overrides the port to **443** (`scripts/vps/cuven-install.sh`
  `--port` default 443, "must be 443" with ACME, `:565`); the `:51821` is only
  the bare-binary default. State 443 in operator docs.
- **--auto-domain is IPv4-only.** It builds an `A-B-C-D.sslip.io` name from one
  IPv4 → a single A record → **one endpoint**, no failover. `--domain` /
  `--wildcard-domain` use operator-controlled DNS and CAN carry A+AAAA (and/or
  a 2nd A). So: for the free dual-stack lead, the operator must use `--domain`
  with a real dual-stack VPS, not `--auto-domain`.

**Conclusion (1):** domain + standard mode + dual-stack VPS → the client gets 2
family-diverse endpoints with zero code change, and the §2b lead is live.
`--auto-domain` does NOT deliver it.

## (2) IP-only / enroll installs — single endpoint, and the smallest change

- The enroll (CUVEN1 QR) payload carries **one** relay address.
  `core/mobileenroll/enroll.go:116` parses `host` as a single `netip.ParseAddr`
  (rejects zones); `core/cuvenenroll/enrollclient/client.go:37` `Params.Host` is
  one `netip.Addr`; `dial.go:67` builds one `netip.AddrPort`. The sealed
  `Registration` (`core/cuvenenroll/seal.go:32`) carries only the client's
  inner tunnel `Addresses` (/32,/128) — **not** the relay endpoint. So the relay
  endpoint the app stores is exactly the single QR IP.
- The iOS profile stores **one** host string. `VPNProfile.swift` CodingKeys
  (`:235`) = `…, host, port, serverName, …` — a scalar `host: String` (`:63`).
  No alternate/peer-list field exists.
- With a single IP as `profile.host`, `TunnelEndpoint.resolve` runs `getaddrinfo`
  on an IP literal → returns that one address → **one endpoint** → no
  multi-address failover.

**Smallest change to realize the lead for IP-only / high-security users
(estimate, not implemented):** carry alternate pinned IPs end to end —
  1. enroll request + `Params`: add an optional `alt` list (1–2 extra IPs,
     one per family), validated like `host`;
  2. profile: `host: String` → an ordered host list (or an `altHosts: [String]`),
     with Codable migration;
  3. iOS resolve step: seed `session.endpoints` from the pinned list directly
     (skip or supplement `getaddrinfo`), still capped at `endpointLimit = 3`.
  The **core already consumes multiple** (`carrierManager.endpoints`,
  `connectAnyOn`/`freezeOrder`), so no carrier-logic change. Scope is the
  payload + profile + the Swift resolve seam. This is the gate the lead flagged.

## (3) freezeOrder / connectAnyOn — no Happy-Eyeballs surprise

`core/wg/carriers_race.go:95 connectAnyOn`:
- Builds `candidates` = current endpoint + every other `m.endpoints` that passes
  `endpointSupported` (`:140`: `!hintKnown || hint.Supports(addr)` — family
  filter by the client's own network). On a dual-stack client, both v4 and v6
  are candidates; on a single-stack client only that family survives.
- `freezeOrder(hint.Key(), candidates)` (`:119`) sorts addresses that **froze
  recently on this network last** — the IP-freeze rule, family-agnostic.
- Then: if `addressRace && len>1` → `connectRace` (parallel across candidates);
  else sequential, first success becomes `m.endpoint`.

So IPv4-block + live-IPv6 is handled **identically to two IPv4s**: the dead v4
freezes and sorts last, the live v6 is used. There is **no OS Happy-Eyeballs**
in play — the client dials explicit `AddrPort`s the Swift layer already resolved
and ordered (alternate family at index 1); selection is the carrier manager's
own freeze+race logic, not getaddrinfo/RFC 8305 staggering. First block before
any freeze: addressRace → v6 wins in parallel at once; sequential with v4 first
→ v4 stalls (~1–2s detection) then v6. Either way the 2.4s measurement (§2b)
already captured it. No surprise.

## (4) Owner's deployment checklist (to realize the lead for STANDARD-mode users)

Realizes the free, zero-code lead. Does NOT cover 高安全模式/智能模式 users
(blocked by VPNProfile.swift:170 — see caveat).

1. **VPS:** dual-stack (one public IPv4 + one public IPv6). One relay process
   serves both (binds `::`+`0.0.0.0`).
2. **DNS (exact records)** for `relay.example.com`:
   - `A    relay.example.com  <VPS IPv4>`
   - `AAAA relay.example.com  <VPS IPv6>`
   (IPv4-only VPS alternative: two A records to two separate IPv4s on the same
   or two relays. A single A = no failover.)
3. **Installer:** `cuven-install.sh --domain relay.example.com --port 443`
   (NOT `--auto-domain`: sslip.io is IPv4-only, single endpoint). Keep the TCP
   decoy on (default) so 443 answers UDP+TCP.
4. **Issue the client code against the DOMAIN**, not the bare IP, so
   `profile.host = relay.example.com` and iOS resolves A+AAAA.
5. **Verify on the relay** (grounded in what the installer itself checks,
   `cuven-install.sh:439–440`):
   - `systemctl is-active cuven-relay.service` → `active`.
   - `ss -Hlnu 'sport = :443'` → UDP bound (expect `[::]:443`, which covers v4
     via dual-stack sockets); `ss -Hlnt 'sport = :443'` → TCP decoy bound.
   - `cuvenctl help` lists code/client management (the VPS management script
     at `scripts/vps/cuvenctl`, installed to `/usr/local/sbin/cuvenctl`,
     `cuven-install.sh:38`). There is no separate Go `status` binary.
   - Client side: confirm the DNS name resolves to BOTH families
     (`dig +short A relay.example.com` and `dig +short AAAA …` both non-empty),
     then from a dual-stack client blackhole one family and confirm the app
     still round-trips (the §2b behaviour).

### Caveat the owner must hear (pivotal)

`ios/Shared/VPNProfile.swift:170`:
`if (highSecurity || smartMode) && !isIP(host) && host != romeHost { throw numericSecurityEndpoint }`
— **高安全模式 and 智能模式 reject a hostname and require a numeric IP** (so the
app never does a blockable DNS lookup for the relay). A single numeric IP →
one endpoint → **the §2b lead is unavailable in exactly these modes**. The
checklist above only helps standard-mode users. To give the lead to
security-mode users, the multi-pinned-IP payload change in (2) is required.
