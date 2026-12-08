# R18 — best-rival IP-block recovery: sing-box urltest group (lab)

Baseline `314acd61`. sing-box v1.14.7 (built by scripts/lab/build-rivals.sh, tags with_quic,with_utls,with_gvisor).
`TestRivalUrltestIPBlock` (`core/internal/fieldlab/probe`, tags `fieldlab advlab`). Loopback; two
shadowsocks-2022 servers (127.0.0.1 / 127.0.0.1 via two drop proxies), a sing-box client with a **urltest** group
over both (default interval 3m0s, default tolerance 50ms, probe URL = a local 204). Metric: after the baseline
flow works, block server 1's path mid-transfer and time the first new byte carried via the live server.

## Result — recovery depends entirely on HOW server 1 is blocked

| block of server 1 | urltest group recovery (new flow via server 2) |
|---|---|
| process kill → instant **RST** (connection refused) | **~150 ms** (per-connection fast-fail → immediate re-select) |
| **blackhole** (drop packets, no RST — a real IP block) | **did NOT recover within 120 s** → probe-interval-bound (default 3 m) |

So a sing-box urltest group re-selects a dead server **per connection only when the dead server REFUSES** (RST).
Under a real IP **blackhole** (the censor drops packets, no RST), new connections keep selecting the stale "best"
(server 1) and stall; the group does not route around it until its periodic probe re-evaluates — default
**interval 3 minutes**. n=1 per regime (the regimes are categorical — refuse vs blackhole — so one clean run of
each answers the lead's question; the blackhole run is bounded only below by 120 s).

## Why this matters for Solomon

A real IP block is a blackhole, so the best single-group rival is **down for up to its probe interval (~3 min)**.
Solomon's stall detection is ~1–2 s and its carrier manager already fails over across a relay hostname's addresses
(`carriers_race.go` connectAnyOn + freezeOrder; §2b). If Solomon's multi-address failover detects the blackhole via
stall and reconnects to the live address in seconds, that is a **large IP-block recovery lead (seconds vs minutes)**
— the Solomon side is measured in `2026-12-08-solomon-multiaddr-recovery.md`.

Caveat: the drop proxy accepts the TCP SYN then discards bytes (loopback stand-in for a dark path); a real block
also drops the SYN, which makes a client's failure detection no faster than this, so it does not flatter Solomon.

## Best realistic rival config — does tuning close the gap? (source-grounded, sing-box v1.14.7)

The lead asked whether the comparison is fair against defaults or against the BEST config a typical power user
sets (`interrupt_exist_connections`, `idle_timeout`, a shortened `interval`). Grounded in the built source:

- **The switch is ticker-bound, not reactive.** `URLTestGroup.Select` (`protocol/group/urltest.go:329`) returns
  the outbound with the lowest delay from `g.history`; `g.history` is written only by `CheckOutbounds`, which runs
  on `loopCheck`'s `time.NewTicker(g.interval)` (`:306,370,408`). A blackholed node keeps its last good history delay
  until the next tick re-tests it and its probe HTTP GET times out. A live connection hanging on the blackhole
  produces **no synchronous dial error**, so there is no reactive re-select path (that path is what gave the ~150 ms
  in the RST row above; a blackhole never takes it). So user-visible recovery ≈ (time to next tick) + (one probe
  timeout).
- **`interval` default = 3 min** (`constant/timeout.go:14` `DefaultURLTestInterval = 3 * time.Minute`);
  **`idle_timeout` default = 30 min** (`:15`), and `interval must be <= idle_timeout` (`urltest.go:261`).
- **`interrupt_exist_connections` does NOT change switch timing.** It only interrupts already-open connections at
  the moment of a switch (`:65` wired to the group), so a hung connection is torn down at the tick rather than
  waiting for the app's own timeout. The *decision* to switch is still the tick.
- **`idle_timeout`** only stops health-checking idle groups; an active session keeps `lastActive` fresh (`:303,370`),
  so it is irrelevant to active-session recovery.

So the only lever that shortens recovery is a smaller `interval`. Consequences:

| rival urltest config | blackhole recovery (worst case ≈ interval + probe timeout) | ratio vs Solomon 2.4 s |
|---|---|---|
| defaults (interval 3 m) | ~180 s + | ~75× |
| aggressive power-user (interval 30 s, interrupt_exist_connections=true) | ~30 s | ~12× |
| extreme (interval 10 s) | ~10 s | ~4× |

Even the extreme config loses by ~4×, **and** a 10–30 s health-check cadence means a periodic HTTP GET to the probe
URL from every node every 10–30 s — a regular active-probe beacon that is itself a traffic-analysis tell and a load
cost, which defaults (3 m) largely avoid. There is no sing-box urltest setting that makes blackhole recovery
sub-second, because nothing re-selects on a silent path failure between ticks. Solomon's 2.4 s (stall detection
~1–2 s + reconnect) holds the lead against the best realistic rival config, not just defaults.

(mihomo / Clash.Meta url-test + fallback groups share this architecture — periodic health check governs selection,
a silent blackhole is not reactive — but its exact default interval and dial-failure reaction are not yet grounded
here from source; that leg is pending a mihomo build or source citation.)
