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
