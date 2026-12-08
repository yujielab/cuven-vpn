# R18 — best-rival IP-block recovery: sing-box urltest group (lab, re-measured)

Baseline `314acd61`. sing-box v1.14.7 (scripts/lab/build-rivals.sh, tags with_quic,with_utls,with_gvisor).
`TestRivalUrltestIPBlock` (`core/internal/fieldlab/probe`, tags `fieldlab advlab`).

This supersedes the first version of this file, which reported ">120 s / did not recover" from a **broken
harness**: proxy 2 forwarded to `127.0.0.1:s2` while server 2 listened on `127.0.0.2:s2`, so server 2 was
unreachable from the start and every run was really a two-dead-servers run (caught by the lead's independent
re-check). The test has been rewritten to block the in-use server at the **packet level with nftables** (needs
CAP_NET_ADMIN; it skips otherwise), which removes the proxy entirely and makes the block faithful.

## Setup

Two shadowsocks-2022 servers on loopback (127.0.0.1:s1, 127.0.0.1:s2, distinct ports); a sing-box client with a
**urltest** group over both (defaults: 3 min interval, 50 ms tolerance, probe URL = a local 204). Server 2 sits
behind a 40 ms latency shim so the group deterministically selects the fast server 1; the test then blocks
server 1 — the in-use server. Each run uses a fresh client (clean urltest history). Recovery = the first new SOCKS
flow that reaches the live server after the block. n≥5 per regime (syn-drop n=3), window 330 s.

## Results

| block regime (of the in-use server) | recovery (median, n) | min–max |
|---|---|---|
| **blackhole** — all datagrams dropped (the real IP block) | **3 m 6.7 s** (n=5) | 3m6.6s–3m6.7s |
| syn-drop — only new SYNs dropped, established flow survives | 100 ms (n=3) | 100–100 ms |
| rst — server answers with a RST ("connection refused") | 100 ms (n=5) | 100–200 ms |

**The decisive regime is the blackhole**, because a real IP block drops every packet, not just new SYNs:

- **blackhole: median 3 m 6.7 s, extremely tight** = the 180 s default probe interval + a ~6.7 s probe timeout.
  New flows keep selecting the (cached-healthy) blocked server and stall; the group re-routes only when its
  periodic health check next runs, fails against the blocked server, and re-selects. This confirms the earlier
  conclusion — recovery is **probe-interval-bound, not per-connection** — and matches the lead's independent
  re-check (one 300 s window recovered at 3 m 17 s).
- **syn-drop recovered in ~100 ms, NOT because the group re-routed fast, but because the block is not an outage**:
  dropping only new SYNs leaves the established baseline connection to server 1 up, so there is nothing to recover
  from. It is reported for completeness; it does not model a real IP block. (The lead's own scratch harness cut the
  flow harder and saw syn-drop stay probe-bound, 0/5 within 120 s — either reading supports "a real block is the
  blackhole, not SYN-drop".)
- **rst** is the easy case: the server actively refuses, so each new flow fails immediately and the group
  re-selects per-connection (~100–200 ms). A censor doing a real IP block does not send RSTs.

### Timing caveat on the blackhole median (do not over-read a single multiple)

The harness blocks just after baseline, so the next health-check tick is ~a full interval away and recovery is the
**near-worst case** (~interval + timeout ≈ 187 s), which is why all five runs cluster at 3 m 6.7 s. Under a block
at a *random* point in the interval, a urltest group's recovery is roughly uniform on **[~7 s, ~187 s]**, median
**~97 s**. So the honest rival numbers are: expected median ~97 s, bound ~187 s, best case ~7 s (block landing just
before a tick).

## Why this matters for Solomon (mechanism corrected: REL-A, not freezeOrder)

Solomon's counterpart is `TestIPBlockPinnedAlternateRecovery` / `TestIPBlockMultiAddrRecovery` (`core/wg`):
**recovery 2.4 s, 5/5** with two relay addresses. Per the lead's re-check, the driver is the **default-on REL-A
address race** (`address_race.go`, `addressRaceOff` default false): a mature session recovers in 2.4 s with no
IP-freeze recorded, and with the race **off** it takes 6.01 s. (freezeOrder only reorders candidates; it is not
what delivers the 2.4 s.) The 2.4 s itself is **grid-limited** by the test's 1 s + 200 ms polling; fine timing puts
the true recovery at ~2.1–2.4 s.

So, against the best realistic rival under a **real IP block (blackhole)**:

| | recovery under a blackhole of the in-use address |
|---|---|
| **Solomon**, 2 relay addresses (REL-A address race) | **~2.1–2.4 s** (n=5, grid-limited) |
| sing-box **urltest** (defaults) | median ~97 s (random block timing); bound ~187 s; measured 187 s near-worst |

Seconds vs ~1.5–3 minutes — a large lead, **~40× at the rival's expected median and ~78× at its bound**, not a
single "75×". The lead holds because Solomon reacts on its own ~2 s stall detection + address race, while a urltest
group re-routes only at its probe interval.

## Best realistic rival config — does tuning close the gap? (source-grounded, sing-box v1.14.7)

Grounded in the built source: the urltest switch is **ticker-bound, not reactive**. `URLTestGroup.Select`
(`protocol/group/urltest.go:329`) returns the lowest-delay outbound from `g.history`, written only by
`CheckOutbounds` on `time.NewTicker(g.interval)` (`:306,370,408`); a blackhole produces no synchronous dial error,
so there is no reactive re-select between ticks. `interval` default = 3 min (`constant/timeout.go:14`);
`interrupt_exist_connections` only tears down open connections *at* a switch, not the switch decision; `idle_timeout`
is irrelevant to an active session. The only lever is a smaller interval:

| rival urltest config | blackhole recovery (≈ next tick + probe timeout) | vs Solomon ~2.4 s |
|---|---|---|
| defaults (interval 3 m) | median ~97 s, bound ~187 s | ~40–78× |
| aggressive (interval 30 s + interrupt_exist_connections) | median ~15 s, bound ~35 s | ~6–15× |
| extreme (interval 10 s) | median ~5 s, bound ~15 s | ~2–6× |

Even the extreme config loses by a few ×, AND a 10–30 s health-check cadence is a periodic probe-URL beacon — its
own traffic-analysis tell and load — that defaults avoid. No sing-box setting makes blackhole recovery sub-second,
because nothing re-selects on a silent path failure between ticks.

mihomo / Clash.Meta url-test + fallback groups share this architecture (periodic health check governs selection; a
silent blackhole is not reactive); see the mihomo citation note in R18-stealth.md.

## Caveats

- Loopback stands in for a routed pair; a real second relay address adds its own RTT to Solomon's reconnect (small
  vs the ~2 s stall detection).
- Blocks are real nftables packet drops/rejects (CAP_NET_ADMIN present in this container); `tc`/netem is NOT
  available here, so RTT/loss shaping is not applied. The ~2 s Solomon recovery is dominated by stall detection,
  which is RTT-insensitive at these scales.
- The Solomon figure is the **core** path (`core/wg` harness), not the iOS app end to end (no Xcode here). The
  app-path wiring that feeds the core two endpoints in every mode is the multi-pinned-IP prototype; see
  R18-stealth.md and the deployment-path note.
