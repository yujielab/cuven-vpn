# R18 stealth — active probing: VLESS-REALITY vs a reference of the borrowed site (lab)

Baseline `314acd61`, branch `claude/r18-fable-stealth`. Test `TestRealityActiveProbeVsReference`
(`core/internal/fieldlab/probe`, tags `fieldlab advlab`), xray from `scripts/lab/build-rivals.sh`. Loopback.

## Setup

- A lab site (TLS 1.3 + h2, self-signed cert for `www.fieldlab.test`) is both the REALITY **dest** (borrowed site)
  and the **reference** the censor compares against.
- A VLESS + REALITY (Vision) server (xray v1.260327.0) borrows that SNI, dest = the site.
- `ReferenceProber` (an upper-bound censor: run the advlab probe suite — DESIGN14 P0's principled list, 35
  TLS/TCP/HTTP probes — against the server AND against the reference of the same SNI; block on any difference).
- Control: the reference site probed against its own reference.

## Result (n=4 reruns)

| target | raw differences | prober verdict |
|---|---|---|
| control: site vs its own reference | **0 / 35** every run | proxy=false ("matches the reference") |
| VLESS-REALITY vs the real site | **1 / 35** every run, always `tcp.garbage.4096` | **proxy=true** ("1 difference from the reference") |

The one stable difference: on a 4096-byte garbage probe, REALITY's connection ends with **eof** (graceful close)
while the real site's TLS stack sends **reset**. REALITY reads the bytes, finds no valid ClientHello / no auth, and
tears down its relay-to-dest path differently from how the real site's stack rejects garbage. Stable 4/4; control
0/4.

## Reading — a qualified lead, not a slam-dunk

- **The asymmetry is structural.** REALITY impersonates an SNI the operator does **not** own, so an independent
  reference of that site exists and REALITY can diverge from it (measured). **Solomon on an owned domain is the
  authoritative server for its own SNI**, so no independent reference exists to diverge from — this attack class
  does not apply. (This is a structural argument; "Solomon vs itself = 0" would be circular, so it is not claimed
  as a measurement.)
- **Second, well-documented leg (argued, not run here):** REALITY's borrowed SNI resolves via public DNS to the
  real site's IPs, not the relay's, so a whitelist-mode censor doing SNI→IP correlation (`AllowList` +
  `SNIResolve`, `censor.go:359`) blocks it; Solomon-on-domain's SNI resolves to the relay and passes.

## Caveats (stated, per the honesty bar)

- One probe form (garbage-4096 teardown); thin, though stable.
- The `ReferenceProber` blocks on **any** divergence — an aggressive policy; a real censor faces the reference
  site's own variance across time/load (not modelled here; the lab reference is static, hence the clean control).
- REALITY could reduce the divergence with a more faithful dest / teardown.
- Applies only to **Solomon-on-a-domain**, not bare-IP (bare-IP has its own no-SNI tell).
- Upper-bound adversary: the censor must hold a reference of the exact borrowed site (plausible for a popular SNI).
- Loopback, xray-version-dependent (v1.260327.0), **and reference-stack-dependent**: the lab reference is a Go
  TLS server (resets on garbage); REALITY ends with eof. Against a different borrowed-site stack (nginx,
  Cloudflare) the *specific* garbage-4096 divergence could differ or vanish. The **structural** asymmetry (Reality
  can diverge from the real site at all; Solomon-on-domain cannot, being authoritative) does not depend on the
  stack; the specific probe that exposes it does.

Net: the active-probing tie (both proxy=false under the standard `ConformanceProber`) breaks in Solomon-on-domain's
favour under a reference-having adversary — a real, reproducible distinguisher, at **medium** confidence and
clearly scoped. Not asserted as a large lead.
