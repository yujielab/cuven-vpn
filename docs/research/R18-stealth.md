# R18 — Stealth and censorship resilience

Research track report. Baseline dev `314acd61` (Cuven 0.2.1 build 327). Branch `claude/r18-fable-stealth`.
All lab figures are this project's own classifiers and this project's own censor model, in a container, never a
measurement of any real censor or any third-party infrastructure. Every claim is labelled **measured** (with n,
range and setup), **simulated**, or **argued**. Lab is lab: the field conditions each result needs are stated.

The owner's bar: surface only techniques held at **medium-high confidence or higher** of a **large lead** — a
clear margin over the *best* rival, not a tie. Honesty first; this is a short list, and most of the stealth axes
turn out to be ties.

**Net verdict (after the lead's re-check and this push): I have NO item that clears the "large lead" bar, and no
reliable measured non-tie.** The dual-transport item I first flagged as a large lead is corrected to a
convenience/latency edge (§2). The active-probing divergence I found against VLESS-Reality did **not** survive
hardening (it was reference-stack-dependent — Go references only, §1), so I withdrew it as a candidate; what
remains there is only a structural/argued distinguisher (SNI authority / SNI→IP), not a demonstrated lead. Passive
separability and FET are measured ties/non-leads; Solomon already shapes to the exact plain-H3 profile and still
ties HY2 at the AUC ceiling. **The one large lead is in IP-block recovery (§2b): under a real IP blackhole the best
rival (a sing-box urltest group) recovers in ~1.5–3 min (median ~97 s, bound ~187 s, measured), while Solomon's
default-on REL-A address race recovers in ~2.1–2.4 s (measured, 5/5 and 12/12) — ~40× at the rival's median, ~78×
at its bound, both sides same lab.** It is **not realized today** (every shipped client is single-endpoint, because
a code's host is a numeric IP in every mode) but is **realized by a default-off, backward-compatible multi-pinned-IP
change prototyped on this branch** (code `ha` field + core + mobile + Swift[unbuilt] + installer/cuvenctl, with
DNS-merge hardening and verified multi-homed reply-source). It then still needs the owner/robustness to land it and
an operator to deploy a second relay endpoint and reissue codes with `--extra-address`. Remaining work: the lead's
independent review of the prototype, and tlab's retrained-classifier AUC on my sha (confirms the ceiling). This is
the honest list the owner asked for, not a hype list.

Rivals: Hysteria 2 (Brutal, Salamander), NaiveProxy, Xray VLESS-Reality, TUIC, WireGuard, plain HTTP/3.

---

## 1. The honest headline

On the **passive-separability**, **FET**, and **active-probing** axes Solomon has **no reliable lead to take**, and
I will not claim one (the active-probing divergence I found did not survive hardening — see below):

- **Flow separability vs plain HTTP/3 is at the AUC≈1.0 ceiling, tied with Hysteria 2 + Salamander**
  (tlab, measured: `docs/research/2026-12-07-classcell-solomon-vs-h3.md`; logistic and AdaBoost, 5-fold, 500
  bootstrap, n=100/arm). The tells are a workload artefact (TCP-terminating proxies accept more than the path
  carries), upstream non-ACK sizes, and the downstream size ladder — and they are **shared with Hysteria 2**,
  shifted by a few bytes. A classifier trained on matching traffic reaches AUC 1.0 against essentially any
  obfuscated proxy; this is the "parrot is dead" result, not a Solomon-specific defect, and not a Solomon
  advantage either. *Push status (owner's target 1 — a RELATIVE lead, Solomon AUC < HY2 AUC under the same
  retrained classifier):* with current defaults (FullPad + wire-shaping on, the "2026-12 Solomon push") both
  Solomon-trm and HY2+Salamander already sit at the AUC ceiling vs plain H3, so there is no relative lead today.
  Going below HY2 needs new shaping the tree does not have per-arm (match plain-H3's outer-datagram ladder — the
  1436→1441 B gap is structural DCID overhead, not a tunable; `FullPad`/`WireShaping` are process-global atomics
  with no `SolomonOptions` field — plus a client decoy-fetch mechanism, which does not exist) and a capture rig I
  **cannot run in this container**: `tcpdump` is absent (no package index to install it) and the `classcell`
  harness lives on `origin/claude/r16-tlab`, not this branch. I have **not** half-run it; the concrete experiment
  (add a `solomon-trm-h3p+fullpad-tuned` arm, retrain `classify.CrossValidate` on each pair, report
  AUC(Solomon|H3) vs AUC(HY2+Sal|H3) with throughput/CPU cost per AUC point) is handed to the track with the
  capture rig (tlab). Nested-TLS re-testing (owner's target 3) is contingent on that ceiling dropping, so it is
  not pursued here. **Verdict: no stealth lead available on passive AUC — Solomon is at the ceiling, tied with
  HY2** (to be confirmed by tlab's retrain on 775c5016 = 314acd61 runtime; tlab also runs a non-saturated
  burst-window cell, 0.92–0.94, for the relative ranking at the ceiling, folded in when it lands). The timing
  shaper that might have moved it was **not built**: the only safe timing mechanism (`cover.DelayLine`) clamps
  every delay to `MaxRelease = 20 ms`, which cannot reproduce browsing's 60 ms–1.5 s gaps, so the cheap version is
  useless and the unbounded version costs real latency with the same low prior (lead concurred).
- **Active-probe resistance is a tie, and the one measured divergence did NOT survive hardening (downgraded).**
  Under the `ConformanceProber` (replay / byte-changed / random), Solomon, Reality and Naive are all `proxy=false`
  — a tie. Under the stronger `ReferenceProber` (diffs the server against the real site of the claimed SNI,
  advlab's 35-probe suite), VLESS-Reality first appeared to diverge on `tcp.garbage.4096` (REALITY ends eof, the
  reference resets). But hardening across reference stacks (n=10 each; `TestRealityActiveProbeMultiStack`,
  `results/rivals/active-probe/2026-12-08-reality-multistack.md`) shows that divergence is **reference-stack-
  dependent**: it holds 10/10 against Go references (my site AND caddy) but **vanishes against the non-Go openssl
  s_server** (0/10; the only differences there are 1/10 noise the control matches). So it is an artefact of the
  reference being a Go TLS stack that RSTs on garbage, not a reliable REALITY tell — per the lead's criterion
  (must hold across non-Go references), **it does not qualify, and I do not claim it.** What survives is only
  **structural/argued**, not a measured probe-divergence: (i) REALITY impersonates an SNI it does not own, so a
  reference exists at all and it is *in principle* catchable, whereas Solomon-on-a-domain is authoritative for its
  own SNI; (ii) the **SNI→IP-correlation** leg (`…/2026-12-08-sni-correlation.md`) — REALITY's borrowed SNI
  resolves off-relay, Solomon-on-domain's to the relay — with REALITY's same-CDN-dest mitigation. Neither is a
  demonstrated lead; both are deployment-model arguments, Solomon-on-domain only (bare-IP has its own no-SNI tell).
- **(context for the above)** `TestSolomonRealFlights` (baseline `314acd61`): across every relay form and both
  carriers, a replayed/changed first flight to the relay is judged `proxy=false` and the relay answers as a benign
  TLS / HTTP-3 server. VLESS-Reality (borrows a real site) and
  NaiveProxy (real Caddy with `probe_resistance`) are equally strong. No lead. **Rome on 443/TCP:**
  `TestRomeCarrierTProbe` probes the relay's TCP/443 h2 listener with a Rome user enrolled (`HTTPS3Options.Rome`)
  across the three relay shapes, all **proxy=false** — but (per the lead's re-check) it drives the **shared
  `core/wg` tcpCarrier** flight, **not** the real `romeclient/carrier_t.go` client, and at a single seed. So this
  measures the Rome-enrolled relay's probe response, not Rome's own carrier-T flight. Rome's carrier T uses the
  same chrometls Chrome-hello persona (so the first flight is the same class), but I did **not** drive the real
  client or vary seeds; **Rome's carrier T is therefore unmeasured** and I claim nothing specific to it. No lead
  either way.
- **Fully-encrypted-traffic (FET) blocking gives no lead** over the named rivals (measured, fet rivals table).
  The faithful Wu et al. rule is **TCP-only**; applied to UDP it would flag every QUIC Initial, browsers'
  included. The TCP rivals (Reality, Naive) present a real TLS ClientHello (Ex5TLS) and are exempt, as is
  Solomon's TCP carrier. Only Shadowsocks-2022 is flagged — and it is not on the rival list.

So reducing passive separability below the rivals is **not** a place Solomon can win, and nothing below pretends
otherwise.

---

## 2. Dual-transport QUIC↔TCP fallback — a convenience/latency edge, NOT a large lead

My earlier draft called this a large lead; the lead's independent re-check (of sha `85446177`) showed that was
overclaimed, and I have corrected it. **The honest, defensible claim:** Solomon has automatic same-relay
QUIC→TCP fallback within one protocol, reaching ~0.4 s on a cold loopback dial; rivals reach the same resilience
with Hysteria 2's Salamander, or with a second protocol plus a client group-failover config (sing-box urltest,
mihomo fallback, an Xray balancer). This is a convenience and latency edge, not a large lead. The fair
blocking comparison (true UDP-wide block, HY2+Salamander, the faithful SNI-list model, rivals under the residual,
a urltest best-rival, and live-session failover with RTT/loss) is being built by the **robustness** track; I do
not duplicate it here.

**What it is.** Solomon ships two carriers under one client — HTTPS/3 (QUIC/UDP) and HTTP-2-over-TLS (TCP) —
raced at dial and supervised, with automatic failover (`core/wg/carriers_race.go`, `carriers_supervise.go`,
`carriers_predial.go`). Rome also has two carriers (Q + T, ROME-v1 §4), so this is a Cuven-family property.

**What I actually measured (Solomon side only, cold dial-race on loopback). Bootstrap 95 % CI of the median;
raw per-run samples in §2a:**

| cell | carrier | median (95 % CI) | n | tail ≥4 s |
|---|---|---|---|---|
| connect | QUIC | 15 ms [15,16] | 80 | 0 % |
| standing all-QUIC-Initial block → relay over TCP | TCP | 361.5 ms | 30 | — |
| spoof-triggered 180 s QUIC residual block → TCP, same relay | TCP | 365 ms [348,387] (my n=80); 372.5 ms (lead's n=346) | 80 / 346 | **~8 % (n=80, back-to-back) / 0.3 % (n=346, isolated)** |
| TCP refused, UDP open → client uses QUIC | QUIC | 17.5 ms | 30 | — |

These are **cold dial-race** numbers; **no live session was made to fail over mid-flow**. The ~360 ms is largely
the 300 ms × U[.75,1.25] TCP head-start timer in the race, not a failover latency. The TCP-refused cell showed
0 refused TCP connects — it is an ordinary QUIC connect, not a failover.

**Why the earlier rival matrix did not establish a lead (conceded from the re-check):**
- The censor I used, `QUICInitialBlock(nil)`, is a **QUIC-Initial parser, not a UDP block** (`censor.go:363`;
  other UDP is `OtherUDP` and passes). I ran Hysteria 2 with **Salamander off**, so it looked like plain QUIC and
  was parsed/blocked; HY2+Salamander (its prescribed mode for QUIC-blocking networks) **passes** that censor, as
  does WireGuard-shaped UDP. So "HY2 carries 0" was an artefact of my censor + config choice.
- The block was **all-SNI**, not the Zohaib SNI-list model. Under `GFW(nil, [sni])`, unobfuscated HY2 also passes
  via the same split-PQ-hello effect I had credited to Solomon — so that is **not** Solomon-specific.
- The rival residual outcome and the "≥180 s / ~460×" margin were **argued, not measured**. HY2 has **port
  hopping**, which escapes a 3-tuple residual without any TCP. "TCP to the same port passes" is the lab's own
  **Departure** (`rules.go:99-103`), not a Zohaib finding.
- My transport taxonomy was wrong: **NaiveProxy supports `quic://`**, and TUIC/WG/Naive were argued, not run.
- The fair **best rival** is a multi-protocol client (urltest/fallback/balancer), which survives both a UDP block
  and a TCP block — matching Solomon's dual-transport.

**Residual tells / limits.** IP-block kills both carriers (→ robustness's rotation/bootstrap). The 5 s tail
(§2a): it appears in the **unblocked** QUIC reconnect cell (which completes over QUIC, UDP carried, 0 censor
events) at ~the same rate (9 %) as in the residual cell (8 %). A delay before a *successful QUIC* connect cannot
be the QUIC-block reconnect storm-backoff, so **my earlier storm-backoff attribution is withdrawn** (and with it
the "tunable without a new tell" claim, which rested on it). The better-supported cause is a wireguard-go
handshake retry at `REKEY_TIMEOUT` (~5 s) when the reconnect's second client collides with the first client's
peer state; I did not instrument wireguard-go to confirm the exact timer.

### 2a. Raw samples and CIs

`core/internal/fieldlab/probe/results/2026-12-08-r18-recovery-samples.md` holds the per-run samples (n=80 each for
connect / unblocked-reconnect / residual), the bootstrap 95 % CIs above, and the full 5 s-tail trace. The
transport-block rival matrix and its caveats are in `…/results/2026-12-08-r18-transport-diversity.md` (read with
the §2 corrections above: the "QUIC block" there is an Initial-parser, HY2 was run obfs-off, and the rival-residual
outcome is argued, not measured).

**Confidence:** this is a real feature and a modest latency/convenience edge (medium); it is **not** a large lead.

---

## 2b. IP-block resilience (area 2) — a large lead in the mechanism; realized by a default-off multi-pinned-IP change

This is the strongest candidate from the push. An independent re-check corrected three things in the first write-up
(a broken rival test, the wrong Solomon mechanism, and a wrong "domain gives you two endpoints for free" premise);
the numbers below are the re-measured ones.

**The best rival is down for minutes under a real IP block.** A real IP block is a **blackhole** (every packet
dropped, no RST). Measured with nftables blocking the in-use server at the packet level (`TestRivalUrltestIPBlock`,
rewritten after the first harness forwarded server 2 to the wrong address): a sing-box **urltest** group over two
servers (defaults), in-use server blackholed, recovers only when its health check next runs —
**median ≈ 97 s over a randomly-timed block, bound ≈ 187 s** (= the 180 s default interval + a ~6.7 s probe
timeout; the harness blocks just after baseline, so all five runs hit the ~187 s near-worst case). syn-drop that
leaves the established flow up is not an outage (~100 ms); a *killed* server sends RST and re-selects per-connection
(~100–200 ms) — but a real block does neither. `results/rivals/ip-block/2026-12-08-urltest-recovery.md`.

**Solomon recovers in ~2.1–2.4 s, via the default-on REL-A address race (not freezeOrder).** The driver is the
address race (`address_race.go`, `addressRaceOff` default false): a mature session recovers in 2.4 s with no
IP-freeze recorded, and with the race off it takes 6.01 s. Measured with two relay addresses and the in-use one
blackholed mid-session: **2.4 s (grid-limited by the test's 1 s+200 ms polling; true ~2.1–2.4 s), 5/5 and 12/12**
(`TestIPBlockPinnedAlternateRecovery`, `TestIPBlockMultiAddrRecovery`, `core/wg`).
`results/rivals/ip-block/2026-12-08-solomon-multiaddr-recovery.md`.

**So the lead is ~2 s vs ~1.5–3 min — ~40× at the rival's expected median, ~78× at its bound** (not a single
"75×"). The best realistic rival config does not close it: sing-box's switch is ticker-bound (no reactive
re-select on a silent failure), so even an aggressive 30 s interval gives ~15 s (and a 10 s interval ~5 s) while
adding a periodic probe-URL beacon that defaults avoid; nothing makes blackhole recovery sub-second. mihomo /
Clash.Meta url-test+fallback share this architecture (periodic health check governs selection; default interval
300 s, lazy on) — cited, not independently measured (its docs note a dial-failure-triggered recheck that *may*
recover in seconds rather than the full interval, still far above ~2 s).

**What was wrong before, and why the lead is not free.** The code's `h` field is a **numeric IP**
(`cuvenpayload.validHost`), so the shipped app hands the core **one** `ip:port` in every mode — 标准 as well as
高安全/智能 (which require a numeric host). A relay *domain* does not reach the client as a resolvable name, so
there is no "A+AAAA gives two endpoints for free". **Today every shipped client is single-endpoint and dies like a
single-server rival under an IP block.**

**Realized by a default-off, backward-compatible multi-pinned-IP change (this track, prototyped on the branch).**
A client that holds ≥2 numeric relay addresses gets the 2.4 s recovery in every mode. The change carries 1–2 extra
pinned IPs end to end, and does nothing when none is configured:
- **code** — optional `ha` field in CUVEN1 codes (`cuvenpayload`); a pre-`ha` app rejects a code that uses it
  (unknown key, exactly like the earlier Rome `r`), and a code without it is byte-identical to today.
- **core** — `Config.AlternateEndpoints` → the REL-A race over primary + alternates
  (`TestIPBlockPinnedAlternateRecovery` = 2.4 s with a numeric primary, no DNS).
- **mobile / Swift** — `Engine.SetAlternateEndpoints`; the resolve seam hands the core the full list in every mode.
  (Swift is written but UNBUILT here — no Xcode; the measured path is the Go core.)
- **operator** — `cuven-install.sh --extra-address A[,A2]`, `cuvenctl` embeds `ha` in reissued codes
  (`scripts/vps/test` green).
- **DNS hardening** — a reconnect re-resolve now MERGES with the pinned alternates and last-known-good instead of
  replacing (bounded 5 s lookup), so a poisoned/empty/hanging answer cannot drop the good address
  (`TestResolveAndMergeDNSHardening`).
- **reply-source verified** — a wildcard (multi-homed) relay replies from the dialed address on QUIC (quic-go
  IP_PKTINFO) and TCP (`TestMultiHomedRelayReplySource*`), so two addresses of one relay actually fail over.

**Still gated on:** (1) the owner/robustness landing this change after review; (2) the operator deploying a second
reachable relay endpoint (a second IP on the same host, or a second relay sharing the code's keys) and reissuing
codes with `--extra-address`. The client machinery is done and measured; the remaining blocker is a
deployment/resourcing decision plus the review.

Note: the separate /64 endpoint-hopping path (`QUICConn.Hop`, `hop.go`) is built but its auto-trigger is unwired
and it needs a routed IPv6 /64; it is **not needed** here — a live hop costs ~341 µs (`TestHopMigrationLatency`) but
excludes the ~2 s stall detection that dominates, so it would save only a handshake, not the recovery time.
Container note: only `nft` is present (no `tc`/netem), so blocks are real nftables packet drops but RTT/loss is not
shaped; the ~2 s is stall-detection-dominated and RTT-insensitive at these scales. Full details:
`results/rivals/ip-block/`.

---

## 3. Secondary findings (not leads, reported for honesty)

- **Solomon's QUIC connect is not read by the GFW SNI reader** (measured: `TestGFWQUICCells`, connect/reconnect,
  0 censor events with the relay name on the block list). Two reasons: the HTTPS/3 flight carries an **empty SNI**
  (measured, `TestSolomonRealFlights`), and the post-quantum ClientHello **spans several Initial datagrams** while
  the measured GFW reads the **first datagram only** (Zohaib et al.). This is **convergent with modern PQ
  browsers**, not Solomon-unique, and the labelled upper-bound censor `GFWReassembling` (reassembles the first 4
  Initials) defeats it. An empty SNI is itself a minor, different discriminator. Net: not a lead, and not relied
  on by §2 (the standing-block cell blocks every Initial regardless).
- **Known passive tells kept for this release** — the 1200 B QUIC Initial and the PQ ServerHello spilling into a
  padded second datagram (RFC 9000 §14.1, +430 B). On the trained-classifier battery everyone is at the AUC
  ceiling anyway, so these do not change the separability verdict; but they are **single-rule** discriminators a
  censor could apply at low false-positive cost. They are a **potential liability, not a lead**, and fixing them
  (a browser-grade QUIC persona) is the FP-1/FP-2 work, not in scope here.

---

## 4. What I tried and dropped

- **"FET blocks Hysteria 2 + Salamander."** Wrong in the faithful model: Wu et al.'s rule is TCP-only; obfuscated
  UDP is not subject to it, and extending it to UDP flags every QUIC Initial including browsers'. Dropped.
- **Chasing sub-ceiling passive AUC vs plain HTTP/3.** Tied with Hysteria 2 + Salamander at AUC 1.0 with a
  matched classifier; not reducible below the rivals before the freeze, and not a Solomon-specific win. Dropped as
  a lead.
- **Nested inner-TLS detection (Xue et al., USENIX Security 2024) as a Solomon win.** The cell adds signal only at
  window level for logistic regression, where the boosted-stump classifier is already at the ceiling (tlab,
  measured). No lead either way. Dropped.
- **Relay rotation / bootstrap as a current lead.** Built (`core/wg/rotate.go`) but gated off (misses the 97 %
  goodput gate; needs careful-resume + relay takeover). Promising for the IP-block case above, but not a measured
  lead today. Not claimed.
