# R18 — Stealth and censorship resilience

Research track report. Baseline dev `314acd61` (Cuven 0.2.1 build 327). Branch `claude/r18-fable-stealth`.
All lab figures are this project's own classifiers and this project's own censor model, in a container, never a
measurement of any real censor or any third-party infrastructure. Every claim is labelled **measured** (with n,
range and setup), **simulated**, or **argued**. Lab is lab: the field conditions each result needs are stated.

The owner's bar: surface only techniques held at **medium-high confidence or higher** of a **large lead** — a
clear margin over the *best* rival, not a tie. Honesty first; this is a short list, and most of the stealth axes
turn out to be ties.

Rivals: Hysteria 2 (Brutal, Salamander), NaiveProxy, Xray VLESS-Reality, TUIC, WireGuard, plain HTTP/3.

---

## 1. The honest headline

On the **passive** stealth axes Solomon has **no lead to take**, and I will not claim one:

- **Flow separability vs plain HTTP/3 is at the AUC≈1.0 ceiling, tied with Hysteria 2 + Salamander**
  (tlab, measured: `docs/research/2026-12-07-classcell-solomon-vs-h3.md`; logistic and AdaBoost, 5-fold, 500
  bootstrap, n=100/arm). The tells are a workload artefact (TCP-terminating proxies accept more than the path
  carries), upstream non-ACK sizes, and the downstream size ladder — and they are **shared with Hysteria 2**,
  shifted by a few bytes. A classifier trained on matching traffic reaches AUC 1.0 against essentially any
  obfuscated proxy; this is the "parrot is dead" result, not a Solomon-specific defect, and not a Solomon
  advantage either.
- **Active-probe resistance is a tie at the top tier** (measured, `TestSolomonRealFlights`, baseline
  `314acd61`): across every relay form and both carriers, a replayed/changed first flight to the relay is judged
  `proxy=false` and the relay answers as a benign TLS / HTTP-3 server. VLESS-Reality (borrows a real site) and
  NaiveProxy (real Caddy with `probe_resistance`) are equally strong. No lead.
- **Fully-encrypted-traffic (FET) blocking gives no lead** over the named rivals (measured, fet rivals table).
  The faithful Wu et al. rule is **TCP-only**; applied to UDP it would flag every QUIC Initial, browsers'
  included. The TCP rivals (Reality, Naive) present a real TLS ClientHello (Ex5TLS) and are exempt, as is
  Solomon's TCP carrier. Only Shadowsocks-2022 is flagged — and it is not on the rival list.

So reducing passive separability below the rivals is **not** a place Solomon can win, and nothing below pretends
otherwise.

---

## 2. The one candidate at medium-high confidence: dual-transport auto-failover

**What it is.** Solomon ships two independent carriers under one client — an HTTPS/3 carrier (QUIC/UDP) and an
HTTP-2-over-TLS carrier (TCP) — raced at dial and watched by a supervisor, with automatic failover
(`core/wg/carriers_race.go`, `carriers_supervise.go`, `carriers_predial.go`). Every rival has **one transport
family only**: Hysteria 2, TUIC, WireGuard and plain HTTP/3 are **UDP-only**; VLESS-Reality and NaiveProxy are
**TCP-only** (grounded in the lab's own rival configs, `core/internal/fieldlab/configs/protocols.go`: HY2
`Ready: udp`, TUIC sing-box `"udp"`, Reality `network: tcp`, Naive Caddy TCP). Hysteria's Salamander is **still
UDP** obfuscation — it evades QUIC fingerprinting but adds **no** resilience to a UDP-wide block.

**The lead, measured on the Solomon side** (lab, GFW model after Zohaib et al., USENIX Security 2025):

| scenario | Solomon (measured) | UDP-only rivals | TCP-only rivals |
|---|---|---|---|
| UDP/QUIC blocked, standing (every Initial dropped) | carries over **TCP** at connect, **327–434 ms**, n=5 | **0** (no non-UDP transport) | survive (TCP) |
| GFW 180 s QUIC residual block (spoof-triggered on the 3-tuple) | recovers over **TCP** on the **same relay**, median **402 ms**, n=15 (321–440 ms for 14/15; one 5.06 s) | **0** for 180 s (or must rotate relay + re-bootstrap) | survive (TCP, same port passes) |
| TCP to the relay blocked, UDP open | carries over **QUIC**, **15–19 ms**, n=5 | survive (UDP) | **0** (no non-TCP transport) |

Tests: `TestGFWQUICBroadBlock`, `TestGFWQUICCells` (existing, edge track), `TestGFWTCPBlockedQUICSurvives`
(`core/internal/fieldlab/probe`, build tags `fieldlab advlab`).

**The lead vs the best rival.** On the *set of single-vector transport blocks survived*, Solomon survives both
(UDP-block → TCP, TCP-block → QUIC); every rival survives exactly one. So Solomon **strictly dominates** the
best rival (Reality/Naive): it matches them under a UDP block (tie) and beats them under a TCP block (they go to
0, Solomon stays up over QUIC in ~17 ms). Against the four UDP-only rivals the UDP-block margin is **categorical**
— traffic vs zero — and the recovery-time margin is **~402 ms vs ≥180 s** on the same relay (≈ 450×).

**Evidence.** Solomon side **measured** (n as above, lab). Rival side **argued** — but deductively, from two
measured facts: the rivals' single-transport configs (above) and the verified single-vector block (the censor
unit tests `TestGFWQUICZohaib` confirm the UDP residual drops UDP from every source port while TCP to the same
port passes). The rival binaries are not in this container, so no rival was driven end-to-end here; the matrix
track runs them.

**Cost.** ~zero. Both carriers already ship (HTTPS/3 is the default; the TCP carrier is the standing fallback).
No new production code — the prototypes are lab tests only. The gated-off items (h2lite TCP upgrade, connection
rotation) are **not** needed for this result and are not claimed.

**Throughput impact.** None in the common case: QUIC is the preferred carrier and wins the dial race in ~17 ms
when UDP works, so the dual-transport design costs nothing until a block forces failover. Under failover the TCP
carrier's throughput applies (an efficiency/throughput-track figure; edge reports the TCP carrier within noise of
x/net). **Cross-area note:** the *speed* of each carrier belongs to the throughput track; this claim is only about
*which single-vector blocks leave a working carrier*.

**Risk / limits (field).** The lead needs at least one transport reachable to the relay IP:
- If the censor blocks the relay by **IP**, both carriers die; resilience then depends on relay rotation and
  bootstrap, which are **built but gated off** (edge: `TestPerfRotate` misses the 97 % goodput gate) — so this is
  **not** a current lead, and I do not claim it.
- The common censor action is UDP/QUIC blocking, where Solomon ties Reality/Naive; the TCP-block vector where
  Solomon uniquely wins is real but less common. So by the strict "beat the best rival on the dominant axis"
  reading this is a **dominance, with a tie on the most common vector** — stated plainly rather than inflated.
- Field assumes the censor's QUIC residual behaves as Zohaib et al. measured (TCP to the same port passes). A
  censor that also resets the relay's TCP by SNI would push Solomon onto QUIC (its HTTPS/3 flight carries an empty
  SNI — measured, §3), and onto rotation if both are hit.

**Confidence:** medium-high that Solomon keeps a working carrier under either single-vector block (measured);
high that the UDP-only rivals do not under a UDP block (measured configs + verified block). The "large lead" is
clearest over the four UDP-only rivals; over Reality/Naive it is a strict dominance with a tie on the UDP vector.

**Prototype sha:** `85668587`, `27127da6` (lab tests on `claude/r18-fable-stealth`); baseline `314acd61`.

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
