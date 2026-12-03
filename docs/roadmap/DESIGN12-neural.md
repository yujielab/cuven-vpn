# DESIGN12 v2 — neural and learned components at the limit, guarded by proofs and measurement

Lead ML engineer. Owner request (verbatim): 「加强和改进神经网络，使神经网络可以覆盖更多地方，提供更好的体验和隐私」. Revised
under PRINCIPLES.md (2026-12-02): build it ourselves, choose the better option even when it is far more work, attempt what
nobody has built, but never weaken fail-closed, 高安全模式, compatibility, privacy, the ~50 MB Network Extension (NE)
budget or honest claims, and prove every gain with an oracle. v1's "least risk and effort" criterion is withdrawn; every
hazard found by v1's critique (`scratchpad/rev16`) and by the rule check (`scratchpad/guard12`) still binds (§7). Code at
`caa0d38` (paths under `core/`), modules on `wf11/modules` (`f49f86e`); DESIGN13, DESIGN14 v2, DESIGN15 v2 read;
repository untouched. "Measured" = probes on synthetic or emulated data on linux/amd64 (`scratchpad/ambn`, `guard12`,
`n12v2`); every other number is a target. Nothing has run on arm64 or a device yet.

Tags: **ON** default-on once its oracle passes · **EXP** 实验性, off by default · **NEG** negotiated · **MOD** a SPEC11
module version · **DEV** developer only, never shipped · ew = engineer-weeks.

## 0. Changes from v1

| v1 | v2 | Status | Default |
|---|---|---|---|
| U1: integer network behind a hand floor ("size ≥ default draw"), must beat a table | **U1 optimal post-processing channel**: an exactly optimised random channel over the default draw, solved offline for a grid of datagram limits; "never weaker than default padding" becomes a theorem for every traffic prior; the budget is earned in default-draw bytes; the network survives only as an optional **selector** | UPGRADED | EXP in the existing switch; proposed **ON at 强** after its oracle and an owner field A/B |
| Shaping on HTTPS/3 envelopes only | **U1 on raw UDP at 强** (the envelope is the wire unit, so the theorem holds on the wire) + **U5** policies for QUIC packets (DESIGN14 #11), TLS records (h2lite) and Hysteria 2 upstream PADDING | NEW | EXP |
| Relay download shaping rejected | **U6** the relay runs the channel downstream; both ends share an exporter-seeded target trajectory | REVERSED (rejected for effort) | NEG + relay flag + EXP |
| Per-packet delay models rejected | **U7** learned release scheduler inside the existing 强 20 ms cap: U7-P (never earlier than today's draw, no cap atom) and U7-E (free, lower latency) | REVERSED | EXP at 强; never 高安全 |
| U3 317-parameter classifier | **U3 v2**: monotone by load-time proof, twin-trained, relay-reported path statistics hidden in existing padding, on-device shadow tally against the device's own A/B outcomes | UPGRADED | rule may replace thresholds; classifier EXP; shadow lines ON (display only) |
| Fixed remedy order | **U8** belief-state remedy table solved offline; the single order function (DESIGN15 I8e is an input) | NEW | EXP; built-in = today's order |
| U2 rules, lists, logistic head | **U2 v2**: + in-house segmentation model, app-only char-CNN, learned weighted edit distance for look-alikes; ships whichever wins | UPGRADED | rules ON; models by rule R |
| Tracker names only | **U9** count-only flow-shape recogniser in the extension, maintainer catalogue miner, in-house CNAME-candidate crawler | NEW | U9b EXP (forced by no mode); U9c tooling |
| "No on-device adversary score" | kept; **U10** exact length-privacy meter (a counted statistic, not a classifier) with a shadow candidate | NEW | display only, with the shaper |
| `pathsim` (quic-go only) | **Cuven Twin**: client, relay, cover, gVisor and an impaired path in virtual time; one simulator hierarchy | UPGRADED | DEV |
| `tinynn` integer runtime | + sign-constrained layers, interval-bound proofs at load, alias sampling, `cuven-nn prove` / `verify --rebuild`, macOS arm64 CI, FMA-free trainer | UPGRADED | code |
| §2.7 bench adversaries, cover baseline | moved to DESIGN15 WP-LAB; DESIGN12 contributes the exact leak metric and its scorecard rows | MOVED | DEV |

**Dropped after the rule check (hazards, never effort).** A1-E, the rate–distortion channel that reads the true length:
on the prior {143, 191} (one bucket) default padding leaks 0 of 1 bit, A1-E **0.843 bit** (worst of 406 same-bucket
pairs; U1 loses 0.000000 on all 406, measured); it stays the offline reference bound. v1's §1 promise ("all extension
models under 8 KB, no timer, no packet") is rewritten: U9b is up to 0.3 MiB; U3's relay report rides in existing padding.

## 1. What changes for the user (one page)

**Privacy**
- **「报文大小整形」 gets a proof and a much better trade.** Each envelope's size is drawn by today's default padding
  first; a precomputed random table then lengthens some envelopes, reading only that drawn size and sizes already sent.
  By the data-processing inequality the sequence of sizes cannot reveal more about the true lengths than default padding
  does, for any traffic. Measured exactly on the synthetic upstream workload (limit 1452): remaining length uncertainty
  rises from **1.23 to 1.64 bits** (best guess of the exact length 0.53 → 0.42) for +5 points of upstream padding
  (about +4 % upstream wire bytes); +15 points give 1.73 of a possible 1.76. Today's opt-in model leaves 5 % of
  envelopes unpadded; v2 never does.
- **More places (experimental).** Raw UDP at 强 (the proof holds on the wire), QUIC packets, TLS records, Hysteria 2
  upstream, the relay's downstream (negotiated), and at 强 a learned send schedule inside the same 0–20 ms cap.
- **例外网络 warns before a rule leaks more than intended** (kept): `gdt.qq.com` under a `qq.com` rule, look-alikes such
  as `paypal-login.com`; v2 adds stronger detectors for word-built random names and learned look-alike distances.
- **Trackers the list does not name (experimental).** The privacy report can show 「疑似未列出的追踪连接 N（估计，未拦截）」,
  counted from connection shape; nothing is blocked by a model and no name is kept.
- **See it for your own session.** 诊断 shows 「本次连接：长度不确定性 x 比特（默认填充 y）」, counted on the device.

**Experience**
- Throttling just under today's 2 % threshold is noticed (a 10 Mbit/s policer shows 1.37–1.47 % in our emulation and is
  never noticed today); the relay can report its own download loss; the first remedy follows the likely mechanism, not a
  fixed order; bloated lines get fewer pointless trials; 诊断 shows whether the judgement matched the measured TCP
  comparison (「判别与实测一致 4/5」); a network type that always polices UDP can start on TCP (U4, after approval).

**Not claimed.** Nothing here is proof against a real traffic classifier or carrier equipment: everything is trained and
evaluated on synthetic or emulated data against our own adversaries. The size theorem covers envelope lengths; where
envelopes share a QUIC packet or TLS record, figures are measured. Shaping never changes timing (except U7), packet
counts or volume. Name checks see characters only. No model takes part in a block decision or decides to stay on TCP.
No DESIGN12 item adds a timer or wake-up; extension models and tables total ≤ 0.5 MiB resident; the only new bytes on
the wire are padding inside budgets.

| Where a model or learned table decides | Today | v2 | Default |
|---|---|---|---|
| Envelope sizes, client (HTTPS/3; raw UDP at 强) | float MLP, 5 % unpadded | optimal post-processing channel (+ selector) | EXP → proposed ON at 强 |
| QUIC packet / TLS record / HY2 upstream sizes | none | same channel at the observer's unit | EXP |
| Envelope sizes, relay downstream | bucket | same channel, negotiated | EXP + NEG |
| Release times of real packets at 强 | uniform 0–20 ms | learned slots, same cap | EXP |
| Throttle windows | fixed thresholds | re-tuned rule; monotone classifier; relay stats | rule ON; model EXP |
| First remedy and return to QUIC | fixed order, doubling | belief-state table | EXP |
| First carrier per network type | QUIC first | six counts | off until approved |
| Random / tracker / look-alike names (app) | integer logistic, 44-entry list | lists, rules, segmentation, char-CNN, learned distance | rules ON |
| Unlisted tracker connections (extension) | none | count-only flow recogniser | EXP |

## 2. Which document owns which model

DESIGN12 changes real packets and runs every learned component; DESIGN15 injects packets; DESIGN14 owns protocol units
and their hooks; DESIGN13 owns every block decision.

| Owner | Owns | Consumes from DESIGN12 |
|---|---|---|
| **DESIGN12** | `core/tinynn` (runtime, CVNN1, caps, proofs, trainer); length channels for real packets (client, relay, and the policies DESIGN14's hooks call); the real-packet release source (U7); throttle classifier, remedy table, start prior; domain-risk and tracker-name models; the U9b recogniser and U9c miner; the exact leak evaluator; the Twin and simulator hierarchy | — |
| **DESIGN15** | every injected packet: CMR machines (I5), machine search (I6, incl. everything v1's lenses called `cover-policy` or `cover-governor`; "never per activity"); Adversary Lab core and passive battery; I7 selfcheck; hop ladder and mechanism estimate (I8e); the delay line mechanism (`cover/delay.go`, WP-CMR) | tinynn for I6/I7; U7 as CMR's "delay ≤ 20 ms" source; U1 as CMR's size source; U8 order function |
| **DESIGN14** | patch #11 `PacketSizePolicy`, h2lite record cuts and PADDED frames, `cuventransport/wirepolicy.go`; persona size tables (the single source of "what Chrome looks like", the selector's target); P7, P8 | U5 policies behind its hooks |
| **DESIGN13** | `tracker-core`, `Decide`, `cname.txt` | U2's `trackerhosts.txt` (single source, `TestCatalogCoveredByRisk`); U9b counts (display only); U9c candidates (curated by hand) |

**Consistency requests to the other documents (they must accept).**
1. DESIGN15 C1 and its README draft: 0.6847 is the both-directions figure; as deployed (upstream neural, downstream
   bucket) it is 0.976–0.983, envelope level. 「比桶填充更难区分」 carries the deployed figure or is dropped.
2. DESIGN15 I6/I7 use `core/tinynn/train`, not `shaping/internal/detmath` (Go's internal rule forbids importing it from
   `cmd/cuven-machine-train`); I7's "~30-float vector" becomes an integer sketch.
3. One size decision: U1/U5; a CMR "pad to size" action may only raise a size after it, from public state. One delay
   decision: CMR's delay action calls U7's source, total ≤ 20 ms; I5's v1 golden traces hold with U7 off. One remedy
   order: U8's table, with DESIGN15 I8e's estimate as an input.
4. DESIGN12's relay halves (U6, U7, U3 report) are compiled into the relay and change only with a relay release; they
   never use DESIGN15 I5's in-band client machine channel (no client-supplied models on the relay).
5. DESIGN14 P5a and the `fingerprint` bound "no finer than the buckets" gain "or a post-processing of the bucket draw of
   that unit" (U5); otherwise U5's output alphabet is restricted to bucket and persona sizes.
6. `wg/carriers_throttle.go` is WP-HOP's: U3/U8 logic goes in new files with hook patches. Twin seams are hook patches:
   `netpath/quic.go` listenPath (WP-HOP), `https3_relay.go` serveHTTP3 (X4), the monotime pin and `https3.go` (X2),
   TCP-carrier dialer (X3), `wg/tunnel.go:298` (WP-PQ).

## 3. Shared runtime, proofs and module plumbing

### 3.1 Packages (pure Go, standard library only)

| Package | Content | Used by |
|---|---|---|
| `core/tinynn` (leaf) | CVNN1 codec and caps, integer inference, sign-constrained layers, IBP checker, alias sampling (ChaCha8), self-test | every site; DESIGN15 I7 |
| `core/tinynn/train` | float64 Adam and REINFORCE, quantisation-aware export, explicit `float64()` conversions (no FMA fusion on arm64) | all trainers; DESIGN15 I6/I7 |
| `core/shaping/channel` | U1/U5/U6 runtime: tables, `Choose`, budget, selector glue | client, relay |
| `core/shaping/channel/solve` | offline solver, exact evaluator, dual bound; never imported by runtime (test) | trainers, CI |
| `core/shaping/meter` | U10 (reads true lengths; the channel cannot import it, test) | client |
| `core/shaping/release` | U7 | client, relay |
| `core/pathclass`, `core/startprior` (leaves) | U3 sketch, guard, U8 `plan.go`, cases; U4 | `core/wg`, `core/modules`, `core/mobile` |
| `core/trackerflow` (leaf, imports only tinynn) | U9b | `core/mobile` → shield hook |
| `core/internal/twin` (tag `twin`), `core/cmd/{cuven-nn,cuven-twin,…}` | Twin; `dump`, `verify [--rebuild]`, `prove`, `bench` | developers, CI |

### 3.2 Arithmetic, format and load-time proofs
- **Ops:** dense; sparse first layer; **sign-constrained dense** (a per-input sign mask stored in the file, checked at
  load, so monotonicity in named inputs is a property of the file); linear, ReLU, hard-tanh. App-only sites may also use
  1-D convolution through a per-site op allowlist; the extension loader refuses it. No recurrence, no floating point.
- **Numbers:** int16 activations (256 = 1.0) and weights (per-layer shift), int32 biases, int64 accumulators, fan-in
  ≤ 4,096 so `|acc| < 2^42`. Sampling: 1,025-entry `exp(-d)` table or 16-bit alias tables, ChaCha8 seeded from
  crypto/rand. **CVNN1** (canonical, re-encoded and compared at load): magic, site id, feature-schema id, layers and
  masks, tables, IBP input box, ≥ 16 self-test vectors, metadata ≤ 4 KiB (seed, commit, data hashes and licences,
  evaluation, proof digest, README sentence; never read by inference), SHA-256.
- **At every load (device):** signature (SPEC11), structure caps, self-test vectors, sign masks, IBP output bounds over
  the declared input box (≤ 1 ms). **At release (CI `prove`):** exhaustive enumeration for finite-domain models (the U1
  selector: draw class × limit class × history ≈ 10^7–10^8 inputs; U7 policy; U3 over its quantised box) checking bounds,
  masks and isolation; module activation requires the proof digest in the package metadata.
- **Reproducibility:** every shipped file rebuilds byte for byte from seed and data hashes on linux/amd64 and darwin/arm64
  (`cuven-nn verify --rebuild`; `CUVEN_{SHAPER,EXEMPT,THROTTLE,RELEASE,TRACKERFLOW}_REPRODUCE`).

### 3.3 Limits and budgets (enforced at load in the app and again in the extension)

| Site | Structure cap | File cap | Cost cap (amd64 reference) |
|---|---|---|---|
| U1/U5/U6 channel tables | ≤ 10 grid limits in total (envelope and packet units), ≤ 16 rows (draw classes), outputs at 16 B steps | 40 KiB | ≤ 150 ns per draw, 0 allocs |
| U1 selector | ≤ 2 layers, width ≤ 32, ≤ 8 channels | 16 KiB | ≤ 1.5 µs |
| U3 classifier | ≤ 32 inputs, ≤ 2 layers, width ≤ 32, ≤ 8 classes, masks required | 16 KiB | ≤ 1 µs per 10 s window |
| U7 release policy | ≤ 1,024 multiply-adds, ≤ 17 outputs | 8 KiB | ≤ 1 µs per packet |
| U9b flow recogniser | ≤ 64 inputs, ≤ 3 layers, int8 sparse rows | 128 KiB (≤ 0.3 MiB resident) | ≤ 2 µs per flow at close; per-packet counting inside DESIGN13's ≤ 100 ns fast path |
| U2 names (app) | ≤ 4,096 sparse rows, ≤ 64 active features | 512 KiB | ≤ 5 µs per name |
| U2 char-CNN (app only, conv allowed) | ≤ 64k parameters | 256 KiB | ≤ 100 µs per name off the main thread; ≤ 150 ms per 1,024-name capture |

- **Extension module blob.** v1's 256 KiB cannot hold `tracker-core` (128 KB), U9b, I7 (64 KB), cover machines (64 KB)
  and the shaper. New per-module caps: shaper 56, throttle 32, trackerflow 128, `tracker-core` 128, selfcheck 64,
  cover-machine 64, fingerprint 64 (KiB); total ≤ 576 KiB if DESIGN13 G4 shows the keychain accepts it, else one
  keychain item per module. Built-ins are compiled into the binary (clean pages), so only updates use the blob.
- No model owns a clock, socket, timer or storage. Sketches are fixed-size integers from counters already in memory, with
  no address, name, key or payload, cleared with the tunnel. NE total for DESIGN12 ≤ 0.5 MiB resident, counted in the
  combined DESIGN14/15 gate (≤ +4 MB dirty, zero new wake-ups with features off, ≤ +5 % CPU per MB at 平衡).

### 3.4 The guard pattern and ship rule R
`sketch (hand) → kernel → projector (hand) → existing enforcement`, inside a guard: a **floor** (by theorem where one
exists), a **clamp** and **budget** for anything the model initiates, a **fallback** (no model, failed load, invalid
output or recovered fault: today's rule answers, counted; after 16 failures for the rest of the tunnel), versions and
counters in `Stats`. **Rule R:** a version is published only if, on held-out data, it beats today's rule and a re-tuned
rule beyond the 95 % interval and passes every negative and adversarial case; else the rule or table ships and is
called that. Size channels add a third baseline, the **computed optimum**, with the gap reported.

## 4. Components

### U1 — 尺寸整形 v2: the optimal post-processing channel · UPGRADED · EXP → proposed ON at 强 · 3.5 ew
- **Mechanism.** `d = cuventransport.BucketSize(random, minWire, maxWire)` (today's exact draw, 1-in-4 step included);
  then `w = channel.Choose(d, pub, rng)`: from the table of the largest grid limit `G ≤ maxWire`, an alias draw `w ≥ d`.
  `w = d` (identity, exactly default padding) when `d` is not a bucket value, `d > G`, the budget is empty, Low Data Mode
  is on, or no valid table is loaded. Codec clamp unchanged (`envelope_v3.go:18-23`). The signature has no length, kind
  or timing parameter: isolation is enforced by the type, and `PublicState` is {direction, limit class, last 4 output
  classes, budget level}.
- **Theorem (holds for every traffic prior, all apps, cover included).** `W^n` is a randomised function of `D^n` alone,
  so with seal times `S^n`, `I(T^n; W^n, S^n) ≤ I(T^n; D^n, S^n)`: sizes together with seal times reveal no more about
  the true lengths `T^n` than default padding's do. Preconditions, each enforced and tested: (P1) the budget earns and
  spends in default-draw bytes, so its state is a function of `D^n, W^n`; other switches (Low Data Mode, path cost,
  table validity) and the limit (a path property) are independent of `T`; (P2) the provable variant reads no timing;
  (P3) scope: exact **on the wire** on raw UDP (`wg/tunnel.go:298`, relay `relay.go:588`); on HTTPS/3 packets and TLS
  records coalescing makes it measured, not proved, and so is quic-go pacing between seal and wire. Structural test: two `T` sequences with equal `D`
  sequences, seed and public state give equal `W` sequences, budget included (exhaustive over the finite domain).
- **Tables.** Solved offline by `cuven-shaper-train -solve` (mirror descent over `Q(w|d)`, minimising
  `I(T;W) + λ·E[w]` with `d ≤ w ≤ G`, float64 without FMA) on the lab prior: the synthetic WireGuard workload with cover,
  keeper and gap-filler envelopes from the real `core/cover` planners at 关闭/平衡/强, later the Twin's recorded envelopes;
  never user traffic. Grid: 8 limits from 1232 to 1452 (bucket edges plus the limits the recorder sees most); outputs at
  16 B steps (0.000 bit lost on the design prior, measured); about 4 KiB per limit. This fixes v1's train/serve skew
  (1452 against the learned limit; no cover in training) and the solver cost (one solve 0.40 s, a λ search 5.6 s on a
  Xeon: never on the device; nothing is solved at run time).
- **Budget.** Padding above `d` earned at β of default-draw bytes (built-in β = 4 %, module range 0–12 %), depth 32 KiB;
  expensive path β/2; Low Data Mode 0.
- **Measured (exact, synthetic upstream, 3 M packets, seed 1).**

| Limit 1452 | Bucket (today's default) | U1 +3 pts | U1 +5 pts (built-in) | U1 +10 | U1 +15 | Optimum at +15 (bound) |
|---|---|---|---|---|---|---|
| H(true length \| wire size), bits (H(T) = 1.965) | 1.230 | 1.510 | 1.637 | 1.704 | 1.731 | 1.763 |
| Best guess of the exact length | 0.532 | 0.453 | 0.416 | 0.414 | 0.413 | 0.405 |
| Upstream padding, % of unpadded bytes | 28.5 | 31.5 | 33.5 | 38.5 | 43.5 | 43.5 |

  At limit 1350: bucket 1.251 bits at 32.9 %; U1 +15 points 1.726. v1's shipped model: 1.24–1.26 bits, 0.66 best guess,
  5.2 % unpadded, on 2 M envelopes; v1's "floor" construction 1.36 at 59 %.
- **Selector (EXP).** K ≤ 8 tables solved at the same λ with different output shapes, each a post-processing of `d`; a
  tinynn selector picks one per envelope from public state only, so the theorem holds for whole sequences. Target: the
  DESIGN14 persona size tables and Lab Chrome traces, judged on outer units after B-1; trained by REINFORCE in the Twin.
  Ships only if the Lab beats K = 1 beyond the interval.
- **Oracle.** CI exact evaluation at limits 1452/1400/1350/1300/1280 on 30 prior fixtures: `I(T;W) ≤ I(T;D)` (any failure
  is a bug); on the lab prior H ≥ 1.60 bits and best guess ≤ 0.43 at ≤ +5 points; optimality gap ≤ 0.05 bit against the
  dual of the *constrained* (T→D→W) problem (1.763 is the unconstrained bound); all same-bucket two-point priors lose
  ≤ 10^-9 bit; cross-arch table digest equal; sampling ≤ 150 ns, 0 allocs; Lab is-VPN and packet-size groups on outer
  packets not worse than bucket beyond the interval (U1 moves mass toward larger sizes); BENCH7 强 cells plus an
  uplink-constrained cell within 1 %.
- **Integration.** `cuventransport/policy.go` exports `BucketSize` (N5 steward); `shaping/neural.go` `TargetSize` → draw
  then channel (v1 network retired; the index keeps v1 for older apps through `minCore`); `wg/https3.go:227` stays the
  only HTTPS/3 `WithSizePolicy` (X2 line); raw UDP via `wg/tunnel.go:298` (WP-PQ line); `envelope_v3.go:21` and
  `cover_codec.go:27` unchanged (cover is shaped like data, the channel never sees kind); `mobile/engine.go:412`
  `selectSizePolicy` and `stats.go`: `ChannelVersion`, `ChannelBudgetEmpty`, `ShaperFallbacks`, `ShaperModel`.
- **Fallback.** Module fails signature, bounds or digest: built-in v2, with a notice. Under the explicit opt-in switch a
  failing built-in fails the connection, as SPEC11 keeps. Once default-on at 强, a failing built-in gives identity
  (exactly default padding) with a notice and a counter, never a lost connection; nothing ever leaves the tunnel.
- **Landing.** Stage 1: replaces the v1 network inside 「报文大小整形（实验性）」 (智能模式, HTTPS/3, EXP; 高安全 allowed,
  it is never below default padding) and offers raw UDP at 强 in 标准 (EXP). Stage 2, owner decision: **ON at 强** after the
  oracle and an owner field A/B (DESIGN15's default-on rule: cost and detection evidence are lab-only); 平衡 later.

### U5 — sizes at the unit the observer sees · NEW · EXP · 2.5 ew (DESIGN12 side)
- **Why.** On HTTPS/3 the client hands quic-go 0.38–0.84 envelopes per QUIC packet (recorded cells); on TCP envelopes
  coalesce into writes up to 16 KiB (`wg/tcp_carrier.go:286-309`): envelope padding is partly invisible, partly wasted.
- **QUIC** (DESIGN14 #11 `Config.PacketSizePolicy`, X6's `wirepolicy.go` interface): input = the bucket draw of the
  packet's unpadded size (coalesced DATAGRAMs, ACK, other frames); output = a U1 table over the packet alphabet. Per
  packet this is a post-processing of a garbling of today's packet, so never weaker per packet; sequences are measured,
  since padding changes later packing. **ACK-only packets stay unpadded** by default: quic-go counts only ack-eliciting
  packets in flight (`ackhandler/sent_packet_handler.go:342-346`), so their padding escapes congestion control, and
  Chrome's ACKs are 40–60 B; enabling needs a per-second cap and an asymmetric-uplink BENCH7 cell within 1 %.
- **TCP:** h2lite record cuts and PADDED frames (X3 hook) with record sizes from the same channel. **HY2 upstream:**
  standard RFC 9000 PADDING, no server change (`hy2/dial.go`, one line): never weaker than today's unpadded HY2.
- **Envelope padding drops to the default draw** per carrier and direction only after the outer leak metric is ≥ today
  and is-VPN not worse (DESIGN14 P5a stage 2); the README changes with the configuration.
- **Oracle.** Exact H(payload class | outer size) per direction from packer events in the Twin ≥ today; Lab packet-size
  and is-VPN groups not worse beyond the interval; bytes per MB ≤ today + budget; never shrinks a packet; HY2 interop
  against an unmodified server; perf cells within 1 %. **Landing:** DESIGN14's EXP `wire-shaping`, downstream NEG `wsh`;
  HY2 offers the same switch, labelled 仅上行.

### U6 — relay downstream channel and a shared trajectory · REVERSED · NEG + `-shape` + EXP · 3 ew + relay release
- **What.** The relay compiles in the channel and its own downstream tables (solved offline for the downstream prior;
  nothing solved at start). Granted per session: client `x` bit `shp`, grant in `Cuven-Relay-X` (frozen `Cuven-Relay`
  untouched); relay flags `-shape` (off by default), `-shape-max-mbps`. A session above the wire-rate cap gets identity;
  the switch reads only past wire bytes and send times, so the joint statement with send times still holds. Exact on raw
  UDP downstream (`relay.go:588`); measured on HTTPS/3.
- **Shared trajectory (EXP, selector only).** Both selectors take a seed from `HKDF(TLS exporter, "cuven/shape")` and
  public state, and pursue one request/response size phase at zero extra bytes.
- **Why.** Both-direction observers see today's bucket downstream: 0.976/0.983 as deployed against 0.687/0.717 with both
  shaped (v1). v1's failed gate was envelope-level resemblance; U6's guarantee is U1's theorem, resemblance judged on outer packets.
- **Oracle.** Theorem tests downstream; overhead ≤ +6 points (bucket downstream 1.9 %); relay CPU ≤ 3 % of a core per
  100 Mbit/s; per-session state ≤ 128 B; new client × old relay and old client × new relay (`e2e_test`,
  `failover_test`); Lab both-direction groups reported, resemblance claimed only beyond the interval.
- **Integration.** New `cuventransport/relay_shape.go`; hooks in `relay_hub.go:158,168`, `relay.go:588` (WP-CHAIN);
  `cmd/cuven-wg-relay/flags_shape.go`; bits via WP-NEG. UI: 「下行整形：已授予 / 未授予」. The relay logs nothing new.

### U7 — release scheduler for real packets at 强 · REVERSED · EXP, 强 only, never 高安全 · 4 ew (+0.5 WP-CMR)
- **Today.** `cover.DelayLine` releases packet i at `max(release(i-1), arrival(i) + U[0, 20 ms])` (client
  `wg/obfuscation.go:145`, relay `cover_relay.go:121`); the README admits it "mainly adds latency"; BENCH7 强 costs
  15–39 Mbit/s.
- **Source.** A tinynn policy (≤ 1,024 multiply-adds) picks one of 16 slot offsets (0–20 ms) or "now". Inputs: time
  since the last release, last 4 inter-release gap classes; U7-E also queue-depth class and burst position. Never sizes,
  kinds or payload (exhaustive isolation proof). Called through a `ReleaseSource` hook in `cover/delay.go` that WP-CMR
  builds as the source of CMR's delay action: one decision per packet, one 20 ms cap.
- **U7-P** `release = max(release(i-1), arrival + U_i, g_i)` with `g_i` = last release + the chosen offset; if
  `g_i > arrival + 20 ms` the target is replaced by `arrival + V_i`, `V_i ~ U[U_i, 20 ms]` fresh. Proven: never earlier
  than today's draw, cap, order, no drop. *Correction to the rule check:* clamping the target at `arrival + 20 ms`
  would release at a fixed offset and reveal the arrival exactly; the fresh draw removes that atom. Not proven: that it
  hides interactive timing at least as well as today, hence EXP and measured. **U7-E** the free scheduler (may release
  before today's draw, so lower latency): EXP, never in 智能模式 or 高安全模式.
- **Oracle.** Lab timing adversaries (DF, k-FP with timing, is-VPN timing features) lose accuracy beyond the interval;
  **interactive-timing oracle** (mutual information between inter-arrival and inter-release on sparse flows, and a
  keystroke-timing attacker) not worse than uniform; an adaptive attacker trained on U7 output; BENCH7 强: goodput ≥
  today, latency p50/p99 ≤ today (U7-E) or ≤ today + 5 ms (U7-P); properties: release ≤ arrival + 20 ms, monotone, no
  drop, queue 256 unchanged. Inference inside `Push` under the line's mutex; a recovered fault falls back to uniform.
- **Landing.** Module `release` (registered only when a version passes); relay half via NEG `rel`; Low Data Mode forces
  平衡 (no line), as today. Wording: release times carry no more about sizes than arrival times do.

### U10 — on-device length-privacy meter · NEW · display only, with the shaper · 2 ew
- In extension memory per direction: (true-length class × wire class) and (true-length class × default-draw class)
  count matrices over 12 length classes, plus padding bytes. True lengths are written by the seal path into
  `core/shaping/meter`, which the channel cannot import (P1–P3 stay intact).
- 诊断 shows, once N ≥ 10,000 envelopes (bias ≈ 0.03 bit), 「本次连接：长度不确定性 x 比特（默认填充 y）· 12 级长度」 as an
  interval; the compare card can show a shadow candidate drawn on the same random stream and never sent. Only the two
  scalars cross IPC and the 统计中转; cleared at tunnel close; 「仅为本机统计，不代表对抗真实识别系统的效果」. **Oracle:** equals offline exact computation on Twin traces within 0.03 bit;
  ≤ 4 KB, ≤ 20 ns per envelope; a test that nothing is persisted or sent.

### U3 — 路径判别 v2 (throttle windows) · UPGRADED · rule ON after harness; classifier EXP · 5 ew beyond v1
- **Kept from v1.** Counters `latestRTT`, `cwnd`, `bytesLost`, `queueDrops` in `carrierStats` (`wg/carrier.go:49-69`,
  filled from `https3.go:379-389`, `sendq.go:319`); ten one-second samples taken on the send path (no timer, no idle
  wake-up); re-tuned rule **R1** inside SPEC11's ranges (loss threshold 1–10 % with ≥ `MinLost` ≈ 10 lost packets;
  "still lossy after a controller migration" ends the dwell, never below 30 s); 20 integer inputs per closed HTTPS/3
  window; five classes (clean incl. app-limited, queue, policed, lossy, held), margin required, else the rule answers.
- **One-sided authority (unchanged).** The model never clears a suspicion and never vetoes a trial; it may add a
  suspect-for-loss window only at 1 % ≤ loss < rule threshold with ≥ `MinLost` and ≥ `minPackets`; after queue-only
  suspicion the trial still runs and only the 「TCP 不更快」 verdict may live longer (≤ 30 min); model-caused remedies ≤ 2
  per network per hour; TCP stays only after a measured 1.5× gain; 仅 HTTPS/3 never dials TCP; verdicts in memory.
- **(a) Monotone by proof.** Loss, rate-flatness and loss-burstiness inputs use sign-constrained weights: more evidence
  of throttling can never lower the suspect score (checked at load); IBP proves output bounds over the input box.
- **(b) Twin labels.** "Limited" from Twin re-runs with the impairment removed; "TCP ≥ 1.5× faster" from gVisor-TCP runs
  on the same path. The TCP-gain estimate feeds U8 only (one order function); it never skips or decides an A/B.
- **(c) Relay-reported path statistics (NEG `prs`).** At window close the client sets a request flag inside the
  encrypted padding of its next upstream Data envelope; the relay answers within 2 s inside the padding of a downstream
  Data envelope already padded by ≥ 32 B (new kind `DataReport`, only towards clients that requested `prs`): downstream
  packets sent and lost, cwnd, pacing rate, SRTT, congestion-control kind. ≤ 1 per 10 s window; no new packet, no size
  change (a fixed-size periodic report would be a fingerprint emitted exactly while a censor throttles); no addresses;
  the relay logs nothing. The classifier is trained with relay features masked as well, so old relays work (「未授予」).
- **(d) Ground truth on the device, no telemetry.** Every A/B is a label: per session, in memory, the extension tallies
  how the rule (and a candidate model running in shadow, never acting) judged the windows before each A/B against the
  measured outcome. 诊断: 「判别与实测一致 4/5」, 「候选模型（未启用）：提前识别 2 次」. Nothing persisted; this is the
  instrument for the owner's field A/B. Display only, ON.
- **(e) Research, EXP.** In-session margin calibration from this session's A/B outcomes inside a fixed band; both band
  ends must pass the harness gates (a censor can steer it inside the band); reset at tunnel close. **Architecture:**
  20(+6 relay)-12-5 monotone, hard-tanh, ≤ 420 parameters; logistic baseline beside it; rule R.
- **Oracle.** Twin held-out cells; real-time harness gate: beat R1 by ≥ 3 points of miss rate at equal false-suspect
  rate, harness macro-F1 ≥ 0.80; `policed-10mbit-64k` on TCP within 150 s (today never); `udp-policed-2mbit` ≤ 95 s
  (today 119.4 s); `bloat` 0 migrations and ≤ 2 trials per hour; clean, app-limited and jitter cells ≤ 0.5 % of windows
  marked; SPEC8 cases 1–11 and SPEC9 G1 guards pass; owner field test on three lines read from the shadow counters.
- **Integration.** New `wg/throttle_model.go`, `throttle_sample.go`, `throttle_report.go`, `throttle_shadow.go`; hook
  in `assess`/`closeWindow` (`carriers_throttle.go:148-215`, WP-HOP); report emitter `cuventransport/path_report.go`
  with hooks in `https3_relay.go` (X4) and the codec kind (WP-PQ); `throttle_params.go` gains `MinLost`, `Classifier`,
  `RelayStats`; Stats `ThrottleShadowAgree`, `ThrottleShadowDiffer`, `RelayStatsGranted`.

### U8 — remedy planning over mechanisms · NEW · EXP (built-in = today's order) · 3 ew
- **What.** "Which remedy first, and when to return to QUIC" as a small POMDP over mechanisms (per-flow policer, per-IP,
  UDP-only, shaper, bloat, lossy, clean, time-varying). Belief = U3's class posterior + U3(b)'s TCP-gain estimate +
  DESIGN15 I8e's after-the-fact estimate + U4's start prior. Solved offline by value iteration over the RESEARCH7
  scenario library (evening peaks, cuts after volume) in the fluid model calibrated against the Twin; shipped as a
  table in `throttle` params (first-remedy order and return delay per belief cell); a lookup on the device.
- **Bounds.** Fixed action set (source-port change, hop, TCP A/B, nothing); dwell, one A/B per verdict period, mode
  semantics and SPEC11 ranges unchanged; return delays clamped to the verdict ranges; nothing persisted beyond U4.
- **Oracle.** Held-out scenarios: seconds on a slower carrier and switches against today's order, gain beyond the
  interval; no added action on clean, app-limited or jitter cells; wrong-belief stress within today's budgets.
  **Integration.** `pathclass/plan.go`, `throttle_params.go` fields; the I8 ladder reads the order via WP-HOP's hook.

### U4 — 起步通道先验 (counting, not a neural network) · KEPT · off until the owner approves the storage text
Six decayed counts per interface class in the extension's UserDefaults (`ios/Shared/AdaptiveTransportSelector.swift`);
`core/startprior.PresumeTCP` (ranges fixed in code); a **distinct presumed verdict** in `wg/caches.go` honoured by
`impaired()` (`:101`), never reported as TCP-better, so the relapse branch (`carriers_throttle.go:244-253`) cannot pin
TCP on a guess; 2 minutes, first network only, 自动 only. Evaluation as v1 (W4–W6; wrong prior ≤ 2 minutes on TCP).

### U2 — 域名风险 v2 (names for 例外网络; app only; module `domain-risk`) · UPGRADED · 3 ew beyond v1
- **Kept (stage A, ships regardless).** Signed in-house `trackerhosts.txt` (tracker hosts under non-tracker registrable
  domains, generated from DESIGN13's `catalog.json` plus curated entries) and ~40 `trackertokens.txt`; member-level
  note 「此规则还会放行 N 个统计或广告子域名（其中在追踪器名单上的仍走 VPN）」 with 「仅此域名」; look-alike rules (suffix
  swap, brand token, embedded brand, full UTS #39 confusables) and `brandowned.txt`; loader bounds (`dga.Load`
  coefficient ≤ 2^24, threshold ≤ 2^40), visible load failure (`clean.go:393-395` discards it today), integer
  explanations, `mobileexempt.Risk` at manual entry and on saved rules; both denominators in the README.
- **New models (each ships only by rule R).** (a) In-house segmentation model: Viterbi over a unigram of English words
  (licence recorded per source, derived in-house where possible), pinyin syllables and Majestic tokens; features
  "explained share", "units per label", "longest unexplained run" for word-built generators; it must cost ≤ 2 points of
  syllabic recall, checked on a random consonant–vowel set (998 of 2,000 random CV labels reach 0.9 pinyin coverage).
  (b) Integer char-CNN, app only (conv allowed by the app-only op allowlist, off the main thread). (c) Look-alikes: a
  weighted edit distance whose costs are learned by EM from a generated spoof corpus, UTS #39 and keyboard adjacency;
  the rules stay the floor.
- **Data.** Majestic Million (CC BY 3.0) split by registrable domain; curated ≥ 500 `.cn` service names and ≥ 300 bank,
  payment and government domains; in-house generators plus word and Markov-syllable ones; real-family examples (GPL-2.0)
  and UMUDGA (leave-family-out) for evaluation only, licence confirmed per source. Never the user's names.

| Offline evaluation | Today (measured) | Target |
|---|---|---|
| False flags among scored held-out labels | 0.96 % | ≤ 0.96 % |
| `.cn` top-100k flagged; curated `.cn` set | 4 of 159; not measured | ≤ 2 of 159; ≤ 1 % |
| Synthetic recall all / syllabic; real families (509) | 91.2 % / 62.4 %; 69.9 % | no generator −2 points; ≥ 69.9 %, with gains on word-based families (gozi, nymaim2, pizd, simda, qsnatch, kraken, fosniw: 0 of 10 today) |
| Tracker notes on the 15 probe hosts; look-alike probes | 0 of 15; 0 of 7 | ≥ 14; 7 of 7 |
| False flags: held-out registrable domains; bank/payment/government set | 0.27 % (typo); not measured | ≤ 0.5 %; ≤ 1 of 300 |

- **Bounds.** One-way: a flag or note can only uncheck a row and ask for confirmation; it never checks a row, lifts a
  hard block, hides a member or acts in the extension; lists only grow; 20 pre-check cap; exemptions stay off in
  高安全模式. Module failure: built-in with a notice; model missing: rules only and 「随机域名检查不可用」.

### U9 — tracker identification for DESIGN13, never a block · NEW · 6 ew
- **(a) Advisory names** = U2 (single source with `catalog.json`, `TestCatalogCoveredByRisk`); the hashed tracker scorer
  ships only if it beats the token rule by 10 points of recall at an equal false-note rate.
- **(b) Count-only flow-shape recogniser (extension, EXP, default off, forced by no mode).** Per TLS/QUIC flow to a
  name not in the catalogue, at flow close: first-flight sizes up and down, request/response byte ratio, duration,
  repetition cadence of a per-tunnel keyed hash of the name (beacons), short flows per minute, hashed name features →
  one count per category: 「疑似未列出的追踪连接 N（估计，未拦截）」. Isolation: a fault disables only `trackerflow` (DESIGN13
  I2 would otherwise switch the whole shield off); hooked through an interface set from `core/mobile`, so
  `TestShieldImports` is unchanged; the keyed-name cadence table is bounded (256 entries, 10 min TTL), memory only,
  never in Stats or the 统计中转. **Gate (display):** leave-service-out precision ≥ 0.99 on tracker-rich Lab traces
  **and** false counts per hour reported at a realistic base rate (ordinary-app lab sessions with catalogue hits
  removed); if most displayed counts would be false, it does not ship.
- **(c) Maintainer tooling (DEV).** `cuven-tracker-mine` runs (b) over Lab traces (scripted visits to a published list
  of public sites; SDK sample apps on a lab device) and proposes candidate endpoints; `cuven-cname-crawl` resolves
  candidate subdomains (from Lab traces and CT logs; DNS cannot enumerate subdomains) through an in-house rate-limited
  resolver. Every entry, CNAME targets included, passes the DESIGN13 curator check: vendor evidence link and the
  "no content network / never-block" lint. When project-derived `cname.txt` coverage reaches AdGuard's on a held-out
  set, AdGuard's list becomes evaluation-only (PRINCIPLES 1).

## 5. Module fit (SPEC11 §3: data only, signed, bounds never weaker, evaluated on device)

| Module | Payload (new in bold) | Bounds (refuse activation otherwise) | Required cases | Items |
|---|---|---|---|---|
| `shaper` v2 (model) | **`channel.cvch`** (grid tables, envelope and packet alphabets, β), optional **`selector.cvnn`** | every row a distribution with support in [d, G], G ≤ grid limit, d over bucket values; β 0–12 %; §3.3 caps; selector inputs = public schema; proof digest. Any structurally valid table is safe by the theorem, so this check is the safety proof | 「不越界」, 「不读取真实长度」 (exhaustive), 「结果逐位一致」 (digest), 「开销受限」; scored: exact bits and bytes at five limits | U1, U5 |
| `throttle` (params) | `params.json` + **`minLost`**, **`plan.json`**, optional **`classifier.cvnn`**; DESIGN15 hop fields by hook | SPEC11 ranges; `minLost` 5–50; masks present and monotone; IBP bounds; return delays inside verdict ranges | SPEC11's three + v1's negatives; scored: policer 1.4 %, saw-tooth 1 % | U3, U8 |
| `domain-risk` (model) | lists, **`segment.bin`**, **`lookalike.bin`**, optional **`charcnn.cvnn`**, **`tracker.cvnn`** | v1 bounds; conv only here (app site); tracker lists a superset | v1 cases + segmentation and look-alike probes | U2, U9a |
| `release` (model, new id, registered when a version passes) | `policy.cvnn` | ≤ 1,024 MACs; outputs in [0, 20 ms]; isolation proof digest | cap, monotone, no drop | U7 |
| `trackerflow` (model, new id, same rule) | `flow.cvnn` | ≤ 128 KiB; count-only output | precision fixtures; no-name test | U9b |

Built-ins compile in. Fixed, never modules: the channel's theorem preconditions (draw first, no length/kind input,
budget in default-draw bytes), the codec clamp, one-sided authority, U7's cap, the relay halves. Requested of
`core/modules` (N8): BoundsVersion 2 with optional files, the per-file caps of §3.3, proof-digest checks, the new
case expectations (`digest`, `structural`, `budget`, `class`, `note`).

## 6. Measurement

- **Exact leak evaluator** (`shaping/channel/solve`): I(T;W), H(T|W), best guess for any channel and prior, computed from
  the channel matrices (the counting estimator is ~0.1 bit low at 13,000 samples, which with one held-out tail produced
  the "0.85 against 1.20 bits" claim); the rate–distortion optimum as reference bound; the constrained dual as
  optimality certificate; a worst-case-prior search (difference-of-convex, 1,000 restarts) as a regression test.
- **Recorder and B-1** (`wg/perf_record_test.go`): per envelope at seal (time, direction, kind, unpadded length, limit,
  chosen size) and the outer unit at the emulator (UDP payload, QUIC packet type, TLS record). **B-1, before any
  resemblance objective:** if discriminator accuracy on outer packets differs from the envelope figure by > 0.03, the
  objective is dropped for that unit and only length hiding remains.
- **Lab rows (DESIGN15 WP-LAB, scorecard):** leak metric on envelopes and outer units per carrier and direction; is-VPN
  and packet-size groups; timing groups and the new interactive-timing oracle and adaptive attacker (U7); U9b precision
  at real base rates. Held-out attackers are never used in training or search.
- **Cuven Twin (DEV, 8–10 ew).** One `testing/synctest` bubble with real wireguard-go and gVisor inner apps, the real
  carriers (quic-go fork with a build-tagged monotime pin), the real relay, real cover machines, and an in-memory path:
  policer, shaper, random and burst loss, jitter, per-flow and per-IP policers, time-varying and volume-triggered cuts
  (RESEARCH7); the TCP carrier over gVisor TCP on the same path, so TCP A/B labels come from real congestion-controlled
  TCP. Hierarchy: fluid model (U8 planning) ← quic-go-only synctest simulator (v1, 16–270× real time) ← Twin ← real-time
  harness (out of distribution) ← owner field shadow (U3d). Production keeps the concrete `*net.UDPConn` (quic-go picks
  OOB, GSO, ECN paths by type); seams are build-tagged; TCP cells are calibrated separately (kernel `TCP_INFO`). **Spike
  gate first (2 ew):** handshake and bulk transfer in the bubble with gVisor goroutines blocking durably; else a fluid
  TCP model calibrated in real time replaces it.
  **Oracle:** on 24 perf cells, per-window goodput within 5 % of real time, median RTT and loss within 10 %, the same
  carrier decision in ≥ 90 % of runs; ≥ 10× real time at 20 Mbit/s on one core; a symbol test proves no Twin code in
  CuvenCore. Described as "calibrated against our real-time emulator harness", never against real networks.
- **Co-training with DESIGN15 I6 (DEV, 2 ew).** tinynn surrogates of Lab attackers steer I6's NSGA-II search (rank
  correlation with the real battery ≥ 0.8); alternate optimisation (machines frozen while U1's selector and U7 train,
  then the reverse); finalists always re-scored by the real battery with intervals, plus I6's "is-VPN never worse".
- **Real-time harness** (`CUVEN_PERF=1`): v1 cells plus `policed-10mbit-64k`, per-flow and time-varying policers,
  BBR-relay cells, asymmetric uplink, 强 latency probes. **On device:** self-test and proofs at load, arm64 digests
  (macos-14 runner in CI and a device case), 20,000-call timing on the oldest supported iPhone, extension memory.

## 7. Risks, hazards, falsification experiments and default states

**Hazards that still bind, and where each is enforced.**

| Hazard (critique, rule check) | Enforcement |
|---|---|
| A floor that lets the model see the true length or kind | U1 API has no such parameter; exhaustive isolation proof; A1-E dropped |
| Budget or switches that depend on true lengths break the theorem | P1: earned in default-draw bytes; structural sequence test |
| Envelopes are not the observer's unit | U5; theorem claimed only where the envelope is the wire unit; B-1 |
| Unrealistic targets, estimator bias | targets set against the computed optimum; exact evaluation everywhere |
| State-dependent cover leaks activity | cover stays with DESIGN15 under "never per activity"; U7 reads no sizes |
| One-sided throttle authority; presumed verdict a distinct kind; MinLost ≈ 10; a periodic report while throttled | U3 bounds and monotone proof; U4; U3c inside existing padding, pull-based |
| On-device adversary numbers read as protection | U10 shows an exact statistic with an interval and a disclaimer; gates stay invariant-based |
| Tracker-list licences; models in blocks; old relays silently give less | in-house catalogue, U9c curated by hand, no model in `Decide`; NEG with grant status shown |
| Learned keepalive, backoff, stall watchdog or MTU; hostile-network judge; persistent per-network verdicts; per-profile personas; client-supplied relay models; learning that persists traffic-derived state; frozen adversary scores as gates | still rejected |

**Risks.** The lab prior is synthetic; models are public, so an adversary can train on them (U1's length guarantee needs
no secrecy; U7 and the selector's resemblance do); U1 moves upstream mass to larger sizes, which may be more distinctive
(gated on is-VPN); U5's per-packet guarantee does not cover changed packing; U6, U7 and U3c need a relay release; the
Twin may fail under synctest (spike gate); four documents must accept §2; nothing has run on arm64 or a device.

**Falsification experiments before any default-on.** **B-1** (§6). **F1 (U1)** exact gates at five limits; Lab is-VPN
on outer packets; BENCH7 强 and uplink-constrained cells; arm64 digest; 20,000 draws timed on the oldest iPhone;
extension memory under 1 MB change; owner field A/B for stage 2. **F2 (U2)** curated bank/payment/government and `.cn`
sets; a scripted capture of ~20 common apps on the owner's device (names in memory only) with ≤ 1 wrong risk row.
**F3 (U3/U8)** simulator-to-harness transfer (macro-F1 ≥ 0.80, else parameters only); per-flow, time-varying and BBR
cells; owner field test on a UDP-throttling carrier, a clean line and a loaded LTE cell (no added switch on the clean
line, never later than R1). **F4 (U4)** wrong-prior cost ≤ 2 minutes. **F5 (U5/U6)** outer leak metric ≥ today per
carrier and direction; HY2 interop. **F6 (U7)** interactive-timing oracle and adaptive attacker. **F7 (U9b)** false
counts per hour at real base rates. **F8 (Twin)** calibration on 24 cells.

| Item | State at release |
|---|---|
| tinynn, proofs, caps, `Stats` fields, arm64 CI, deployed README figure | code, always |
| U1 channel in 「报文大小整形（实验性）」 (HTTPS/3, 智能, 高安全 allowed) | **EXP**; replaces the v1 network |
| U1 on raw UDP at 强 (标准) | **EXP** |
| U1 default-on | **proposed ON at 强** after F1 and the owner field A/B (owner decision); 平衡 later; Low Data Mode: identity |
| U1 selector; shared trajectory | **EXP** until the Lab beats no selector beyond the interval |
| A1-E | never ships; offline bound only |
| U5 QUIC / TLS records / HY2 upstream | **EXP** (`wire-shaping`, NEG `wsh`); ACK-only packets untouched |
| U6 relay downstream | **EXP** + NEG `shp` + relay `-shape` |
| U7-P / U7-E | **EXP**, 强 only, never 高安全; U7-E also never 智能 |
| U10 meter | display only, shown whenever the shaper is on |
| U3 counters and R1 / classifier / relay stats / shadow lines / margin calibration | may replace thresholds after the harness / **EXP** / **EXP** + NEG `prs` / **ON** (display only) / **EXP** |
| U8 planner | **EXP**; built-in = today's order |
| U4 start prior | off until the owner approves the storage text; then 自动 only |
| U2 rules and lists / models | ON / by rule R, soft flags only |
| U9b / U9c | **EXP**, default off, forced by no mode / DEV tooling |

## 8. Work packages (disjoint file ownership) and order

Shared files keep one steward (the DESIGN15 §7 convention); DESIGN12 sends hook patches of a few lines to others.

| WP | Owns | Delivers | Hook patches to | Needs |
|---|---|---|---|---|
| **N1 kernel** | `core/tinynn/**` (incl. `train`), `core/cmd/cuven-nn/**`, the macos-14 step in `.github/workflows/ci.yml` | §3.1–3.2, proofs, `prove`, `verify --rebuild` | — | start now |
| **N2 channel lab** | `core/shaping/train/**`, `core/shaping/channel/solve/**`, `core/cmd/cuven-shaper-train/**`, `core/wg/perf_record_test.go` | solver, exact evaluator, tables, recorder, B-1, selector trainer, scorecard rows | WP-LAB (rows) | start now; export needs N1 |
| **N3 path lab** | `core/pathclass/**`, `core/cmd/{cuven-path-sim,cuven-throttle-train,cuven-path-plan}/**` | simulator rows, R1, classifier, U8 table | clock pin to X2 | start now |
| **N13 twin** | `core/internal/twin/**`, `core/cmd/cuven-twin/**`, build-tagged `*_twin.go` seam files | Twin, calibration | `netpath/quic.go` (WP-HOP), `https3_relay.go` (X4), `tcp_carrier.go` dialer (X3), monotime pin (X2) | spike now |
| **N4 names data** | `core/cmd/cuven-exempt-train/**`, `core/exempt/clean/data/**`, `core/cmd/cuven-licenses/**` | lists, corpora, licence table, generators | — | start now |
| **N5 shaper site** | `core/shaping/*.go`, `core/shaping/{internal,model,channel,meter}/**` (not `solve`), `core/cuventransport/policy.go` | U1 runtime, U5 policies, U10 | `wg/https3.go:227` (X2), `wg/tunnel.go:298` (WP-PQ), `wirepolicy.go` (X6), h2lite (X3), `hy2/dial.go` | wf11/modules; N1, N2 |
| **N6 names site** | `core/exempt/clean/*.go`, `core/exempt/clean/{dga,segment,lookalike}/**`, `core/mobileexempt/**` | U2 | — | wf11/modules; N4 |
| **N7 path site** | `wg/carrier.go`, `carriers.go`, `caches.go`, `throttle_params.go`, new `wg/throttle_{model,sample,report,shadow}.go`; `core/startprior/**` | U3 client, U4, U8 lookup | `carriers_throttle.go` (WP-HOP); `https3.go` stats lines (X2) | wf11/modules; N3 |
| **N10 relay** | new `cuventransport/{relay_shape,path_report}.go`, `cmd/cuven-wg-relay/flags_shape.go` | U6, U3c emitter | `relay_hub.go`, `relay.go` (WP-CHAIN); `https3_relay.go` (X4); `h2_relay.go` (X3); `DataReport` kind (WP-PQ); `shp`, `prs`, `rel` (WP-NEG) | N5; WP-NEG |
| **N11 release** | `core/shaping/release/**` | U7 | `ReleaseSource` in `cover/delay.go`, `cover_relay.go` (WP-CMR) | WP-CMR; N1 |
| **N12 tracker models** | `core/trackerflow/**`, `core/cmd/{cuven-tracker-mine,cuven-cname-crawl}/**` | U9b, U9c | flow-close interface in `core/shield/api.go` (DESIGN13 SEAM), setter in `core/mobile/shield.go` (CORE-INT) | DESIGN13 shield; N1 |
| **N8 modules and mobile** | `core/modules/{kind_shaper,kind_throttle,kind_domainrisk,kind_release,kind_trackerflow}.go` + shared bounds plumbing; `core/mobile/{modules,stats,engine,network}.go` | BoundsVersion 2, caps, proof checks, `Stats`, `SetCarrierPrior`, packages | DESIGN15 hop fields arrive as a hook to `kind_throttle.go` | N5–N7 |
| **N9 app** | `ios/**` (DESIGN12 screens), `README.md` (DESIGN12 paragraphs) | 模型 cards, 诊断 lines, review notes, README and privacy text | — | N8 (stubs first) |

**Order.** **Phase 0 (now, new files only):** N1 (incl. proofs), N2 (solver, evaluator, tables, recorder, B-1), N3
(simulator, R1), N4, N13 spike, N12 tooling. **Phase 1 (after `wf11/modules` merges):** N5 (U1 envelope level, U10),
N6, N7 (U3 a, b, d; R1; U4), N8, N9; the full Twin. **Phase 2 (after DESIGN14 #11 and h2lite, WP-NEG, WP-CMR,
DESIGN13 shield, WP-SEARCH):** U5, N10 (U6, U3c), N11 (U7), U8, N12 (U9b), co-training. Every item lands behind NEG, a
mode, a module version or EXP; a failed experiment falls back to today's behaviour. **Effort:** about 50 ew beyond v1's
N1–N9 (A0+proofs 4.5, U1 3.5, U5 2.5, U6 3, U7 4.5, U10 2, U3 v2 5, U8 3, U2 v2 3, U9 6, Twin 8–10, co-training 2,
plus the relay release).

**Verification** (from `core/`; every WP also runs `gofmt -l .`, `go vet ./...` and once `go test -race -count=1 ./...`):

```sh
go test -race -count=1 ./tinynn/... && go test -run '^$' -fuzz FuzzLoad -fuzztime 60s ./tinynn          # N1, 0 allocs/op
go run ./cmd/cuven-nn prove -all && go run ./cmd/cuven-nn verify --rebuild -all                          # N1 (amd64 + arm64 CI)
go test -count=1 ./shaping/channel/solve/... ./shaping/train/... && go test -race -count=1 ./shaping/... ./cuventransport/...
CUVEN_SHAPER_REPRODUCE=1 go test -run Reproducible ./cmd/cuven-shaper-train && CUVEN_PERF=1 CUVEN_PERF_RECORD=$OUT go test -run Perf ./wg
go test -tags pathsim -count=1 ./pathclass/... && go test -race -count=3 -run 'Carrier|Throttle|Health|Presume|Plan' ./wg ./startprior
CUVEN_PERF=1 CUVEN_PERF_CELLS=udp-policed-2mbit,policed-10mbit-64k,bloat,clean go test -run PerfThrottle -count=1 ./wg
go test -tags twin -count=1 ./internal/twin/... && go run -tags twin ./cmd/cuven-twin -calibrate -cells 24           # N13
go test -race -count=1 ./exempt/... ./mobileexempt ./modules ./mobile ./shaping/release ./trackerflow && go run ./cmd/cuven-module verify
go test -race -count=1 -run 'Shape|PathReport|Interop' ./cuventransport ./wg && go test -tags advlab ./internal/advlab/...
```

N9: Swift typecheck harness (`== done`, no `error:`/`warning:`) and Linux XCTests; arm64 digests, device timing and memory need CI or a device.

## 9. README and privacy text (drafts; figures filled at release)

- **报文大小整形 (replaces the 0.68 sentence):** 「报文大小整形（实验性）先按默认的桶填充选出每个封装的大小，再按一张预先
  算好的随机表把其中一部分再加长（从不变短）。选择只依据默认填充选出的大小和已经发出的大小，不读取封装的真实长度和类型，所以
  按数学构造，它透露的长度信息不会多于默认填充。在我们的合成上行负载上，单个封装真实长度的剩余不确定性由 1.23 比特提高到约
  1.64 比特，代价是上行字节平均多约 4%。这一保证针对封装长度：在原始 UDP 上封装就是线上看到的包；在 HTTPS/3 上多个封装会合进
  一个 QUIC 包，那里的效果是测出来的，不是证明的。它不改变时序、包数和总流量。旧版说明中的 0.68 是两个方向都整形时的数字；
  按实际部署（只整形上行）我们自己的判别器仍能区分（实测值发布时填入）。对真实流量识别系统的效果未经验证。」
- **下行整形（实验性，需服务器支持）:** 「服务器开启后，下行封装按同样的方法加长。旧服务器不支持时显示“未授予”，流量照常。」
- **发送时机（实验性，仅强）:** 「强档原本给每个包随机延迟 0–20 毫秒；开启后改由本机模型在同样的 20 毫秒上限内选择发送时机，
  只依据之前的发送时间和排队情况，不读取包的大小和内容。它是否比随机延迟更能隐藏打字等交互节奏，只用我们自己的分类器测量过。高安全模式
  不使用。」
- **限速检测:** v1's sentence, plus 「服务器支持时会在已有填充字节中附带它自己的下行丢包统计，不增加报文，也不记录日志。诊断
  页显示本次连接中判别结果与实测结果是否一致，只在内存中。」
- **追踪器 (with DESIGN13's report):** 「“疑似未列出的追踪连接”是本机模型按连接形态估计的次数，不拦截任何连接，不记录域名；
  它会有误报。」
- **本机统计:** 「“长度不确定性”按 12 级长度在本机统计，仅为本机统计，不代表对抗真实识别系统的效果。」
- **域名风险 / 起步选择:** v1's sentences unchanged in substance (characters only, misses and false flags, only unchecks and
  asks / six counts with no names, addresses or times, counting, not a neural network; the latter needs owner approval).
- **General statement (beside every model sentence):** 「以上模型和表格都在本机运行，只用合成或仿真数据训练和评测，输入只在
  内存中、随隧道关闭清除，不发送任何统计；这些结果不能证明它们能对抗真实的流量识别系统或运营商设备。」
- **Never write:** undetectable, "proves privacy against censors", "first VPN to …". Novelty stays in design documents.

---

## Errata W0 (2026-12-02, ROADMAP16 wave W0, branch `wf16/w1-w0-contracts`)

ROADMAP16 §1 and `core/REGISTRY.md` win where they disagree with this design. File:line anchors below are re-based on
the W0 head `dd4623b` (stage 11 `9827cba` plus W0); every anchor of this document not listed here was checked and still points
at the same code.

**E1. Anchors re-based.**

| In the text | Now | What |
|---|---|---|
| `wg/tunnel.go:298` (§2, U1, U5, N5) | `wg/tunnel.go:317` | `udpCodec.WithSizePolicy` on raw UDP |
| `relay.go:588` | `cuventransport/relay.go:588` (unchanged) | the relay's raw UDP seal |
| `mobile/engine.go:412` (`selectSizePolicy`) | `mobile/engine.go:502` | |
| `relay_hub.go:158, 168` (U6) | `cuventransport/relay_hub.go:166, 176` | `SealLimit` downstream |
| `carriers_throttle.go:148-215` (U3: `assess` … `closeWindow`) | `wg/carriers_throttle.go:154-221` (`healthConfig.assess` at `:154`) | |
| `carriers_throttle.go:244-253` and `:101` (U4) | `:250-259` and `:106` | |
| `clean.go:393-395` (U2: the discarded load failure) | `exempt/clean/clean.go:398-399` (`builtinLists`: `model, _ := dga.Default()`) | stage 11 moved the lists behind modules |

**E2. Registry values and decisions that change this text.**
- Module slots (`core/REGISTRY.md` §7): `shaper` order 10, cap 56 KiB; `domain-risk` 20, app only; `throttle` 40,
  32 KiB; `release` 100, 8 KiB; `trackerflow` 110, 128 KiB. **`tracker-core`'s cap is 1024 KiB**, not 128 (§3.3), and
  that module is D13-MODULE's. Kinds self-register from their kind file's `init`; nobody but N8 edits `definitions`,
  `moduleOrder` or `fixedComponents`. `builtinVersion` is per definition since W0 (1 for all four today); a package at
  or below it is refused as the built-in. A failed module's status stays `fallback`, now with a `reason` (the
  refusal's code). One `kind_throttle.go` with optional fields (minLost, plan, classifier; DESIGN15's hop parameters);
  `kind_throttle2.go` is dropped.
- NEG bits: `shp` = 11 (U6), `prs` = 12 (U3c), `rel` = 13 (U7). U3c's "request flag inside the padding" is replaced by
  envelope kind 7 `DataReport` (a Data envelope whose padding holds one TLV, both directions, only after `prs`).
- Label `cuven/shape` (U6's shared trajectory seed) is reserved; it runs only on HTTPS carriers (raw UDP has no
  exporter).
- U9b's hook landed in `core/shield/api.go`: the shield hands a `FlowObserver` a `*FlowVerdict` at the verdict
  (per-session keyed flow and name hashes, decision, service id, ≤ 64 hashed name features, first-flight size, time)
  and a `*FlowClose` when the flow ends (first flights both ways, bytes, packets, exchanges, duration, how it ended).
  Integers only; the pointers are valid during the call; a panicking observer is disabled for the session, never the
  shield. The setter is CORE-INT's (`core/mobile/shield.go`).
- Ledgers: DESIGN12's memory line 0.5 MiB; CPU 0.3 µs per packet at 平衡 (U1 0.15, U10 0.02).
- The simulator is **Cuven Sim** (`core/internal/sim`, tag `sim`); "Twin" means only D14-P3 shape T. Item ids carry
  the prefix: D12-U1…U10, D12-F1…F8; the re-tuned throttle rule is TR1; §3.3's "DESIGN13 G4" means D13-G10.
- README:362 (the 0.68 sentence) stays this design's (§9); DESIGN15 drops its rewrite.
