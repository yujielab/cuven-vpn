# DESIGN18: Solomon against the field (proposal, awaiting the owner)

Status: **approved by the owner on 2026-12-03, with one change (§5).** Work starts after ROADMAP16 W0–W6 and DESIGN17
finish and the final IPA ships.

Owner decisions (2026-12-03):
1. **The field:** all of §1, as proposed.
2. **Where it runs:** only locally, in the session containers. There is no CI job. The `fieldlab` runner fetches the
   pinned releases itself, the way a developer would. Each session that runs cells reports its figures, with the
   commit, the versions and the machine, to the lead, who merges them into the table. `versions.txt` still pins every
   binary by version and SHA-256. If a container's network refuses a release download, that is asked for as an
   environment change, not routed around.
3. **Publishing:** the full table goes in README 「与其他协议对比」 with leads, ties and losses, each with its reason
   and its method.
4. **Reading 碾压:** win every axis we can win, on measured figures, and take the best trade-off, stated honestly,
   where two axes conflict.


**Started early (owner, 2026-12-03 18:55 SGT): W7 begins now with the idle sessions, in parallel with the integration.**

**Owner, 2026-12-03 19:00 SGT: release downloads allowed.** Session containers may download pinned GitHub release assets, such as NaiveProxy's prebuilt client, which can't be built through the Go module proxy. GitHub scopes access per session, so a container that gets the asset runs the cells that need it, and dns's container can.
  - Every binary is still pinned by version and SHA-256 and never committed.
  - The Go implementations may also be built from tagged source through the Go module proxy, pinned by sum.golang.org.
- shape builds `core/internal/fieldlab` (the runner, the pinned versions and the scorecard).
- dns builds the speed and connect cells.
- tlab writes the competitor configurations and the privacy and fail-closed rows.
- wire reviews the conventions when it is free. hs, edge and decide add the fingerprint, probe and classifier cells later.
- Results come back to the lead cell by cell. Nothing is claimed in the README before §0's rule is met.

## 0. The ask and how we answer it

The owner, 2026-12-03: 「我要让Solomon协议全方位碾压市面上的所有竞品和协议。」 The owner wants Solomon to beat every competing
product and protocol, in every respect.

We answer it under PRINCIPLES and A7e, which do not change:
- **Measure first.** No claim of a lead comes from reading a competitor's documentation or marketing.
- **Claim a lead only where a cell shows one.** That means the 95 % intervals don't overlap, over at least 10 runs.
- **Publish where we lose,** with the reason.
- **Some axes trade against each other.** Two examples:
  - Hysteria 2's Brutal sender keeps its rate under 10 % loss because it ignores loss. That same behaviour is a
    fingerprint: wire's FOCI cell found that an unresponsive sender stands out (DESIGN17 E6).
  - Bare kernel WireGuard has less overhead than any obfuscated carrier on a clean line.

  On such axes the goal is the best point on the trade-off, stated as such, not a fake win on both sides.

So the plan has three stages:
1. **Build the matrix (W7).** Every competitor runs in our own lab against the same paths, probes and classifiers as
   Solomon.
2. **Close the gaps the matrix shows (W8).** Use the DESIGN12–17 items still off, plus new items where needed. Field
   A/B decides promotion (D-31).
3. **Publish the table.** Each row says where we lead, where we tie and where we lose, and why.

## 1. The field

| Protocol | Implementation we run (lab only, never linked into the app) | Why it is in |
|---|---|---|
| WireGuard | kernel module and wireguard-go | the base we encapsulate; the speed reference |
| AmneziaWG | amneziawg-go | WireGuard with junk packets and header changes; the closest obfuscated WireGuard |
| Hysteria 2 | the official server and client (apernet/hysteria) | QUIC with Brutal; the speed leader on lossy lines; we already speak it |
| TUIC v5 | sing-box | QUIC proxy with BBR/NewReno; 0-RTT |
| VLESS + REALITY (Vision) | Xray-core | TLS-over-TCP with a borrowed real site; the active-probe reference |
| Trojan | sing-box | TLS with a fallback site |
| Shadowsocks 2022 | sing-box | the fully-encrypted reference for the GFW's entropy rule |
| NaiveProxy | naive (Chromium's network stack) plus caddy forwardproxy | a real browser fingerprint; the TLS/H2 fingerprint reference |
| Proton VPN Stealth | the open client's documented behaviour only (no server is public) | the commercial reference; documented rows only, labelled as such |

Binaries are pinned by version and SHA-256 in `core/internal/fieldlab/versions.txt`. They are fetched only by the lab
runner, in session containers (never in CI or the app build), and run as separate processes. They are never vendored, linked or shipped. Their licences (several are GPL) don't
reach the app, because we only run them.

## 2. The matrix

Every cell has a named metric, a path, n ≥ 10 runs, our figure, each competitor's figure and a 95 % interval. Cells
reuse `internal/advlab` (trace, emulate, classify, probe, scorecard), `internal/sim` and wire's E6 controller lab. New
code goes in one package, `core/internal/fieldlab` (build tag `fieldlab`), which drives external processes over veth
pairs in a network namespace on Linux.

### 2.1 Speed (both directions)

Paths, from `advlab/emulate`:
- clean: 20, 100 and 500 Mbit/s at 20, 80 and 200 ms RTT;
- random loss: 1, 3 and 10 %;
- bufferbloat: a 1 s FIFO;
- a token-bucket policer at 10 Mbit/s;
- a UDP-only and a QUIC-only throttle (the thr7-exp cells);
- a Wi-Fi↔cellular change: address change plus a 2 s blackout.

Metrics:
- bulk goodput;
- page load: 50 hosts with 1–200 KB each, the dns harness's page model;
- working latency: RPM, the round trips per minute under load;
- connect time, cold and warm;
- time to recover after the path change;
- the fairness share against one CUBIC flow (Jain's index).

### 2.2 Being blocked

- **Passive classifiers:** `advlab/classify`'s battery: CUMUL, burst features, is-VPN, the opening-sequence set; AUC
  with bootstrap intervals, per protocol, against a browser baseline.
- **The fully-encrypted heuristic:** the published GFW rule from USENIX Security 2023 (popcount, printable share, first
  bytes), applied to first packets.
- **Fingerprints:** TLS ClientHello and QUIC Initial against the browser population in `advlab/fingerprint`
  (JA4-style).
- **Active probes:** `advlab/probe`'s suite (replay, malformed, partial, timing) against each server. Parity with the
  site it claims to be.
- **Loss response:** FOCI, as in E6. Does the sender react to loss like a browser's?
- **TLS-in-TLS:** the encapsulated-handshake detector against Trojan, VLESS, Naive and Solomon's TCP carrier.
- **Survival:** time to a working tunnel when UDP is blocked, when QUIC is throttled, and when the server's address is
  probed and then blocked.

### 2.3 Privacy and fail-closed

From each project's source and default configuration, checked by running it:
- what the client and server log or persist;
- leaks: DNS, IPv6, before unlock, during a network change;
- metadata: SNI, a stable identifier, the timing of its keepalive;
- post-quantum: in the key exchange and in forward secrecy;
- whether the client can be told to stay closed when the tunnel drops.

Rows we can only read, not run, are marked 「依据文档」.

### 2.4 Cost

The Go cores (ours, wireguard-go, sing-box, Xray-core, hysteria) run in-process benchmarks in the same container:
- CPU time per GB, both directions;
- peak and steady memory;
- wake-ups per idle hour, from goroutine timers.

The NE memory limit (50 MB on iOS) is the line every row is read against. Device readings come from the owner's iPhone
gates for Solomon only, labelled as such.

## 3. What we expect (to be replaced by measurements)

Written down now so the measured table can show where we were wrong:
- **Likely leads:**
  - the active-probe and fingerprint cells: persona, Mirage, decoy parity;
  - survival under QUIC throttling: the arbiter and the TCP carrier;
  - privacy and fail-closed rows;
  - post-quantum.
- **Likely ties:** page load against TUIC and Hysteria 2 on clean lines; connect time with 0-RTT.
- **Likely losses:**
  - raw goodput against bare WireGuard on clean lines: carrier overhead;
  - goodput against Hysteria 2 Brutal at 10 % loss: Brutal ignores loss;
  - TLS fingerprint against NaiveProxy: Naive is Chrome;
  - CPU per GB against kernel WireGuard.

## 4. Closing the gaps (W8)

A gap only gets work once a cell shows it. Candidates by likely gap:

| Gap | Candidate | Cost and risk |
|---|---|---|
| goodput under random loss | BBRv3 past its gate (E3); the breaker (I14); 自动 (E5); a loss-tolerant sender that still answers loss the way a browser does (a new item; must pass FOCI) | detectability if it ignores loss |
| clean-line goodput and CPU | GSO/GRO batching in the relay and the extension; fewer copies on the DATAGRAM path (X-items in DESIGN15) | NE memory |
| page load | the forwarder cap (done); dial-first (A2b); connection reuse in the TCP carrier | none new |
| fingerprint against Naive | persona coverage of the iOS browser population (hs); stage B on by default after X9 | the device gate |
| survival when blocked | endpoint hopping (I8), chain mode (I13), the bulletin | the relay operator's setup |

Each gap item ships 实验性 and off, gets a field A/B (ROADMAP16 §4) and turns on only on the owner's decision (D-31).

## 5. Owner decisions (asked 2026-12-03; answered at the top)

1. **Approve the field list in §1,** or add to it or cut it.
2. **Approve running third-party binaries in a lab-only CI job.** The job is manual or weekly, not on every push; it
   fetches pinned releases from GitHub. *Answered: no CI job; session containers only.*
3. **Approve the claims policy:** publish the full table in README 「与其他协议对比」 with losses, or keep it internal.
4. **Agree that "beat everything" is read as "the best measured point on every axis we can win, and an honest
   trade-off where two axes conflict"**, not as forcing wins we can't show.

## 6. Sessions

- **wire:** the `fieldlab` package, the runner (local, in session containers) and the scorecard, extending E6.
- **hs:** fingerprints.
- **edge:** probes and TLS-in-TLS.
- **agile:** controllers.
- **dns:** the page-load model.
- **decide:** the classifiers.
- **R1–R5:** each cell's method gets the same review as code: is the comparison fair, and are competitors configured
  as their own documentation recommends?
- **The lead:** owns the table and the README text.
