# SESSIONS: how the parallel sessions build ROADMAP16

The owner approved ten parallel sessions (2026-12-02), and wants the whole roadmap, W0–W6, as fast as possible.
Each session owns one **track**: a disjoint set of files and packages, taken from the steward table in ROADMAP16 §1.2.
The **lead** session integrates everything into the development branch and ships it.

- Lead session: `session_01GV2vmLUzCQXmAc3C5UbsNH`.
- Development branch: `claude/gifted-franklin-llf8cc` (pull request #3).

## Read first (in this directory)

- `PRINCIPLES.md`: build in-house, effect over effort, push to the limit, and the non-negotiables.
- `DECISIONS.md`: the owner's binding answers.
  - Every recommendation in ROADMAP16 §3 is accepted.
  - Resources: only VPS network changes (R-06, R-07) and Cloudflare R2 (R-10). There are no lab devices, no Mac and
    no second relay.
  - The module source stays on GitHub.
- `ROADMAP16.md`: §0, all of §1 (binding decisions, steward table, registries, ledgers), and every wave that names
  your packages.
- Your design document(s): `DESIGN12-neural.md`, `DESIGN13-privacy.md`, `DESIGN14-antidpi.md`,
  `DESIGN15-protocols.md`.
- `SPEC11-app.md` for the module system and the app. `BRIEF8.md` for the product rules and the report format.
  - Its scratchpad tooling paths do not exist in your container. Use `tools/swiftcheck` instead.
- `core/REGISTRY.md` (landed in W0): every wire constant, label, kind, bit, patch number, module slot and budget.
  - Use a reserved entry and flip it to landed in the same commit, or `TestRegistryUnique` / `TestLabelsRegistered`
    fail.

## Rules

1. **Ownership.**
   - Edit only the files your track owns (below), plus new files inside your own new directories.
   - A change you need in another track's file is a **hook**: the minimal lines, as a separate commit whose subject
     starts with `Hook (<file>):`, listed in your READY message. The lead routes it to the owning track or applies it.
   - Never reformat or refactor other tracks' files.
2. **Git.**
   - Work on your outcome branch (`claude/r16-<track>`).
   - Bring in the lead's integration with `git fetch origin claude/gifted-franklin-llf8cc && git merge --no-edit FETCH_HEAD`.
     Do this at least after every MERGED message from the lead.
   - Never rebase or force-push.
   - No tags, releases or PRs, and no Actions re-runs.
   - Every commit carries your session's attribution trailers.
   - Never commit secrets, captures of anyone's real traffic, or GPL / non-commercial third-party data
     (DESIGN13 licence rules).
3. **Go.**
   - Go is vendored: `cd core && go build ./...` works offline.
   - After changing `go.mod`, run `go mod vendor`. Never hand-edit `core/vendor`; the lead regenerates it at each merge.
   - Before every READY:
     - `gofmt -l` (non-vendor) prints nothing;
     - `go vet ./...` passes;
     - `go test -race -count=1` passes on the touched packages, then once on `./...`;
     - new parsers are fuzzed for 60 s;
     - the package's oracle or benchmark meets its ROADMAP16 §1.7 budget line.
4. **Swift.**
   - Only the **app** track edits `ios/**`; the lead keeps `PrivacyView.swift`'s text.
   - Other tracks describe UI needs in `docs/roadmap/handoff/<track>.md` on their branch: screens, copy in Chinese,
     data fields and the Go API.
   - The app track checks with `tools/swiftcheck`; see its README.
5. **Quality.**
   - Before each READY, have an independent subagent review your diff adversarially: correctness, the
     non-negotiables, tests that fail without the change, honest claims. Fix what it confirms.
   - Device-only and field-only gates cannot run anywhere here. Ship those features off or 实验性, and list the gate
     as not run.
6. **Milestones, not one big branch.**
   - Push and report every package, or small group of packages, as soon as it is green.
   - Send the lead a message (`send_message` to the lead session) in this form:
     `READY <track> <branch>@<sha>: <packages>; tests: <summary>; hooks: <files → owning track>; handoff: <path or none>; not run: <device gates>`.
   - The lead answers `MERGED <sha>` or `CHANGES <findings>`. On `CHANGES`, fix the findings and send READY again.
7. **Order.**
   - Follow the waves of ROADMAP16 for your packages: W2 items first, then W3, W4, W5, W6.
   - If a prerequisite from another track has not landed yet, build the parts that do not need it, behind a build tag
     or a no-op seam, and report what is waiting.
   - Ask the lead (`send_message`) when a decision is unclear. Do not ask the owner.
8. **Done.** Your track is done when every package is merged, or is reported as blocked with the reason.
   - Then send `DONE <track>` with a list of what is on, what is 实验性, and what was not run.

## Already in flight in the lead session (do not duplicate; build on it once merged)

- **W1** (lead workflow):
  - the shaper interim floor in `core/shaping/neural.go`;
  - the relay decoy warning in `cmd/cuven-wg-relay/main.go`;
  - the first-party no-log AST test;
  - `PrivacyInfo.xcprivacy`;
  - `scripts/privacy-gate.sh`;
  - the extension DNS truth and memory stats (`ios/Tunnel`, `ios/Shared`, `core/mobile/stats.go`);
  - UI hardening H2–H5, H9, H12;
  - the README 0.68 correction.
- **Background lanes:** none. The six packages first planned here were handed to tracks on 2026-12-02:
  - N1 `core/tinynn` → **shape**;
  - WP-LAB `core/internal/advlab` core → **wire**;
  - X3 `core/h2lite` codec → **edge**;
  - N3 `core/pathclass` → **decide**;
  - X0 fingerprint/probe suites and personas → **hs**;
  - D13-LAB `core/internal/trackerlab` (including the first project-authored tracker catalogue, which feeds
    **shield**'s tracker-core v1) → **tlab**.

## Tracks

| Track | Branch | Packages | Owns |
|---|---|---|---|
| **hs**: anti-DPI handshake | `claude/r16-hs` | D14 X0 (fingerprint/probe suites, Chromium captures labelled Chromium, `testdata/personas`), X1 (personas, `cuventls` fork), X2 (quic-go patches 7–9, 11, 12, 13, 14, 16; also patch 15 for D15-I14 on request from **agile**), X6 (P5a wire policy, assigned by the lead after patches 11 and 12; X7 P6 rotation stays with **edge**, which built its core, and uses hs's patch 12), X10 (`fingerprint` kind), X11 (bootstrap R1, research-gated), the D14-P9 spike (paper only: no Xcode here) | `core/chrometls/**`, `core/third_party/cuventls/**`, `core/third_party/quic-go/**` + `CUVEN.md`, `wg/https3.go`, `cuventransport/connect_udp.go`, `cuvenenroll/enrollclient/dial.go`, the dial lines of `speedtest/relay.go`, `modules/kind_fingerprint.go`, `modules/packages/fingerprint-*`, `core/internal/advlab/{fingerprint,probe}/**`, `cmd/{cuven-fpc,cuven-probe}/**`, `core/testdata/personas/**`, `wg/bootstrap_h3.go`, `cuventransport/bootstrap_relay.go` |
| **edge**: anti-DPI relay and TCP | `claude/r16-edge` | D14 X3 (the `core/h2lite` codec, then its wiring), X4 Mirage (P3 compat and strict, shape T only behind a flag: R-08 is not provided), X5 (P4a–c relay normalization, padding certificates), X8 ackthin (P7), P5c, P6 rotation (with hooks into **agile**'s arbiter) | `wg/tcp_carrier.go`, `cuventransport/{h2_carrier,h2_relay}.go`, `cuvenenroll/enrollclient/client.go`, `cuventransport/{decoy,https3_relay,https_relay,replay}.go`, `cmd/cuven-wg-relay/{main,cert}.go`, `core/internal/ackthin/**`, `core/h2lite/**` |
| **shield**: privacy connection layer | `claude/r16-shield` | D13-GATE (steward of `shield/api.go`), D13-NAMES (tlshello incl. `extensions.go`), D13-QUICINIT, D13-CORE-INT, D13-MODULE (`tracker-core`), C7, C9, the report core (counts, the D-12 ring), the per-flow sketch (decision 24) | `core/shield/**`, `core/internal/tlshello/**`, `core/internal/quicinitial/**`, `core/exempt/director.go`, `core/mobile/shield.go` (new), `modules/kind_tracker.go`, `modules/packages/tracker-core-*` |
| **dns**: privacy resolver | `claude/r16-dns` | D13 resolver RS1–RS5 (Go), `core/doh`, C8 steering, C10 accept-and-drop (EXP), the rebinding guard, the C6 DNS path probe, RFC 9462 discovery, the DNS-over-TCP terminator | `core/doh/**`, `core/resolver/**` (new), plus the resolver files named by DESIGN13 outside `shield` |
| **tlab**: tracker lab, KTX, names data | `claude/r16-tlab` | D13-LAB (from the start, incl. the first tracker catalogue for **shield**), D13-KTX Go side (`export_v2.go`, `delta.go`), D12 N12 (`core/trackerflow`, `cuven-tracker-mine`, `cuven-cname-crawl`), N4 names data | `core/internal/trackerlab/**`, `cmd/cuven-tracker-*/**`, `core/testdata/trackerlab/**`, `modules/{export_v2,delta}.go`, `core/trackerflow/**`, `cmd/cuven-tracker-mine/**`, `cmd/cuven-cname-crawl/**`, `cmd/cuven-exempt-train/**`, `exempt/clean/data/**`, `cmd/cuven-licenses/**` |
| **shape**: neural shaping | `claude/r16-shape` | D12 N1 (`core/tinynn` from the start; moves `detmath` to `core/internal/detmath`), N2 channel lab, N5 (U1 provable tables replacing the interim floor in W3; U5), N6 (`internal/namefeat`, domain-risk models), N10 relay shaping (U6, the U3c emitter), N11 release timing (U7) | `core/tinynn/**`, `cmd/cuven-nn/**`, `core/internal/detmath`, `core/shaping/**` (incl. `train`, `channel/solve`, `release`), `cmd/cuven-shaper-train/**`, `wg/{perf_record_test,memory_tun}.go`, `cuventransport/policy.go`, `hy2/dial.go`, `core/internal/namefeat/**`, `core/mobileexempt/**`, `core/exempt/clean/**` (not `data`), `cuventransport/{relay_shape,path_report}.go`, `cmd/cuven-wg-relay/flags_shape.go` |
| **decide**: neural decisions and the module core | `claude/r16-decide` | D12 N3 (`core/pathclass` from the start), N7 (start priors), N8/N8a (module caps, BoundsVersion 2, seq anti-rollback, `kind_throttle` optional fields, the steward of the engine slots), N13 Sim (spike, then rows), U3 classifier, U4 priors (Go side), U8 remedy table | `core/pathclass/**`, `cmd/{cuven-path-sim,cuven-throttle-train,cuven-path-plan}/**`, `wg/{carrier,carriers,caches,throttle_params}.go`, `core/startprior/**`, `core/modules/**` (not the other tracks' kind files), `modules/kind_guard.go`, `modules/kind_throttle.go`, `core/mobilemodules/**`, `core/mobile/{engine,stats,modules,network}.go`, `core/internal/sim/**`, `cmd/cuven-sim/**`, `*_sim.go` seams |
| **wire**: protocol wire | `claude/r16-wire` | D15 WP-NEG, WP-LAB (the Adversary Lab core: trace, capture, classify, emulate, scorecard; tag `advlab`), WP-PQ (I12a, I12b; the formal model in CI), WP-CHAIN (experimental only: R-09 is not provided; in-process multi-relay tests), WP-BULLETIN (R2 path built, not default), WP-OPS (installer switches for R-06, R-07, R-10) | `cuventransport/{features,features_test,routes,codec,envelope_v3,keyring,relay,relay_hub}.go`, `cmd/cuven-wg-relay/flags.go`, `wg/tunnel.go`, `core/bulletin/**`, `scripts/vps/**`, `core/internal/advlab/{trace,capture,classify,emulate,scorecard}/**`, `cmd/cuven-advlab/**` |
| **agile**: cover, hopping, openings | `claude/r16-agile` | D15 WP-CMR (machine interpreter, built-in v1, golden traces), WP-HOP (the one carrier-change arbiter, I8 endpoint hopping), WP-OPEN (the one opening scheduler: morph, coalescing, I2), WP-SELFCHECK (I7 stays unbuilt per D-02's default unless the lead says otherwise; its stats plumbing is fine), WP-KINDS, WP-SEARCH, WP-CC (D15-I14, Go side) | `core/cover/**`, `wg/obfuscation.go`, `cuventransport/{cover_relay,cover_codec,flight}.go`, `netpath/quic.go`, `wg/carriers_{throttle,supervise,race}.go`, `wg/opening*.go`, `wg/bind.go`, `wg/stats.go`, `modules/kind_{covermachine,flight,selfcheck}.go` |
| **app**: everything in `ios/` | `claude/r16-app` | UIS (every `ios/App` file), D13-EXT (provider wiring for shield, resolver, report, KTX), KTX Swift (`ModuleTransfer.swift`), WP-APP (实验性功能 page, 对比测试, `core/mobile/experimental.go`), the 隐私报告 UI, N9 (AdaptiveTransportSelector, U4), H6, H7 and H11 after their gates, and every UI handoff from other tracks; follows VISUAL11 and the SPEC11 quality bar | `ios/**` except `PrivacyView.swift`, `core/mobile/experimental.go` |

**Lead only:**
- integration, reviews and releases;
- `.github/workflows/ci.yml`, `scripts/build-core.sh`, `project.yml`, `core/go.mod`, `go.sum` and `core/vendor/**`;
- `README.md`, `modules/README.md`, `PrivacyView.swift` text, `dataNotices`, `OpenSourceLicenses.json`;
- `core/REGISTRY.md` ledgers (§1.7; tracks flip their own registry rows).

A file not listed belongs to the first track that needs it. Say so in your READY message, and the lead confirms.

**Confirmed claims (lead):**
- wire: `wg/carriers_udp.go`, `wg/negotiate_test.go`, `wg/pq_raw_test.go`, `wg/tunnel_cc.go` (D17-E4), `wg/relay_cost_test.go` (A6a), `wg/cc_lab_test.go` (E6).
- wire: `core/cuvenenroll/store/**` and `core/pqpsk/**` (WP-PQ's root helper; DESIGN19 PRIV-2), `scripts/release/**` (PRIV-4), `core/internal/gctune/**` and `core/mobile/gcarm.go` (COST-B), `wg/address_race.go` (REL-A).
- edge: `wg/ackthin_perf_test.go`.
- hs: `enrollclient/persona_test.go`, `speedtest/persona_test.go`, `wg/https3_persona_test.go`,
  `cuventransport/wirepolicy{,_test}.go`, `wg/wireshape.go`.
- shield: `mobile/shield_test.go`, `modules/kind_tracker_test.go`.
- dns: `core/tunnel/tunneltest/**`, `core/doh/dohtest/**`, `core/tunnel/{relay,tunnel}.go` (D17-A2b), `core/mobile/dialfirst{,_test}.go`.
- decide: `wg/throttle_calib_test.go`, `wg/throttle_shadow{,_test}.go`, `wg/caches_prior_test.go`, `mobile/prior{,_test}.go`,
  `cmd/cuven-throttle-train/**`, and the sim seams `netpath/quic_sim.go`, `cuventransport/https_relay_sim.go`, `wg/tunnel_sim.go`.
- agile: `core/netpath/socket.go`, `core/netpath/{release,hop,hop_test}.go`, `core/cover/search/**`,
  `cmd/cuven-machine-train/**`, `core/internal/cc/**` (DESIGN17 E3).
- shape: `cmd/cuven-names-train/**`.
- tlab: `core/modules/ktx_test.go`.
- edge: `core/internal/synedit/**` (DESIGN17 A5), `wg/rotate_perf_test.go`, `wg/perf_helpers_test.go` (shared test helper; others change it with a Hook).
- decide: `core/mobile/ccauto{,_test}.go` (DESIGN17 E5).
- hs: `wg/https3_cc{,_test}.go` (DESIGN17 E7, the HTTPS/3 carrier's upload controller).
- app: `core/mobile/experimental_tunnelcc.go` (the 隧道拥塞控制 row, beside `experimental.go`).
- shield: DESIGN19 PRIV-3 泄漏自检, core and lab half (pulled forward from Phase C so the track does not idle; the app
  half, its screen and the owner's device runs stay with app): `core/leakcheck/**` (new), `core/mobile/leakcheck.go`
  (new), `cuventransport/leak_witness.go` (new; the route is registered in wire's `routes.go` by a `Hook (routes.go):`
  commit) and `core/internal/fieldlab/leak/**` (the Linux-client leak rows).
- shield: DESIGN19 LOSSY-1's codec, `core/internal/fec/**` (new), and the loss cells `core/internal/fieldlab/loss/**`; wire integrates it
  into the envelope (sequence number, ARQ, NEG bit, envelope kind, TLV, ledger row).
- DESIGN18 W7 (fieldlab): shape `core/internal/fieldlab/**` (runner, versions, scorecard) except `fieldlab/speed/**` (dns), `fieldlab/privacy/**` + `fieldlab/configs/**` (tlab), `fieldlab/classify/**` (decide) and `fieldlab/fet/**` (shield).
- Lead-owned `tools/swiftcheck` stub lines that a track's feature needs may arrive inside the feature commit when they are
  signature stubs only (accepted for app 3f8a303); anything more is a `Hook (<file>):` commit.
- tlab's branch is merged into the development branch with `git merge --squash` (its early history holds test strings
  that the content rules below forbid). Keep merging the development branch into yours as usual; never rewrite history.

## Session ids (for send_message)

| Track | Session |
|---|---|
| lead | session_01GV2vmLUzCQXmAc3C5UbsNH |
| hs | session_01GV2vmHmubWDhcZ5qgu8o8Y |
| edge | session_01GV2vmH7LsSVfzk1vE44TPc |
| shield | session_01GV2vmMFug2wWAqiu63NCYd |
| dns | session_01GV2vmK2YT5gTBzDTj8mCHu |
| tlab | session_01GV2vmM3jSZuMA5SX6jxk49 |
| shape | session_01GV2vmHm4ko6HdppRtRx77F |
| decide | session_01GV2vmJzF32RCeyLCxuW8zg |
| wire | session_01GV2vmJo172WAB8YKMvbk1R |
| agile | session_01GV2vmJp8adbTwNv3cvmwaE |
| app | session_01GV2vmKVDZkfr1zcjzcfuBw |

Reviewers (owner-approved 2026-12-03, review only; protocol in `REVIEWERS.md`; they report to the lead, never to tracks):

| Reviewer | Session |
|---|---|
| R1 | session_01GV2vmL1JZk2c29rNDWM2bf |
| R2 | session_01GV2vmLgsZyssSf2UsvsLTq |
| R3 | session_01GV2vmLvMvqhR5sAMr3ixzG |
| R4 | session_01GV2vmJeAo4HvLpa3DQn2Wc |
| R5 | session_01GV2vmJWYubE3NHFj4Ye2TL |

Tracks talk to each other only through the lead.

## Content you must not write (lesson from tlab, 2026-12-02)

Some output is blocked by the content filter, and the session's turn then fails. Avoid these:

- **Lists, fixtures or tests that pair real brand or company names with look-alike, typo or homoglyph variants of
  their domains.** These are phishing-shaped strings.
  - Test look-alike logic algorithmically: skeleton properties, with code-point tables built at test time.
  - For end-to-end cases, use only fictional names under reserved TLDs (`.test`, `.example`, `.invalid`).
- **Code, tests or data that generate domain names.** This covers DGA-style, random-label and spoof generators, and
  includes generators meant for evaluation. They read as malware components.
  - Evaluate detectors on the existing corpora (eval5) and on real, curated entries instead.
- **Long verbatim third-party texts**, such as full licence texts or Unicode data files. Reference them by SPDX id and
  URL, or fetch them at build or test time.
- If a turn fails with "Output blocked by content filtering policy", do not retry the same output. Change the approach
  and tell the lead.
