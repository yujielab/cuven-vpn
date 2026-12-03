# Lead resume note: pause 2026-12-03 ~06:00 UTC (14:00 SGT), resume 03:41 SGT (2026-12-03 19:41 UTC)

The owner paused all sessions. Every track and reviewer was told to push work in progress and stop. On resume, the
lead sends each session a resume message and re-sends any review request that was dropped.

## Owner directive for after the pause (2026-12-03, during the pause)

「等休息结束后我要让Solomon协议全方位碾压市面上的所有竞品和协议。」 After the pause the owner wants the Solomon protocol to beat every competing product and protocol on the market, in every respect.

Plan to propose on resume, before building anything new:
1. **Finish the integration in flight first.** Remaining merges: decide, agile, tlab, app a5e10af, edge ce690ff7, wire f12bdcf and shield 0d80255. Then the two CI failures above. Then patch 19/20 and BBRv3 wiring.
2. **A competitive benchmark matrix (an extension of the A7/E6 lab).**
   - Protocols: Solomon in each mode, against bare WireGuard, Hysteria 2, TUIC v5, VLESS+REALITY (Vision), Trojan, Shadowsocks-2022, NaiveProxy, AmneziaWG, and the Proton Stealth/Accelerator behaviour as documented.
   - Axes:
     - goodput and probe latency on clean, lossy, policed and bloated paths, both directions;
     - carrier QUIC throttling (thr7-exp cells);
     - DPI and active-probe resistance (advlab fingerprint/probe, FOCI loss-response, the encapsulated-handshake test);
     - privacy (what is logged or persisted, metadata exposure);
     - resource cost (NE memory and CPU per packet, battery proxy);
     - fail-closed behaviour.
   - Every comparison comes from in-house measurement with honest claims (PRINCIPLES, A7e). We claim a lead only where a cell shows one, and say where we lose.
3. **Close the gaps the matrix shows.** Use DESIGN17 E-items and the D12–D15 items still off. Then field A/B before any default-on, as D-31 requires.

The proposal goes to the owner for approval before a new wave starts.

## Dev branch

`claude/gifted-franklin-llf8cc`, at the commit that adds this note (after 576d7b3).

**Merged:**
- W0 and W1;
- app up to d18489f;
- dns up to ae0dafa: dial-first 实验性 and off, cap 96, the A7b grid;
- shape up to d76d7e5: the floor inside Provable, U6 flags;
- wire up to 1283d4d: WP-NEG, WP-PQ with PQ_PSK_GATE=0, E4, A1h, A6a, the E6 lab;
- shield up to 689c566, its first landing;
- hs up to a982215: personas, patches 9–16, stage B behind cuvenstageb;
- edge up to b4f195b: h2lite, Twin, Mirage, persona, X7, synedit.

**Not merged yet:**
- decide: mode 1 → Provable, ccauto, the TunnelCC wiring;
- agile: bbr3, ThrottleView, the CMR fixes, the E4/hop flags;
- tlab: KTX.

**CI:**
- **FAILED during the pause: iOS on 3908bf6, ExperimentalTests.testDayNumbersAreConsecutiveAcrossDaylightSaving.**
  - This is app's test of the A7d day numbering, and it is probably time-zone dependent on the runner.
  - The log is in the scratchpad: ios-fail.log.
  - On resume: route it to app first thing. Fix the test or the code without loosening it, then confirm on the next dev run.
  - Also: on e149942, iOS instead failed `SpeedTestModelTests.testAFullTestRunsThePhasesInOrder`, and the DST test passed there. Both look timing- or clock-dependent on the runner. app must make both deterministic, e.g. VirtualClock and a fixed TimeZone/Calendar.
- **FAILED during the pause: Core tests on 645c2e6, the advlab step: internal/advlab/probe TestRelayProbeParity.**
  - This is a semantic clash between hs's X0 probe parity test and edge's decoy, which merged after it.
  - The unlisted differences of the relay decoy against net/http.FileServer:
    - get-missing: an empty 404 against stock's 19-byte text/plain 404 with nosniff;
    - get-root and head-root: extra `Vary: Accept-Encoding` and `Etag`.
  - The log is in the scratchpad: core-fail.log.
  - These are probe-visible decoy fingerprints, so treat them as a real anti-DPI finding, not just a stale list.
  - On resume: send it to edge (the decoy) and hs (the probe). Either the decoy matches the reference, or the difference is justified and added to the known list with a reason. Don't just widen the list.
- bb3de95 was fully green (5/5), including pq-chaos's first live run.
- Runs for 96f47f4, 0569564 and 576d7b3 were queued or running at the pause; `cancel-in-progress` is now false. Check them first.

## Reviews in flight at the pause (re-send if not reported)

| Reviewer | Track and sha | Kind |
|---|---|---|
| R2 | agile 55df030: **REPORTED OK at the pause.** HopSecret is HKDF of the TLS key with label cuven/hop‖day, sent only to authorized sessions that asked for hop. Minors to relay: refuse unroutable prefixes (ULA, 2001:db8::/32, 64:ff9b::/96, 100::/64, 2002::/16); an -acme-domain test with cert/key; TestHopSecretIsTheTLSKey across midnight. Confirm claims flags_cc.go and flags_hop.go (+tests) for agile | done |
| R4 | decide 508911e: **REPORTED at the pause.** The range is clean; the only important is the pre-existing v1-import amplification, already sent to decide | done |

decide merge plan:
- Merge 508911e. The range is clean and the pre-existing DoS is a follow-up.
- On the merge, fix edge's core/mobile/engine_ackthin_test.go:58: `engine.startCarrier(carrier, 1280, packetPolicy{}, nil, open)`. decide added the shaper as a 5th argument.
- Relay R4's minors:
  - the ccauto window feed isn't wired yet; it must key by currentHint().Network (fix the comment and handoff);
  - autoOn is never cleared (optional).
- Then tell app to revert cd694c5 and tell shape to update doc.go, since mode 1 now runs Provable.
| R5 | app a5e10af: **REPORTED OK at the pause.** Merge it. Minors to relay: (1) A7d: readCarrier runs `then` without a fresh snapshot, so a carrier-only run can keep a result across an unseen TCP fallback; readCarrier must report freshness, and such a result is dropped; add an XCTest. (2) 放行 size: the app allows 256×64 B ≈ 22.9 KB, while shield's limit on dev is 16 KiB; shield 0d80255 raises it to 128 KiB, so check after that merge and add a 256-max-name test | done |
| lead, in this container (stopped) | tlab 30cbf0a: the 6 MiB bound against accepted cases, valueSpan | light. Re-run with wf-queue.js or send to a free reviewer |

## Waiting on tracks (CHANGES sent)

- **agile:**
  - bbr3's initial pacing must use SRTT: Config.SRTT, re-init on the first RTT sample.
  - Also: OnBeforeSend (or a doc) for idle restart, inRecovery on spurious loss, the crowding-boundary test.
  - Then merge 542a14b, edf7a7c, 3ef3878 and 55df030 together.
  - **READY arrived at the pause: e77de58**, the bbr3 fix (Config.SRTT, OnBeforeSend, spurious-loss recovery, digests re-pinned). It sits on top of 55df030, which R2 found OK. On resume, give e77de58 a light review, then merge the whole agile chain.
- **shield:**
  - A test that deleting a built-in verified suffix fails (floor b).
  - Latent: session pairs or a catalogue version, an atomic {set, bits}, the 16 KiB control limit against 256 pairs.
  - **READY arrived at the pause: 0d80255**, which addresses all of it:
    - floor (b) deletion test;
    - session pairs, with bare ids dead after a swap;
    - allowedSet bound to its *Set;
    - control cap 128 KiB.
    On resume, send it to a reviewer (light; check the allowedSet binding).
- **decide:**
  - The pre-existing v1 import DoS: count caps in decodeStrict, verify before ParsePackage.
  - Minors: escaped keys, a dominance test, the second-hold pin, the slot-order log, ccauto/CarrierLimits asserts, the relay_hub comment Hook.
- **edge:**
  - A minor only: x/net parity for an HPACK size update after a field when the table is empty.
  - **READY arrived at the pause: ce690ff7**, which includes:
    - the size-update fix;
    - the E4 relay hook through a DownlinkSwitch seam: the grant goes out only if the switch succeeded, and nothing is switched today;
    - Hook (wg/negotiate_test.go → wire).
  - On resume, send it for a light review. Check that the grant is withdrawn on a failed or missing switch, and that sessions asking for nothing are untouched.
- **wire:**
  - Minors: a TCP-carrier tcc/bb3 test, the installer help wording, dropping the duplicate NegShp offer.
  - Flip PQ_PSK_GATE after a green vps-e2e on a run with the deterministic pq-chaos.
  - **READY arrived at the pause: f12bdcf** (the track first wrote bc37da6 by mistake). It contains:
    - R3's minors;
    - the revert-all logging fix (ErrOldHelper dropped);
    - FOCI with power: a fixed-rate inner flood, with bare WireGuard as the negative control;
    - cuvenctl perf hardening, the installer summary, and honest handoff text.
    - The E6 table: L can't be set yet. New finding: BBRv1 doesn't respond to loss (offered rate 1.00 during a 10 % episode).
    On resume, give it a light review, with a closer look at the FOCI rework and the revert-all change.
- **hs:**
  - Working on E1 patch 19 and E2 patch 20.
  - Minor: BBRBulk must require sent ≥ 200.
- **app:**
  - After a5e10af: the shield wiring package (provider, trackerBlocking, control and report, the extension-side 放行 test).
  - The revert of cd694c5 once decide's API is on dev.
- **tlab:** awaiting review of 30cbf0a.

## Lead to-dos

- README sentences from handoff/dns.md §7 (dial-first, cap 96) and from handoff/app.md H-APP-3 (TCP 分段适配 privacy line).
- ROADMAP16 §4: a 「隧道拥塞控制」 row replacing 「TCP 加速」.
- Ledger lines as they come, e.g. shape's U1 TargetSize 64 ns.
- At the decide merge, check that mode 1 runs Provable end to end, and tell shape to update doc.go.
- Final steps:
  - README/PrivacyView truth pass;
  - sign the module packages with the bootstrap key (scratchpad/module-keys, never committed);
  - CI green;
  - final IPA → SendUserFile + push notification;
  - then delete the key copy.

## Tools

- `tools/lead/wf-queue.js`: light reviews in this container.
- `ci-watch.sh <sha>` (scratchpad), run with Monitor.
- Reviewers R1–R5: protocol in REVIEWERS.md, ids in SESSIONS.md.
