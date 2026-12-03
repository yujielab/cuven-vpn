# Handoff from track tlab

## H-KTX-1 `ios/Shared/ModuleTransfer.swift` (app track, D13-EXT for the reader call) — W2

DESIGN13 §3.12, ROADMAP16 decision 28. The Go side is on `claude/r16-tlab` (`core/modules/{export_v2,delta}.go`,
the streaming calls in `core/mobile/modules.go`).

### What changed in Go (already compatible with today's Swift)

- `ModulesExportForExtension` (`MobilemodulesExportForExtension` in the app) now returns a **CVMX2 container**
  (binary, DEFLATE, packages as raw bytes; as deltas once a module registers a delta base, see H-KTX-2), carrying
  the app's last accepted index signed (the head, N8a) like the v1 blob. A package above its module's cap never
  parses (`Package.check`), so it is never activated or exported. `ModulesImport`/`ModulesImportWithFloor` accept
  both CVMX2 and the old v1 JSON, and both go through decide's `AdmitWithFloor` (same checks, same floor). So
  today's single-item writer (`ModuleKeychainItem`, account `active`) keeps working unchanged until ModuleTransfer
  lands; it simply writes the smaller container.
- New in the app binding (`mobilemodules`): `MobilemodulesTransferManifest(container, gen) -> String` (JSON).
  Replace `ModuleTransferManifest` in `ios/Shared/ModuleTransfer.swift` with this JSON as is (write it to `T.m`
  unchanged, hand it unchanged to `MobileModulesImportBegin`). Its `seq` is unsigned and for display and logs only:
  never a floor (the comment at `ModuleTransfer.swift:78` says otherwise; please correct it). The floor comes from
  `MobileModulesImportCommit`, from the container's signed head.
- New in the extension binding (`mobile`, CuvenCore):
  - `MobileModulesImportBegin(manifest: Data) throws`
  - `MobileModulesImportChunk(chunk: Data) throws`
  - `MobileModulesImportCommit(floor: Int64) throws -> Int64` — imports as `MobileModulesImportWithFloor` does
    (decide's handoff calls it `ModulesImportCommitWithFloor`; there is one call, this one), then
    `debug.FreeOSMemory()`. `floor` is the value the last import returned (0 the first time), kept in the
    extension's own storage, never in the keychain items; store the returned value. A transfer that did not
    complete returns `floor` unchanged.
  - `MobileModulesImportUnavailable(reason: String)` — `"locked"` (status builtin, reason locked) or `"transfer"`
    (status fallback, reason transfer, notice 「模块数据未能完整传到隧道扩展，已改用内置 vN」).

### Keychain layout (service `TunnelConfiguration.moduleService` = `dev.cuven.vpn.modules`)

| Account | Content |
|---|---|
| `A.0` … `A.n`, `B.0` … `B.n` | 16 KiB chunks of the container (`modules.TransferChunk`; the last may be shorter) |
| `A.m`, `B.m` | the slot's manifest: the JSON from `TransferManifest` (`{v:2, gen, seq, size, chunk, sha256, chunks[]}`) |
| `head` | `{"gen": <n>, "slot": "A"|"B"}` (small JSON, Swift-only) |
| `active` | v1 single item: still read when there is no `head` (old app blobs); never written once KTX ships |

All items: generic password, the credential's access group, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`,
`kSecAttrSynchronizable = false`. `ModuleKeychainItem.removeAll()` already deletes every account of the service, so
「删除配置和密钥」 covers A/B/head without change (check it stays service-wide).

### Writer (app, `KeychainChunkStore.write(container)`)

1. Read `head` (absent → slot A is "current" = none, write A; gen 0).
2. Target = the other slot; gen = head.gen + 1.
3. Write every chunk `T.i` (update or add), then delete stale `T.i` beyond the new count.
4. Write the manifest `T.m` from `MobilemodulesTransferManifest(container, gen)`.
5. Flip `head` to `{gen, slot: T}`. Only now is the new container visible.
6. Optionally delete the legacy `active` item after the extension has read a head once (two-phase, like H6).

A crash at any point leaves `head` naming a complete slot (the old one until step 5).

### Reader (extension start, before the engine; `importModules` in `PacketTunnelProvider.swift`)

1. Attributes-only query first; `errSecInteractionNotAllowed` (before first unlock) → `MobileModulesImportUnavailable("locked")`.
2. Read `head`; none → v1: read `active`, `floor = MobileModulesImportWithFloor(blob, floor)` (decide's N8a).
3. Read the slot's manifest → `MobileModulesImportBegin(manifest)` (checks size ≤ 2 MiB before any allocation).
4. For each chunk, one `SecItemCopyMatching` per chunk → `MobileModulesImportChunk(chunk)`; drop the `Data` at once.
5. `floor = MobileModulesImportCommit(floor)`; save `floor` (also after an error: it never decreases).
6. Any failure in 3–5: retry from step 2, at most 3 times (the writer may have flipped head meanwhile); then
   `MobileModulesImportUnavailable("transfer")`.

### Tests the app track owns (Linux XCTest, memory store)

- E2 enumeration on the real `KeychainChunkStore` with a crash injected after every SecItem call (12 crash points ×
  interleavings): 0 mixed imports, 0 needless fallbacks. Go has only an in-memory model of the protocol
  (`TestTransferEnumeration`) and the Receiver's digest checks; E2 itself is the Swift test.
- `removeAll` deletes `A.*`, `B.*`, `head`, `active`.
- Device gate G10 (not runnable here): 1 MiB module, 100 activate/rollback/connect cycles, ≤ 50 ms import.

### UI

ModulesList already carries `reason`; 模型 rows should show 「隧道扩展启动时设备尚未解锁，使用内置版本」 for
`locked` and the notice for `transfer`.

## H-KTX-2 delta base for `tracker-core` (shield track, D13-MODULE, `core/modules/kind_tracker.go`)

One line in the kind's `init`, after `register(...)`: `registerDeltaBase(TrackerCore, <func returning the built-in
payload files by name>)`. Then a tracker-core update travels through the keychain as a CVPD1 delta of a few KB
against built-in v1; the reconstructed package is still verified against the signed index. Publishing deltas for
download (an index entry naming a delta file) is not built: it needs an `IndexEntry` field (decide track) and the
app's updater; DESIGN13's "signed delta" is met indirectly — the delta's own digest is unsigned, but the rebuilt
package must match the signed index entry, so a bad delta can only fall back to the built-in.

## N4 status notes

- **N4 generators: not built** (lead decision 2026-12-02). The six existing generators of `cmd/cuven-exempt-train`
  and the eval5 corpora suffice for U2's evaluation.
- Look-alike checks are tested as algorithms (UTS #39 table properties built at test time, fictional names only).
- `core/exempt/clean/data/uts39/skeleton.txt` is a tool-derived compact table (`cuven-exempt-train -confusables`),
  not the Unicode file; Unicode License v3, notice in the data-source ledger (pending until N6 loads it).

## H-N12-1 `core/trackerflow` (U9b) wiring — shield (CORE-INT), decide (N8), app — W5, 实验性

- **shield, `core/mobile/shield.go`:** when the 实验性功能 switch 「疑似未列出的追踪连接」 is on, create
  `trackerflow.New(scorer)` per session and call `SetFlowObserver` on the shield; `Clear()` on 「清除」 and at session
  end; `Sweep(nowMillis)` at least once a minute on the shield's clock (the stats ticker will do), since an idle
  session has no flow events to sweep on and the hashes must not outlive the ten-minute promise by more than that; expose `Counts()` (four categories + scored) in the privacy snapshot as counts only. Until a learned scorer
  ships, pass `nil` (counts nothing) or, for Lab comparison only, `trackerflow.BeaconRule{}` (DESIGN13 C7(b)).
- **decide, `kind_trackerflow.go` (slot 110, 128 KiB):** the `flow.cvnn` module once N1's tinynn and a model that
  passes the display gate exist. Not before.
- **app:** 实验性功能 row 「疑似未列出的追踪连接」 (off by default, forced by no mode); in 隐私报告, one line
  「疑似未列出的追踪连接 N（估计，未拦截）」 with the README sentence of DESIGN12 §9 (it has false counts).
- Gate not run: leave-service-out precision ≥ 0.99 on tracker-rich Lab traces and false counts per hour at a real
  base rate (needs Lab traces from the SDK harness on a Mac).

## H-LAB-1 Evidence audit of shield's tracker-core v1 (`core/shield/trackerdata`, shield track)

`cuven-tracker-lab audit-shield` fetched every service's evidence URL on `claude/r16-shield` @ 8d72c18 and looked
for each suffix in the page's visible text (or, for source files, code outside comments), as a whole name or a
wildcard zone. Full per-name result: `core/internal/trackerlab/data/shield-audit.json`.

- 117 services, 390 suffixes: **10 verified**, 1 service fully verified.
- 32 evidence pages could not be checked as cited. By kind (service ids):
  - **not reached (retry)**, 2 transport failures: 19, 29;
  - **refused to the Lab's fetcher**, 10 × HTTP 403: 8, 13, 17, 24, 34, 56, 62, 100, 106, 110 — not checked in a
    browser; shield must not drop that evidence on this basis;
  - **gone**, 3 × HTTP 404: 81, 83, 114;
  - **redirect refused** (to another host or to http), 17: 18, 22, 23, 27, 30, 35, 37, 42, 44, 45, 46, 53, 74, 75, 93,
    99, 105 — the cited URL is not the page that loads.
- Most reachable pages are product or documentation landing pages that never name the hosts; several list a zone
  (e.g. `doubleclick.net`) where the vendor's page names only specific hosts — the suffix is broader than the evidence.
- **Safety flag:** service 15 (Adjust) lists `gdpr.*.adjust.com`. Those hosts carry users' GDPR forget-me requests;
  blocking them stops a privacy request. The Lab's own catalogue leaves `gdpr`, `consent` and `ssrv` (purchase
  verification) out on purpose. Recommend removing them (shield's decision).
- Suggested rule for shield: an entry ships only with an evidence page that names it (the Lab's `verify` must pass);
  until then mark the unverified names, or move them to a separate unverified list that is not built in.

**Hook patch** `docs/roadmap/handoff/patches/tlab-shield-trackerdata.patch` (against `claude/r16-shield` @ 8d72c18,
`git am`): Adjust (15) gains the three Lab-verified analytics/subscription hosts it lacks; new services 118–121
(PostHog, TikTok Business SDK, Optimizely, Chartboost Mediation) with commit-pinned SDK evidence; `allow.txt` gains
`api.revenuecat.com`. shield/trackerdata tests pass with it. `TestFastPathAllocations` in core/shield fails on that
branch head with or without the patch (pre-existing).

## H-LAB-2 Promotions to verified (shield track) — 34 services, 63 names so far

Map: `core/internal/trackerlab/data/shield-verified.json` (per service: sources and the names each names; notes on
narrowing); live check: `cuven-tracker-lab verify-map <shield data dir>` → 0 problems (lock:
`shield-verified.lock.json`). Sources accepted: the vendor's own repository or published framework (pinned to a
commit), the vendor's own Prebid.js bidder adapter, or the vendor's (or its parent company's) official CSP,
allowlist or integration docs. Never a README of another project, a third-party integration kit or a community post.
Names are only ever narrowed inside shield's own names (lint).

Proposed shield format (patch follows once shield confirms): per service `suffixes` = verified names (block),
`documented` = the rest (count-only), `evidence` = first source, `sources` = `[{"url","names"}]`.

| id | service | verified | documented | zone narrowed to named hosts |
|---|---|---|---|---|
| 1 | Google Ad Manager / AdMob / AdSense | 2 | 46 | doubleclick.net, googlesyndication.com |
| 2 | Google Ads 转化跟踪 | 1 | 1 | googleadservices.com |
| 3 | Google Analytics | 1 | 1 | — |
| 4 | Google Tag Manager | 1 | 1 | googletagmanager.com |
| 9 | LinkedIn Insight Tag | 2 | 0 | — |
| 16 | Kochava | 2 | 0 | — |
| 20 | Unity Ads | 1 | 1 | — |
| 31 | Smaato | 2 | 1 | smaato.net |
| 51 | GrowingIO | 1 | 2 | — |
| 54 | Mixpanel | 3 | 2 | — |
| 55 | Amplitude | 2 | 7 | — |
| 56 | Segment | 2 | 2 | — |
| 57 | mParticle | 2 | 3 | — |
| 58 | Heap | 3 | 0 | — |
| 60 | Yandex Metrica | 2 | 6 | — |
| 61 | AppMetrica | 1 | 1 | — |
| 63 | FullStory | 2 | 2 | — |
| 64 | Microsoft Clarity | 1 | 0 | — |
| 68 | Cloudflare Web Analytics | 1 | 0 | — |
| 79 | Tealium | 3 | 2 | tiqcdn.com |
| 80 | Adobe Experience Cloud 数据收集 | 3 | 2 | — |
| 82 | HubSpot 网站分析 | 1 | 0 | — |
| 86 | Microsoft Advertising UET | 1 | 0 | — |
| 87 | Criteo | 2 | 6 | criteo.net |
| 88 | Taboola | 2 | 3 | — |
| 93 | Index Exchange | 3 | 2 | casalemedia.com, indexww.com |
| 94 | PubMatic | 3 | 4 | — |
| 95 | Magnite | 2 | 4 | — |
| 96 | OpenX | 2 | 1 | openx.net |
| 97 | Microsoft Invest (Xandr) | 2 | 1 | adnxs.com |
| 98 | Teads | 1 | 3 | — |
| 101 | TripleLift | 2 | 1 | 3lift.com |
| 102 | Sovrn | 2 | 1 | lijit.com |
| 106 | AdRoll | 2 | 0 | — |

Findings for shield's names (not promotable as listed):
- 17 Singular: Singular's own iOS framework names `safetrack.singular.net` and `skan.singular.net`, not shield's
  `sdk-api-v1.singular.net` / `s2s.singular.net`.
- 57 mParticle: shield's native hosts are what mParticle documents as the endpoints *before* direct regional routing;
  the SDK now uses regional hosts (e.g. `nativesdks.us1.mparticle.com`), which shield does not list.
- 1 Google: `imasdk.googleapis.com` is named by Google's samples only inside a script tag (not evidence by the rule).
- Closed-source mobile SDKs (AppsFlyer, AppLovin, ironSource, Vungle, InMobi, Mintegral, Pangle, GDT, Baidu, Umeng,
  Kuaishou, Xiaomi, Sigmob, TalkingData …) publish no endpoint list; they stay documented unless a vendor binary or
  official doc names the host.

### H-LAB-2 batch 1 patch

`docs/roadmap/handoff/patches/tlab-shield-verified-batch1.patch` (`git am` on `claude/r16-shield` @ fdcb8fa): 15
services become tier verified (Google Tag Manager, LinkedIn, Kochava, Smaato, Heap, Clarity, Cloudflare Web
Analytics, HubSpot, Microsoft UET, Index Exchange, OpenX, Xandr, TripleLift, Sovrn, AdRoll). Only zones are narrowed
to the hosts their sources name; nothing else is dropped; must-block and never-block untouched; shield/... tests pass.
Held (a promotion would drop names that are documented but unverified, losing even their counts): 1, 3, 20, 51,
54, 55, 56, 57, 60, 61, 63, 79, 80, 87, 88, 94, 95, 98 — waiting for a decision (see the message to the lead); 2 is
held because its zone googleadservices.com is on shield's must-block floor.

### H-LAB-2 batch 2 patch

`docs/roadmap/handoff/patches/tlab-shield-verified-batch2.patch` (`git am` on `claude/r16-shield` @ 9ba8e10): 21
services become tier verified with their unverified names kept as `documented` (count-only): Google Analytics,
Pinterest, Unity Ads, GrowingIO, Mixpanel (all 5 names verified), Amplitude, Segment, mParticle, Yandex Metrica,
AppMetrica, FullStory, Simple Analytics, Parse.ly, Tealium, Criteo, Taboola, The Trade Desk, PubMatic, Magnite,
Teads, ID5. shield/... tests pass. Held: 1 (its must-block zones doubleclick.net and googlesyndication.com are not
named by a source, and must-block names stay blocking), 2 (lead decision: unchanged), 80 Adobe (promoting it would
make edge.adobedc.net count-only, and shield's TestCNAMECloaking expects a chain into edge.adobedc.net to be
blocked; Adobe's Web SDK CSP page names only the zone `*.adobedc.net`, which by the Lab's rule does not verify a
host inside it).

### H-LAB-2 batch 3 patch

`docs/roadmap/handoff/patches/tlab-shield-verified-batch3.patch` (`git am` on `claude/r16-shield` @ dc3318f): Tenjin
(18; track.tenjin.io documented) and Adobe (80) under the zone-wildcard rule (Web SDK CSP page: `*.adobedc.net`;
adobedtm.com documented). The Lab now carries `*.zone` source names the same way shield's Load does: a zone source
verifies every shield name inside it, and lint requires the zone to cover at least one of the service's names.
