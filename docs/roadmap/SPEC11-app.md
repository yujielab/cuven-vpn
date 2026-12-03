# SPEC11: three pages, settings redesign, modular security components and neural networks

This supersedes SPEC10 §4 (the four-tab layout). SPEC10 §1–§3 (the speed test's motion, engine and components) still
hold. Common agent rules are in `BRIEF8.md` next to this file. Deployment target: iOS 17.0.

## Quality bar (the owner, verbatim: 「只要最好的设计 干净 极简 Apple水准」)

Only the best design: clean, minimal, Apple-level. This overrides any wish to show more.
- **Restraint.**
  - Every screen has one clear focal point.
  - Remove any element, colour, border, shadow, badge or line of text that does not earn its place.
  - Prefer whitespace and type hierarchy over dividers and boxes.
  - One accent colour per screen besides status colours.
- **Apple HIG fidelity.**
  - SF Pro and SF Symbols, system text styles and Dynamic Type.
  - Native controls wherever they exist (Toggle, Picker, Menu, sheets, popovers), restyled only as the references
    require.
  - 44 pt hit targets; standard margins; continuous corners.
  - Materials and Liquid Glass used as Apple uses them.
  - Behaviour, haptics and motion that feel like system apps.
- **Craft.**
  - Pixel-aligned keylines, consistent spacing rhythm and optical alignment of icons and text.
  - Monospaced digits for changing numbers. No layout jumps.
  - Perfect dark mode. Every state designed: empty, loading, error, locked, disconnected.
- **Copy.** Short, calm and plain Chinese. No jargon on the primary surfaces; detail lives one tap deeper.
- **When a reference image and this bar disagree**, keep the reference's structure and simplify its decoration toward
  this bar.

## Engineering principles

`PRINCIPLES.md` (next to this file) applies to everything here: build in-house; when quality differs, choose the better option even if it is much more work; push to the limit; never weaken fail-closed, 高安全模式, compatibility, privacy or honesty.

## 0. What the owner asked for (verbatim intent)

1. 「更新设置页面 UI/UX 和动效，严格参考这些设计图」.
   The seven reference images are listed in §2. Follow their visual language strictly: layout, hierarchy, shapes,
   colours, controls.
2. 「设置项目分组和简化，优化显示层级和调整间距，保持干净整齐，直观」. Group and simplify the settings, sharpen the visual
   hierarchy, tune the spacing, and keep it clean, tidy and obvious.
3. 「app 只有三个页面」. The pages are:
   - **主屏幕** (home);
   - **诊断与安全**: diagnostics, security components and neural-network upgrades;
   - **设置**.

   Owner's decision: the old 连接/服务器 page goes into **主屏幕**, and 监控 goes into **诊断与安全**.
4. 「安全组件和神经网络改成模块化，这样就可以持续迭代和更新」. Make the security components and the neural networks modular,
   so they can be iterated and updated continuously.

   Owner's decision: new module versions are **pulled from the GitHub repository first**. The owner will later move the
   source to **Cloudflare R2**, so the source must be a single base URL constant that is trivial to change.

5. 「调整和打磨视觉效果，你可以自由去 mobbin 选择合适的参考内容」. Adjust and polish the visual effects; the owner allows
   Mobbin as a reference source.
   - The research is synthesized in **`VISUAL11.md`** next to this file: tokens, motion, per-screen polish, charts,
     accessibility and a do-not list.
   - Follow it for every screen in this spec and for SPEC10's speed test.
   - On any conflict, the owner's own reference images and motion brief win.

## 1. Navigation: three tabs

`Destination` holds three cases, in this order:

| Case | Title | System image | ⌘ |
|---|---|---|---|
| `.home` | 主屏幕 | `house` | ⌘1 |
| `.security` | 诊断与安全 | `checkmark.shield` | ⌘2 |
| `.settings` | 设置 | `gearshape` | ⌘3 |

- Update the tab bar, the floating rail, the keyboard shortcuts, every `router.select(…)`, deep links and launch
  selection.
  - At launch, open 主屏幕.
  - With no profile, 主屏幕 shows the scan call to action.
- Existing tests that encode the old tabs must be **updated to the new structure, not loosened**. Say so in the report.

**主屏幕**
- **Top: the connection area.** It is the old Home hero (status, uptime), the connect control, and the callouts
  (始终开启已暂停 / error / notice). Keep all their behaviour, haptics and accessibility.
- **Below it: a current-server card.**
  - Tapping it opens a sheet with the server list (the old ServersView content: select, rename, delete, etc.) and the
    扫描二维码 action.
  - The scan button also stays in the navigation bar.
- **Then the speed test**, as specified in SPEC10 §1–§3, built from the existing branches `wf10/engine` and
  `wf10/ui`: figure 1, figure 2, then the 「滑动以启动」 slider.
- **Two-column layout** (wide): connection on the left, speed test on the right.
- **The protection card and the 本次连接 facts tiles move to 诊断与安全 › 监控**, which keeps 主屏幕 calm.

**诊断与安全**
- At the top, a segmented pill control in the style of reference image 1 (track with a white selected pill), with
  four sections:
  1. **监控**: the old MonitorView content (live stats, the mailbox source line), plus the protection card and the
     facts tiles from the old Home.
  2. **诊断**: the old 设置 › 关于 › 诊断 content (DiagnosticsView).
  3. **安全组件**: see §4.
  4. **模型**: neural networks and module updates; see §3 and §4.
- Remember the last selected section with `@SceneStorage`.

**设置**: §2. Remove 诊断 from it (it moved).

## 2. Settings redesign (strictly follow the reference images)

Reference images, all screenshots of one design language. Look at each:

| # | File | What it shows |
|---|---|---|
| 1 | `/root/.claude/uploads/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/667626af-image.jpg` | A comparison card: header with an icon tile, title and subtitle, and a delta badge (+25 pts); two grey score cards (v3 · Live 50 %, v4 · Draft 75 %) with progress bars and an arrow between them; a segmented pill filter (All 8 / Changed 4 / Failing in v4 2); rows with a title and a coloured sub-line (Fixed in v4 / Regressed in v4), status pills (✕ Fail → ✓ Pass) and a chevron |
| 2 | `/root/.claude/uploads/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/b03f45bd-image.jpg` | The same card with one row expanded: an "Input …" line, then two side-by-side grey cards (version, score, pill, output text) |
| 3 | `/root/.claude/uploads/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/1a4fb5b4-image.jpg` | Event cards: header with icon, title and meta line, and outline filter pills (To review 1 / Reviewed 3, selected = dark fill / All 4). Each card has a title, a meta line, a tag (Redacted in amber tint / Rewritten as an outline), a grey content bubble with inline dark redaction chips and strikethrough→replacement highlight, and a footer: left action (eye 「Show original」), right status (green shield 「Redaction kept」) and a grey ↶ Undo pill |
| 4 | `/root/.claude/uploads/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/40166421-image.jpg` | A permissions matrix: header with title and subtitle; column headers with "n of 9" and a tri-state column checkbox; rows with blue checkboxes, locked grey checks and indeterminate "–"; amber dots on changed cells; a highlighted group row; a **dark floating capsule bar** 「1 unsaved change」 with ↶ Discard (dark grey pill) and ✓ Save (white pill) |
| 5 | `/root/.claude/uploads/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/c03591b0-image.jpg` | A list with **multi-select filter chips** (outline capsules, selected = blue tint + ✓ + blue count); a summary row "5 of 10 deals · Clear · $54,950"; rows with an icon tile, title, subtitle and trailing amount; "+2 more deals" |
| 6 | `/root/.claude/uploads/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/5519b24f-image.jpg` | A settings page: eyebrow 「STACKS ASSIST · AGENT SETTINGS」 (small caps, grey), a large title and a one-line description; a white card with a **stepped slider** (5 stops; filled dots left of the knob, hollow right; a white knob with shadow; value 「Standard」 + a 「RECOMMENDED」 caps badge; end labels; a hint line with a timer icon), a divider, and a **toggle row** (title + description, dark toggle); a footer with a meta line and buttons ✕ Cancel (white pill) and ✓ Save (dark pill with shadow) |
| 7 | `/root/.claude/uploads/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/e3a9ef33-image.jpg` | An inspector card: title + ↻ reset icon; a menu row 「Style  Floating ⌄」; **fill-slider rows** (the grey row background fills up to the value, with a thin dark handle line, the label on the left and the value on the right, optional tick marks) |

### 2.1 The visual language (a new component set in `ios/App/DesignSystem/Panels/`)

- **Surfaces and type.**
  - Light grey canvas; white cards with a large continuous corner radius (about 22–24 pt), a hairline border and a very
    soft shadow. Grey inner panels (about 16 pt radius).
  - Near-black primary text, grey secondary text. Sentence case except the eyebrow (small caps style).
  - Typography is SF Pro with Dynamic Type.
- **Controls.**
  - Primary buttons: dark pill, white label and icon.
  - Secondary buttons: white or grey pill.
  - Checkboxes: blue rounded squares.
  - Status: green and red tints for success and error, amber for attention.
- **Dark mode.** Invert sensibly (dark canvas, elevated dark-grey cards, light primary pill). Define everything as
  tokens with light and dark values, next to the existing `CuvenColor`. Liquid Glass is not used on these cards (the
  references are flat); keep it for the tab bar and other system chrome.
- **Components** (names indicative), with motion. The owner asked for 动效, but no brief this time. Keep the speed test
  brief's character: quiet, precise, finger-following.
  - `PanelPageHeader` (eyebrow, title, description).
  - `PanelCard`, `PanelSectionLabel`.
  - `PillSegmentedControl` (ref 1): the selected pill slides between items (spring about 0.28 s, no overshoot); counts
    cross-fade.
  - `FilterPills`.
    - Single-select (ref 3): dark fill when selected.
    - Multi-select (ref 5): a blue tint, and a ✓ that scales 0.6→1 with a fade in 160 ms.
    - Both offer a summary row with 「清除」.
  - `StatusPill` (✓ 通过 / ✕ 未通过, plus custom text and tone) and `TagLabel` (amber tint or outline).
  - `CompareCard` (refs 1–2): the score cards' bars fill from 0 on first appearance (500 ms ease-out), and the
    percentages tick.
    - Rows expand like SPEC10's packet-loss card: top-anchored, chevron rotation, about 260 ms, a slightly blurred
      leading edge.
  - `EventCard` (ref 3): inline redaction chips; strikethrough → replacement; footer actions. Undo is a grey pill.
  - `PermissionMatrix` (ref 4): tri-state checkboxes, locked cells, a changed-dot that pops in (scale 0→1, 160 ms) on
    modified cells, and a highlighted group row.
  - `UnsavedChangesBar` (ref 4): a dark floating capsule above the tab bar. It slides up 16 pt with a fade (spring
    about 0.3 s); the count cross-fades. Save shows progress and then ✓; the bar leaves the same way.
  - `StepSlider` (ref 6): the knob follows the finger and snaps to the nearest stop on release (about 220 ms). A
    selection haptic fires on each stop crossed. The value label cross-fades in 120 ms. A 「推荐」 badge marks the
    recommended stop.
  - `PanelToggleRow` (ref 6): title, description, system toggle tinted near-black (dark-mode aware).
  - `PanelActionFooter` (ref 6): meta text, ✕ 取消 and ✓ 保存/启用.
  - `InspectorCard`, `MenuRow` and `FillSliderRow` (ref 7): the fill follows the finger; monospaced value; the handle
    line thickens while dragging; optional ticks; ↻ resets.
  - `IconTileRow` (ref 5): icon tile, title, subtitle, trailing value; "+N 条更多".
- **Reduce Motion:** fades only, but values and fingers still track. **VoiceOver:** every custom control exposes the
  native semantics (adjustable for the sliders, button with selected trait for the pills, checkbox states).
  **Dynamic Type:** no clipping at accessibility sizes; rows reflow vertically.

### 2.2 Grouping and simplification of 设置

Inventory every row of the current `SettingsView` and its sub-pages first, then regroup into **four groups** with
short, plain labels. The target is below; adjust with care and say what you changed and why.

1. **连接**:
   - 协议: menu row or pill segmented;
   - 传输方式: pill segmented 自动 / 优先 TCP / 仅 HTTPS/3, with the selected option's one-line detail below;
   - 始终开启 and 自动连接;
   - DNS: menu row.
2. **安全**:
   - 智能模式 is the primary toggle. When it includes a setting, the dependent rows collapse into one quiet line
     「已包含：后量子加密、阻止局域网访问、防止应用绕过 VPN」 instead of three disabled rows; expanding shows them.
   - 高安全模式;
   - 后量子加密;
   - 阻止局域网访问;
   - 防止应用绕过 VPN.
3. **隐私与流量**:
   - 混淆强度 as a `StepSlider` 关闭 / 平衡 / 强, with 「推荐」 on 平衡 and a hint line with an icon about its cost;
   - 例外网络, a row that pushes its page;
   - 通知, a row that pushes its page.
4. **通用**:
   - 外观: menu row;
   - 隐私说明;
   - 开源许可;
   - 版本.

**Hierarchy and spacing.**
- A page header in the ref-6 style:
  - eyebrow 「CUVEN SOLOMON · 设置」, or the current server name;
  - title 「设置」;
  - a one-line description, for example 「连接、安全和隐私选项。修改后保存即可生效」.
- Section labels: small grey labels above each card.
- Rows: a primary label, an optional one-line secondary description, and a right-aligned value or control.
- Long explanations move into ⓘ popovers or the pushed page. Trim descriptions to one line where possible, without
  losing any warning the user needs: fail-closed, always-on, high security.
- One spacing scale: page margins 16/20, card padding 16–20, row height ≥ 52 with 12–14 vertical padding, section gap
  24–28, inset dividers.
- Locked state: one banner at the top explains why (existing texts), and rows show a small lock glyph instead of
  repeating the reason.
- **Saving:** the existing SaveBar semantics stay exactly as they are (staged VPN edits; restart while connected with
  traffic blocked; the existing texts). Only the look changes to `UnsavedChangesBar`, with changed-dots on modified rows.
- **Sub-pages** get the same language:
  - 例外网络 and 例外规则: rules list with `FilterPills` multi-select (for example 手动 / 采集 / 有风险), a summary row
    「n / m 条 · 清除」, and `IconTileRow`s with a letter tile. Never fetch favicons.
  - Capture review.
  - 通知.
  - 协议 picker.
  - The option pickers.
  - 隐私说明.
  - 开源许可.
  - The rule editor sheet uses `PanelActionFooter`.
- Keep every behaviour and every safety text. This is a presentation change. **Fail closed, 高安全模式 never weaker,
  QR-only import (no new text fields except the existing rule editor).**

## 3. Modular security components and neural networks

### 3.1 What becomes a module (data only, never code)

| id | Title | Payload today (embedded) | Used in |
|---|---|---|---|
| `shaper` | 神经网络流量整形模型 | `core/shaping/model/default.json` (38 KB) | extension |
| `domain-risk` | 域名风险模型 | `core/exempt/clean/dga/model.bin` (61 KB) + `core/exempt/clean/data/*.txt` | app (capture cleaning) |
| `exemption-guard` | 例外网络防护名单 | `core/exempt/names/data/*.txt` | app and extension |
| `throttle` | 限速检测参数 | constants in `core/wg` (`healthConfig` / `carriers_throttle.go`) | extension |

- Each embedded payload becomes **built-in version 1** of its module. With no module installed, behaviour is exactly
  as today.
- The fixed security components are listed as built-in components with the app build as their version, but are not
  replaceable:
  - certificate pinning;
  - envelope v3;
  - fail-closed;
  - always-blocked destinations;
  - prevent bypass;
  - LAN blocking;
  - post-quantum key exchange;
  - cover traffic.

### 3.2 Package, index, trust (Go: new package `core/modules`)

**Index.** `index.json` with:
- `v`;
- `seq` (a monotonic uint64);
- `issued`;
- `expires`;
- `modules`, a list of entries: `{id, version (uint), title, notes, file, size, sha256, minCore, required cases count…}`.

**Signature.** `index.json.sig` is a detached **Ed25519** signature over the exact index bytes, by one of the public
keys pinned in `core/modules/trust.go` (a list with key ids, so keys can be rotated).
- Reject:
  - an index with an unknown key;
  - an index past `expires`;
  - an index with `seq` below the highest seq already accepted (rollback).
- Bound every size: the index ≤ 256 KB, a package ≤ 8 MB.

**Package.** One file per version (a deterministic format of your choice, for example a JSON container with the
payload files base64-encoded, or a sorted tar) holding:
- the manifest: id, version, title, kind, notes, bounds version;
- the payload;
- **evaluation cases**.

Its SHA-256 must match the signed index.

**Bounds (never weaker than built-in).** Every module type has a validator, and activation is refused if it fails:

| Module | Bounds |
|---|---|
| `shaper` | must load in `core/shaping`; output sizes stay within the envelope bounds; deterministic for a seed |
| `domain-risk` | must load; required cases must pass |
| `exemption-guard` | every deny list must be a **superset** of the built-in list. Updates may add, never remove. |
| `throttle` | every parameter inside fixed ranges: suspect loss 1–10 %, window 5–30 s, dwell 30–600 s, trial 10–60 s, trial gain 1.2–3.0, verdict base 1–30 min, verdict max 10 min–12 h, min packets 100–5000, shaped delay 50–500 ms |

**Evaluation.**
- Each package carries cases. The app also carries built-in invariant cases per module type, for example:
  - domain-risk: well-known benign names must stay benign, and known DGA samples must be flagged;
  - exemption-guard: known DoH, STUN and IP-echo names must stay denied;
  - throttle: synthetic window statistics (a clean path is not suspect; 3 % loss is suspect; bloat without loss does
    not trigger a source-port change);
  - shaper: bounds and distribution sanity.
- `Evaluate(id, candidate)` runs the union of cases on the live version and on the candidate, and returns the
  comparison (§3.4) with per-case pass, score (0–1) and a short output text.
- Activation requires every `required` case to pass on the candidate.

**Built-ins compile in** (the embedded files stay embedded). They also appear in the repository's published index as
version 1, so a remote check reports 「已是最新」.

**Loading.**
- `core/modules` keeps the active payload per id in memory.
- The consumers ask the registry for the active payload, falling back to the built-in:
  - `shaping.LoadDefault…`;
  - the dga, clean and names loaders;
  - the wg throttle config.
- Wire this with minimal, testable seams. No global mutable state without a lock.
- **Throttle parameters** flow through `wg.Config`/healthConfig at engine creation.
- An active module that fails verification at load:
  - falls back to the built-in **and reports it** (a diagnostics string that the app shows);
  - the shaper keeps its existing rule: a neural-shaping profile never runs unshaped (falling back to built-in v1 is
    fine; failing to load even that fails the connection as today).

**CLI `core/cmd/cuven-module`:**
- `keygen`: writes the private key file 0600 and prints the public key + key id;
- `pack`: builds a package from a manifest and files;
- `index`: builds `index.json` from packages, with `seq`, `issued` and `expires`;
- `sign`;
- `verify`.

Document it in `modules/README.md`.

**Repository content.**
- `modules/index.json`, `modules/index.json.sig` and `modules/packages/*`, holding version 1 of the four modules,
  produced by the CLI.
- **Bootstrap key:**
  - generate it with `keygen` into `/tmp/claude-0/-home-user-cuven-vpn/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/scratchpad/module-keys/`;
  - **never commit the private key**;
  - commit only the public key in `trust.go`;
  - report the key id and the private key path.

The lead hands the private key to the owner, who keeps it offline. README explains rotation (add a new public key,
ship, sign with it, remove the old).

### 3.3 gomobile API (core/mobile/modules.go). This is the contract the Swift side codes against.

```go
// dir: a directory the caller owns (the app's Application Support/Modules; in the extension, a temp dir).
func ModulesInit(dir string) error
// JSON: [{"id","title","kind":"model|ruleset|params","builtinVersion","activeVersion","stagedVersions":[...],
//         "status":"builtin|active|fallback","notice":"..."}], plus the fixed components with "kind":"fixed".
func ModulesList() string
// Verifies a fetched index; returns JSON {"seq","expires","available":[{"id","version","title","notes","size","newer":bool}]}.
func ModulesCheckIndex(index []byte, signature []byte) (string, error)
// Verifies the package against the last accepted index and its bounds; stores it in dir.
func ModulesStage(id string, version int64, pkg []byte) error
// JSON comparison, see §3.4.
func ModulesEvaluate(id string, version int64) (string, error)
// Requires a staged, verified version whose required cases pass.
func ModulesActivate(id string, version int64) error
// Back to the previous active version, or the built-in.
func ModulesRollback(id string) error
// JSON list of events: {"id","title","from","to","kind":"staged|activated|rolledBack|refused|fallback","at"}.
func ModulesHistory() string
// For the extension: the signed index + signature + package of every active module that the extension needs, as one
// opaque blob that the extension re-verifies.
func ModulesExportForExtension() ([]byte, error)
// The extension calls this before the engine starts; it re-verifies signatures, hashes and bounds.
func ModulesImport(blob []byte) error
func ModulesSourceDefault() string // "https://raw.githubusercontent.com/yujielab/cuven-vpn/main/modules/"
```

All JSON is stable, documented in Go doc comments and tested.

### 3.4 Comparison JSON (drives `CompareCard`, refs 1–2)

```json
{"id":"domain-risk","title":"域名风险模型",
 "live":{"version":1,"label":"v1 · 使用中","passed":4,"total":8,"avgScore":0.63},
 "candidate":{"version":2,"label":"v2 · 候选","passed":6,"total":8,"avgScore":0.80},
 "deltaPoints":25,
 "cases":[{"name":"…","input":"…","required":true,
           "live":{"pass":false,"score":0.42,"output":"…"},
           "candidate":{"pass":true,"score":0.91,"output":"…"},
           "change":"fixed|regressed|unchanged-pass|unchanged-fail"}],
 "blocking":["必需用例「…」未通过"]}
```

With no candidate, `Evaluate(id, activeVersion)` returns the live column only; the card then shows one score card.

### 3.5 Swift side

**`ModuleUpdater` (app).**
- Fetches `index.json` and `index.json.sig` from `ModulesSourceDefault()`:
  - single constant, so switching to R2 is one change;
  - `URLSessionConfiguration.ephemeral`, generic User-Agent, 15 s timeout, size caps;
  - through the tunnel when connected.
- **Only when the user taps 「检查更新」** on 诊断与安全 › 模型. No background or automatic checks.
- 「下载并评测」 fetches the package, then calls `ModulesStage` and `ModulesEvaluate`, and shows the `CompareCard`.
- The card offers **「启用 vN」** (dark primary) and **「暂不」**.
- Files live in the app's Application Support/Modules (excluded from backup).
- 404 or unreachable: 「模块源暂不可用」 with the HTTP status. Before the branch is merged into `main`, the GitHub path
  404s, and that is fine.

**Reaching the extension (there is no App Group; do not add one, re-signing services break it).**
- After activate or rollback, the app writes `ModulesExportForExtension()` into a keychain generic-password item in the
  credential's access group:
  - service `TunnelConfiguration.moduleService`;
  - `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`;
  - not synchronizable.
- The extension reads it at tunnel start and calls `ModulesImport`. It re-verifies everything, so keychain tampering
  can at most drop modules back to built-in; say so.
- Changes apply at the next connection: show 「下次连接生效」 with an action 「立即重新连接」 that uses the existing
  reconnect path.

**The 诊断与安全 › 模型 section.**
- `InspectorCard`-style header: 模块来源 (host only), 上次检查, 「检查更新」.
- One card per module:
  - title;
  - version chip (内置 v1 / 已启用 v2);
  - status;
  - notes;
  - `CompareCard` when a candidate is staged;
  - 「恢复内置版本」 (↻) when not built-in.
- Below: **更新记录** as `EventCard`s (ref 3):
  - filter pills 待处理 (staged, undecided) / 已处理 / 全部;
  - each card shows module, from→to, time, and a tag (已启用 / 已回退 / 已拒绝 / 已回落);
  - ↶ 撤销 on activations (rollback).
- History is persisted in the module dir (ids, versions and times only).

**The 诊断与安全 › 安全组件 section.**
- A `PermissionMatrix` (ref 4), read-only:
  - rows are the components of §3.1, grouped into 传输加密 / 防泄漏 / 隐私 / 智能模块;
  - columns are 标准 / 智能模式 / 高安全模式;
  - cells: a grey locked check means enforced by that mode; a blue check means on with the current settings; empty
    means off;
  - column headers show 「n / m」.
- Tapping a row opens its detail:
  - fixed components: a short description and the version (app build);
  - modules: the version and, for `throttle`, an `InspectorCard` of `FillSliderRow`s showing each parameter within its
    allowed range (read-only).
- Editing settings stays in 设置; the matrix says 「在设置中修改」.

**Privacy and README.**
- New paragraphs (not rewrites of other sentences):
  - module updates contact GitHub (raw.githubusercontent.com), later the owner's R2, only when the user taps 检查更新;
  - only signed data (model weights, lists, parameters) is downloaded, never code;
  - what is stored, and how to roll back.
- `modules/README.md`: how to publish a new version (pack, index with seq+1, sign, commit or upload to R2) and rotate
  keys.

## 4. Verification

- **Go.** `gofmt -l` prints nothing; `go vet ./...`; `go test -race -count=1 ./modules ./mobile ./shaping/... ./exempt/... ./wg`
  (with `-run` filters for long suites while iterating); then the full `./...` once.
- **Go tests** for:
  - signature accept and reject (wrong key, tampered index, expired, seq rollback);
  - sha mismatch;
  - size caps;
  - every bounds validator (accept and refuse);
  - evaluate on a synthetic candidate (fixed, regressed, blocking);
  - activate, rollback and history;
  - export, then import in a fresh registry;
  - fallback on a corrupted active module;
  - the throttle params reaching `wg`;
  - the CLI round trip;
  - the published `modules/` content verifying against the pinned key.
- **Swift.** Copy `scratchpad/h-merged` → `h11-<key>` and `scratchpad/x-merged` → `x11-<key>`.
  - The harness ends clean.
  - Add stubs for the new `Mobile…` functions and any SwiftUI API you use, and list them.
  - Pure logic (pill selection, matrix tri-state math, step slider snapping, fill slider value mapping, changed-dot
    tracking, ModuleUpdater state machine with a fake transport, comparison JSON decoding, history filtering) gets
    Linux XCTests.
- **List what only a device or CI can show.**

## 5. In-house relay segment for the speed test (PRINCIPLES: effect over effort)

The Cloudflare test (SPEC10) measures the whole path. Add our own measurement of **phone ↔ the owner's relay through
the tunnel**, so the page can show where the bottleneck is. Everything here is built in-house.

**Relay (core/cuventransport, core/cmd/cuven-wg-relay).**
- New authenticated routes on the relay's existing HTTPS ports (HTTP/3 and the TCP 443 h2 carrier port), under a
  path prefix derived from the relay key, the way `ConnectUDPPathForKey` / `StreamPathForKey` are. There is no new
  listening socket.
  - `GET …/speed/down?bytes=N` streams N incompressible bytes: a ChaCha20 keystream, cheap, never zeros.
  - `POST …/speed/up` discards the body and answers with the bytes received.
  - `GET …/speed/ping` returns nothing.
  - Every answer carries `Server-Timing: cuven;dur=<ms>`.
- **Authorization** is the same exporter-bound bearer as the carrier (`HTTPS3Authorization` / `HTTPS2Authorization`).
  Wrong path or wrong auth gets the decoy exactly as today, so there is no new fingerprint.
- **Limits:**
  - at most 2 concurrent speed requests per key;
  - N ≤ 100 MB per request;
  - a per-key budget of 2 GB per hour, which bounds a leaked key;
  - answers stop at relay shutdown.
- **Advertised** through `RelayFeatures` (core/cuventransport/features.go), so old relays simply do not offer it.
- Tests with the in-process relay: routes, auth, decoy on bad auth, limits and budget, Server-Timing, both transports,
  and the old-client/old-relay compatibility.

**Client measurement (new Go package `core/speedtest`, pure and testable).**
- The same methodology as the Swift engine: unloaded latency (20 pings), size ladder, 0.5 s throughput windows, p90
  reading, loaded latency on a second connection, jitter. Reuse the same constants.
- It dials the relay with certificate pinning over HTTP/3 (quic-go) or the uTLS h2 carrier, reusing the existing dial
  helpers (`core/wg`, `core/cuvenenroll/enrollclient`).
- In the app process, while the VPN is up, these sockets follow the tunnel. The test therefore measures
  phone → tunnel → relay, which is the segment we optimise.
- **Exposed through a new app-only gomobile package `core/mobilespeed`**, bound into `CuvenEnroll.xcframework`: add
  it to the second `gomobile bind` line in `scripts/build-core.sh`. API:

  ```go
  func NewRelaySpeedTest() *RelaySpeedTest
  func (t *RelaySpeedTest) Start(paramsJSON string) error  // endpoint, server name, pin, relay key, carrier: "https3"|"tcp"
  func (t *RelaySpeedTest) Snapshot() string                 // JSON in the SPEC10 §2 contract shapes (phase, download, upload, latency, jitter)
  func (t *RelaySpeedTest) Stop()
  ```

- Secrets come from the keychain credential in Swift, are passed once and never logged. The params are cleared after
  use, as mobileenroll does.

**Swift (SpeedTestModel and the 主屏幕 speed test).**
- Run the relay segment first, when:
  - the profile is Cuven WG;
  - the tunnel is connected through it;
  - the relay advertises the feature.

  Then run the Cloudflare test as before.
- The main readings and charts stay the full-path (Cloudflare) result.
- Under the metrics row, one quiet line in the VISUAL11 style: 「到中继 ↓ 48.2 · ↑ 12.1 Mbps · 38 ms」.
  - When one segment is clearly the bottleneck (below 0.6× the other), a second quiet line: 「瓶颈在中继到互联网」 or
    「瓶颈在手机到中继」.
  - ⓘ explains the two segments.
- Old relay: the line reads 「更新服务器后可测到中继的速度」. HY2 or disconnected: no line.
- Privacy text: the relay segment contacts only the user's own relay.
