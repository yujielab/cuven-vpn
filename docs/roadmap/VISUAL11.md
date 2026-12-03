# VISUAL11: visual polish guide (on top of SPEC10 and SPEC11)

**Precedence:** owner figures F1–F3 and refs R1–R7 > the owner motion brief > SPEC10/SPEC11 > this guide > Mobbin. Ids (H, SP, ST, SD, M) map to the Mobbin URLs in §0. **(J)** marks my own judgement; **(Cn)** points to a resolved conflict in §7.
Every hex value was sampled from the owner images (median or darkest-glyph pixel) or checked with a WCAG contrast script.

## 0. Reference board

**Owner images** (in `/root/.claude/uploads/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/`):
- F1 `5f442ad3`: speed figure 1. F2 `6b22f433`: packet loss. F3 `b7d0a937`: slider, a 3x capture, so 80 pt tall.
- R1 `667626af`, R2 `b03f45bd`, R3 `1a4fb5b4`, R4 `40166421`, R5 `c03591b0`, R6 `5519b24f`, R7 `e3a9ef33`.

**Downloaded** (in `/tmp/claude-0/-home-user-cuven-vpn/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/scratchpad/refs/`):

| Id | File | App | mobbin_url | What to take |
|---|---|---|---|---|
| H1 | home-1-nordvpn.jpg | NordVPN | https://mobbin.com/screens/efe68d88-42bb-4d50-b002-15a052b95f3d?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | One hero card, fixed geometry; connected = status-tinted avatar, neutral capsule action + ⋯ |
| H2 | home-2-nordvpn.jpg | NordVPN | https://mobbin.com/screens/914996f3-827b-4103-8d2d-1e826babe66b?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Disconnected twin: only avatar, status word and button change |
| H3 | home-3-nordvpn.jpg | NordVPN | https://mobbin.com/flows/009d5a29-83bb-4292-abae-7e17dbe4ce40?tab=screens&utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Traced border while connecting (rejected, C10) |
| H4 | home-4-nordvpn.jpg | NordVPN | https://mobbin.com/screens/9178bb85-7e9b-4b3c-b7d9-58eaf6252e48?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Uptime as quiet text inside the hero, not a tile |
| H5 | home-5-nordvpn.jpg | NordVPN | https://mobbin.com/screens/a4af6c13-52b3-4e79-b6a4-65f351ec9255?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Paused state with a monospaced countdown (placement changed, C11) |
| H6 | home-6-nordvpn.jpg | NordVPN | https://mobbin.com/screens/4866f93d-811c-4bc1-a4b4-b4daf178f860?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Thin success stroke when secured; calm outline Disconnect; divider-free sheet rows |
| H7 | home-7-nordvpn.jpg | NordVPN | https://mobbin.com/screens/ad595447-3d00-41ea-8119-80eb86d7ddfe?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Server list: one grouped card, 24 pt icon column, inset hairlines |
| H8 | home-8-opera.jpg | Opera | https://mobbin.com/screens/d535f3b2-da66-427c-92d7-b679c7dede17?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Calmest status hero: glyph, one state word, one line |
| H9 = SP3 | home-9-quo.jpg, speedtest-3-quo-connection-metrics.jpg | Quo | https://mobbin.com/screens/0a290bb8-a09e-4569-a5e6-d82ba3f1421d?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Dark card layering; metric + one-line consequence; label/value grid for expanded details |
| H10 | home-10-brick.jpg | Brick | https://mobbin.com/screens/8c137397-85fa-4a28-b543-544ba2e14d73?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Big digits + small grey unit word; progress fill inside the button (rejected, C10) |
| SP1 | speedtest-1-starlink-advanced-running.jpg | Starlink | https://mobbin.com/screens/2d4d402b-896b-43cd-87fe-a6b1f575bf4b?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Running state lives in the control. Counter-example: labelled y-axis, stepped lines, legend |
| SP2 | speedtest-2-boltfood-slide-title-subtitle.jpg | Bolt Food | https://mobbin.com/screens/88605840-3649-44bc-ab41-f108559d70b9?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Two-line label in a slide control; lifted knob shadow |
| SP4 | speedtest-4-starlink-statistics-sparklines.jpg | Starlink | https://mobbin.com/screens/bd4e8d2b-1702-4ec0-84b9-c129b7844b73?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Unit on the number's baseline; caption names the statistic |
| SP5 | speedtest-5-ladder-bignumber-gradient-dark.jpg | Ladder | https://mobbin.com/screens/74679a4b-8520-4d1d-924d-68a59515ca64?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Dark gradient-fill opacity (~0.2); solid end dot |
| SP6 | speedtest-6-n26-line-endpoint.jpg | N26 | https://mobbin.com/screens/1ade8c66-4905-4e10-aab1-d97d7d90a677?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Hollow ring as the live head; 2 pt smooth line |
| SP7 | speedtest-7-mercury-slide-to-transfer.jpg | Mercury | https://mobbin.com/screens/57f17f0f-f68f-4ae7-b1c5-c6d0e6b837fb?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Clean slide control: white track, label in the action colour |
| SP8 | speedtest-8-lovi-slide-to-commit.jpg | Lovi | https://mobbin.com/screens/f458d4c5-cccd-4a30-94ba-1e93af93c141?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Diffuse track shadow on a pale canvas (its gradient text is a do-not) |
| SP9 | speedtest-9-liven-split-bar.jpg | Liven | https://mobbin.com/screens/0ad7efd5-81e5-45b3-9c28-2793dc792eac?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | 1 pt card-colour gap between bar segments |
| SP10 | speedtest-10-brick-empty-dash.jpg | Brick | https://mobbin.com/screens/6afd8646-ca6a-4902-9656-69f743df5bf0?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Pre-data: a dash keeps the value's height; dashed frame drawn before data |
| ST1 | settings-1-nordvpn.jpg | NordVPN | https://mobbin.com/screens/0d4e52a6-54b4-4b92-8281-c3c84033049a?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Same rows as Cuven. Counter-example: 3–4 line descriptions with "Learn more" |
| ST2 | settings-2-nordvpn-protocol.jpg | NordVPN | https://mobbin.com/screens/6ab0c593-5478-4a6f-8382-f02106d91702?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Option picker: title + one-line description, trailing check only on the selected row |
| ST3 | settings-3-wisprflow.jpg | Wispr Flow | https://mobbin.com/screens/4051a3c0-bc35-4b1d-8da6-13ebb3fa4781?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Grouped-card rhythm; dividers inset on both sides; sentence-case grey labels |
| ST4 | settings-4-larq.jpg | LARQ | https://mobbin.com/screens/9bcb5d7d-fda0-4971-875b-3c8a5a8762ea?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | 3-stop slider with the selected label emphasised (its thick track is rejected) |
| ST5 | settings-5-oura.jpg | Oura | https://mobbin.com/screens/e4e10f75-7c20-4ab6-9c6d-953590ef1234?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Recommended-stop label and hint line, dark mode |
| ST6 = compare-1 | settings-6-elevenlabs.jpg, compare-1-elevenlabs-version-cards-fill-sliders.jpg | ElevenLabs | https://mobbin.com/screens/08d43ace-8945-4931-a825-6b2e91b390a8?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Version cards, version chip, two equal footer pills (its black fill is rejected, C17) |
| ST7 | settings-7-jomo.jpg | Jomo | https://mobbin.com/screens/3710a276-fad9-4316-865d-6b7a398fd3c1?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Segmented control with a one-line detail of the selected option below |
| ST8 | settings-8-claude.jpg | Claude | https://mobbin.com/screens/ed0c23e4-d2c7-428f-bf9c-d6efd38d7f47?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Included row: dimmed, toggle ON but disabled, reason as the sub-line |
| ST9 | settings-9-meetup.jpg | Meetup | https://mobbin.com/screens/9ea56474-24b7-40e9-811b-aa3996dd467c?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Master toggle above its dependents; near-black toggles; label aligned to the row text |
| ST10 | settings-10-alltrails.jpg | AllTrails | https://mobbin.com/screens/25e56484-c32f-46d4-90d9-a42e8fc489ca?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | One unboxed banner explains a disabled state; rows don't repeat it |
| SD1 | security-1-chime-score-ring-checklist.jpg | Chime | https://mobbin.com/screens/11d18401-3658-454a-8275-b1352bc0d139?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Colour only the level word in a verdict (its score ring is rejected) |
| SD2 | security-2-ubereats-checkup-accordion.jpg | Uber Eats | https://mobbin.com/screens/8937f705-9d46-4236-824a-1bfd20145330?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Blue "!" for suggestions, green for done; inline expanded panel with one grey pill |
| SD3 | matrix-1-wise-permission-grid.jpg | Wise | https://mobbin.com/screens/e9f1c8fb-b9af-4075-8d24-fbdab8d32e4d?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Phone-width matrix; labels wrap and the row grows (its zebra striping is rejected) |
| SD4 | matrix-2-adidas-tristate-checks.jpg | adidas Running | https://mobbin.com/screens/04785fd0-604d-4e51-aaf3-91da7c9f51fe?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Cell states told apart by fill and shape; mode switch above a single column |
| SD5 | history-1-wabi-version-undo-pills.jpg | Wabi | https://mobbin.com/screens/01bccf4d-3736-4afb-b4e9-e3c0f8f48b47?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | No undo on the current version; flat chip instead |
| SD6 | diagnostics-1-grabdriver-issues-first.jpg | Grab Driver | https://mobbin.com/screens/de6f8894-dd78-4ba3-a7a6-b7383db24950?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Problems first; passing items as bare checks in a collapsible group |
| SD7 | diagnostics-2-crouton-status-rows.jpg | Crouton | https://mobbin.com/screens/dae2fe8f-fb99-4b26-a288-65e8bd1e13fe?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | 26 pt filled status disc, title + fix-hint sub-line, footnote under the card |
| SD8 | diagnostics-3-fotmob-running-checks.jpg | FotMob | https://mobbin.com/screens/ea873817-50d9-4ba8-983c-0feb4f302698?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Running: every row exists from the start; trailing check / % / nothing; action disabled until done |
| SD9 | diagnostics-4-xbox-status-dark.jpg | Xbox | https://mobbin.com/screens/1742b6b0-7249-403c-9459-b1effd2573a2?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Verdict + "last updated" line; compact status key; dark status colours |

**Cited but not downloaded** (only UUIDs reproduced exactly from the research results):

| Id | App | mobbin_url | Taken |
|---|---|---|---|
| M1 | Opera | https://mobbin.com/screens/801fd340-8a69-48f1-b2ff-bac541e1eff7?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Disconnected hero keeps its shape, glyph in grey |
| M2 | BeReal | https://mobbin.com/screens/e36e11ff-028c-4f12-a14c-0937304167b4?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Dark grouped selection list, one trailing check |
| M3 | NordVPN | https://mobbin.com/screens/45bd0c8f-5803-4c5c-9324-0ed7815d0f18?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | ⓘ opens a one-sentence anchored popover |
| M4 | Glow | https://mobbin.com/screens/40002101-c026-4d71-9f55-82cef3db9415?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Flat error: neutral glyph, one line, grey ↻ pill |
| M5 | Saily | https://mobbin.com/screens/40217357-d45b-477c-a6eb-4c69a54eda12?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Counter-example: one floating card per row |
| M6 | OKX | https://mobbin.com/screens/41f1ac07-80a5-4b8f-98af-c7f4400159e1?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Quiet "n of m" summary instead of a score ring |
| M7 | Binance | https://mobbin.com/screens/0d238516-b7b4-49d4-b41e-30a1360cf962?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | One page-level warning banner, never one per row |
| M8 | Mercedes-Benz | https://mobbin.com/screens/c00ad304-4535-4292-9821-8b11cfddac37?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | "Up to date" as a first-class state, with a timestamp |
| M9 | Rivian | https://mobbin.com/screens/bec07c41-628d-4266-9968-e6f5264a7fa6?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Version as a title, a dark primary install pill |
| M10 | Toggl Track | https://mobbin.com/screens/b5ffeb05-0af2-4644-b2d3-0f9c210bd8ee?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Dark undo toast above the tab bar |
| M11 | Affirm | https://mobbin.com/screens/70e7daf2-059a-4662-b0de-364a38e128cb?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Not-applicable cell shows nothing, not a disabled box |
| M12 | Fitbit | https://mobbin.com/screens/f4ec0726-fa6c-4f42-83be-2b44e8461b3d?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Trailing lock glyph replaces the control |
| M13 | Credit Karma | https://mobbin.com/screens/dfcabcd8-a9aa-4771-9e56-0ce6aed1872e?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | A quiet reference line carrying a caption |
| M14 | Bevel | https://mobbin.com/screens/7c9bdd48-f883-4338-b673-cdccb0685a01?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Live-head dot with a soft halo, dropped when finished |
| M15 | Cash App | https://mobbin.com/screens/da7e83e3-6614-4f7a-bcc4-475c6b013e52?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Counter-example: an empty state showing "$0.00" |
| M16 | Beside | https://mobbin.com/screens/62e8cf33-8baa-4d15-b35c-71f40a4bf673?utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | One control slot through idle → running → finished; copy changes above it |
| M17 | UNIQLO | https://mobbin.com/flows/409dc8ab-699a-44e6-8845-609dcd4ec28d?tab=screens&utm_source=claude&utm_medium=ai-assistant&utm_source_platform=mcp | Counter-example: a modal "saved" alert |

## 1. Tokens

Add these as `CuvenColor.panel*`, `Radius.*` and `Motion.*` next to the existing tokens. Every colour gets light, dark and both Increase Contrast variants via `dynamic(_:_:_:_:)`.

### 1.1 Type (SF Pro, system text styles, Dynamic Type)

Custom sizes use `@ScaledMetric(relativeTo:)` with the style in the table. Every changing number uses `.monospacedDigit()`. No CJK text below `.caption` (12 pt) (J).

| Role | Style (base pt) | Weight | Colour | Source |
|---|---|---|---|---|
| Page eyebrow | `.footnote` 13, Latin uppercased, tracking 0.6 | semibold | secondary | R6 (cap = 0.9 × description) |
| Page title, tab root / sub-page or sheet | `.title` 28 / `.title2` 22 | semibold | primary | R6 ratio 1.42 gives 22; tab roots get 28 (J, C12) |
| Page description | `.subheadline` 15, one line | regular | secondary | R6 |
| Section label (outside a card) | `.subheadline` 15 | regular | secondary | ST3 |
| Card title | `.headline` 17 | semibold | primary | R1, R4 |
| Row title / description or sub-line | `.body` 17 / `.subheadline` 15 | regular | primary / secondary (status text for 已修复, 退步) | R1 (17/15) |
| Trailing value, menu value | `.body` 17 | regular | secondary | ST1 |
| Speed section titles (下载 上传 延迟 抖动 丢包 丢包测量) | `.headline` 17 | **bold** | primary | F1 |
| Download reading / unit `Mbps` | 60 / 30 (rel `.largeTitle`) | bold / medium | primary | F1: digit cap 3.5 × title cap; unit 0.5 × |
| Upload reading and 延迟/抖动/丢包 values | 36 (rel `.title`) | bold | primary | F1: 2.1 × title cap |
| Upload unit `Mbps` / metric unit `ms` | 19 / 15 (rel `.title`) | medium | primary | F1 (`ms` is smaller than `Mbps`) |
| ↓/↑ loaded lines | `.body` 17 | semibold | text primary, arrow in the series colour | F1 |
| Packet-loss inner title / count | `.body` 17 / `.subheadline` 15 | regular / semibold | primary | F2 |
| Compare score `75%` | `.title` 28 | medium | primary | R1 (1.7 × row title) |
| Slider title / subtitle | `.title3` 20 / `.footnote` 13 | medium / regular | accentBlueText / tertiary (C2) | F3 measured at 3x |
| Uptime | `.subheadline` 15 | regular | secondary | H4 |
| Caption, hint, footnote, 「第 90 百分位」 | `.footnote` 13 | regular | secondary | F1 |
| Badge, tag, 「推荐」, legend | `.caption` 12 | semibold | per tone | R3, R6 |
| Pill labels: primary or secondary / status, filter, segmented | `.body` 17 / `.subheadline` 15 | semibold / medium | per pill | R1, R3, R5, R6 |

### 1.2 Spacing (existing `Space` scale: 2 4 8 12 16 20 24 32 40 48 64)

- **Page:**
  - margin 16, or 20 at a container width ≥ 414 (`Layout.screenMargin`);
  - header → first label 24; between page blocks (hero → speed test) 32; between related cards 12.
- **Cards:**
  - padding 16; the speed-test card uses 20, because F1 is airy (J);
  - label → card 8; card → footnote 8; card or footnote → next label 24.
- **Rows:**
  - minimum height 52; vertical padding 12 single-line, 14 two-line; title → description 4;
  - icon column 28 + gap 12, so text starts 56 from the card edge (`Keyline.text`; H7 measures ~52);
  - dividers run from the text keyline to 16 before the trailing edge (ST3).
- **Speed test** (F1 at 2.94 px/pt; F2):
  - title → reading 6; reading → plot 8; plot → next title 28; last plot → metrics row 32;
  - metric column gap 16; title → value 8; value → ↓ 8; ↓ → ↑ 2;
  - 丢包测量 title → box 12; box padding 20; box header → bar 16.
- **Slider** (F3 at 3x): 80 tall, 52 knob, 14 inset, title 12 after the knob, title → subtitle 2.

### 1.3 Radii (all `.continuous`)

| Element | Radius |
|---|---|
| Panel card | 22 (SPEC11 22–24; existing `Radius.card` 20 stays for legacy) |
| Inner panel, grey score card, packet-loss box, event card | 16 (R1; F2's ~5 pt web radius adapted, C13) |
| Rows nested in a card with 12 pt padding (fill slider, menu row) | 10 (concentric: 22 − 12) |
| Slider control | 24, **not** a capsule (F3: the left edge is straight for 40 % of the height) |
| Tag 7 (R3) · checkbox 6 on a 22 pt box (R4) · letter tile 8 on 32 pt (R5) · CompareCard header tile 10 on 36 pt (R1) · loss bar ends ≤ 2 (F2 is square) | — |
| Capsule: buttons, pills, segmented track and pill, filter chips, status pills, floating bar, toast, 6 pt score bar | capsule |

### 1.4 Hairlines and shadows (SwiftUI `radius` ≈ blur ÷ 2)

- **Hairlines:** 1 px (`1/displayScale`), 1 pt under Increase Contrast (existing `HairlineMetrics`).
- **No shadows** on rows, chips, tags or inner panels.
- **Increase Contrast:** drop every shadow and use a `#B9BBC0` (dark `#5A5A5F`) border.

| Element | Light | Dark |
|---|---|---|
| Panel card | 1 px `#E5E5E7` border, plus `.shadow(.black.opacity(0.04), radius: 1.5, y: 1)` and `.shadow(.black.opacity(0.04), radius: 12, y: 6)` (C5) | border white 10 % (`#333335`), no shadow |
| Floating bar or toast | `.shadow(.black.opacity(0.18), radius: 16, y: 8)` | black 50 %, same geometry, plus a 1 px white 12 % top rim |
| Primary pill (R6 Save) | `.shadow(.black.opacity(0.16), radius: 4, y: 2)` | none |
| Segmented selected pill | `.shadow(.black.opacity(0.08), radius: 1.5, y: 1)` | none (pill `#636366`) |
| Slider track | `.shadow(.black.opacity(0.06), radius: 10, y: 6)` (F3: the canvas darkens 242 → 233 below it) | none; 1 px white 6 % top rim |
| Slider knob | `#1F4FB8` 30 %, radius 5, y 4; pressed: radius 3, y 2 (brief: "tightens") | black 40 %, radius 5, y 3 |

### 1.5 Colour roles

The ratio column is the minimum against the surfaces the role sits on (WCAG, computed).

| Role | Token | Light | Dark | Ratio |
|---|---|---|---|---|
| Canvas | `panelCanvas` | `#F4F4F4` (R3–R7, C19) | `#000000` | — |
| Card | `panelCard` | `#FFFFFF` | `#1C1C1E` | — |
| Inner panel, grey pill, segmented track | `panelInner` | `#F1F1F3` (R3, R7) | `#2C2C2E` | — |
| Hairline, divider | `panelHairline` | `#E5E5E7` (F2 `#E7E7E7`) | `#333335` | decorative |
| Text primary | `panelText` | `#151517` (R1, R4, R6) | `#F2F2F4` | 16.2 / 15.2 |
| Text secondary | `panelTextSecondary` | `#55545A` | `#A6A6AD` | 6.6 / 5.8 on inner |
| Text tertiary ("–", meta, slider subtitle) | `panelTextTertiary` | `#6A6970` | `#98989F` | 4.8 / 4.9 on inner |
| Primary pill fill / label | `panelPrimary` / `panelOnPrimary` | `#2B2A2F` / `#FFFFFF` (R4, R6) | `#F2F2F4` / `#151517` | 14.2 / 16.3 |
| Floating bar / its secondary pill / Save pill | `panelFloat` / `panelFloatSecondary` / white | `#2B2A2F` / `#4D4C51` / `#FFFFFF` (R4) | `#3A3A3C` / `#545458` / `#F2F2F4` | white on `#4D4C51`: 8.5 |
| Accent fill (checkbox, selected ✓, dark-mode toggle, chip ✓) | `accentBlue` | `#3769DE` (R4) | `#4C82F7` | white glyph 5.0 / 3.6 (graphic, ≥ 3) |
| Accent text (slider title, 正在测速, counts, links) | `accentBlueText` | `#2A63D3` (F3) | `#7FA7FA` | 5.5 / 7.1 |
| Blue tint (selected multi-select chip) / its text | `accentBlueTint` | `#EEF3FE` / `#2A5FCC` (R5) | `#1B2A47` / `#8FB3FB` | 5.2 / 6.8 |
| Success fill / tint / text | existing `success*` | `#1E8E4E` / `#E6F4EC` / `#146B3A` (R1 pill hue matches) | existing | ≥ 4.5 |
| Error fill / tint / text | existing `critical*` | `#C8332B` / `#FBE9E7` / `#A3261F` | existing | ≥ 4.5 |
| Warning tint / text | `warningBG`, `warningText` (new values) | `#F7F0E1` / `#7F5E1E` (R3 hue, C8) | `#33270F` / `#F2C46B` | 5.3 / 9.0 |
| Changed dot | `changedDot` | `#B97B26` (R4) | `#E5A84F` | 3.5 (graphic) |
| Locked check fill / glyph | `lockedFill` / `lockedGlyph` | `#D4D3D9` / `#3D3C41` (R4) | `#48484A` / `#E5E5EA` | glyph 7.4 |
| Empty checkbox stroke, 1.5 pt | `checkboxStroke` | `#8E8E93` | `#6C6C70` | 3.3 / 3.3 |
| Download orange | existing `speedDownload` | `#D9731F` (C4) | `#F0974A` | 3.3 / 7.5 (line ≥ 3) |
| Upload purple | existing `speedUpload` | `#8A2FC0` | `#B884F0` | 6.5 / 6.2 |
| p90 line | `speedRule` | `#ABABAB` (F1); HC `#8E8E93` | `#6C6C70`; HC `#8E8E93` | C7 |
| Loss received / lost | existing `lossReceived` / `lossLost` | `#2E7D46` / `#D13B2E` | `#2B7A45` / `#E5503F` | white text 5.1 (C3) |
| Knob | `speedKnob*` (update) | Linear, top `#3A81D3` → bottom `#6294FA`, plus a radial `#5FC8F8` → clear at (0.92, 0.5), radius 0.55 × diameter (F3 sampled; the current light → deep gradient runs the wrong way) | same hues | white arrow ≥ 3.9 |

- **One accent:** blue is the only accent on all three pages; teal (`CuvenColor.accent`) leaves the UI chrome (C6).
- **Monitor colours (J):** 监控's live ↓/↑ series move from teal/indigo to `speedDownload`/`speedUpload`, so each direction keeps one colour across the app.

## 2. Motion

These are the owner's own durations. `.smooth(duration:)` is a spring with zero bounce, so nothing overshoots. Nothing loops except the system `ProgressView`.

| Name | SwiftUI | Owner source | Used by | Reduce Motion |
|---|---|---|---|---|
| `press` | in: `.easeOut(duration: 0.10)`, scale 0.97; out: existing `Motion.pressOut` | F3 brief: 100 ms | knob, pills, buttons, tappable cards (rows only highlight) | no scale; instant highlight |
| `tick` | `.easeOut(duration: 0.12)`, cross-fade of the changed glyphs only | brief: 120 ms | DigitTicker readings, uptime, `(n/1,000)`, StepSlider value label, segmented counts, matrix `n/m` | unchanged (opacity only) |
| `quick` | `.easeOut(duration: 0.16)` | brief: 160 ms | arrow → ring → ✓; chip ✓ (scale 0.6 → 1 + fade); changed dot (scale 0 → 1); old results fading out; live-head ring; content fade-out on collapse | opacity only |
| `fade` (existing) | `.easeOut(duration: 0.18)` | brief: 180 ms | packet-loss green/red boundary | unchanged (it is data) |
| `grow` | `.easeOut(duration: 0.20)` | SPEC10: 200 ms; brief: 2 pt blur | newest chart segment (trim); BlurInValue (blur 2 → 0 + opacity); p90 fade-in; hero status cross-fade; callout swap | segment appears untrimmed; values opacity only |
| `snap` | `.smooth(duration: 0.22)` | SPEC11: 220 ms | StepSlider snap to a stop | unchanged (follows the finger) |
| `rescale` | `.smooth(duration: 0.24)` | SPEC10: 240 ms | chart y-domain growth | none, it jumps (SPEC10) |
| `expand` | `.smooth(duration: 0.26)`; the bottom edge moves and new content clears a 2 pt blur. Collapse: `quick` content fade first, then the height | brief: 260 ms | packet-loss details, CompareCard rows, 诊断 groups, matrix row detail, 「已包含」 | height jumps; content fades with `Motion.reduced` |
| `glide` | `.smooth(duration: 0.28)` | brief: 280 ms; SPEC11 pills 0.28 s | knob return (below 85 %, and 1.2 s after finish); segmented and single-select pill slide (`matchedGeometryEffect`) | knob: `Motion.reduced`, no spring (J); pill: jumps (`Motion.selection` → nil) |
| `float` | `.smooth(duration: 0.30)`, offset 16 → 0 plus opacity | SPEC11: 0.3 s | UnsavedChangesBar and toasts, in and out | opacity only |
| `fill` | `.easeOut(duration: 0.50)`, first appearance only | SPEC11: 500 ms | CompareCard score bars, percentages ticking in sync | bars appear at their value |
| `reduced` (existing) | `.easeInOut(duration: 0.2)` | — | the universal Reduce Motion substitute | — |

- **Reduce Motion, slider:** the glyph band keeps its distance-based opacity and drops the blur.
- **Live numbers** use the owner's cross-fade, not `.contentTransition(.numericText())` rolling. This includes uptime, which today uses `Motion.numeric` (C14).
- **Section switch** in 诊断与安全: a `quick` cross-fade, no horizontal slide (J).
- **Haptics** (`.sensoryFeedback`): slider trigger `.impact(weight: .light)`; finish and save `.success`; each StepSlider stop `.selection`; connect keeps its existing haptics.

## 3. Per-screen polish

### 3.1 主屏幕

**Layout (phone).**
- The navigation bar is inline with no title text; the tab bar names the page and the hero is the focal point (J). The toolbar holds `qrcode.viewfinder` 扫描二维码.
- Top to bottom:
  1. Connection card.
  2. 12 pt, then the server card.
  3. 32 pt, then the speed-test card: F1, then F2 inside the same white card (in the owner's source, F1 and F2 share one white page).
  4. The slider, pinned via `.safeAreaInset(edge: .bottom)`: 16 pt margins, 12 pt above the tab bar, a 24 pt canvas fade above it, no material. It sits on the canvas because F3 is a white control on grey.
- **Wide:** connection and server card on the left; speed card on the right with the slider at the bottom of that column.

**Connection card** (H1, H2, H8, M1). Its geometry is fixed across every state:
- a 44 pt avatar (a status-tint circle with a 20 pt SF Symbol), then 12 pt;
- the state word (`.title3` semibold) over a subtitle (`.subheadline` secondary);
- an inline callout strip slot, only when needed;
- 16 pt, then the action row of 50 pt pills (`Layout.inCardButtonHeight`).

**Card stroke:** the hairline, or success at 40 % opacity (1 pt) while connected (H6), cross-faded with `grow`.

**Callouts** are inline 12-radius tint strips in the card: leading symbol, one line, an optional trailing text button. They do not float, because the slider owns the space above the tab bar (C11).

| State | Avatar (fill / symbol) | Title | Subtitle | Action |
|---|---|---|---|---|
| 未连接 | `panelInner` / `shield.slash`, secondary | 未连接 | existing one-liner | primary pill 连接 |
| 正在连接 | `panelInner` / small `ProgressView` | 正在连接… | server name | existing secondary action, if any |
| 已连接 | `successBG` / `checkmark.shield.fill`, success | 已连接 | 连接时长 00:12:34 (mono, `tick`) | grey pill 断开; a ⋯ circle only if ≥ 2 secondary actions already exist |
| 正在重连 (fail-closed) | `warningBG` / `exclamationmark.shield`, `warningText` | 正在重连 | existing blocked text | grey pill 断开 |
| 始终开启已暂停 | neutral | 未连接 | a warning strip: `pause.fill` + existing text, a mono countdown only if one exists, the existing 恢复 action | primary 连接 |
| Error | `criticalBG` / `xmark.shield`, `criticalText` | 连接失败 | one-line reason + ⓘ popover (M3) | grey pill ↻ 重试 (M4) |
| No profile | `panelInner` / `qrcode` | 尚未添加服务器 | 扫描服务器二维码即可开始 | primary 扫描二维码; server card hidden |

- **未连接 is neutral, never red.** Red means failure (J; H2's red reads as an alarm).
- The word is in primary text and the avatar carries the tint, so colour is never the only cue.
- **Server card:** an IconTileRow: a 32 pt letter tile (no flags or favicons), name, 「协议 · 传输方式」, chevron.
- **Server sheet** (H7, M2, M5): `.presentationDetents([.medium, .large])` with a drag indicator.
  - Title 服务器 plus a secondary count, then ONE grouped card.
  - 64 pt rows: tile, name, 「协议 · 上次延迟 42 ms」 (mono), and a trailing `accentBlue` ✓ on the selected row.
  - Dividers inset to the 56 pt keyline. Swipe and context menu are unchanged.
  - 扫描二维码 is a grey pill at the end of the list and stays in the toolbar.

**Speed test (F1–F3).**
- **Section header:** title + `info.circle` (17 pt, secondary, 44 pt hit area), baseline-aligned.
- **Readings:** `HStack(alignment: .firstTextBaseline, spacing: 6)`, the unit on the number's baseline (SP4); DigitTicker keeps the decimal point and unit fixed.
- **Metrics row:** three equal columns (title + ⓘ; value + unit; ↓; ↑). 丢包 has no loaded lines (F1).
- **Packet-loss box (F2):**
  - White, hairline, radius 16.
  - Header: 「丢包测试」 + 「(1,000/1,000)」 (`tick`), and a 15 pt `chevron.down` that rotates 180° with `expand`.
  - Bar: 32 pt, a 1 pt card-colour gap at the boundary (SP9); red has a minimum width of 3 pt when lost > 0.
  - Captions centred in the green: 「已接收」 `.subheadline` medium over 「97%」 `.footnote` semibold, both 100 % white (C3). Below 30 % green they move under the bar in secondary (J).
  - Details: a label-left / mono-value-right grid (H9), 44 pt rows, inset hairlines.
- **Slider (F3):** 80 tall, 52 knob, 14 inset, radius 24, solid `panelCard` (C9). White `arrow.right`, semibold, 0.36 × the knob. Two-line label (SP2); the label carries the action colour without extra weight (SP7).

| Phase | Readings and charts | Slider (title / subtitle / knob) |
|---|---|---|
| Before the first test | 「–」 in tertiary at full size and line height (SP10, not M15's zero); a dashed baseline only; no p90; loss track `panelInner`, 「(0/1,000)」, no caption | 滑动以启动 / server name or 未连接 · 直连测速 / arrow |
| Running | per the brief | 正在测速 (accentBlueText) / current phase 「延迟 · 下载 · 上传 · 丢包」 (J) / ring: 3 pt white on 30 % white, 0.7 × the knob |
| Stopped | partial results stay; unmeasured values stay 「–」 | 已停止, then 1.2 s later `glide` to 滑动以重新测速 |
| Finished | final values; live-head rings removed | ✓ (`quick`), then 1.2 s later `glide` to 滑动以重新测速 (M16) |
| Failed | partial results stay; the failed phase stays 「–」 | 滑动以重新测速 / 「无法连接测速服务器」 in `criticalText` (J) |
| Disabled (connecting or reconnecting) | last result stays | knob `#C7C7CC` (dark `#48484A`), no gradient; title tertiary; subtitle = the SPEC10 reason |
| Low Data Mode | details show the cap and 「本次测速用量」 | footnote under the card: 「低数据模式下已降低用量上限」 (J) |

**Dark mode:** speed card `#1C1C1E`, fills per §4. Slider track `#2C2C2E` with a rim and no shadow; title `#7FA7FA`; subtitle `#98989F`.

### 3.2 诊断与安全

- **Header:** title + one-line description, 16 pt, then a PillSegmentedControl (R1):
  - a 36 pt capsule track in `panelInner` with a 3 pt inset; the selected pill is `panelCard` with its shadow;
  - items 监控 / 诊断 / 安全组件 / 模型;
  - neutral counts only for 诊断 issues and 模型 pending, when > 0 (J);
  - at accessibility sizes it becomes a `Menu` (`ViewThatFits`).
- **监控:**
  - Live stats card with the §1.5 series colours.
  - The protection card and the 本次连接 facts become ONE card of key/value rows (secondary label left, mono value right, 44 pt), not tiles (J).
  - The mailbox source line becomes a footnote.
  - Disconnected: 「–」 values; the chart keeps its height and shows 「未连接 · 连接后显示实时数据」 (SP10). The first second shows 「–」, never 0.
- **诊断** (SD6–SD9, SD2):
  1. A verdict line: a 20 pt `checkmark.circle.fill` (success) or `exclamationmark.circle.fill` (warning), then 「全部正常」 or 「2 项需要处理」 (`.headline`), then 「上次检查 · 1 分钟前」 (`.footnote`) (SD9).
  2. Problems first: a 26 pt filled disc with a white glyph, title and a one-line fix hint (SD7). Red only for failures; a blue 「!」 for suggestions (SD2).
  3. 「运行正常 (n)」, collapsed by default: a bare 17 pt success check + one line, 44 pt pitch (SD6).
  - Running: every row exists from the first frame; pending rows tertiary; a `ProgressView`, then the glyph; the action disabled until the run ends (SD8).
  - Cannot run: an inline grey pill ↻ 重试.
  - Hashes, seq and raw output sit one tap deeper, in footnote mono with copy.
- **安全组件** (R4, SD3, SD4, M6, M11):
  - **Summary:** 「8 / 8 项已启用」 (`.headline`), with only the number in success; no score ring (SD1). One warning banner at the top only when the current settings are weaker than the selected mode, never one per row (M7).
  - **Matrix header:** title + 「各模式下的保护 · 在设置中修改」, and a `.caption` legend: ■ 已强制 (grey) ■ 已开启 (blue) □ 未开启 (SD9 status key).
  - **Columns:** 「标准」「智能」「高安全」 (`.footnote` semibold) over 「n/m」 (`.caption` mono). Full names go to VoiceOver (J). 64 pt columns; a 22 pt box in a 44 pt cell; n/a cells are empty (M11).
  - **Group rows:** `panelInner`, 40 pt, `.footnote` semibold secondary (R4). No zebra (SD3).
  - **Rows:** wrapping `.body` title, an optional `.footnote` sub-line, 52 pt minimum, full-width hairlines (R4).
  - **Detail:** fixed components push a description + 「随应用版本 x.y」. `throttle` pushes an InspectorCard (R7) of read-only FillSliderRows:
    - 44 pt, radius 10, fill `#E7E7E9` (dark `#3A3A3C`) on `panelInner`;
    - no handle line; mono value right; the allowed range as `.caption` tertiary end labels.
  - **Accessibility sizes:** a mode picker over a single-column list (SD4).
- **模型** (R1–R3, R7, ST6, M8–M10, SD5):
  - **Header** (InspectorCard): 模块来源 (host only) and 上次检查 (「今天 12:48」 or 「从未检查」).
    - A full-width grey pill 检查更新, which shows `ProgressView` + 正在检查 and is disabled while running. On a module card the version reads as its title line (M9).
    - Then a result line, never blank: 「已是最新」 (success ✓, M8), 「有 1 个更新」 (accentBlueText), or 「模块源暂不可用 · HTTP 404」 (warningText; the button stays enabled).
  - **Module card:**
    - Title; a 24 pt version chip: 「内置 v1」 on `panelInner`, or 「已启用 v2」 in success tint.
    - Status line in secondary; notes clamped to 2 lines + 「更多」.
    - 下载并评测 turns into an inline `ProgressView` + 正在下载 or 正在评测 in the same slot.
    - ↻ 恢复内置版本 (a grey pill) only when not built-in. A fallback notice is a warning strip.
  - **CompareCard** (R1, R2):
    - Header: a 36 pt tile, the title, 「v1 与 v2 · 同样 8 个用例」, and a delta capsule (「+25 分」 success tint; red tint if negative; `panelInner` if 0).
    - Score cards: two `panelInner` cards (radius 16, 12 pt gap, `arrow.right` between), each with 「v1 · 使用中」, the 28 pt %, 「4/8 通过 · 平均 0.63」 and a 6 pt bar.
    - Bars: live `#52525C`, candidate `#18171C`, track `#CFCED3` (R1); dark `#8E8E93` / `#F2F2F4` / `#3A3A3C`.
    - Filter: a segmented control 全部 8 / 有变化 4 / v2 未通过 2.
    - Rows: title; a 「v2 已修复」 (`successText`) or 「v2 退步」 (`criticalText`) sub-line; 28 pt status pills (✕ 未通过 → ✓ 通过); a chevron.
    - Expanded (R2): 「输入」 + text, then two `panelInner` cards (version, mono score, pill, output).
    - Footer (ST6): two equal 50 pt pills, 暂不 (grey) and 启用 v2 (`panelPrimary`). While `blocking` is non-empty, the primary is disabled and the first reason shows above in `criticalText` `.footnote`; never hide it.
  - **After 启用 or 撤销:** a `float` toast (M10): 「已启用 v2 · 下次连接生效」 + a white pill 立即重新连接. It dismisses after 4 s, but not while VoiceOver runs; an announcement is posted.
  - **更新记录** (R3):
    - Single-select outline pills, 30 pt; selected `panelPrimary` with a white label.
    - Event cards: white, hairline, radius 16, padding 16, 12 pt gap. Title `.body` medium; meta 「v1 → v2 · 12:48」 (`.footnote` mono).
    - One 22 pt tag, radius 7: 已启用 (success tint), 已回退 (outline), 已拒绝 (critical tint), 已回落 (warning tint).
    - A grey ↶ 撤销 pill only on the current activation; superseded entries get a flat chip and no undo (SD5).
    - Empty: 「还没有更新记录」 in an 88 pt card (J).

### 3.3 设置

- **Header** (R6): eyebrow 「CUVEN SOLOMON · 设置」, `.title`, one line, then 24 pt. Four groups per SPEC11; labels align with the card's text inset (ST9).
- **Rows:**
  - Toggles: a system `Toggle`, tinted `panelPrimary` (light) or `accentBlue` (dark) (R6, ST9, C16).
  - Descriptions: one line. The fail-closed, always-on and high-security warnings stay visible as their one-liner; longer text moves to ⓘ (ST1 counter-example).
  - Menu rows (协议, DNS, 外观): the value in `.body` secondary + `chevron.up.chevron.down` (11 pt semibold, tertiary).
  - Push rows: `chevron.right` (13 pt semibold, tertiary). 版本: a plain value.
- **传输方式:** a full-width segmented control inside the card (36 pt). The selected option's detail is a `.footnote` line 8 pt below, cross-fading with `quick` (ST7).
- **混淆强度 StepSlider** (R6; ST4 and ST5 for the stops):
  - Track: 4 pt capsule; filled part `panelPrimary`, empty part `#CFCED3` (dark `#3A3A3C`).
  - Stop dots: 8 pt, filled left of the knob and a hollow 1.5 pt ring to the right.
  - Knob: 28 pt white, shadow 15 % radius 4 y 2, plus a 0.5 pt hairline.
  - Labels: the value + 「推荐」 (`.caption` semibold secondary, no box) at the top right; end labels `.subheadline`.
  - Hint: a 15 pt `gauge.with.dots.needle.33percent` symbol + `.subheadline` secondary.
- **智能模式**, when it includes settings: one row 「已包含：后量子加密、阻止局域网访问、防止应用绕过 VPN」 (secondary + `chevron.down`, `expand`). Expanded rows (ST8): tertiary text, a disabled ON `Toggle`, and the sub-line 「由智能模式启用」. No indented children.
- **Locked** (ST10, M12): one unboxed banner under the header: `lock.fill` 17 pt + a `.headline` title + the existing `.subheadline` text, then 16 pt. Rows swap their control for a 13 pt tertiary `lock.fill`; values stay at full opacity.
- **UnsavedChangesBar** (R4):
  - A 56 pt capsule (`Layout.saveBarHeight`), 16 pt margins, 12 pt above the tab bar.
  - 「1 项未保存的更改」 (`.body` medium white, count ticking), then two 44 pt pills: ↶ 放弃 (`panelFloatSecondary`) and ✓ 保存 (white).
  - Save: `ProgressView`, then ✓ (`quick`), then the bar leaves (`float`). Content gets a bottom inset of the bar + 24.
  - No modal "saved" alert (M17). SaveBar semantics are unchanged.
- **Changed dot:** 8 pt `changedDot` with a 1.5 pt card-colour ring, at the top-right corner of the row's trailing control (R4).
- **例外网络 / 例外规则** (R5):
  - Chips: 32 pt (44 pt hit area), 1 px `#DFDFE1` border, label + secondary count. Selected: `accentBlueTint` fill, `accentBlue` border at 40 %, ✓ in `accentBlueText`.
  - A 「5 / 10 条 · 清除」 summary row.
  - IconTileRow: a 32 pt hairline letter tile, title, subtitle, mono trailing value; 「+2 条更多」 at the text keyline.
- **Option pickers / 协议** (ST2): one card per group, title + one-line description, a trailing `accentBlue` ✓ on the selected row. 「推荐」 is a badge, not part of the title. Warnings go in a separate neutral card with a warning-coloured ⚠.
- **Rule editor:** PanelActionFooter (R6): meta text left; ✕ 取消 (white pill + hairline) and ✓ 保存 (`panelPrimary` + shadow), both 44 pt.

## 4. Charts (LiveSpeedChart; measured on F1)

- **Plot:** height = `clamp(0.18 × width, 64, 120)`. F1's aspect is 0.157, about 65 pt on a phone (C15). The x-domain is fixed (`plannedDuration`). No axes, gridlines, tick labels or legend (F1; SP1 counter-example).
- **Line:** 2 pt light, 2.5 pt dark (SP5); round caps and joins; monotone cubic.
- **Dots:** samples are 4 pt solid in the line colour (F1). While a phase runs, the live head is a 7 pt dot with a 2 pt card-colour ring (SP6, M14), faded out with `quick` at phase end.
- **Fill:** a vertical `LinearGradient` in the line colour, anchored to the plot rect, ending at 0 at the baseline. Stops measured on F1 are near-linear:

| Series | Top | Middle | Baseline |
|---|---|---|---|
| Download | 0.55 | 0.28 | 0 |
| Upload | 0.50 | 0.26 | 0 |
| Dark mode, both (J; SP5 ≈ 0.2) | 0.30 | 0.14 | 0 |

- **Y-domain:** grows only; a fine nice-number ladder (1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8 × 10ⁿ) applied to **1.1 ×** the max, animated with `rescale`. F1's curve reaches the top of the plot (C18).
- **p90:**
  - A full-width 1 pt `speedRule` (M13) that fades in with `grow` at 5 or more samples.
  - 「第 90 百分位」 (`.footnote` secondary) sits 2 pt below its left end.
  - Over a fill, the caption gets a card-colour backing at 85 % (padding 2/4, radius 4). F1's caption over purple measures 2.9:1; with the backing it is ≥ 4.5.
- **Empty:** one 1 px dashed baseline (dash 3, gap 5, `panelHairline`). No p90, no dots (SP10).
- **Handoff:** the orange line stops at its last sample; purple starts at its own origin; each chart owns its domain.
- **Accessibility:** one element, 「下载 19.6 Mbps，第 90 百分位，18 个样本」, plus `accessibilityChartDescriptor` for Audio Graphs.

## 5. Accessibility

- **Dynamic Type at accessibility sizes:**
  - Readings: the unit moves under the number (`ViewThatFits`), never shrinking below the style.
  - Metrics row: a `VStack` (`AnyLayout`).
  - Slider: the title wraps to 2 lines and the control grows from 80 pt; the knob stays 52.
  - Settings and diagnostics rows: the trailing control moves under the text.
  - Segmented control: becomes a `Menu`. Matrix: a mode picker plus a single column (SD4).
  - Floating bar: a full-width bottom panel, the count line over two stacked pills.
  - Hero: avatar and text stack; action pills stack full width.
  - No truncated titles anywhere; wrap instead.
- **Hit targets:** 44×44 minimum for ⓘ, chevrons, matrix cells, chips (32 pt visual + `contentShape` padding) and the ↶ pill. The knob is 52.
- **Contrast:**
  - Text pairs in §1.5 are ≥ 4.5:1; graphics ≥ 3:1.
  - Under Increase Contrast: 1 pt hairlines, no shadows, p90 `#8E8E93`.
  - Status always pairs colour with a glyph and a word.

| Control | VoiceOver semantics |
|---|---|
| Slider | A button 「开始测速」 / 「停止测速」. Value: phase + progress. Hint: 「也可以向右滑动」. Phase changes are announced politely (`AccessibilityNotification.Announcement`), never per sample. |
| Readings | One element each: 「下载 19.6 Mbps，第 90 百分位」. Nil reads 「尚未测量」, never 「–」. |
| Packet loss | Header: a button with expanded state. Bar: 「已接收 97%，丢失 3%，已测 1000 / 1000」. |
| Pills, segmented | `.accessibilityRepresentation { Picker }`, so selection is native. Filter chips: toggle buttons with `.isSelected`; the label includes the count. |
| StepSlider | `accessibilityAdjustableAction`; value 「平衡，推荐」; a selection haptic per step. |
| Toggle rows | Native `Toggle`: label = title, hint = description. Included rows read 「已开启，由智能模式启用，不可更改」. |
| FillSliderRow (read-only) | Static text 「可疑丢包率 3%，范围 1% 到 10%」, not adjustable. |
| Matrix | Group rows have the header trait. Each cell is one element: 「智能模式，后量子加密：已强制」. The legend is readable. |
| CompareCard | 「v1 使用中，8 个中通过 4 个，平均 0.63」; delta 「提升 25 分」; row 「用例名，v1 未通过，v2 通过，已修复」 with an expand action. |
| Hero | One combined element: 「已连接，服务器 X，已连接 12 分钟」. The action pill is separate. State changes are announced. |
| Floating bar, toasts | Announced on appear. A toast doesn't auto-dismiss while VoiceOver runs. |

## 6. Do not

- **Imagery:** no maps, globes, flags or favicons; no giant power button; no promo cards (H1/H2); no error or status illustrations; no saturated gradient backgrounds or gradient text (SP8).
- **Charts:** no labelled or decimal y-axis, stepped lines, legend or gauge (SP1); never 0 for "not measured" (M15).
- **Scores and colour:** no score rings or gamified percentages on 安全组件 (SD1); no red for 未连接 or for suggestions (SD2); no filled red disconnect button (H6, H8).
- **Lists and tables:** no zebra rows (SD3), no bordered web tables, no per-row floating cards (M5), no indented child toggles.
- **Copy and controls:** no 3-line descriptions with "Learn more" (ST1); no undo on the current version (SD5); no modal "saved" alert (M17); no hidden disabled primary button.
- **Motion:** no fake progress (traced border or button fill while connecting: H3, H10); no rolling `numericText`; no bounce; no loops besides `ProgressView`.
- **Surfaces:** no Liquid Glass on panel cards or the slider; no teal next to blue on a screen; no hashes or sha256 on primary surfaces.

## 7. Conflicts resolved

1. **C1 · Slider geometry.** SPEC10 says a 72 pt capsule with a 56 pt knob; F3 measured at 3x is 80 pt, a 52 pt knob, a 14 pt inset and a radius-24 rounded rectangle. **F3 wins.**
2. **C2 · Slider subtitle colour.** F3's grey `#88878C` is 3.6:1 at 13 pt; use tertiary `#6A6970` (5.4:1).
3. **C3 · Packet-loss bar.** F2's green `#458950` with 「97%」 at ~70 % white measures 4.2 and ~3:1. Use `#2E7D46` with both captions 100 % white (5.1:1); hierarchy comes from size and weight.
4. **C4 · Download orange.** F1's `#E18436` is 2.8:1 on white, under the 3:1 graphic minimum; keep `#D9731F` (3.3:1), same hue.
5. **C5 · Card border and shadow.** GUIDELINES says "never a ring and a shadow on the same element"; SPEC11 and R1/R4 show a hairline plus a soft shadow. **The owner's references win** for light-mode panel cards; dark mode uses the hairline only.
6. **C6 · Accent.** Teal is the current app accent; F3, R4 and R5 use blue. Blue becomes the single accent on all three pages and teal stays only in legacy data tokens. This scope is my judgement; the lead may confirm.
7. **C7 · p90 line.** F1's `#ABABAB` is 2.3:1. It is kept, because the reading prints the same value, so the line is redundant information; Increase Contrast uses `#8E8E93`.
8. **C8 · Amber tag text.** R3's `#998049` is 3.4:1; use `#7F5E1E` on `#F7F0E1` (5.3:1), same hue.
9. **C9 · Slider surface.** SPEC10 asks for glass on iOS 26, but F3 is solid white and SPEC11 keeps glass to system chrome; use a solid `panelCard` on every version.
10. **C10 · Connecting progress.** The research suggested H3's traced border and H10's in-button fill. Both are rejected: the progress is indeterminate and the brief asks for quiet; the avatar shows a `ProgressView`.
11. **C11 · Callouts.** The research suggested floating them above the tab bar (H5); the pinned slider owns that space, so they are inline strips in the hero card.
12. **C12 · Page title.** R6's ratio gives 22 pt; tab roots use 28 semibold, and sub-pages and sheets use 22.
13. **C13 · Packet-loss box radius.** F2's ~5 pt web radius becomes 16 in the panel family; its white fill and hairline are kept.
14. **C14 · Number transitions.** The research and the existing `Motion.numeric` roll digits. The owner's brief wins: a 120 ms per-digit cross-fade, uptime included.
15. **C15 · Plot height.** F1's 0.157 aspect gives 57 pt on a phone; use 0.18 × width with a 64 pt floor.
16. **C16 · Toggle tint.** R6 and SPEC11 specify near-black; a near-white dark-mode track would hide the white thumb, so dark mode uses `accentBlue`.
17. **C17 · Fill-slider and segmented styling.** ElevenLabs' black fill and Air NZ's black segment would override the owner; R7's light-grey fill and R1's white pill win.
18. **C18 · Y headroom.** SPEC10 says 1.25 ×; F1's curve touches the top, so use 1.1 × on a fine ladder, still growing only.
19. **C19 · Canvas.** F3's `#F2F1F7` versus R3–R7's `#F4F4F4`; use `#F4F4F4` everywhere (5 of 7 owner references).
