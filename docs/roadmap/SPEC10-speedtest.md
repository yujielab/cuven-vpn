# SPEC10: 测速 replaces the home screen (Swift only)

Base commit: `71d2e77`.

The owner sent three reference images and a motion brief, and decided:
- **The home screen is replaced** by a speed test page. The connect control moves elsewhere (decided below).
- **The test runs against Cloudflare's public speed test, through the tunnel when connected.** The owner chose this.
  Packet loss is measured with 1,000 small UDP packets.

Reference images (look at them; they are screenshots of speed.cloudflare.com plus a slider):
- `/root/.claude/uploads/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/5f442ad3-image.jpg`, figure 1: Download and Upload with live
  curves, a 90th-percentile line, and Latency / Jitter / Packet Loss with ↓/↑ loaded values;
- `/root/.claude/uploads/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/6b22f433-image.jpg`, figure 2: the packet loss card;
- `/root/.claude/uploads/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/b7d0a937-image.jpg`, figure 3: 「滑动以启动」 with the
  subtitle "Default".

The page is figure 1 on top, figure 2 below it, figure 3 at the bottom. UI text is Simplified Chinese (product rule),
units stay as in the figures (Mbps, ms). The design must use the app's design system: `ios/App/DesignSystem` (tokens,
`CuvenColor`, `Space`, `Motion`, typography, Liquid Glass on iOS 26+ with material fallbacks on 17–25). Add tokens for
the download orange and upload purple, with light and dark values.

Common rules for every agent: `BRIEF8.md` next to this file (git trailers, Swift harness, product rules, report).
Deployment target iOS 17.0.

---

## 1. Motion brief from the owner (verbatim intent, implement faithfully)

### Figure 3 · 滑动以启动

- **Press.** Within 100 ms the blue round knob shrinks to 0.97. Its bottom shadow tightens a little, like a fingertip
  pressing it. The white capsule stays still.
- **Drag.** The knob follows the finger exactly. The most important detail is a transition band about 24 pt wide in
  front of the knob:
  - text far from the knob stays sharp;
  - the closer a glyph is to the knob, the softer it gets: blur grows from 0 to 4 pt and opacity falls with it;
  - so 「滑动以启动」 disappears glyph by glyph as the knob passes, and dragging back restores it along the same path.
  - Apply this to the title and the subtitle.
  - Per glyph: use iOS 18 `TextRenderer` where available, and a per-character fallback on iOS 17. Keep it smooth at
    120 Hz.
- **Release.**
  - The trigger point is 85 % of the travel.
  - Below it, the knob glides back in about 280 ms (soft spring).
  - Past it, release gives one light haptic. The knob settles at the right end, and its white arrow cross-fades into a
    progress ring within 160 ms.
  - 「正在测速」 appears in the left part of the track, so the user sees at a glance that the gesture worked.

### Figure 1 · download, upload and live curves

- **Download start.** When the first valid sample arrives, the orange starting point and the download reading appear
  together.
  - Each new sample extends the curve by a short segment from its end only, and the gradient fill below grows with it.
  - Segments already drawn stay where they are, so the user can see the moment the speed rose.
- **Readings.**
  - The positions of "Mbps" and of the decimal point are fixed. Digits are monospaced.
  - Only the digits that changed cross-fade, in about 120 ms, so the eye stays on the reading even when the speed swings.
- **Handoff to upload.**
  - The orange line stops at its last sample, and the download result stays.
  - When the first upload sample arrives, the purple line starts from its own origin. The two colours hand over
    naturally.
  - The grey 「第 90 百分位」 reference line fades in when that statistic is available.
- **Bottom metrics.**
  - The titles and units of 延迟, 抖动 and 丢包 hold their places from the start.
  - When a value is ready, it appears in place with a light blur of about 2 pt clearing to sharp.
  - While packet loss is unknown, keep 「–」, so waiting is never read as 0 %.

### Figure 2 · 丢包测量 card

- **While testing.**
  - The (1,000/1,000) position shows how many packets have been measured.
  - Green and red show the received and lost share of the measured samples.
  - On each update only the boundary between the two colours moves, smoothly, in about 180 ms.
  - At the end, green stops at its share (for example 97 %) with a narrow red strip on the right. The central
    「已接收 97%」 freezes together with the bar.
- **Expand details.**
  - The card's top is the fixed anchor. Tapping the chevron on the right rotates it, and the card's bottom edge
    extends downward in about 260 ms.
  - New content is slightly blurred at the expanding edge and sharpens as space opens.
  - Collapse runs in reverse: the details fade first, then the bottom edge retracts. The title never moves.

**Overall.** The most recognisable detail is the finger-following blur at the knob's leading edge. The quieter
everything else is, the more refined it looks.

**Reduce Motion.** Keep the slider following the finger and the real data updates. Replace blur, scale and expansion
movement with short fades.

### Decisions for what the brief leaves open

- **Stopping.**
  - While testing, tapping the knob (the progress ring) stops the test.
  - 「正在测速」 becomes 「已停止」, and the results so far stay.
  - VoiceOver: the control is a button 「开始测速」 / 「停止测速」 (no dragging needed). Expose its state, and announce
    phase changes politely.
- **After a finished test.**
  - The ring completes and cross-fades into a checkmark (160 ms), with a success haptic.
  - After 1.2 s the knob glides back (280 ms), and the title becomes 「滑动以重新测速」.
  - Results stay until the next test starts; then the old curves and values fade out (160 ms) before the new run.
- **Subtitle (figure 3's "Default").**
  - Connected: the current server's display name.
  - Disconnected: 「未连接 · 直连测速」.
  - Connecting or reasserting: disable the control, with 「正在连接，稍后再测」.
  - Blocked by fail-closed (reconnecting): disable it, with 「正在重连，暂不能测速」.
- **ⓘ buttons.** Each opens a short Chinese explanation in a popover:
  - 下载 / 上传: what is measured and that the big number is the 90th percentile of the samples;
  - 延迟: idle round trip, and ↓/↑ are the round trips while downloading and uploading;
  - 抖动: variation between consecutive round trips;
  - 丢包: 1,000 UDP packets; target and timeout.

---

## 2. The measurement (engine)

All network work runs in the app process. When the VPN is connected, its traffic goes through the tunnel
(includeAllNetworks); otherwise it goes direct. Requests use `URLSessionConfiguration.ephemeral`: no cookies, no cache,
no credential storage. Use a generic User-Agent and add no identifiers.

**Order.** Unloaded latency → download (with loaded latency) → upload (with loaded latency) → packet loss.
`progress` goes from 0 to 1 over these phases, for the ring.

1. **Unloaded latency.**
   - 20 sequential `GET https://speed.cloudflare.com/__down?bytes=0` on a warm connection. Discard the first: it pays
     connection setup.
   - Per sample: from `URLSessionTaskMetrics`, the transaction's `responseStartDate − requestStartDate`, minus the
     server's processing time from the `Server-Timing` header (`cfRequestDuration;dur=…`) when present.
   - Latency is the median. Jitter is the mean absolute difference between consecutive samples.
2. **Download.**
   - Sequential `GET …/__down?bytes=N` on one session, with a size ladder of 100 kB, 1 MB, 10 MB, 25 MB, 100 MB.
     Move up a step after a request finishes in under 1.5 s; keep the size once requests take longer.
   - The phase runs for 10 s of transfer, or until a data cap.
   - Bytes are counted in the data delegate. A **sample** is the throughput over each 0.5 s window, in Mbps.
   - The first sample counts once at least 0.5 s of transfer and at least 64 kB have passed.
   - The **reading** shows the latest p90 of the samples so far (or the latest sample until there are 3). The final
     value is the p90 of all samples, excluding the first second (slow start).
   - The p90 line fades in once there are at least 5 samples.
3. **Upload.** The same, with `POST …/__up` and a body of N random bytes (generate once, reuse). Count bytes with
   `didSendBodyData`. Ladder: 100 kB, 1 MB, 10 MB, 25 MB, 50 MB.
4. **Loaded latency (↓ and ↑).**
   - During download and during upload, a second ephemeral session (its own connection) sends `…/__down?bytes=0`
     every 400 ms. Use the same measurement as in step 1, and skip that connection's first request.
   - Report the median, and the jitter of each set.
5. **Packet loss.**
   - 1,000 DNS queries (A, `speed.cloudflare.com`, recursion desired) as UDP datagrams to `1.1.1.1:53`, sent through an
     `NWConnection`. Each query's DNS ID is its sequence number.
   - Paced at 100 per second. A query counts as lost when no matching response arrives within 3 s.
   - **measured** = received + timed out; it drives (n/1,000).
   - Loss = lost / measured. It shows 「–」 until measured > 0.
   - Also record the per-packet RTT median for the details.
   - **Check first:** the core's tunnel policy (`core/tunnel`, `core/exempt`, smart and high-security modes) must not
     block or intercept UDP to 1.1.1.1:53 from the app.
     - If it does under some mode, measure loss against the DNS server the tunnel itself uses (from the profile's DNS
       setting) and say so in the details.
     - If neither is possible, say why.
   - 例外网络's DNS interception only answers the synthetic resolver address. Verify this.
6. **Data caps.**
   - Defaults per test: download 200 MB, upload 100 MB.
   - When the current path is expensive or constrained (Low Data Mode; use `NWPathMonitor`): 50 MB and 25 MB.
   - Record the bytes used. The details show 「本次测速用量」.
7. **Errors.**
   - If speed.cloudflare.com cannot be reached, the phase fails: 「无法连接测速服务器」. Keep partial results.
   - Timeouts: 10 s per request, no `waitsForConnectivity`.
8. **Cancellation.** Cancel the URLSession tasks and the NWConnection at once. No callbacks after a stop.
9. **Results** live only in memory: no persistence, no logging of addresses.

### Contract between engine and UI (both agents implement against this; names may get small additions)

```swift
enum SpeedTestPhase: Equatable, Sendable { case idle, latency, download, upload, packetLoss, finished, stopped, failed(String) }
struct SpeedSample: Equatable, Sendable { var time: TimeInterval; var mbps: Double }   // time since the phase's first byte
struct SpeedDirectionResult: Equatable, Sendable {
    var samples: [SpeedSample] = []
    var reading: Double? = nil          // what the big number shows
    var p90: Double? = nil              // nil until >= 5 samples
    var loadedLatencyMs: Double? = nil
    var loadedJitterMs: Double? = nil
    var plannedDuration: TimeInterval   // fixed x-domain of the chart
}
struct PacketLossResult: Equatable, Sendable {
    var total: Int = 1000; var sent: Int = 0; var received: Int = 0; var lost: Int = 0
    var measured: Int { received + lost }
    var lossRatio: Double? { measured == 0 ? nil : Double(lost) / Double(measured) }
    var medianRTTMs: Double? = nil
    var target: String = "1.1.1.1:53"
}
struct SpeedTestSnapshot: Equatable, Sendable {
    var phase: SpeedTestPhase = .idle
    var progress: Double = 0
    var latencyMs: Double? = nil
    var jitterMs: Double? = nil
    var download: SpeedDirectionResult
    var upload: SpeedDirectionResult
    var packetLoss = PacketLossResult()
    var bytesUsed: Int64 = 0
    var limitedByDataMode = false
    var throughTunnel: Bool
}
```

- `@MainActor @Observable final class SpeedTestModel` owns `snapshot` and `start(throughTunnel:)` / `stop()`, and
  publishes at most about 20 updates per second.
- Put the pure logic in Foundation-only files, so the Linux XCTests run:
  - `SpeedStats` (median, p90, jitter);
  - `ThroughputWindow` (bytes/time → samples);
  - `SizeLadder`;
  - `DNSProbePacket` (encode the query, parse a response, match the ID);
  - `PacketLossTracker` (sent, received, timeouts by deadline);
  - `ServerTiming` (parse the header);
  - `SpeedTestPlan` (caps by path);
  - `SpeedFormat` (Mbps to 3 significant digits: "19.6", "5.38", "123"; ms to "117" / "24.6" / "5.5").

---

## 3. UI components (against the contract; pure geometry in Linux-testable helpers)

- `SlideToStartControl`: the brief's figure 3.
  - Capsule about 72 pt high with a soft shadow, glass on iOS 26 and material below that. Knob about 56 pt, with a
    blue gradient and a white arrow.
  - Title in the accent blue and the subtitle in the secondary colour.
  - Pure helpers:
    - glyph blur and opacity from the distance to the knob's leading edge (band 24 pt, max blur 4 pt);
    - the trigger decision (85 %);
    - the clamped drag offset.
- `LiveSpeedChart`: a fixed x-domain (`plannedDuration`) and a monotone cubic curve through the samples (no overshoot),
  with small dots at the samples and a vertical gradient fill fading to clear.
  - Only the newest segment animates its growth (about 200 ms).
  - The y-domain is a "nice" ceiling of 1.25 × the max. It only grows: when it grows, rescale with a 240 ms animation
    (none under Reduce Motion).
  - The p90 line is a grey hairline with the caption 「第 90 百分位」 under its left end.
- `DigitTicker`: a fixed layout of characters. Changed characters cross-fade in 120 ms. Monospaced digits.
- `BlurInValue`: 2 pt blur to sharp, with opacity, for the bottom metrics. Shows 「–」 when nil.
- `PacketLossCard`: figure 2, with the brief's motion.
  - Title 「丢包测量」 with ⓘ.
  - Inner row 「丢包测试 (n/1,000)」 with a chevron.
  - A split bar, with the centred caption 「已接收 97%」.
  - Expanded details: 已发送, 已接收, 丢失, 超时 3 秒, 目标 (1.1.1.1:53, 经隧道 or 直连), 往返中位数.
- `MetricColumn`: title + ⓘ; value + unit; ↓ and ↑ lines with the orange and purple arrows (figure 1, bottom).

All components support Dynamic Type, without clipping at accessibility sizes, and light and dark mode. Reduce Motion
follows the brief.

---

## 4. Screen and information architecture

- **Tabs become 测速, 连接, 监控, 设置.**
  - `Destination`:
    - add `.speedTest`, titled 「测速」 with the system image `gauge.with.dots.needle.67percent` (or `speedometer`);
    - **merge the old 服务器 tab into 连接**.
  - The new **连接** tab:
    - the old Home's hero status, connect control, callouts (always-on paused, error, notice), protection card and the
      本次连接 facts tiles on top;
    - then the server list that the 服务器 tab showed (ServersView content), with the 扫描二维码 toolbar button.
    - In the two-column layout: the hero column on the left and the server list on the right.
  - Remove the old "当前服务器" card that linked to the servers tab (the list is now on the same page).
  - Update every `router.select(.servers)` / `.connection` use, the ⌘1–⌘4 shortcuts, the floating rail, deep links and
    tests to match.
  - Existing tests that encode the four old tabs must be **updated to the new structure**, not loosened. Say so in the
    report.
- **The 测速 tab is the first tab** and is selected at launch when a profile exists. With no profile, launch selects
  连接, which offers the QR scan.
- **The 测速 page.**
  - Order: figure 1 (下载, 上传, then the 延迟 / 抖动 / 丢包 row), figure 2 (丢包测量 card), then figure 3 (the slider,
    pinned near the bottom above the tab bar, or at the end of the scroll content when space is short).
  - Navigation title 「测速」.
  - Before the first test, the charts show empty axes with 「–」 readings: no fake data.
  - In the two-column layout (iPhone Duo unfolded, wide Split View): figure 1 on the left, figures 2 and 3 on the right.
- **Privacy and README.**
  - The in-app privacy page (`PrivacyView`) and README's privacy and feature sections state what the speed test does:
    - it runs only when the user slides to start;
    - it contacts Cloudflare's speed test (speed.cloudflare.com) over HTTPS and sends 1,000 DNS queries to 1.1.1.1,
      through the tunnel when connected and directly otherwise;
    - Cloudflare sees the relay's address, or the user's when direct, and the test traffic;
    - nothing identifying is sent, and the results stay in memory only;
    - typical data use, and the caps (lower in Low Data Mode / on expensive paths).
  - Keep these edits in their own new paragraphs or bullets. Another branch edits other sentences of the same files at
    the same time.
- **Leave alone:** `PacketTunnelProvider`, the core, and `VPNController`'s connection logic.

---

## 5. Verification

- The Swift harness: copy `scratchpad/h-merged` → `h10-<key>` and `scratchpad/x-merged` → `x10-<key>`.
  - `CUVEN_IOS=<wt>/ios bash h10-<key>/check_main.sh` must end with `== done` and print no `error:` or `warning:`.
  - Add minimal stubs to your copy for any missing SwiftUI or Network API (TextRenderer, Canvas, blur,
    sensoryFeedback, contentTransition, onGeometryChange, NWConnection UDP, NWPathMonitor…), and list them.
- The Linux XCTests: add your new pure-logic test files to your copy of build.sh. They must pass.
- CI (macOS, Xcode) compiles everything and runs the XCTests after the lead pushes, so the real SwiftUI must be correct.
  Stubs only prove that it typechecks. Prefer APIs you are sure exist on iOS 17, and gate iOS 18+/26+ APIs with
  `#available`.
- List everything that only a device can show: the look, the 120 Hz smoothness of the blur band, the haptics, real
  speeds versus speed.cloudflare.com in Safari, and UDP 53 through the tunnel.
