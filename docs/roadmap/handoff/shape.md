# Handoff from track **shape** (DESIGN12 N1, N2, N5, N6, N10, N11)

Status lines say what exists in Go today. Nothing here is wired into a connection until the lead merges the
U1 integration (after the W1 FLOOR lane) and N8 adds the stats fields.

## U1 「报文大小整形（实验性）」 — provable channel (Go: `core/shaping/channel`)

- Go API: `channel.Builtin()` → `channel.New(file)` gives a `cuventransport.SizePolicy`;
  `Policy.SetLowDataMode(bool)`, `Policy.SetExpensivePath(bool)`, `Policy.Stats()` →
  `Draws`, `Lengthened`, `BudgetEmpty`, `Digest` (32 bytes; show the first 8 hex digits).
- Stats fields requested of N8 (`core/mobile/stats.go`): `ChannelVersion` (string, e.g. "内置 v2 · 2934ac88"),
  `ChannelBudgetEmpty` (count), `ShaperFallbacks` (count), `ShaperModel` (built-in | module | fallback).
- Switch text (replaces the 0.68 sentence; DESIGN12 §9, figures from the built-in tables, synthetic prior):
  「报文大小整形（实验性）先按默认的桶填充选出每个封装的大小，再按一张预先算好的随机表把其中一部分再加长（从不变短）。
  选择只依据默认填充选出的大小和已经发出的大小，不读取封装的真实长度和类型，所以按数学构造，它透露的长度信息不会多于默认填充。
  在我们的合成上行负载上，单个封装真实长度的剩余不确定性由约 1.40 比特提高到约 1.78 比特，代价是上行字节平均多约 5%
  （上限为默认填充字节的约 6%）。这一保证针对封装长度：在 HTTPS/3 上多个封装会合进一个 QUIC 包，那里的效果是测出来的，
  不是证明的。它不改变时序、包数和总流量。对真实流量识别系统的效果未经验证。」

- **Not met (stays 实验性):** DESIGN12's U1 oracle asks best guess of the exact length ≤ 0.43 at ≤ +5 points; on this
  repository's synthetic lab prior the optimal channel reaches 0.463 (default padding 0.587). H(T|W) ≥ 1.60 bits is met
  (1.78). Per D-04, U1 is on at 强 only after F1 and the owner's field A/B; until then the switch stays 实验性.

## U10 诊断 line (Go: `core/shaping/meter`)

- Go API: `meter.Meter.Estimate()` → `N`, `WireLow/WireHigh`, `DefaultLow/DefaultHigh` (bits), `Padding`,
  `DefaultPadding`, `Shown` (false below 10,000 envelopes). Only these scalars cross IPC.
- 诊断 row, shown only while 报文大小整形 is on and `Shown`:
  「本次连接：长度不确定性 x–x′ 比特（默认填充 y–y′）· 12 级长度」, subtitle
  「仅为本机统计，不代表对抗真实识别系统的效果」. Below 10,000 envelopes: 「统计中（已计 N 个封装）」.
- Cleared at tunnel close; nothing persisted.

## U2 names, stage A (Go: `core/exempt/clean`, `core/mobileexempt`)

- `mobileexempt.Clean` output gains `modelUnavailable` (bool). When true, 例外网络 shows one line above the candidates:
  「随机域名检查不可用」 (the built-in random-name model failed its checks; rules still run).
- `mobileexempt.Risk(input, exact)` → `{"flags":[{"code":"dga","detail":"bigramNLL"},…],"modelUnavailable":…}` with
  the same codes as capture candidates (`tracker`, `dynamic`, `lookalike`, `typo`, `dga`). Call it when the user types a
  rule (show the flag row under the field before saving) and for each saved rule in the list (same risk chips as the
  capture review). Flags only advise: saving stays allowed.
- `core/internal/namefeat` is shared plumbing for `domain-risk` and the shield; no UI.
