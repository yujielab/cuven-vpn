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

## U2 models (W4): result recorded, rules-only

- `cmd/cuven-names-train` (namefeat.OfLabel → tinynn sparse, 16 hidden, union with today's rule; thresholds chosen on
  validation only; the synthetic selection set was held out from the candidate but is training data of today's rule).
  Held out (Majestic split seed 1, 177,143 test labels; 10,000 synthetic-val labels from
  cuven-exempt-train's existing generators):
  - today's rule: false flags 0.67 % of all 177,143 test labels (0.90 % of the 130,900 scored; 1,179 labels), synthetic
    recall 0.912 ± 0.006 (syllables 0.624);
  - candidate + rule: false flags 0.71 % of all (0.95 % of scored; 1,250 labels), synthetic recall 0.955 ± 0.004 (syllables 0.825, no generator worse).
- Verdict by rule R: **does not ship** (more false flags than today's rule on the same test labels; the tool now
  compares counts, as its doc and DESIGN12's "≤ today's" say). DESIGN12's U2 row divides by scored labels: use 0.90 %. U2 stays rules-only for W4.
- A future round needs a fresh, untouched test split (a later Majestic snapshot, or eval5's real families) and a
  threshold rule registered before the run. eval5, `.cn` and curated bank sets were not run here.

## Ledger figures for REGISTRY §1.7 (lead copies)

- CPU, D12: U1 Provable.TargetSize 64 ns per envelope with the floor map and the U10 meter (channel alone 48 ns, a
  floored non-bucket draw 26 ns; 0 allocations), U10 meter 19 ns per envelope (linux/amd64 Xeon); U7
  release 0.5 µs per packet (EXP, 强 only).
- Relay, U6: 54 ns per envelope single session; 115 ns/op wall with 4 sessions contending on the shared Tables
  mutex on 4 saturated cores, so about 4 × 115 = 460 ns of CPU per envelope ≈ 0.4 % of a core per 100 Mbit/s
  (line: 3 %). Per-session state 56 B (Policy) + 56 B (rate gate).
- Memory, D12: U1 tables 1.1 KiB file, U10 meter ≈ 2.5 KB per direction; tinynn load 0.08 ms typical, 2.8 ms for a
  cap-size trackerflow file.

## Reserved for N10 (not built now)

- DESIGN17 A5 will want a `prs` DataReport TLV carrying the relay's downstream maximum datagram payload. Reserve a TLV
  type for it next to the path report (type 1); N10 builds it when A5 asks.

## For decide (core/modules/kind_shaper.go, v2 cases)

- Mode 1's policy applies the W1 floor map before the table. So that module cases measure what mode 1 sends:
  - in `runChannel`, use `d = channel.FloorDraw(d, e.maxWire)` after `cuventransport.BucketSize(...)` and before
    `channelRow`;
  - in `simulateChannel`, call `p.SetFloor(true)` after `channel.New`.

## DESIGN18 field lab (Go: `core/internal/fieldlab`, build tags `fieldlab advlab`)

Frozen API (R3 OK, round 4; merged to dev as ee4d4ca, 2026-12-03). Shapes: `Run`, `Row`, `Cell` (with
`Comparisons`), `Comparison`/`Analysis`, `Summary`, `Machine`, `Scorecard`, `Transfer`; run loop `RunCell`; verdicts
`Compare`/`Cell.Finish`. Verdict rules, also frozen:
- A paired t 95 % interval of the reference row minus the other, over seeds, analysed twice: over clean pairs and over
  all kept pairs. A lead or a loss needs both analyses to have ≥ 10 pairs, an interval excluding 0, and ≥ 5 % relative
  effect. Otherwise the verdict is a tie.
- Rows run interleaved until the reference has ≥ 10 kept and ≥ 10 clean pairs with every row, capped at 2n indices.
  Short at the cap, the verdict is "unstable".
- `Run.Harness` covers only runner-attributable failures (helper start/exit, setup, keys, direction check). These runs
  are rerun and never compared.
- `Run.Flag` covers protocol behaviour: a gap ≥ 1 s, < 10 % of the path rate on a clean path, or a tunnel that did not
  come up, connect, carry data, or whose client crashed (at 0). Flagged runs are kept at their measured value.
- A cell where any row had more than one harness failure is noted "not for publication". So is a scorecard with
  `CUVEN_FIELDLAB_*` diagnostics set (`-diag`).

Addendum 2026-12-06 (additive, lead OK; no frozen field changed, verdict rules untouched): `Path.MTU` (IPv4 packet
bytes, 0 = `DefaultMTU` 1500). UDPProxy drops bigger datagrams without ICMP. `RunStats` gains `UpMTU`/`DownMTU`
`{Oversize, MaxSize}`. Default cells: clean, deep queue (3 BDP), cellular-like (MTU 1400) and 3 % loss, each named
with its queue depth and MTU.

Addendum 2026-12-06, second (frozen rule added by the lead's decision on R4's review):
- A row flagged on ≥ 80 % of its kept runs in a cell (`DeadShare`, `Row.FailsOnPath`) is reported as
  「此路径上无法工作」 / "fails on this path (k/N runs flagged: <first reason>)". It does not enter the paired analysis.
- The comparison reads "other row fails on this path", "reference fails on this path" or "both fail on this path".
  The table shows the working row's absolute goodput and 95 % interval instead of a difference.
- No relative difference is printed against a zero base.
- The MTU cells are two: "1400 B path, PMTU black hole both ways (no ICMP)" (`-paths blackhole-1400`) is a strict
  worst case, oversize packets dropped both ways without ICMP. "1400 B path, fragmenting" (`-paths fragment-1400`,
  `Path.Fragment`) delivers them as two IPv4 fragments: one extra 20-byte header, each fragment crossing the link and
  its loss alone. `MTUStats` gains `Fragmented`.
- Path keys for `-paths`: clean, deep-queue, blackhole-1400, fragment-1400, loss-3. An unknown key is an error.
- The client prints `fieldlab.TunnelMarker` after its harness steps. A crash on any goroutine, or an exit after the
  marker, is a flagged run at 0 ("client crashed: …"), not a harness failure.
- 1400-byte models, one name each across labs (proposed to dns 2026-12-07; lead's rule: no cross-lab 1400 statement
  until agreed): blackhole-1400 and fragment-1400 are shape's (UDP proxy); access-1400 "1400 B access link (client
  kernel knows it; downstream > 1400 B dropped, no ICMP)" is dns's (bridge). A 1400 statement names its model. Agreed
  with dns 2026-12-07. `Path.ClientLink` (additive) marks the access model; the UDP proxy refuses it, and on dns's
  bridge MTU alone means the black hole both ways and MTU + Fragment the fragmenting model, as `Path` documents.

Addendum 2026-12-07 (display, additive; verdict rules untouched): `Summary` gains `P10`/`P90`; every row shows its
median with IQR and p10–p90, and its slow-run share (kept runs below 70 % of the row's median, `SlowShare`).
