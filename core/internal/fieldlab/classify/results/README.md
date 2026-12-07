# 握手合并 pair rows — NOT QUOTABLE

我们自己的分类器，不代表审查系统.

`coalescing-h3-n200.json` and `coalescing-tcp-n200.json` are TestCoalescingCell's rows from 2026-12-03. They are kept
as a record and are **not quotable**, for three reasons:

1. **The build commit was never pushed.** The rows record de102d35 with "parents f35119a8 ad312e4e". f35119a8 is
   local (its agile side is 120aa566, which contains REL-1a, agile df99ab7); ad312e4e is decide's, pushed. The
   `core/mobile/stats.go` conflict was resolved to decide's side. de102d35 is on no origin branch. To rebuild it,
   merge decide ad312e4e with agile 120aa566 the same way, or rerun once REL-1a (df99ab7) is on dev. Name the sources
   with `CUVEN_FIELDLAB_SOURCES`.
2. **The Solomon-vs-Chromium rows (all 1.000) read the harness at least as much as the protocol.** The workloads
   differ: Sim Reno with no inner handshake against a real page load that ends with a Playwright teardown. Solomon
   runs in the test process and is near-deterministic; Chromium runs in its own process. Quote them only as
   "separable in this harness; attribution to the protocol not controlled", never as a ranking.
3. **The halves controls measure drift, not the null for interleaved comparisons.** Duration correlates with capture
   index, and the live heap grows by about 220 KB per capture (review R2).

These rows become quotable only once three controls exist: an interleaved null, a harness-null client out of
process, and opening-only and sizes-only cells with an equalised workload.

## Process isolation (all cells)

A closed wg.Tunnel is not collected. That costs about 200–330 KB of heap per capture, and the lead is chasing the
cause. Long in-process runs therefore drift with their own heap. Cells capture in blocks, each block a fresh process
(TestNullCapture/TestNullAnalyse). We keep that design even after the fix.
