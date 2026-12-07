# Option C split-envelope pair (2026-12-07), exploratory and NOT QUOTABLE

我们自己的分类器，不代表审查系统.

These are TestSplitCapture and TestSplitAnalyse rows.

**Build.** The rows were built on a local merge, 52c35b40, of decide 8fb1a43d and hs af3ff1cd. The merge is
unpushed, so rebuild it by merging those two commits.

**Setup.**
- **Path:** a 1400-byte PMTU black hole on both relays, 30 ms each way.
- **Solomon:** HTTPS/3 at 平衡. The inner MSS is 1240, so inner packets are 1280 bytes and their envelopes exceed the
  DATAGRAM room.
- **Arms:** off (capsules), equal, room, and room twice as the interleaved null.
- **Baseline:** Chromium 158 over HTTP/3, a 40 KB page on the same path.
- **Shape switch:** the arm's shape applies to both ends (one process-wide switch; the relay runs in the test process).
- **Order:** shuffled per round.
- **Size:** 40 blocks of 5 rounds, each block a fresh process, 200 traces per class.

Each Solomon capture was checked to have split, or not, with the tunnel's split piece counters.

**Not quotable.** The Solomon-vs-Chromium rows read the harness at least as much as the protocol (see ../README.md):
quote them only as "separable in this harness". The build commit is also unpushed.

## Sizes-only follow-up (1 MB workload)

`split-sizes-1mb-h3-blackhole1400-n200.json` is the same pair with a different workload: 1 MB, so Chromium's page and
Solomon's inner transfer both run long stretches of full-size packets. Its rows come in two versions, full features
and 「sizes, directions and order (every record's time zeroed)」 (`sizes:`).

**Build.** A local merge, 1d9b809e, of decide d9e0e643 and hs af3ff1cd. It is unpushed, so this run is not quotable.

**Downstream packet sizes** from the smoke run:

| class | sizes (bytes) |
|---|---|
| baseline (served by quic-go, stuck at 1280 because the black hole drops its path-MTU probes) | 1280 |
| off | 1366 |
| room | 1357, plus 126/158 remainders |
| equal | 798/1054 |

With every record's time zeroed (sizes, directions and order kept), every arm still reads 1.000 against the browser, because each arm's packet sizes differ from
the baseline's. Room still can't be ranked against equal against a browser here. That needs a baseline whose packet
sizes overlap Solomon's: the QUIC persona or size shaping.
