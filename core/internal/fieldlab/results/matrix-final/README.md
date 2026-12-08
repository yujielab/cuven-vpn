# Final competitive matrix: results

**The rival rows here are the canonical rival dataset** (owner: 「保留对手数据避免重复测量」). R18 tracks reuse them
instead of re-measuring. They are never overwritten or pruned: `-merge -supersede` replaces Solomon rows only and
refuses a rival row found twice. Each JSON keeps every run's raw value, index and seed, the pinned versions and binary
hashes, and the machine (CPU, kernel, Go, TCP settings); settings.json keeps the run's settings.

Lab data for the final competitive matrix (scripts/lab/README.md). Each directory is one host's run directory as
cuven-matrix wrote it: settings.json plus matrix-<path>.json per path class. Merge them with
`cuven-matrix -merge <dirs> -supersede -out <dir>`: a row present in two directories is taken from the later one.

| Directory | Rows | Paths | Build |
|---|---|---|---|
| a/ | rivals (n=10); its Solomon rows predate TCP 加速 in the lab and are superseded by a-solomon/ | clean, loss1, loss10 | 90739180 + harness overlay (rivals are pinned binaries, versions.txt) |
| a-solomon/ | Solomon: 5 app modes + 标准-trmBBRv1 guard (n=10) | clean, loss1, loss10 | c4a50ce1 (product code identical to final 314acd61) + harness overlay below |
| b-solomon/ (dns, claude/r16-dns) | as a-solomon | rtt300, loss3, udpblock | c4a50ce1 (product code identical to final 314acd61) + harness overlay below |
| c-rivals/ | rivals (n=10) | rtt150, policed, bloated | claude/r17-matrix fbbdcad5 checkout |

## Harness overlay on c4a50ce1 (lab and harness code only, no product code)

Source commit: claude/r17-matrix ede14c83. Files laid over the c4a50ce1 checkout, nothing else:

- core/internal/fieldlab/matrix/ (matrix.go, table.go)
- core/internal/fieldlab/cmd/cuven-matrix/main.go
- core/internal/fieldlab/speed/matrix.go
- core/internal/fieldlab/speed/chunk.go
- scripts/lab/matrix.sh

They add run chunks with paired indices (-chunk), -stop-after, -merge/-supersede and the table. Everything else,
including the Solomon engine, relay and speed/tunnels.go (installer relay flags, the app's ExperimentalSet call,
the lab-only TCP-TERM egress exemption), is c4a50ce1's own.

Solomon rows run with the installer's default relay flags (-tcp-decoy=true -tcp-termination -early-data
-flow-duplication) and the app's ExperimentalSet call. Each run records the carrier, 0-RTT and the granted
controllers in Run.Session; 标准 rows should show trm granted.

## Footnote: WireGuard client CPU per GB is optimistic for WireGuard (cost columns)

The WireGuard client rows run with Linux batching that iOS wireguard-go does not use (BatchSize 1 on iOS):
- the core/wg paced cost cell (TestPerfCostCell, cost-cell.json): its WireGuard client used conn.NewDefaultBind(),
  which batches with Linux sendmmsg/GSO/GRO offload, which iOS lacks (r18 efficiency's finding). The test-only fix is on claude/r18-fable-efficiency;
- the matrix's netns "wireguard" rival row: the pinned wireguard-go binary keeps its Linux offloads (unpatched, as
  shipped on Linux; see speedrows' row Config).
Solomon's client rows run without GSO, as on iOS. So every WireGuard client CPU-s/GB figure here is lower (better
for WireGuard) than an iOS client would show, and compares Solomon against a WireGuard client with an advantage.
Throughput, connect, reconnect and page-load rows are unaffected. Nothing was re-run for this.
