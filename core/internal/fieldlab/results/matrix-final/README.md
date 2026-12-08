# Final competitive matrix: results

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
