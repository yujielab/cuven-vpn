# Host B — Solomon re-run (TCP-TERM granted)

Supersedes host B's earlier Solomon rows, which ran on a lab relay without the installer's flags (no trm).

- Source: dev `c4a50ce1e52d6377a5d404f33aa2d3dfaabeb62f` (product code identical to final 314acd61: the only non-app change is the test file core/internal/quicpatch/patch22_test.go).
- Harness overlay from `claude/r17-matrix` at `ede14c83` (lab and harness files only):
  - core/internal/fieldlab/matrix/
  - core/internal/fieldlab/cmd/cuven-matrix/
  - core/internal/fieldlab/speed/matrix.go
  - core/internal/fieldlab/speed/chunk.go
  - scripts/lab/matrix.sh
- Command, run as fresh jobs and repeated after each exit 3:
  `MATRIX_COST=0 scripts/lab/matrix.sh /tmp/m-b-sol -paths rtt300,loss3,udpblock -rivals "" -add-solomon "标准-trmBBRv1=obf:1,transport:0,relay:-trm-cc=bbr1,losstol:0" -stop-after 75m`
- n=10 per cell, chunks of 3 runs. Every Solomon run's `session` field is checked for a trm grant.

## TCP-TERM (trm) grants

- 标准, 强混淆, 自动CC and 标准-trmBBRv1 are granted trm on every run.
- 高安全 and 优先TCP are never granted trm. This is by design: trm is granted only on the HTTPS/3 carrier, never in 高安全 (no experimental features), and never on 优先TCP's TCP carrier.
- Footnote: on loss3 reconnect, 2 优先TCP runs (indices 100 and 200) fell back from the TCP carrier to https3 after the outage (+10.8 s) and were granted trm there.
- Derived connect cells (launch to ready, on the wire, warm) carry no per-run session record.
