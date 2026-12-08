# Host B matrix — handoff (paused for the weekly quota, 2026-12-08)

Branch `claude/r16-dns`. Results: `results/matrix-final/b-solomon/` (Solomon) and `results/matrix-final/b/rivals/<rival>/`.

## Complete
- Rivals hysteria2-brutal and hysteria2-bbr: rtt300, loss3 and udpblock (all measures, n=10).
- Solomon re-run, loss3 (in progress): up, connect, reconnect and page done; cost partway (stopped at 强混淆 chunk 1). trm checks are in README.md.
- naive: binary missing, so it is reported as "not run".

## Remaining, in order
1. Solomon re-run: rest of loss3 (cost), then rtt300, then udpblock.
2. Rivals tuic-v5, then wireguard, then vless-reality-vision (one per directory).
3. r17-matrix runs `-merge … -supersede`. Check that only Solomon rows change and rival rows stay byte-for-byte.

## Setup (if /tmp was cleared)
- Solomon tree: `git worktree add --detach /tmp/sol-src c4a50ce1e52d6377a5d404f33aa2d3dfaabeb62f`, then in it
  `git checkout ede14c83 -- core/internal/fieldlab/matrix core/internal/fieldlab/cmd/cuven-matrix core/internal/fieldlab/speed/matrix.go core/internal/fieldlab/speed/chunk.go scripts/lab/matrix.sh`
  (c4a50ce1's product code is identical to final 314acd61.)
- Rival tree: `git worktree add --detach /home/user/m-b-r17 b87d6988` (claude/r17-matrix, -chunk harness).
- Restore a checkpoint: copy `b-solomon/{settings.json,matrix-*.json}` into /tmp/m-b-sol, and `b/rivals/<r>/*.json` into /tmp/m-b-r-<r>.
  Resume keys off settings.json and *.partial.json.
- The -chunk default is 3. Each job ends at the first chunk boundary after -stop-after, with exit 3 (checkpointed).

## Resume commands (fresh background job each; rerun the same command after exit 3)
Solomon, from /tmp/sol-src:

    MATRIX_COST=0 scripts/lab/matrix.sh /tmp/m-b-sol -paths rtt300,loss3,udpblock -rivals "" \
      -add-solomon "标准-trmBBRv1=obf:1,transport:0,relay:-trm-cc=bbr1,losstol:0" -stop-after 75m

Rival R (tuic-v5, wireguard, vless-reality-vision), from /home/user/m-b-r17:

    MATRIX_COST=0 scripts/lab/matrix.sh /tmp/m-b-r-R -solomon none -rivals R -paths rtt300,loss3,udpblock -stop-after 75m

After each job, push `/tmp/<dir>/{settings.json,matrix-*.json}` to the results directory.
Commit a rival's MATRIX.md only once it is complete.

## Pace
- Solomon page rows take about 30 min each; up is about 60 min per path.
- A rival takes about 2.5 h over 3 paths.
- Remaining: about 8 h for Solomon, plus about 7.5 h for the rivals.

## Sha
See the commit that adds this file (the latest checkpoint on claude/r16-dns).
