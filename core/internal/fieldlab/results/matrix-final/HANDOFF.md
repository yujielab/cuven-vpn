# Matrix-final handoff (paused for the weekly quota, 2026-12-08)

Harness: claude/r17-matrix (see README.md). Solomon build: c4a50ce1 (product code identical to final 314acd61) plus the
harness overlay. Rival rows are the canonical rival dataset: never overwrite or prune them.

## Complete
- a/: A's rival rows (clean, loss1, loss10), n=10. Its old Solomon rows are void (no trm) and are superseded.
- a-solomon/: A's Solomon rows, clean done (5 modes + 标准-trmBBRv1 guard, trm granted); loss1 partial (up, connect,
  reconnect done; page stopped at 强混淆 chunk 3).

## Partial
- c-rivals/: rtt150 rivals (up to page, wireguard chunk 0; cost to go).

## Remaining, in order (one lab job at a time per host, fresh jobs with -stop-after 75m; exit 3 = rerun same command)
1. A Solomon: loss1 (rest of page, cost), then loss10.
2. C rivals: rtt150 to finish. Policed and bloated rivals belong to r18 latency (claude/r18-fable-latency,
   core/internal/fieldlab/results/rivals/c-policed-bloated/).
3. C Solomon: rtt150, policed, bloated (no guard row). Shape's earlier C Solomon rows (90739180, no trm) are void.
4. B (dns, claude/r16-dns, results/matrix-final/b*): B rivals per rival dir and b-solomon on c4a50ce1 + overlay.

## Resume
Overlay tree for Solomon rows (c4a50ce1 + 5 lab/harness paths from claude/r17-matrix):

    git worktree add --detach /home/user/sol-src c4a50ce1e52d6377a5d404f33aa2d3dfaabeb62f
    cd /home/user/sol-src && git checkout origin/claude/r17-matrix -- core/internal/fieldlab/matrix \
      core/internal/fieldlab/cmd/cuven-matrix core/internal/fieldlab/speed/matrix.go \
      core/internal/fieldlab/speed/chunk.go scripts/lab/matrix.sh

Rival rows: any claude/r17-matrix checkout (/home/user/riv-src). Copy each OUT dir back from this directory first
(settings.json + matrix-*.json, including *.partial.json) if /home/user is gone. Then:

    cd /home/user/sol-src && MATRIX_COST=0 scripts/lab/matrix.sh /home/user/m-a-sol -paths loss10,loss1,clean -rivals "" \
      -add-solomon "标准-trmBBRv1=obf:1,transport:0,relay:-trm-cc=bbr1,losstol:0" -stop-after 75m
    cd /home/user/riv-src && MATRIX_COST=0 scripts/lab/matrix.sh /home/user/m-c-riv -paths rtt150 -solomon none -stop-after 75m
    cd /home/user/sol-src && MATRIX_COST=0 scripts/lab/matrix.sh /home/user/m-c-sol -paths rtt150,policed,bloated -rivals "" -stop-after 75m

Merge (any claude/r17-matrix build, 586f79f9 or later; -supersede replaces Solomon rows only):

    cuven-matrix -merge a,b-rivals...,c-rivals,c-policed-bloated,a-solomon,b-solomon,c-solomon -supersede -out merged

After merging, check that every rival row's runs equal the inputs.
