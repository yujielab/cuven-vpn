#!/usr/bin/env bash
# The cells beside the block campaign (run.sh), each into its own OUT so the kinds do not mix:
#   extra.sh OUT portJ     the port cell again with the block at a random phase (-warm-jitter 30s): Hysteria 2's hop
#                          timer starts at connect, so a fixed warm-up always blocks at the same point of its interval
#   extra.sh OUT quiet     no block: a download (none) and page loads (pages) on clean, loss3 and loss10, 标准 against
#                          the prototype with hop targets available: false moves, silence probes, cost
set -euo pipefail
OUT=$1; CELL=$2
ROOT=$(cd "$(dirname "$0")/../../../.." && pwd)
BIN=${FIELDLAB_BIN:-$HOME/.cache/cuven-fieldlab/bin}
mkdir -p "$OUT"
[ -x "$OUT/cuven-ipblock" ] || (cd "$ROOT" && go build -tags 'fieldlab advlab' -o "$OUT/cuven-ipblock" ./internal/fieldlab/cmd/cuven-ipblock)
[ -x "$OUT/cuven-wg-relay" ] || (cd "$ROOT" && go build -tags fieldlab -o "$OUT/cuven-wg-relay" ./cmd/cuven-wg-relay)
for ns in $(ip netns list 2>/dev/null | awk '/^fl-/{print $1}'); do ip netns del "$ns" 2>/dev/null || true; done
P="env:CUVEN_BLOCK_HOP=1,env:CUVEN_TERM_WATCH=1,env:CUVEN_SILENCE_PROBE=1"
E="$P,env:CUVEN_BLOCK_HOP_EARLY=1"
STD="obf:1,transport:0,cc:0"
run() { "$OUT/cuven-ipblock" -bin "$BIN" -relay "$OUT/cuven-wg-relay" -out "$OUT" -n 10 ${STOP_AFTER:+-stop-after $STOP_AFTER} "$@"; }
cd "$ROOT"
case $CELL in
portJ)
	run -kinds port -warm-jitter 30s -rows "标准 + hop ports=$STD,hop:1,$P;标准 + hop ports + hop early=$STD,hop:1,$E;hysteria2-bbr-hop;hysteria2-bbr-hop5" ;;
quiet)
	ROWS="标准, 2 addresses and hop ports offered=$STD,addr2:1,hop:1;标准 + hop early, 2 addresses and hop ports=$STD,addr2:1,hop:1,$E"
	for path in loss3 loss10; do run -path $path -kinds none -rows "$ROWS"; done
	for path in clean loss3; do run -path $path -kinds pages -rows "$ROWS"; done ;;
*) echo "unknown cell $CELL" >&2; exit 2 ;;
esac
