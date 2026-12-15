#!/usr/bin/env bash
# Standalone script of the final run (final.sh standalone OUT final-block.sh): "survives a QUIC or a TCP block",
# counted as time to recover (Solomon reconnect track). Each row starts a session on path clean, proves it with one
# connect, then the bridge starts dropping every UDP packet (one cell) or every TCP packet (the other), both ways, and
# stays so; the figure is the time from the block to the first response byte of a new inner connection (cuven-matrix
# measure "block", core/internal/fieldlab/speed/block.go), at most 30 s (a row still blocked then is flagged failed
# at 30 000 ms). A single-transport rival fails one of the two by design; the cell reads each row's worse figure.
#
#   sudo scripts/lab/final-block.sh OUT        # n=10: "Solomon all" (final.sh's switches) and the six rivals
#   sudo SMOKE=1 scripts/lab/final-block.sh OUT  # wiring check: n=1, Solomon all and one rival
#
# The best rival for this cell is a multi-protocol sing-box urltest (it survives either block by switching
# outbound), which takes a median of about 97 s, bound about 187 s (n=5, 2026-12-08 IP-block track,
# docs/roadmap/handoff/2026-12-08/STATUS-2026-12-08.md): cited, not run here (ticker-bound; it never answers within
# the 30 s window). Output: OUT/matrix/ (cuven-matrix's directory) and the summary OUT/final-block.md and
# OUT/final-block.json at the top of OUT, which final.sh merge collects.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=$(realpath -m "${1:?final-block.sh OUT}")
FINAL="$ROOT/scripts/lab/final.sh"

# Solomon all's switches, the base mode and the rivals: final.sh's lists, so the two never drift.
eval "$(sed -n '/^SOLOMON_ALL_SWITCHES=/,/^"}$/p; /^SOLOMON_BASE=/p; /^RIVALS=/p' "$FINAL")"
spec="all=$SOLOMON_BASE"
for t in $SOLOMON_ALL_SWITCHES; do spec+=",$t"; done
N=${N:-10}
rivals=$RIVALS
args=()
if [ "${SMOKE:-0}" = 1 ]; then
	N=1
	rivals=${SMOKE_RIVALS:-hysteria2-bbr}
fi

mkdir -p "$OUT/matrix"
# shellcheck disable=SC2086
MATRIX_ROME=0 MATRIX_COST=0 "$ROOT/scripts/lab/matrix.sh" "$OUT/matrix" -n "$N" -rivals "$rivals" -rome "" \
	-solomon "$spec" -paths clean -measures block ${FINAL_MATRIX_ARGS:-} "${args[@]}"

card="$OUT/matrix/matrix-clean.json"
[ -f "$card" ] || { echo "no $card: the matrix did not finish" >&2; exit 1; }
cp "$card" "$OUT/final-block.json"
{
	echo "# Survives a QUIC or a TCP block: time to recover (final-block.sh)"
	echo
	echo "Path clean (20 Mbit/s, 80 ms). Block starts mid-session; figure = block to the first response byte of a new"
	echo "inner connection, n=$N, at most 30 s (failed rows flagged at 30 000 ms). A row's cell figure is the worse of the"
	echo "UDP and TCP blocks. Best rival for the cell: multi-protocol sing-box urltest, median ≈97 s, bound ≈187 s"
	echo "(n=5, cited from the 2026-12-08 IP-block track, not run here)."
	echo
	echo "Solomon all: \`$spec\`"
	echo
	cat "$OUT/matrix/matrix-clean.md"
} >"$OUT/final-block.md"
echo "$OUT/final-block.md, $OUT/final-block.json"
