#!/usr/bin/env bash
# The final competitive matrix in one command (root; a session container is enough):
#
#   sudo scripts/lab/matrix.sh [OUT] [cuven-matrix flags...]
#   sudo scripts/lab/matrix.sh out -smoke              # wiring check: n=1, clean path, short windows
#   sudo scripts/lab/matrix.sh out -paths loss1,loss3  # a subset
#   sudo scripts/lab/matrix.sh out -quick -solomon none -rome "Rome=carrier:auto,ref:1" \
#       -rivals hysteria2-bbr,hysteria2-brutal        # Cuven Rome (the product client) against Hysteria 2
#
# Installs the lab's tools if missing, builds the pinned rivals (build-rivals.sh), builds cuven-matrix and the relay
# from this checkout, and runs Solomon (each app mode) vs Hysteria 2, TUIC v5, WireGuard, NaiveProxy and
# VLESS+REALITY on every path class (clean; 1/3/10 % loss; 150/300 ms; policed; bloated; UDP blocked). Output:
# OUT/MATRIX.md (the table) and OUT/matrix-<path>.{md,json} (the scorecards). The default (n=10, 6 measures,
# 9 paths, 11 rows) takes about a day on 4 CPUs; the 100 Mbit/s rule does not apply (every path is ≤ 50 Mbit/s).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:-$ROOT/matrix-out}
shift || true
BIN=${FIELDLAB_BIN:-$HOME/.cache/cuven-fieldlab/bin}
need=()
command -v ip >/dev/null || need+=(iproute2)
command -v taskset >/dev/null || need+=(util-linux)
command -v wg >/dev/null || need+=(wireguard-tools)
command -v certutil >/dev/null || need+=(libnss3-tools)
if [ ${#need[@]} -gt 0 ]; then
	apt-get install -y "${need[@]}" >/dev/null 2>&1 || { apt-get update >/dev/null && apt-get install -y "${need[@]}" >/dev/null; }
fi
# MATRIX_RIVALS=0 (final.sh, for a job with no rival row): the rivals are not built; nothing else needs them.
[ "${MATRIX_RIVALS:-1}" = 0 ] || "$ROOT/scripts/lab/build-rivals.sh" "$BIN"
mkdir -p "$OUT"
# A run that was cut (a session's 2 h job limit, a reclaimed shell) leaves its lab behind: stop its processes and
# remove its namespaces before resuming, so the new run's bridge names and ports are free.
pkill -9 -f "^$OUT/cuven-matrix" 2>/dev/null || true
for ns in $(ip netns list 2>/dev/null | awk '/^fl-/{print $1}'); do ip netns del "$ns" 2>/dev/null || true; done
(cd "$ROOT/core" && go build -tags 'fieldlab advlab' -o "$OUT/cuven-matrix" ./internal/fieldlab/cmd/cuven-matrix)
# The Cuven Rome rows (-rome): the relay with the lab's fieldlab tag (-rome-lab-allow-private), the product client
# (the app's engine on a TUN device) and the lab client, from this checkout into BIN. MATRIX_ROME=0 skips them.
if [ "${MATRIX_ROME:-1}" != 0 ]; then
	(cd "$ROOT/core" && go build -tags fieldlab -o "$BIN/cuven-rome-relay" ./cmd/cuven-wg-relay \
		&& go build -tags fieldlab -o "$BIN/cuven-romecore-labclient" ./internal/fieldlab/romecore/cmd/cuven-romecore-labclient \
		&& go build -o "$BIN/cuven-rome-labclient" ./cmd/cuven-rome-labclient)
fi
cd "$ROOT/core" # Solomon's Version and the scorecards read the checkout's commit
# The paced per-role CPU-per-GB cell (core/wg TestPerfCostCell, r17-crypto), merged into MATRIX.md with -extra,
# when this checkout has it. MATRIX_COST=0 skips it (it takes ~12 min at n=10; not in -smoke or -quick runs).
extra=()
case " $* " in *" -smoke "*|*" -quick "*) MATRIX_COST=${MATRIX_COST:-0} ;; esac
if [ "${MATRIX_COST:-1}" != 0 ] && go test ./wg -list '^TestPerfCostCell$' 2>/dev/null | grep -q TestPerfCostCell; then
	# MATRIX_COST_ENV: space-separated KEY=VALUE for this cell's go test only (final.sh passes Solomon all's env: keys).
	# shellcheck disable=SC2086
	env ${MATRIX_COST_ENV:-} CUVEN_PERF=1 CUVEN_COST_SCORECARD="$OUT/cost-cell.json" go test ./wg -run '^TestPerfCostCell$' -count=1 -timeout 60m >"$OUT/cost-cell.log" 2>&1 \
		&& extra=(-extra "$OUT/cost-cell.json") || echo "cost cell failed (see $OUT/cost-cell.log); the matrix runs without it" >&2
fi
exec "$OUT/cuven-matrix" -bin "$BIN" -out "$OUT" "${extra[@]}" "$@"
