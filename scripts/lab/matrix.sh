#!/usr/bin/env bash
# The final competitive matrix in one command (root; a session container is enough):
#
#   sudo scripts/lab/matrix.sh [OUT] [cuven-matrix flags...]
#   sudo scripts/lab/matrix.sh out -smoke              # wiring check: n=1, clean path, short windows
#   sudo scripts/lab/matrix.sh out -paths loss1,loss3  # a subset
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
"$ROOT/scripts/lab/build-rivals.sh" "$BIN"
mkdir -p "$OUT"
(cd "$ROOT/core" && go build -tags 'fieldlab advlab' -o "$OUT/cuven-matrix" ./internal/fieldlab/cmd/cuven-matrix)
cd "$ROOT/core" # Solomon's Version and the scorecards read the checkout's commit
exec "$OUT/cuven-matrix" -bin "$BIN" -out "$OUT" "$@"
