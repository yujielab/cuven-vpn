#!/bin/bash
# quotable.sh OUT [TITLE] — DESIGN18's quotable bulk table: every default path, one runner process per path (so a
# path's runs never wait behind another's), both directions, n = 10, the reference and comparison rows; then one
# scorecard.md rendered from the per-path JSON. Build from a clean tree first; run nothing else heavy meanwhile.
# Environment: PATHS (space-separated path keys), N (runs per row, default 10), ROWS, LABEL (stamped into every cell
# heading), ALLOW_DIRTY=1 (a scratch build only: rows are marked +dirty, and the title and every cell heading say
# "SCRATCH +dirty, not quotable").
set -euo pipefail
out=${1:?usage: quotable.sh OUT [TITLE]}
title=${2:-}
cd "$(dirname "$0")/../.."
bin=$(mktemp -d)/cuven-fieldlab
go build -tags 'fieldlab advlab' -o "$bin" ./internal/fieldlab/cmd/cuven-fieldlab
mkdir -p "$out"
rows=${ROWS:-solomon,solomon-off,wireguard,wireguard-1280}
paths=${PATHS:-clean deep-queue blackhole-1400 fragment-1400 loss-3}
dirtyArgs=()
if [ "${ALLOW_DIRTY:-0}" = 1 ]; then
	# A dirty build is scratch: its every heading says so.
	dirtyArgs=(-allow-dirty)
	LABEL="SCRATCH +dirty, not quotable${LABEL:+; $LABEL}"
	title="SCRATCH +dirty, not quotable${title:+ — $title}"
fi
n=${N:-10}
for p in $paths; do
	"$bin" run -direction both -n "$n" "${dirtyArgs[@]}" -paths "$p" -rows "$rows" -out "$out/$p" > "$out/$p.log" 2>&1
	cp "$out/$p/scorecard.json" "$out/$p.json"
	echo "$p done" >> "$out/status.txt"
done
titleArgs=()
if [ -n "$title" ]; then titleArgs=(-title "$title"); fi
jsons=()
for p in $paths; do jsons+=("$out/$p.json"); done
labelArgs=()
if [ -n "${LABEL:-}" ]; then labelArgs=(-label "$LABEL"); fi
"$bin" render "${titleArgs[@]}" "${labelArgs[@]}" -out "$out/scorecard.md" "${jsons[@]}"
echo done >> "$out/status.txt"
