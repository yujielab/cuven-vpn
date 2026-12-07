#!/bin/bash
# quotable.sh OUT [TITLE] — DESIGN18's quotable bulk table: every default path, one runner process per path (so a
# path's runs never wait behind another's), both directions, n = 10, the reference and comparison rows; then one
# scorecard.md rendered from the per-path JSON. Build from a clean tree first; run nothing else heavy meanwhile.
set -euo pipefail
out=${1:?usage: quotable.sh OUT [TITLE]}
title=${2:-}
cd "$(dirname "$0")/../.."
bin=$(mktemp -d)/cuven-fieldlab
go build -tags 'fieldlab advlab' -o "$bin" ./internal/fieldlab/cmd/cuven-fieldlab
mkdir -p "$out"
rows=${ROWS:-solomon,solomon-off,wireguard,wireguard-1280}
for p in clean deep-queue blackhole-1400 fragment-1400 loss-3; do
	"$bin" run -direction both -n 10 -paths "$p" -rows "$rows" -out "$out/$p" > "$out/$p.log" 2>&1
	cp "$out/$p/scorecard.json" "$out/$p.json"
	echo "$p done" >> "$out/status.txt"
done
titleArgs=()
if [ -n "$title" ]; then titleArgs=(-title "$title"); fi
"$bin" render "${titleArgs[@]}" -out "$out/scorecard.md" \
	"$out/clean.json" "$out/deep-queue.json" "$out/blackhole-1400.json" "$out/fragment-1400.json" "$out/loss-3.json"
echo done >> "$out/status.txt"
