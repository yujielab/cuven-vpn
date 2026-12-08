#!/usr/bin/env bash
# Runs cells one after another within a time budget (sessions cap a background job at about 2 h):
#   chain.sh OUT MINUTES CELL...     exit 0: all done; exit 3: budget spent, run the same command again.
set -uo pipefail
OUT=$1; BUDGET=$(( $2 * 60 )); shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
START=$(date +%s)
for cell in "$@"; do
	left=$(( BUDGET - ($(date +%s) - START) ))
	[ "$left" -lt 120 ] && exit 3
	STOP_AFTER=${left}s "$HERE/run.sh" "$OUT" "$cell" >>"$OUT/$cell.log" 2>&1
	code=$?
	[ $code -eq 3 ] && exit 3
	[ $code -ne 0 ] && { echo "cell $cell failed ($code)" >&2; exit $code; }
done
exit 0
