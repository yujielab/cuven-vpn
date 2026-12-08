#!/usr/bin/env bash
# The speculative first flight's opening-classifier tell check, for the single final run (lead, SGT 2026-12-09).
# The switch (CUVEN_SPECULATIVE / -tcp-termination-speculative) stays off by default until this decides it.
#
#   scripts/lab/final-tell.sh check        # what it needs on this host, and the plan
#   scripts/lab/final-tell.sh OUT          # the check (final.sh standalone OUT final-tell.sh); "run OUT" is the same
#
# Output: OUT/final-tell.md and OUT/final-tell.json (the summaries final.sh merge collects), and per window
# OUT/w350ms and OUT/w1s with TELL.md, TELL.json and the traces of every arm.
#
# What it measures (core/wg/tcpterm_speculative_tell_test.go, TestSpeculativeOpeningTell): a cold connect's first
# WINDOW as an on-path observer sees it at the wg test forwarder (100 ms round trip, UDP payload sizes and times),
# for three arms against the same in-process relay serving a generated decoy site:
#   off      Solomon 标准 with TCP-TERM, obf:1, the speculative first flight off;
#   spec     the same with it on (the final row's switch);
#   browser  headless Chromium loading the decoy site over HTTP/3 (a real browser opening, same server).
# The advlab battery (classify.Best: logistic, stumps; 5 folds, bootstrap 95 % interval) scores spec vs off,
# off vs browser and spec vs browser, on the Opening features and on every feature set.
#
# Reading it: the switch adds a tell when "spec vs browser" scores above "off vs browser" with intervals apart.
# "spec vs off" alone is not a tell (it says which Solomon opening an observer sees). If "off vs browser" is
# already at the ceiling, this check cannot show a change in either direction: report it as undecided, not a pass.
#
# Needs: Go (the repository's toolchain), Chromium (CUVEN_CHROMIUM, default Playwright's
# /opt/pw-browsers/chromium-1243/chrome-linux64/chrome), one non-loopback IPv4 address on the host. No root, no
# network namespaces, no rivals; it can run beside the matrix but is better run before or after it (CPU timing).
# Time: about 1.6 s per round of three arms; TELL_N=100 rounds and two windows ≈ 6 min plus the build: 0.1 h in
# final.sh's STANDALONE. Host: Chromium must be installed (see Needs); run under sudo it needs the same Go on PATH.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
N=${TELL_N:-100}
WINDOWS=${TELL_WINDOWS:-"350ms 1s"}
OBF=${TELL_OBF:-1}
CHROMIUM=${CUVEN_CHROMIUM:-/opt/pw-browsers/chromium-1243/chrome-linux64/chrome}

check() {
	local ok=0
	command -v go >/dev/null || { echo "missing: go" >&2; ok=1; }
	if [ ! -x "$CHROMIUM" ]; then
		echo "missing: Chromium at $CHROMIUM (set CUVEN_CHROMIUM)" >&2
		ok=1
	else
		echo "browser: $("$CHROMIUM" --version 2>/dev/null || echo "$CHROMIUM")"
	fi
	if command -v ip >/dev/null && ! ip -4 -o addr show scope global | grep -q inet; then
		echo "missing: a non-loopback IPv4 address (the device's destination in the test)" >&2
		ok=1
	fi
	echo "plan: N=$N rounds of off, spec, browser; windows: $WINDOWS; Solomon obfuscation level $OBF"
	return $ok
}

cmd=${1:-}
shift || true
case "$cmd" in
check)
	check
	;;
"" | -h | --help)
	sed -n '2,32p' "$0" >&2
	exit 2
	;;
*)
	if [ "$cmd" = run ]; then
		out=${1:?run OUT}
	else
		out=$cmd # final.sh standalone: NAME OUT
	fi
	check
	mkdir -p "$out"
	out=$(cd "$out" && pwd)
	(cd "$ROOT/core" && git rev-parse HEAD >"$out/COMMIT")
	for w in $WINDOWS; do
		echo "window $w: $N rounds" >&2
		(cd "$ROOT/core" && CUVEN_SPEC_TELL=1 CUVEN_SPEC_TELL_N="$N" CUVEN_SPEC_TELL_WINDOW="$w" \
			CUVEN_SPEC_TELL_OBF="$OBF" CUVEN_CHROMIUM="$CHROMIUM" CUVEN_SPEC_TELL_OUT="$out/w$w" \
			go test -tags advlab -count=1 -timeout 3h -run '^TestSpeculativeOpeningTell$' -v ./wg) >"$out/w$w.log" 2>&1 || {
			echo "window $w failed: see $out/w$w.log" >&2
			exit 1
		}
		[ -f "$out/w$w/TELL.md" ] || {
			echo "window $w: no TELL.md (the test skipped: see $out/w$w.log)" >&2
			exit 1
		}
	done
	# The summaries at the top of OUT, for final.sh merge.
	{
		echo "# final-tell: the speculative first flight's opening-classifier tell check"
		echo
		echo "Commit $(cat "$out/COMMIT"); N=$N per arm; windows: $WINDOWS. The switch adds a tell when spec vs browser"
		echo "scores above off vs browser with intervals apart; off vs browser at the ceiling means undecided."
		for w in $WINDOWS; do
			echo
			echo "## Window $w"
			echo
			sed -n '/^| Pair/,$p' "$out/w$w/TELL.md"
		done
	} >"$out/final-tell.md"
	{
		printf '{"commit":"%s","n":%s,"windows":{' "$(cat "$out/COMMIT")" "$N"
		sep=""
		for w in $WINDOWS; do
			printf '%s"%s":%s' "$sep" "$w" "$(cat "$out/w$w/TELL.json")"
			sep=","
		done
		printf '}}\n'
	} >"$out/final-tell.json"
	cat "$out/final-tell.md"
	;;
esac
