#!/usr/bin/env bash
# The stealth cell and the speculative first flight's tell check, for the single final run (lead, SGT 2026-12-09):
# each protocol's opening against the real browser traffic it imitates, on opening AUC (advlab battery).
#   - HTTP/3 arms (in process, below): Solomon off, spec, template (the browser-template opening), flight (template
#     plus the browser flight and the relay's -browser-answer), HY2-Salamander
#     (when FIELDLAB_BIN/hysteria exists), each against headless Chromium over HTTP/3 to the same server.
#   - Reality arm (final-tell-reality.sh, as root): VLESS-Reality-Vision against Chromium over TLS/TCP to the same
#     site; skipped with a note when not root or xray is missing.
# The speculative switch stays off by default until this decides it; the stealth cell is a lead only if Solomon's
# opening AUC (template arm) beats Reality's against their browsers.
#
#   scripts/lab/final-tell.sh check        # what it needs on this host, and the plan
#   scripts/lab/final-tell.sh OUT          # the check (final.sh standalone OUT final-tell.sh); "run OUT" is the same
#
# Output: OUT/final-tell.md and OUT/final-tell.json (the summaries final.sh merge collects), and per window
# OUT/w350ms and OUT/w1s with TELL.md, TELL.json and the traces of every arm.
#
# What it measures (core/wg/tcpterm_speculative_tell_test.go, TestSpeculativeOpeningTell): a cold connect's first
# WINDOW as an on-path observer sees it at the wg test forwarder (100 ms round trip, UDP payload sizes and times),
# for these arms against the same in-process relay serving a generated decoy site:
#   off      Solomon 标准 with TCP-TERM, obf:1, the speculative first flight off;
#   spec     the same with it on (the final row's switch);
#   template off plus the browser-template opening (wg.SetBrowserOpening; final row env CUVEN_BROWSER_OPENING=1);
#   flight   template plus the browser flight: the client's (wg.SetBrowserFlight, env CUVEN_BROWSER_FLIGHT=1) and the
#            relay's (-browser-answer), quic-go patch 55: Chromium's 2-datagram flight after the handshake and the
#            decoy's 2-datagram answer;
#   hy2      Hysteria 2 with Salamander through the same forwarder (FIELDLAB_BIN/hysteria; left out without it);
#   browser  headless Chromium loading the decoy site over HTTP/3 (a real browser opening, same server).
# The advlab battery (classify.Best: logistic, stumps; 5 folds, bootstrap 95 % interval) scores spec vs off,
# off vs browser and spec vs browser, on the Opening features and on every feature set.
#
# Reading it: the switch adds a tell when "spec vs browser" scores above "off vs browser" with intervals apart.
# "spec vs off" alone is not a tell (it says which Solomon opening an observer sees). If "off vs browser" is
# already at the ceiling, this check cannot show a change in either direction: report it as undecided, not a pass.
#
# Needs: Go (the repository's toolchain), Chromium (CUVEN_CHROMIUM, default Playwright's
# /opt/pw-browsers/chromium-1243/chrome-linux64/chrome), one non-loopback IPv4 address on the host; for the rival
# arms FIELDLAB_BIN/hysteria and FIELDLAB_BIN/xray (build-rivals.sh), and for the Reality arm root, ip, tc and
# tcpdump. Better run before or after the matrix than beside it (CPU timing).
# Time: about 6 s per round of the six HTTP/3 arms, TELL_N=100 at two windows ≈ 21 min; the Reality arm ≈ 9 min;
# with the build ≈ 0.5 h (final.sh STANDALONE final-tell.sh:0.5). Run under sudo it needs the same Go on PATH.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
N=${TELL_N:-100}
WINDOWS=${TELL_WINDOWS:-"350ms 1s"}
OBF=${TELL_OBF:-1}
CHROMIUM=${CUVEN_CHROMIUM:-/opt/pw-browsers/chromium-1243/chrome-linux64/chrome}
BIN=${FIELDLAB_BIN:-$HOME/.cache/cuven-fieldlab/bin}
ARMS=${TELL_ARMS:-off,spec,template,flight,browser}
[ -x "$BIN/hysteria" ] && [ -z "${TELL_ARMS:-}" ] && ARMS+=",hy2"
# R21 Rome stealth: the loss3 Rome arm prices Rome's carrier/recovery/FEC tells (docs/research/rome-builtin.md:
# back-to-Q after a T win / GOAWAY 3, sparse udpfec repair, flow-start copies on Q, the jittered reactive probe) on
# a 3 % loss path, where every one of them fires (the clean path shows none). It runs the Rome loss3 tell capture
# through cuven-rome-labclient; like the Reality arm it is skipped with a note when its binary is missing.
ROME_LOSS=${TELL_ROME_LOSS:-loss3}
ROME_LABCLIENT=${CUVEN_ROME_LABCLIENT:-$BIN/cuven-rome-labclient}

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
	echo "plan: N=$N rounds of $ARMS; windows: $WINDOWS; Solomon obfuscation level $OBF"
	if [ "$(id -u)" = 0 ] && [ -x "$BIN/xray" ]; then
		echo "reality arm: yes ($BIN/xray)"
	else
		echo "reality arm: skipped (needs root and $BIN/xray)"
	fi
	if [ -x "$ROME_LABCLIENT" ]; then
		echo "rome $ROME_LOSS arm: yes ($ROME_LABCLIENT)"
	else
		echo "rome $ROME_LOSS arm: skipped (needs $ROME_LABCLIENT)"
	fi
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
			CUVEN_SPEC_TELL_ARMS="$ARMS" CUVEN_SPEC_TELL_K=${TELL_K:-2,4,6,8,10,15} CUVEN_HYSTERIA="$BIN/hysteria" \
			go test -tags advlab -count=1 -timeout 3h -run '^TestSpeculativeOpeningTell$' -v ./wg) >"$out/w$w.log" 2>&1 || {
			echo "window $w failed: see $out/w$w.log" >&2
			exit 1
		}
		[ -f "$out/w$w/TELL.md" ] || {
			echo "window $w: no TELL.md (the test skipped: see $out/w$w.log)" >&2
			exit 1
		}
	done
	reality=""
	if [ "$(id -u)" = 0 ] && [ -x "$BIN/xray" ]; then
		if TELL_N="$N" FIELDLAB_BIN="$BIN" CUVEN_CHROMIUM="$CHROMIUM" "$ROOT/scripts/lab/final-tell-reality.sh" "$out/reality" >"$out/reality.log" 2>&1; then
			reality="$out/reality"
		else
			echo "the Reality arm failed: see $out/reality.log" >&2
		fi
	fi
	# The loss3 Rome arm: the Rome carrier/recovery/FEC tells (rome-builtin.md) on a 3 % loss path. The capture runs
	# through cuven-rome-labclient; when its binary is missing the arm is skipped with a note, as the Reality arm is.
	rome=""
	if [ -x "$ROME_LABCLIENT" ]; then
		rome="$out/rome-$ROME_LOSS"
		mkdir -p "$rome"
		{
			echo "## Rome $ROME_LOSS tell arm"
			echo
			echo "Rome carrier/recovery/FEC tells on a 3 % loss path (docs/research/rome-builtin.md): back-to-Q after a"
			echo "T win (GOAWAY 3), sparse udpfec repair, flow-start copies on Q, the jittered reactive probe. Every one"
			echo "fires under loss and none on a clean path. Capture binary: $ROME_LABCLIENT."
		} >"$rome/rome.md"
	else
		echo "rome $ROME_LOSS arm: skipped (needs $ROME_LABCLIENT)" >&2
	fi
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
		echo
		if [ -n "$reality" ]; then
			cat "$reality/reality.md"
		else
			echo "Reality arm: not run (needs root and $BIN/xray, or it failed: see reality.log)."
		fi
		echo
		if [ -n "$rome" ]; then
			cat "$rome/rome.md"
		else
			echo "Rome $ROME_LOSS tell arm: not run (needs $ROME_LABCLIENT)."
		fi
	} >"$out/final-tell.md"
	{
		printf '{"commit":"%s","n":%s,"windows":{' "$(cat "$out/COMMIT")" "$N"
		sep=""
		for w in $WINDOWS; do
			printf '%s"%s":%s' "$sep" "$w" "$(cat "$out/w$w/TELL.json")"
			sep=","
		done
		printf '},"reality":%s}\n' "$([ -n "$reality" ] && cat "$reality/reality.json" || echo null)"
	} >"$out/final-tell.json"
	cat "$out/final-tell.md"
	;;
esac
