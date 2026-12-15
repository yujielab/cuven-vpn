#!/usr/bin/env bash
# Idle wake-ups per hour, for the single final run (Solomon idle session, SGT 2026-12-09).
#
#   scripts/lab/final-idle.sh check        # what it needs on this host, and the plan
#   scripts/lab/final-idle.sh OUT          # the measurement (final.sh standalone OUT final-idle.sh); "run OUT" is the same
#
# Output: OUT/final-idle.md and OUT/final-idle.json (the summaries final.sh merge collects), and per repetition
# OUT/rep<i>.log with the test's own table.
#
# What it measures (core/wg/idle_wakes_lab_test.go, TestIdleWakesLab): what each client sends while the tunnel
# carries no inner traffic, through a UDP tap on loopback between client and server, over an IDLE_SECONDS window
# (default 600) after a settle. Per arm: client datagrams per hour, relay datagrams per hour, wake events per hour
# (client sends at least 1 s apart: one radio wake-up each) and the modelled radio-on share with a 10 s tail. Arms:
#   default    Solomon HTTPS/3, cover 平衡 (solomon-balanced), today's defaults
#   off        Solomon HTTPS/3, cover off (solomon-off)
#   keepers    the default with 闲置时减少心跳 (exp:idle-keepers; wg.EnableIdleKeepers)
#   hibernate  Solomon HTTPS/3 with 闲置时休眠 (exp:idle-hibernate; wg.EnableHibernation): its window starts once the
#              tunnel has hibernated (45 s)
#   hysteria2  the pinned hysteria binary (scripts/lab/build-rivals.sh), defaults (keepAlivePeriod 10 s)
#   rome       Cuven Rome, carrier Q only (in-process relay and the product client), its idle wake-ups beside the rest
#   wg, wg-ka25  bare wireguard-go without persistent keepalive, and with 25 s
# Each repetition is its own process (the switches are process-wide); the N repetitions run side by side, since an
# idle tunnel uses almost no CPU. The summary gives each arm's mean and its range over the N repetitions.
#
# Needs: Go (the repository's toolchain) and the hysteria binary (CUVEN_HYSTERIA_BIN, default
# ${FIELDLAB_BIN:-~/.cache/cuven-fieldlab/bin}/hysteria; without it the hysteria2 arm is skipped and said so). No
# root, no network namespaces. Loopback only, so it measures what each client sends, not a radio.
# Time: three phases per repetition (the shared arms, keepers, hibernate), each the window plus a settle:
# 3 × 600 s + 20 + 20 + 60 s ≈ 32 min, repetitions in parallel, plus the build: 0.6 h in final.sh's STANDALONE.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
N=${IDLE_N:-3}
SECONDS_WINDOW=${IDLE_SECONDS:-600}
HYSTERIA=${CUVEN_HYSTERIA_BIN:-${FIELDLAB_BIN:-$HOME/.cache/cuven-fieldlab/bin}/hysteria}
ARMS=solomon-balanced,solomon-off,wg,wg-ka25,hysteria2,rome,solomon-keepers,solomon-hibernate

check() {
	local ok=0
	command -v go >/dev/null || { echo "missing: go" >&2; ok=1; }
	if [ -x "$HYSTERIA" ]; then
		echo "hysteria: $HYSTERIA"
	else
		echo "warning: no hysteria binary at $HYSTERIA (CUVEN_HYSTERIA_BIN; scripts/lab/build-rivals.sh): the hysteria2 arm is skipped" >&2
	fi
	echo "plan: N=$N repetitions in parallel; window ${SECONDS_WINDOW} s; arms: $ARMS"
	return $ok
}

cmd=${1:-}
shift || true
case "$cmd" in
check)
	check
	;;
"" | -h | --help)
	sed -n '2,30p' "$0" >&2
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
	(cd "$ROOT/core" && go test -c -o "$out/wg.test" ./wg)
	pids=()
	for i in $(seq 1 "$N"); do
		(cd "$ROOT/core/wg" && CUVEN_PERF=1 CUVEN_IDLE_SECONDS="$SECONDS_WINDOW" CUVEN_IDLE_ARMS="$ARMS" \
			CUVEN_HYSTERIA_BIN="$HYSTERIA" "$out/wg.test" -test.run '^TestIdleWakesLab$' -test.count=1 -test.v \
			-test.timeout 3h) >"$out/rep$i.log" 2>&1 &
		pids+=($!)
	done
	failed=0
	for i in "${!pids[@]}"; do
		wait "${pids[$i]}" || { echo "repetition $((i + 1)) failed: see $out/rep$((i + 1)).log" >&2; failed=1; }
	done
	[ $failed = 0 ] || exit 1
	# The test's table rows: | arm | client datagrams/h | relay datagrams/h | wake events/h | radio-on % |
	awk -v n="$N" -v commit="$(cat "$out/COMMIT")" -v window="$SECONDS_WINDOW" -v md="$out/final-idle.md" -v js="$out/final-idle.json" '
		/^ *\| (solomon|wg|hysteria|rome)/ {
			split($0, f, "|")
			arm = f[2]; gsub(/ /, "", arm)
			w = f[5] + 0; c = f[3] + 0; r = f[4] + 0; radio = f[6] + 0
			if (!(arm in cnt)) { order[++k] = arm; lo[arm] = w; hi[arm] = w }
			cnt[arm]++; ws[arm] += w; cs[arm] += c; rs[arm] += r; ra[arm] += radio
			if (w < lo[arm]) lo[arm] = w
			if (w > hi[arm]) hi[arm] = w
		}
		END {
			print "# final-idle: idle wake-ups per hour (loopback, in process)" > md
			print "" > md
			printf "Commit %s; n=%d repetitions; %d s window per arm. Mean over the repetitions, wake range in brackets.\n\n", commit, n, window > md
			print "| arm | n | wake events/h | client datagrams/h | relay datagrams/h | radio-on, 10 s tail |" > md
			print "|---|---|---|---|---|---|" > md
			printf "{\"commit\":\"%s\",\"n\":%d,\"window_s\":%d,\"arms\":{", commit, n, window > js
			for (i = 1; i <= k; i++) {
				a = order[i]; m = cnt[a]
				printf "| %s | %d | %.0f [%.0f, %.0f] | %.0f | %.0f | %.0f %% |\n", a, m, ws[a] / m, lo[a], hi[a], cs[a] / m, rs[a] / m, ra[a] / m > md
				printf "%s\"%s\":{\"n\":%d,\"wakes_per_h\":%.1f,\"wakes_min\":%.0f,\"wakes_max\":%.0f,\"client_dgrams_per_h\":%.1f,\"relay_dgrams_per_h\":%.1f,\"radio_on_pct\":%.1f}", (i > 1 ? "," : ""), a, m, ws[a] / m, lo[a], hi[a], cs[a] / m, rs[a] / m, ra[a] / m > js
			}
			print "}}" > js
		}' "$out"/rep*.log
	grep -q '"n":' "$out/final-idle.json" && grep -q '^| solomon' "$out/final-idle.md" || {
		echo "final-idle: no table rows in $out/rep*.log" >&2
		exit 1
	}
	cat "$out/final-idle.md"
	;;
esac
