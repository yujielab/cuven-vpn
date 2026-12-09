#!/usr/bin/env bash
# The "relay IP blocked" cell, for the single final run (Solomon multi-endpoint session, SGT 2026-12-09).
#
#   scripts/lab/final-ipblock.sh check     # what it needs on this host
#   scripts/lab/final-ipblock.sh OUT       # the measurement (final.sh standalone OUT final-ipblock.sh); "run OUT" too
#
# What it measures (core/wg/alternates_test.go, TestAlternateRelayRecoveryTimes): one relay reachable at two local
# addresses (127.0.0.1 and 127.0.0.2, one port), each through a UDP forwarder that can blackhole it. The Solomon
# client (HTTPS/3, default health settings) has the first as its endpoint and the second as its alternate
# (备用服务器地址, wg.EnableAlternateRelays). Mid-session, with inner packets flowing, every packet to and from the
# primary address is dropped (no ICMP, no RST); the cell is the time from the block to the first inner response via
# the alternate, 20 ms resolution, a fresh tunnel per repetition. Arms:
#   alt   备用服务器地址 alone
#   all   with 封锁快速切换 (block-switch: the 500 ms stall floor and the stall's TCP pre-dial), Solomon all
# The rival row is reused, not measured (RIVAL-DATA.md's reuse rule): sing-box urltest over two servers, defaults,
# under an nftables blackhole of the in-use server (archive 22c48cd8,
# core/internal/fieldlab/results/rivals/ip-block/2026-12-08-urltest-recovery.md): median ~97 s for a block at a random
# point of its 180 s probe interval, bound ~187 s. The single-endpoint rivals (HY2, TUIC, WireGuard, Reality, Naive)
# have no second address and do not recover while the block lasts.
#
# Needs: Go (the repository's toolchain). No root, no network namespaces (127.0.0.2 is on Linux's loopback).
# Time: N=10 per arm at about 3 s each plus the tunnels' setup, under 2 min, plus the build: 0.1 h in final.sh's
# STANDALONE.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
N=${IPBLOCK_N:-10}

check() {
	command -v go >/dev/null || { echo "missing: go" >&2; return 1; }
	ip -4 addr show lo 2>/dev/null | grep -q '127.0.0.1/8' || echo "note: loopback is not 127.0.0.1/8; 127.0.0.2 may not be reachable" >&2
	echo "final-ipblock: n=$N per arm (alt, all), in process; rival row reused (urltest median ~97 s)"
}

run() {
	local out=$1
	mkdir -p "$out"
	git -C "$ROOT" rev-parse HEAD >"$out/COMMIT"
	(cd "$ROOT/core" && CUVEN_ALT_RUNS=$N go test ./wg -run '^TestAlternateRelayRecoveryTimes$' -count=1 -v -timeout 30m) \
		>"$out/ipblock.log" 2>&1 || { tail -40 "$out/ipblock.log" >&2; exit 1; }
	awk -v commit="$(cat "$out/COMMIT")" -v n="$N" -v md="$out/final-ipblock.md" -v js="$out/final-ipblock.json" '
		/RESULT ipblock arm=/ {
			for (i = 1; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] }
			arm = v["arm"]; med[arm] = v["median"]; lo[arm] = v["min"]; hi[arm] = v["max"]; rec[arm] = v["recovered"]
		}
		END {
			print "# Relay IP blocked: time to the first response via the alternate (commit " commit ")\n" > md
			print "| row | n | recovered | median | min | max |" > md
			print "|---|---|---|---|---|---|" > md
			print "| solomon-all (备用服务器地址 + 封锁快速切换) | " n " | " rec["all"] " | " med["all"] " | " lo["all"] " | " hi["all"] " |" > md
			print "| solomon (备用服务器地址 alone) | " n " | " rec["alt"] " | " med["alt"] " | " lo["alt"] " | " hi["alt"] " |" > md
			print "| sing-box urltest, 2 servers (reused, 22c48cd8) | 5 | 5 | ~97 s (random phase) | ~7 s | ~187 s |" > md
			print "| single-endpoint rivals | - | 0 | no recovery while blocked | - | - |" > md
			printf "{\"cell\":\"ipblock\",\"commit\":\"%s\",\"n\":%s,\"solomon_all_median\":\"%s\",\"solomon_median\":\"%s\",\"rival\":\"urltest\",\"rival_median\":\"97s\",\"rival_bound\":\"187s\"}\n", commit, n, med["all"], med["alt"] > js
		}' "$out/ipblock.log"
	grep -q '"n":' "$out/final-ipblock.json" && grep -q '^| solomon-all' "$out/final-ipblock.md" || {
		echo "final-ipblock: no summary (see $out/ipblock.log)" >&2
		exit 1
	}
	cat "$out/final-ipblock.md"
}

case "${1:-}" in
check) check ;;
run) shift; run "${1:?OUT}" ;;
"" | -h | --help) sed -n '2,5p' "$0"; exit 2 ;;
*) run "$1" ;;
esac
