#!/usr/bin/env bash
# The mobile handover cell (Solomon mobile-3 (c)), for an owner-approved run: every contender through a Wi-Fi to
# cellular change of path in the middle of a transfer. PREP ONLY as of SGT 2026-12-15: the harness builds and this
# script checks; the cell has not been run on this tree.
#
#   scripts/lab/final-handover.sh check    # what it needs on this host, the rows and the scenarios
#   sudo scripts/lab/final-handover.sh OUT # the measurement (final.sh standalone OUT final-handover.sh); "run OUT" too
#
# What it measures (core/internal/fieldlab/handover, cmd/cuven-handover): the client namespace has two interfaces
# with their own emulated paths to one server (speed.Bridge.AddClientPath), scoped routing as on iOS, and the Solomon
# engine is told of each path change as the app tells it (Engine.NetworkChanged). Scenarios:
#   bbm       break-before-make: the Wi-Fi path dies at T0 and the system moves to cellular at once
#   mbb       make-before-break: from T0 Wi-Fi is policed to 2 Mbit/s and loses 30 %; the system moves to cellular
#             at T0+3 s; Wi-Fi dies at T0+5 s
# and the controls, on the own rows only (a rival has no trigger of its own to mis-fire):
#   steady1, steady3, steady10   no handover: Wi-Fi with 1, 3, 10 % random loss throughout (the tunnel must stay)
#   dip       no handover: Wi-Fi policed to 2 Mbit/s with 30 % loss for 4 s, then whole again
# Measures: down (a running download: stall, resume, goodput over the 10 s after T0, survived) and new (a train of
# new connections: first success, outage). Rows: final.sh's "Solomon all" and "Solomon 智能 all", and final.sh's
# rivals plus wireguard+bump (WireGuard with the endpoint re-set by hand, its best case).
#
# Needs: root, ip and the tun device (network namespaces), Go, and the pinned rivals (build-rivals.sh).
# Time (estimated from the scenario lengths, not measured on this tree): a run is about 25 s (start, 3 s before T0,
# the 10 s window, teardown), dip about 60 s. Handovers: 2 scenarios × 2 measures × 9 rows × n=10 ≈ 2.5 h; controls:
# 2 own rows × n=10 × 135 s ≈ 0.8 h. 3.3 h in final.sh's STANDALONE.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
FINAL="$ROOT/scripts/lab/final.sh"
N=${HANDOVER_N:-10}
HANDOVERS=${HANDOVER_SCENARIOS:-bbm,mbb}
CONTROLS=${HANDOVER_CONTROLS:-steady1,steady3,steady10,dip}
BIN=${FIELDLAB_BIN:-$HOME/.cache/cuven-fieldlab/bin}

# Solomon all's switches, the base mode and the rivals: final.sh's lists, so the two never drift.
eval "$(sed -n '/^SOLOMON_ALL_SWITCHES=/,/^"}$/p; /^SOLOMON_BASE=/p; /^RIVALS=/p' "$FINAL")"
solomon="all=$SOLOMON_BASE"
smart="智能 all=$SOLOMON_BASE,smart:1"
for t in $SOLOMON_ALL_SWITCHES; do solomon+=",$t"; smart+=",$t"; done
SOLOMON_ROWS="$solomon;$smart"
RIVAL_ROWS="$RIVALS,wireguard+bump"

check() {
	local missing=0 tool
	for tool in go ip; do
		command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; missing=1; }
	done
	[ -e /dev/net/tun ] || echo "note: no /dev/net/tun here; the run needs it" >&2
	[ "$(id -u)" = 0 ] || echo "note: not root; the run needs root (network namespaces)" >&2
	# The harness must build in this checkout, and its scenario table must hold every scenario listed here.
	(cd "$ROOT/core" && go vet -tags 'fieldlab advlab' ./internal/fieldlab/handover/ ./internal/fieldlab/cmd/cuven-handover/ ./internal/fieldlab/speed/) ||
		{ echo "final-handover: the harness does not vet in this checkout" >&2; return 1; }
	for tool in ${HANDOVERS//,/ } ${CONTROLS//,/ }; do
		grep -q "{Key: \"$tool\"," "$ROOT/core/internal/fieldlab/handover/handover.go" ||
			{ echo "final-handover: scenario $tool is not in handover.Scenarios" >&2; missing=1; }
	done
	[ "$missing" = 0 ] || return 1
	echo "final-handover: n=$N; handovers $HANDOVERS × down,new on every row; controls $CONTROLS × down on the own rows"
	echo "final-handover: solomon rows: $SOLOMON_ROWS"
	echo "final-handover: rivals: $RIVAL_ROWS"
	echo "final-handover: not run on this tree (prep for an owner-approved test)"
}

run() {
	local out
	out=$(realpath -m "$1")
	mkdir -p "$out"
	git -C "$ROOT" rev-parse HEAD >"$out/COMMIT"
	"$ROOT/scripts/lab/build-rivals.sh" "$BIN"
	(cd "$ROOT/core" && go build -tags 'fieldlab advlab' -o "$out/cuven-handover" ./internal/fieldlab/cmd/cuven-handover)
	# One output directory: the runner checkpoints in runs.jsonl, so a cut run resumes with the same command.
	"$out/cuven-handover" -bin "$BIN" -out "$out/runs" -n "$N" -scenarios "$HANDOVERS" -measures down,new \
		-solomon "$SOLOMON_ROWS" -rivals "$RIVAL_ROWS"
	"$out/cuven-handover" -bin "$BIN" -out "$out/runs" -n "$N" -scenarios "$CONTROLS" -measures down \
		-solomon "$SOLOMON_ROWS" -rivals ""
	{
		echo "# Mobile handover: Wi-Fi to cellular mid-transfer (commit $(cat "$out/COMMIT"), n=$N)"
		echo
		"$out/cuven-handover" -summary -out "$out/runs"
	} >"$out/final-handover.md"
	printf '{"cell":"handover","commit":"%s","n":%s,"handovers":"%s","controls":"%s"}\n' "$(cat "$out/COMMIT")" "$N" \
		"$HANDOVERS" "$CONTROLS" >"$out/final-handover.json"
	cat "$out/final-handover.md"
}

case "${1:-}" in
check) check ;;
run) shift; run "${1:?OUT}" ;;
"" | -h | --help) sed -n '2,7p' "$0"; exit 2 ;;
*) run "$1" ;;
esac
