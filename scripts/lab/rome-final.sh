#!/usr/bin/env bash
# The ONE final Cuven Rome lab run (the owner allows a single one): Rome with every final switch ("Rome-all"),
# today's Rome ("Rome"), Hysteria 2 with BBR and with Brutal, on the matrix's 9 paths, n=10, every measure. Then the
# copy bar's verdict per cell (docs/roadmap/handoff/2026-12-08/COPY-BAR.md) against the better Hysteria 2 row.
#
#   scripts/lab/rome-final.sh check                      # the switch list against this checkout, and the rows
#   scripts/lab/rome-final.sh plan HOSTS                 # how to split the 9 paths across HOSTS hosts
#   sudo scripts/lab/rome-final.sh run OUT [PATHS]       # the matrix (PATHS: comma list; default all 9)
#   sudo scripts/lab/rome-final.sh socks OUT [PATHS]     # the SOCKS-vs-SOCKS cost row (same PATHS as run)
#   scripts/lab/rome-final.sh merge FINAL OUT [OUT...]   # one table and the copy-bar verdicts from every OUT
#
# One host: run OUT, socks OUT-socks, merge FINAL OUT OUT-socks. Several hosts (same commit, same machine type):
# plan N prints each host's PATHS; each host runs "run" and "socks" with its PATHS; copy the OUT directories to one
# place and merge them all. A cut run resumes when the same command is run again (cuven-matrix checkpoints).
#
# Fair cost cell: during the cost measure every row's client processes (Rome's product client, Hysteria 2's client)
# run on CLIENT_CPUS CPUs (taskset) with GOMAXPROCS=CLIENT_CPUS (cuven-matrix -client-cpus). The socks step adds
# "Rome-socks", Rome's SOCKS lab client (cuven-rome-labclient), in the cost cells only, so Rome's SOCKS path is
# compared with Hysteria 2's SOCKS client on equal terms; it pairs with the run's Hysteria 2 rows by seed.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)

# ---------------------------------------------------------------------------------------------------------------
# THE LIST TO EDIT: Rome-all's switches, separated by spaces or new lines.
#   name         a Cuven Rome experiment switch (core/rome/exp) for both ends: the relay's -rome-exp and the
#                product client's CUVEN_ROME_EXP; name=value as the switch takes it
#   rexp:name    relay only;  cexp:name  client only
#   cc:NAME      the relay's Rome sender (-rome-quic-cc: bbrq, bbr1, newreno, losstol)
#   relay:-flag=value / client:ARG / env:K=V / relayenv:K=V   as cuven-matrix -rome takes them (no commas)
# Per each session's report (lead, 2026-12-08): connect, cc, recovery (and its server-cost line), goodput, FEC, CPU (procs=1: the client's
# GOMAXPROCS while a Rome backend runs, which overrides the fair cost cell's GOMAXPROCS for Rome-all's client).
ROME_ALL_SWITCHES=${ROME_ALL_SWITCHES:-"
  pipeline early-flows t-lowat
  cc:losstol cc-rttconfirm cc-drain cc-lt-police cc-resume cexp:up-cc=losstol
  recover-keep recover-probe recover-probe-relay recover-fresh recover-retry recover-redial recover-return-q
  pmtu1500 ackdec rexp:nofullpad
  udpfec
  cexp:procs=1
  cexp:coalesce rexp:coalesce-relay cexp:ack-every=256 rexp:ack-every-relay=192 rexp:gc-relay=50 relay:-rome-resume-session-kb=8192
  rexp:readahead-relay
"}
# ---------------------------------------------------------------------------------------------------------------

ALL_PATHS=clean,loss1,loss3,loss10,rtt150,rtt300,policed,bloated,udpblock
MEASURES=down,up,connect,reconnect,page,cost,rpm,rpm-up,h3,realtime
RIVALS=hysteria2-bbr,hysteria2-brutal
N=${N:-10}
CLIENT_CPUS=${CLIENT_CPUS:-2}
BIN=${FIELDLAB_BIN:-$HOME/.cache/cuven-fieldlab/bin}

# rome_all_spec turns the list into the cuven-matrix -rome row; check_switches refuses names this checkout lacks
# (an unknown switch is silently ignored at run time, which would spend the one run on a row without it).
rome_all_spec() {
	local spec="Rome-all=carrier:auto,ref:1" t
	for t in $ROME_ALL_SWITCHES; do
		case "$t" in
		*:*) spec+=",$t" ;;
		*) spec+=",exp:$t" ;;
		esac
	done
	echo "$spec"
}

check_switches() {
	local t name missing=()
	for t in $ROME_ALL_SWITCHES; do
		case "$t" in
		exp:* | rexp:* | cexp:*) name=${t#*:} ;;
		relay:-*) name=${t#relay:-} ;; # a relay flag: its name as the relay's flag set declares it
		*:*) continue ;;
		*) name=$t ;;
		esac
		name=${name%%=*}
		if ! grep -rqF --include='*.go' --exclude='*_test.go' --exclude-dir=vendor "\"$name\"" "$ROOT/core"; then
			missing+=("$name")
		fi
	done
	if [ ${#missing[@]} -gt 0 ]; then
		echo "switches not in this checkout (merge their branches first, or remove them from ROME_ALL_SWITCHES): ${missing[*]}" >&2
		[ "${ROME_FINAL_ALLOW_MISSING:-0}" = 1 ] || return 1
		echo "ROME_FINAL_ALLOW_MISSING=1: running without them" >&2
	fi
}

ROWS() { echo "$(rome_all_spec);Rome=carrier:auto"; }

matrix() { # matrix OUT ARGS...: scripts/lab/matrix.sh builds the rivals, the relay, the Rome clients and cuven-matrix
	local out=$1
	shift
	MATRIX_COST=0 "$ROOT/scripts/lab/matrix.sh" "$out" -n "$N" -client-cpus "$CLIENT_CPUS" -solomon none -rivals "$@"
}

copybar() { # copybar FINAL OUT...: the verdicts on OUT... into FINAL
	local final=$1
	shift
	(cd "$ROOT/core" && go run -tags 'fieldlab advlab' ./internal/fieldlab/cmd/cuven-copybar "$@") >"$final/COPYBAR.md"
	(cd "$ROOT/core" && go run -tags 'fieldlab advlab' ./internal/fieldlab/cmd/cuven-copybar -rome Rome -base Rome-all "$@") >"$final/COPYBAR-today.md"
	(cd "$ROOT/core" && go run -tags 'fieldlab advlab' ./internal/fieldlab/cmd/cuven-copybar -rome Rome-socks -base Rome "$@") >"$final/COPYBAR-socks.md"
}

cmd=${1:-}
shift || true
case "$cmd" in
check)
	check_switches
	echo "rows: $(ROWS)"
	echo "rivals: $RIVALS; paths: $ALL_PATHS; measures: $MEASURES; n=$N; client CPUs in the cost cell: $CLIENT_CPUS"
	;;
plan)
	hosts=${1:?plan HOSTS}
	IFS=, read -ra paths <<<"$ALL_PATHS"
	for ((h = 0; h < hosts; h++)); do
		mine=()
		for ((i = h; i < ${#paths[@]}; i += hosts)); do mine+=("${paths[i]}"); done
		echo "host $((h + 1)): sudo scripts/lab/rome-final.sh run OUT-h$((h + 1)) $(IFS=,; echo "${mine[*]}") && sudo scripts/lab/rome-final.sh socks OUT-h$((h + 1))-socks $(IFS=,; echo "${mine[*]}")"
	done
	echo "then: scripts/lab/rome-final.sh merge FINAL OUT-h1 OUT-h1-socks ... (every host's two directories)"
	;;
run)
	out=${1:?run OUT [PATHS]}
	check_switches
	matrix "$out" "$RIVALS" -rome "$(ROWS)" -paths "${2:-$ALL_PATHS}" -measures "$MEASURES"
	;;
socks)
	out=${1:?socks OUT [PATHS]}
	matrix "$out" "" -rome "Rome-socks=impl:lab,carrier:auto" -paths "${2:-$ALL_PATHS}" -measures cost
	;;
merge)
	final=$(realpath -m "${1:?merge FINAL OUT [OUT...]}")
	shift
	[ $# -gt 0 ] || { echo "merge FINAL OUT [OUT...]" >&2; exit 2; }
	abs=()
	for d in "$@"; do abs+=("$(realpath -m "$d")"); done
	dirs=$(IFS=,; echo "${abs[*]}")
	(cd "$ROOT/core" && go run -tags 'fieldlab advlab' ./internal/fieldlab/cmd/cuven-matrix -merge "$dirs" -out "$final")
	copybar "$final" "$final"
	echo "$final/MATRIX.md, $final/COPYBAR.md (Rome-all vs the better HY2; Rome-all vs Rome), COPYBAR-today.md, COPYBAR-socks.md"
	;;
*)
	sed -n '2,19p' "$0"
	exit 2
	;;
esac
