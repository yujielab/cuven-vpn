#!/usr/bin/env bash
# The ONE final lab run, both protocols (the owner allows a single one): Cuven Rome and Cuven Solomon, each with every
# final switch ("Rome-all", "Solomon all") and with today's defaults ("Rome", "Solomon 标准"), against Solomon's rivals:
# Hysteria 2 with BBR and with Brutal, TUIC v5, WireGuard, VLESS+REALITY+Vision and NaiveProxy (reported "not built"
# when build-rivals.sh has no binary for it). The matrix has no plain-HTTP/3 rival row; HTTP/3 is a measure (h3). All
# 9 paths, n=10, every measure. Then the verdicts per cell:
#   COPYBAR.md          Rome's bar (docs/branches/ROME.md): Rome-all against the better Hysteria 2 row
#   COPYBAR-solomon.md  Solomon's bar (docs/branches/SOLOMON.md, owner 12/9): "Solomon all" against the best of its six
#                       rivals; every cell must lead, the five capped cells "at limit + secondary metric"
#   COPYBAR-today.md, COPYBAR-solomon-today.md, COPYBAR-socks.md   today's rows, and Rome's SOCKS client
#
#   scripts/lab/final.sh check                    # the switch lists against this checkout, the rows, the rivals
#   scripts/lab/final.sh plan HOSTS               # each host's paths and its estimated hours
#   sudo scripts/lab/final.sh run OUT [PATHS]     # the matrix (PATHS: comma list; default all 9)
#   sudo scripts/lab/final.sh socks OUT [PATHS]   # Rome's SOCKS lab client in the cost cells (same PATHS as run)
#   scripts/lab/final.sh merge FINAL OUT [OUT...] # one table and every copy-bar file from all the OUT directories
#
# One host: run OUT, socks OUT-socks, merge FINAL OUT OUT-socks. Several hosts (same commit, same machine type): plan
# N prints each host's commands; copy every OUT directory to one place and merge them all. A cut run resumes when the
# same command runs again (cuven-matrix checkpoints); -stop-after works as in README.md for capped job sessions.
# WG_COST=1 on one host (plan puts it on host 1) also runs core/wg's paced CPU cost cell (Solomon's upload CPU against
# WireGuard), about 12 min.
#
# Fair cost cell: during the cost measure every row's client processes run on CLIENT_CPUS CPUs (taskset) with
# GOMAXPROCS=CLIENT_CPUS (cuven-matrix -client-cpus). The socks step adds "Rome-socks" (cuven-rome-labclient) to the
# cost cells only, paired by seed with the rivals' SOCKS clients.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)

# ---------------------------------------------------------------------------------------------------------------
# THE LISTS TO EDIT.
#
# Rome-all's switches, separated by spaces or new lines.
#   name         a Cuven Rome experiment switch (core/rome/exp) for both ends: the relay's -rome-exp and the
#                product client's CUVEN_ROME_EXP; name=value as the switch takes it
#   rexp:name    relay only;  cexp:name  client only
#   cc:NAME      the relay's Rome sender (-rome-quic-cc: bbrq, bbr1, newreno, losstol)
#   relay:-flag=value / client:ARG / env:K=V / relayenv:K=V   as cuven-matrix -rome takes them (no commas)
# Per each session's report (lead, 2026-12-08): connect, cc, recovery (and its server-cost line), goodput, FEC, CPU
# (procs=1: the client's GOMAXPROCS while a Rome backend runs, which overrides the fair cost cell's GOMAXPROCS for
# Rome-all's client).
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
#
# Solomon all's switches ("Solomon all" in the tables): cuven-matrix -solomon keys, on top of today's 标准 (obf:1,transport:0,cc:0).
#   exp:ID       a saved 实验性功能 id the app turns on (mobile.ExperimentalSet), e.g. exp:fast-resume
#   relay:-flag=value   one relay flag;  env:KEY=VALUE   for the client engine and the relay
#   obf:N transport:N cc:N hs:0|1 fq:0|1 losstol:0|1 shaping:N   the app's mode settings (a later key wins)
# To be filled from the Solomon sessions' reports (reconnect, connect, cc, goodput, loss, idle).
SOLOMON_ALL_SWITCHES=${SOLOMON_ALL_SWITCHES:-"
"}
# ---------------------------------------------------------------------------------------------------------------

ALL_PATHS=clean,loss1,loss3,loss10,rtt150,rtt300,policed,bloated,udpblock
MEASURES=down,up,connect,reconnect,page,cost,rpm,rpm-up,h3,realtime
RIVALS=hysteria2-bbr,hysteria2-brutal,tuic-v5,wireguard,vless-reality-vision,naive
SOLOMON_BASE="obf:1,transport:0,cc:0"
# FINAL_ROWS: which of the four own rows run (the switched rows are needed by both bars; the defaults only feed
# COPYBAR-today.md, COPYBAR-solomon-today.md and the "vs today" columns). Leaving the defaults out saves 2 of 10 rows.
FINAL_ROWS=${FINAL_ROWS:-"rome-all rome solomon-all solomon"}
N=${N:-10}
CLIENT_CPUS=${CLIENT_CPUS:-2}

rome_spec() {
	local spec="Rome-all=carrier:auto,ref:1" t
	for t in $ROME_ALL_SWITCHES; do
		case "$t" in
		*:*) spec+=",$t" ;;
		*) spec+=",exp:$t" ;;
		esac
	done
	case " $FINAL_ROWS " in *" rome-all "*) ;; *) spec="" ;; esac
	case " $FINAL_ROWS " in *" rome "*) spec+="${spec:+;}Rome=carrier:auto" ;; esac
	echo "$spec"
}

solomon_spec() {
	local spec="all=$SOLOMON_BASE" t # the rows are named "Solomon all" and "Solomon 标准" (speed.Solomon.Name)
	for t in $SOLOMON_ALL_SWITCHES; do spec+=",$t"; done
	case " $FINAL_ROWS " in *" solomon-all "*) ;; *) spec="" ;; esac
	case " $FINAL_ROWS " in *" solomon "*) spec+="${spec:+;}标准=$SOLOMON_BASE" ;; esac
	echo "${spec:-none}"
}

own_rows() { wc -w <<<"$FINAL_ROWS"; }

# cost_env is Solomon all's env: keys as the paced cost cell's environment (core/wg runs Solomon in-process, so the
# relay and the client both read them). It prints, to stderr, the keys the cell cannot apply: exp: (the app's
# 实验性功能, which the in-process test does not call), relay: (no relay flag set there) and the mode keys.
cost_env() {
	local t out=() skipped=()
	for t in $SOLOMON_ALL_SWITCHES; do
		case "$t" in
		env:*) out+=("${t#env:}") ;;
		*) skipped+=("$t") ;;
		esac
	done
	[ ${#skipped[@]} -eq 0 ] || echo "paced cost cell: cannot apply ${skipped[*]} (only env: keys reach core/wg's in-process Solomon)" >&2
	echo "${out[*]}"
}

# check_switches refuses names this checkout lacks: an unknown switch is silently ignored at run time, which would
# spend the one run on a row without it. Rome's experiment names are quoted in core; Solomon's 实验性功能 ids too
# (core/mobile); a relay flag must be declared by the relay's flag set. The other keys are checked by cuven-matrix.
check_switches() {
	local t name missing=() commas=()
	for t in $ROME_ALL_SWITCHES $SOLOMON_ALL_SWITCHES; do
		case "$t" in *,*) commas+=("$t") ;; esac
	done
	if [ ${#commas[@]} -gt 0 ]; then
		echo "a switch cannot contain a comma (the rows split on commas; write lists with '+'): ${commas[*]}" >&2
		return 1
	fi
	for t in $ROME_ALL_SWITCHES $SOLOMON_ALL_SWITCHES; do
		case "$t" in
		exp:* | rexp:* | cexp:*) name=${t#*:} ;;
		relay:-*) name=${t#relay:-} ;;
		*:*) continue ;;
		*) name=$t ;;
		esac
		name=${name%%=*}
		if ! grep -rqF --include='*.go' --exclude='*_test.go' --exclude-dir=vendor "\"$name\"" "$ROOT/core"; then
			missing+=("$name")
		fi
	done
	if [ ${#missing[@]} -gt 0 ]; then
		echo "switches not in this checkout (merge their branches first, or remove them from the lists): ${missing[*]}" >&2
		[ "${FINAL_ALLOW_MISSING:-${ROME_FINAL_ALLOW_MISSING:-0}}" = 1 ] || return 1
		echo "FINAL_ALLOW_MISSING=1: running without them" >&2
	fi
}

matrix() { # matrix OUT RIVALS ARGS...: scripts/lab/matrix.sh builds the rivals, the relay, the clients and cuven-matrix
	local out=$1 rivals=$2
	shift 2
	MATRIX_COST=${WG_COST:-0} MATRIX_COST_ENV="$(cost_env)" "$ROOT/scripts/lab/matrix.sh" "$out" -n "$N" -client-cpus "$CLIENT_CPUS" -rivals "$rivals" "$@"
}

copybar() { # copybar FINAL OUT...: every verdict file into FINAL
	local final=$1
	shift
	cb() { (cd "$ROOT/core" && go run -tags 'fieldlab advlab' ./internal/fieldlab/cmd/cuven-copybar "$@"); }
	cb "$@" >"$final/COPYBAR.md"
	cb -rome Rome -base Rome-all "$@" >"$final/COPYBAR-today.md"
	cb -rome Rome-socks -base Rome "$@" >"$final/COPYBAR-socks.md"
	cb -bar solomon "$@" >"$final/COPYBAR-solomon.md"
	cb -bar solomon -rome "Solomon 标准" -base "Solomon all" "$@" >"$final/COPYBAR-solomon-today.md"
}

# Estimated hours of one path on one host: rows × n × the seconds one run of every measure takes on the clean path
# (≈190 s: the six default measures ≈100 s, README's Duration, plus rpm, rpm-up, h3 and realtime ≈90 s) × 1.1 for
# void runs, scaled per path as README's estimates (page loads at loss and long RTT are slower).
path_hours() { # path_hours KEY
	local rows=$(($(own_rows) + $(tr ',' '\n' <<<"$RIVALS" | grep -c .)))
	local f
	case "$1" in
	loss10) f=2.0 ;; rtt300) f=1.67 ;; loss3) f=1.33 ;; clean | udpblock) f=1.0 ;; *) f=1.17 ;;
	esac
	awk -v r="$rows" -v n="$N" -v f="$f" 'BEGIN { printf "%.1f", r * n * 190 * 1.1 / 3600 * f }'
}

cmd=${1:-}
shift || true
case "$cmd" in
check)
	check_switches
	echo "paced cost cell env: $(cost_env)"
	echo "rome rows: $(rome_spec)"
	echo "solomon rows: $(solomon_spec)"
	echo "rivals: $RIVALS (no plain-HTTP/3 rival row in the matrix; naive runs only if build-rivals.sh built it)"
	echo "paths: $ALL_PATHS; measures: $MEASURES; n=$N; client CPUs in the cost cell: $CLIENT_CPUS"
	;;
plan)
	hosts=${1:?plan HOSTS}
	# Longest path first to the least loaded host (LPT).
	mapfile -t sorted < <(for p in ${ALL_PATHS//,/ }; do echo "$(path_hours "$p") $p"; done | sort -rn)
	declare -a load names
	for ((h = 0; h < hosts; h++)); do load[h]=0; names[h]=""; done
	total=0
	for line in "${sorted[@]}"; do
		hrs=${line% *} p=${line#* }
		best=0
		for ((h = 1; h < hosts; h++)); do
			if awk -v a="${load[h]}" -v b="${load[best]}" 'BEGIN { exit !(a < b) }'; then best=$h; fi
		done
		load[best]=$(awk -v a="${load[best]}" -v b="$hrs" 'BEGIN { printf "%.1f", a + b }')
		names[best]+="${names[best]:+,}$p"
		total=$(awk -v a="$total" -v b="$hrs" 'BEGIN { printf "%.1f", a + b }')
	done
	echo "estimated total ≈ ${total} h of matrix ($(($(own_rows) + $(tr ',' '\n' <<<"$RIVALS" | grep -c .))) rows: $FINAL_ROWS and the rivals; n=$N; 9 paths), plus ≈1 h of socks cost runs and ≈0.2 h of the paced cost cell"
	for ((h = 0; h < hosts; h++)); do
		wg=""
		[ "$h" = 0 ] && wg="WG_COST=1 "
		echo "host $((h + 1)) (≈ ${load[h]} h): sudo ${wg}scripts/lab/final.sh run OUT-h$((h + 1)) ${names[h]} && sudo scripts/lab/final.sh socks OUT-h$((h + 1))-socks ${names[h]}"
	done
	echo "then: scripts/lab/final.sh merge FINAL OUT-h1 OUT-h1-socks ... (every host's two directories)"
	;;
run)
	out=${1:?run OUT [PATHS]}
	check_switches
	matrix "$out" "$RIVALS" -rome "$(rome_spec)" -solomon "$(solomon_spec)" -paths "${2:-$ALL_PATHS}" -measures "$MEASURES"
	;;
socks)
	out=${1:?socks OUT [PATHS]}
	WG_COST=0 matrix "$out" "" -solomon none -rome "Rome-socks=impl:lab,carrier:auto" -paths "${2:-$ALL_PATHS}" -measures cost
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
	echo "$final: MATRIX.md, COPYBAR.md (Rome), COPYBAR-solomon.md (Solomon), COPYBAR-today.md, COPYBAR-solomon-today.md, COPYBAR-socks.md"
	;;
*)
	sed -n '2,29p' "$0"
	exit 2
	;;
esac
