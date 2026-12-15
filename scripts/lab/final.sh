#!/usr/bin/env bash
# The ONE final lab run, both protocols (the owner allows a single one): Cuven Rome and Cuven Solomon, each with every
# final switch ("Rome-held", "Solomon all": Solomon's built-in defaults) and Rome with today's defaults ("Rome"), plus
# "Solomon 智能 all", against Solomon's rivals:
# Hysteria 2 with BBR and with Brutal, TUIC v5, WireGuard, VLESS+REALITY+Vision and NaiveProxy (reported "not built"
# when build-rivals.sh has no binary for it). The matrix has no plain-HTTP/3 rival row; HTTP/3 is a measure (h3). All
# 9 paths, n=10, every measure. Then the verdicts per cell:
#   COPYBAR.md          Rome's bar (docs/branches/ROME.md): the shipped Rome row against the better Hysteria 2 row (Rome-held is the base)
#   COPYBAR-solomon.md  Solomon's bar (docs/branches/SOLOMON.md, owner 12/9): "Solomon all" against the best of its six
#                       rivals; every cell must lead, the five capped cells "at limit + secondary metric"
#   COPYBAR-today.md, COPYBAR-solomon-today.md, COPYBAR-socks.md   today's rows, and Rome's SOCKS client
#
#   scripts/lab/final.sh check                    # the switch lists against this checkout, the rows, the rivals
#   scripts/lab/final.sh plan HOSTS               # each host's paths and its estimated hours
#   sudo scripts/lab/final.sh run OUT [PATHS]     # the matrix (PATHS: comma list; default all 9)
#   sudo scripts/lab/final.sh socks OUT [PATHS]   # Rome's SOCKS lab client in the cost cells (same PATHS as run)
#   sudo scripts/lab/final.sh extra OUT LABEL     # one restricted row (EXTRA_ROWS) on its own paths and measures
#   sudo scripts/lab/final.sh standalone OUT NAME # one standalone script (STANDALONE): scripts/lab/NAME OUT
#   scripts/lab/final.sh merge FINAL OUT [OUT...] # one table and every copy-bar file from all the OUT directories;
#                                                 # standalone OUTs (no settings.json): summaries to FINAL/standalone/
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
# Rome-held's switches, separated by spaces or new lines.
#   name         a Cuven Rome experiment switch (core/rome/exp) for both ends: the relay's -rome-exp and the
#                product client's CUVEN_ROME_EXP; name=value as the switch takes it
#   rexp:name    relay only;  cexp:name  client only
#   cc:NAME      the relay's Rome sender (-rome-quic-cc: bbrq, bbr1, newreno, losstol)
#   relay:-flag=value / client:ARG / env:K=V / relayenv:K=V   as cuven-matrix -rome takes them (no commas)
# The switches built into Rome (core/rome/exp's builtin table, the relay's -rome-quic-cc losstol and
# -rome-resume-session-kb 8192 defaults) are on in every Rome row and left this list (rome-builtin2, 12/9): the
# "Rome" row measures the defaults. What is left are the HELD switches (docs/research/rome-builtin.md), on top of
# the defaults (pmtu1500 and gc-relay left the list, R21): nofullpad (a tell) and procs=1 (an iPhone's single-core
# ceiling, unmeasured). gc-relay=50 is a protocol default (core/rome/exp/exp.go), so holding rexp:gc-relay=50 was a
# no-op and it is dropped (G3-5); recover-probe and recover-probe-relay were removed in R21 (probe-heard is built in
# instead). procs=1 overrides the fair cost cell's GOMAXPROCS for Rome-held's client. A built-in switch is turned
# off for an A/B with name=off (no commas), which the key check accepts.
ROME_HELD_SWITCHES=${ROME_HELD_SWITCHES:-"
  rexp:nofullpad cexp:procs=1
"}
#
# Solomon all's switches ("Solomon all" in the tables): cuven-matrix -solomon keys, on top of today's 标准 (obf:1,transport:0,cc:0).
#   exp:ID       a saved 实验性功能 id the app turns on (mobile.ExperimentalSet), e.g. exp:fast-resume
#   relay:-flag=value   one relay flag;  env:KEY=VALUE   for the client engine and the relay
#   obf:N transport:N cc:N hs:0|1 fq:0|1 losstol:0|1 shaping:N   the app's mode settings (a later key wins)
# Per each session's report (lead, 12/9): connect, reconnect, cc, idle, loss, goodput, UDP-TERM (标准 only, as TCP 加速).
# Built in (SGT 12/9, docs/research/solomon-builtin.md): every switch that was here is now a protocol default in its
# modes (relay flags default on, the client's wg/builtin.go and mobile rows), or held off until its finding is fixed
# (lossy capsules and rc: review M2; the probe ceiling: M3; the lean wire: R17's tell; hibernation; alternate relay
# addresses: H2), or removed. So "Solomon all" is the protocol as shipped: its defaults. A held switch goes back
# here only once it is fixed and built in. The lab turns a built-in off with env:CUVEN_LAB_OFF=name+name (names in
# wg/builtin.go and the mobile row ids) or relay:-flag=false.
SOLOMON_ALL_SWITCHES=${SOLOMON_ALL_SWITCHES:-""}
#
# Restricted rows: extra Solomon rows that run only some paths and measures (e.g. 高安全/优先TCP under loss), one
# per line: LABEL|PATHS|MEASURES|KEYS, KEYS as cuven-matrix -solomon takes them (comma-separated; the row is named
# "Solomon LABEL"). Each runs as its own job (extra OUT LABEL) into its own OUT, joined by merge; its runs pair with
# the rivals' by seed. Example:
#   高安全-loss|loss1,loss3,loss10|down,up|obf:1,transport:0,hs:1
EXTRA_ROWS=${EXTRA_ROWS:-"
高安全-loss|loss1,loss3,loss10|down,up|obf:1,transport:0,hs:1
高安全-rc|loss1,loss3,loss10|down,up|obf:1,transport:0,hs:1,relay:-reliable-carriage=on,env:CUVEN_R18_RC=1,env:CUVEN_R18_GAPHOLD=1
优先TCP-loss|loss1,loss3,loss10|down,up|obf:1,transport:1
"}
#
# Standalone scripts (scripts/lab/NAME, each called as NAME OUT, writing a summary .json or .md under OUT), with
# their estimated hours: NAME:HOURS, separated by spaces or new lines. plan schedules them onto hosts, merge collects
# their outputs into FINAL/standalone/. All three are set (12/9).
# final-tell.sh: ≈0.5 h (HTTP/3 arms measured at 5.5 s a round, Reality ≈5 s a round, TELL_N=100); needs Chromium
# (CUVEN_CHROMIUM, default Playwright's /opt/pw-browsers/chromium-1243), a non-loopback IPv4 address, and for the
# rival arms FIELDLAB_BIN/hysteria and FIELDLAB_BIN/xray plus root, ip, tc and tcpdump (Reality's netns).
# final-idle.sh: 0.6 h estimated (N=3 repetitions side by side, three 600 s phases each, ≈32 min, plus the build;
# a 20 s smoke took 2.7 min); needs the hysteria binary (CUVEN_HYSTERIA_BIN or build-rivals.sh's BIN).
# final-handover.sh: 3.3 h estimated from its scenario lengths, never run on this tree (prep, SGT 12/15): the mobile
# handover cell, scenarios bbm and mbb on every row and the controls steady1, steady3, steady10 and dip on the own
# rows; needs root, network namespaces and the pinned rivals.
STANDALONE=${STANDALONE:-"
  final-idle.sh:0.6 final-block.sh:1.0 final-tell.sh:0.5 final-ipblock.sh:0.1 final-handover.sh:3.3
"}
# ---------------------------------------------------------------------------------------------------------------

ALL_PATHS=clean,loss1,loss3,loss10,rtt150,rtt300,policed,bloated,udpblock
MEASURES=down,up,connect,reconnect,page,cost,rpm,rpm-up,h3,realtime
RIVALS=hysteria2-bbr,hysteria2-brutal,tuic-v5,wireguard,vless-reality-vision,naive
SOLOMON_BASE="obf:1,transport:0,cc:0"
# FINAL_ROWS: which of the own rows run (the switched rows are needed by both bars; the defaults only feed
# COPYBAR-today.md, COPYBAR-solomon-today.md and the "vs today" columns). Leaving the defaults out saves 2 of 10 rows.
# "Solomon 标准" (row solomon) is dropped: with every switch built in, "Solomon all" is 标准 as shipped, and the
# pre-built-in behaviour is no longer a configuration anyone runs. Add "solomon" back to FINAL_ROWS with
# SOLOMON_ALL_SWITCHES set to env:CUVEN_LAB_OFF=... and relay:-flag=false keys to measure an older baseline.
# smart-all is "Solomon 智能 all" (lead 12/9: the app's 模式 offers 智能 · 标准 · 高安全, and 智能 may become the default):
# 智能模式 as the app starts it (cuven-matrix smart:1: mobile.SetSolomonMode("smart") without highSecurity, and
# ExperimentalSet's "smart" condition) plus every SOLOMON_ALL_SWITCHES key 智能 allows. The harness leaves out
# the keys of features 智能 never gets (TCP 加速, UDP 加速 and what rides on them) with a note on stderr
# (core/internal/fieldlab/matrix/smart.go). One more own row: ≈ 6.8 host-hours at N=10 over the 9 paths.
FINAL_ROWS=${FINAL_ROWS:-"rome-held rome solomon-all smart-all"}
N=${N:-10}
CLIENT_CPUS=${CLIENT_CPUS:-2}

rome_spec() {
	local spec="Rome-held=carrier:auto,ref:1" t
	for t in $ROME_HELD_SWITCHES; do
		case "$t" in
		*:*) spec+=",$t" ;;
		*) spec+=",exp:$t" ;;
		esac
	done
	case " $FINAL_ROWS " in *" rome-held "*) ;; *) spec="" ;; esac
	case " $FINAL_ROWS " in *" rome "*) spec+="${spec:+;}Rome=carrier:auto" ;; esac
	echo "$spec"
}

solomon_spec() {
	local spec="all=$SOLOMON_BASE" t # the rows are named "Solomon all" and "Solomon 标准" (speed.Solomon.Name)
	for t in $SOLOMON_ALL_SWITCHES; do spec+=",$t"; done
	case " $FINAL_ROWS " in *" solomon-all "*) ;; *) spec="" ;; esac
	case " $FINAL_ROWS " in *" solomon "*) spec+="${spec:+;}标准=$SOLOMON_BASE" ;; esac
	case " $FINAL_ROWS " in *" smart-all "*)
		local smart="智能 all=$SOLOMON_BASE,smart:1"
		for t in $SOLOMON_ALL_SWITCHES; do smart+=",$t"; done
		spec+="${spec:+;}$smart"
		;;
	esac
	echo "${spec:-none}"
}

own_rows() { wc -w <<<"$FINAL_ROWS"; }

# exp_hint prints, for each env: key whose switch also has a 实验性功能 row (core/mobile/experimental_*.go), the exp:ID
# that turns it on as the app does: the app's own path, which the run then measures.
exp_hint() {
	local t k id
	for t in $SOLOMON_ALL_SWITCHES; do
		[ "${t%%:*}" = env ] || continue
		k=${t#env:}
		k=${k%%=*}
		case "$k" in
		CUVEN_QUIC_PROBE_CEILING) id=outage-recover ;;
		CUVEN_STALL_TCP_LEG | CUVEN_FAST_STALL | CUVEN_TERM_WATCH) id=block-switch ;;
		CUVEN_NO_TIMEWAIT) id=no-timewait ;;
		*) continue ;;
		esac
		echo "hint: $t has a 实验性功能 row; exp:$id turns it on as the app does (the env key still works: the harness applies it after ExperimentalSet)" >&2
	done
}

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
	local t name missing=() commas=() row
	# G3-4: FINAL_ROWS must name only known rows (a stale "rome-all" would run with no Rome row at all), and the
	# renamed ROME_ALL_SWITCHES must not be set (its keys would be silently ignored now the variable is
	# ROME_HELD_SWITCHES).
	if [ -n "${ROME_ALL_SWITCHES:-}" ]; then
		echo "ROME_ALL_SWITCHES is set but was renamed to ROME_HELD_SWITCHES (R21); its keys would be ignored" >&2
		return 1
	fi
	for row in $FINAL_ROWS; do
		case "$row" in
		rome-held | rome | solomon-all | solomon | smart-all) ;;
		*)
			echo "unknown FINAL_ROWS word: $row (known: rome-held rome solomon-all solomon smart-all)" >&2
			return 1
			;;
		esac
	done
	for t in $ROME_HELD_SWITCHES $SOLOMON_ALL_SWITCHES; do
		case "$t" in *,*) commas+=("$t") ;; esac
	done
	if [ ${#commas[@]} -gt 0 ]; then
		echo "a switch cannot contain a comma (the rows split on commas; write lists with '+'): ${commas[*]}" >&2
		return 1
	fi
	# The Rome row ("Rome-held") prices only HELD switches on top of the shipped defaults (docs/research/rome-builtin.md:
	# nofullpad and procs — pmtu1500 and gc-relay left the list and recover-probe was removed, R21). A built-in default
	# belongs off this list (a "<builtin>=off" A/B key is allowed, so the documented toggle works); a key that is
	# neither built-in nor held is a typo or a dropped switch that would quietly skew the final row, so it is refused.
	local held known=" nofullpad procs " unheld=()
	for t in $ROME_HELD_SWITCHES; do
		case "$t" in
		exp:* | rexp:* | cexp:*) held=${t#*:} ;;
		*:*) continue ;;
		*) held=$t ;;
		esac
		case "$held" in *=off) continue ;; esac # a built-in turned off for an A/B
		held=${held%%=*}
		case "$known" in *" $held "*) ;; *) unheld+=("$held") ;; esac
	done
	if [ ${#unheld[@]} -gt 0 ]; then
		echo "Rome-row key neither built-in nor held (docs/research/rome-builtin.md): ${unheld[*]}" >&2
		return 1
	fi
	for t in $ROME_HELD_SWITCHES $SOLOMON_ALL_SWITCHES; do
		case "$t" in
		exp:* | rexp:* | cexp:*) name=${t#*:} ;;
		relay:-*) name=${t#relay:-} ;;
		env:* | relayenv:*) name=${t#*:} ;; # an env key must be read somewhere in core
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
	# FINAL_MATRIX_ARGS: extra cuven-matrix flags, e.g. "-stop-after 75m" in sessions whose jobs are capped (exit 3:
	# checkpointed; the same command continues).
	# shellcheck disable=SC2086
	MATRIX_COST=${WG_COST:-0} MATRIX_COST_ENV="$(cost_env)" "$ROOT/scripts/lab/matrix.sh" "$out" -n "$N" -client-cpus "$CLIENT_CPUS" -rivals "$rivals" ${FINAL_MATRIX_ARGS:-} "$@"
}

copybar() { # copybar FINAL OUT...: every verdict file into FINAL
	local final=$1
	shift
	cb() { (cd "$ROOT/core" && go run -tags 'fieldlab advlab' ./internal/fieldlab/cmd/cuven-copybar "$@"); }
	# COPYBAR.md judges the shipped row (copybar Defaults: "Rome" against the better rival, base "Rome-held").
	cb "$@" >"$final/COPYBAR.md"
	# The held row's own standing against the rivals (what the held nofullpad, procs=1 and gc-relay=50 would score), base the
	# shipped Rome.
	cb -rome Rome-held -base Rome "$@" >"$final/COPYBAR-today.md"
	# Cost rule (R21): the protocol/cost cell is Rome-socks (cuven-rome-labclient over SOCKS) against the better
	# rival, which in the SOCKS cost cells is Hysteria 2's own SOCKS client; -base Rome is the in-tunnel row.
	cb -rome Rome-socks -base Rome "$@" >"$final/COPYBAR-socks.md"
	cb -bar solomon "$@" >"$final/COPYBAR-solomon.md"
	case " $FINAL_ROWS " in *" solomon "*)
		cb -bar solomon -rome "Solomon 标准" -base "Solomon all" "$@" >"$final/COPYBAR-solomon-today.md" ;;
	esac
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

# Seconds of one run of a measure on the clean path, per row (README's Duration; rpm, rpm-up, h3, realtime
# estimated): their sum over MEASURES is the 190 s path_hours uses.
measure_secs() {
	case "$1" in
	up) echo 28 ;; down | cost) echo 14 ;; reconnect) echo 18 ;; page) echo 22 ;; connect) echo 4 ;;
	rpm | rpm-up) echo 25 ;; h3 | realtime) echo 20 ;; *) echo 25 ;;
	esac
}

path_factor() {
	case "$1" in
	loss10) echo 2.0 ;; rtt300) echo 1.67 ;; loss3) echo 1.33 ;; clean | udpblock) echo 1.0 ;; *) echo 1.17 ;;
	esac
}

# extra_rows prints EXTRA_ROWS's entries, one per line, without blank lines.
extra_rows() { grep -v '^[[:space:]]*$' <<<"$EXTRA_ROWS" | sed 's/^[[:space:]]*//' || true; }

# extra_hours LABEL: one restricted row: n × its measures' seconds × 1.1 (void runs), summed over its paths' factors.
extra_hours() {
	local line label paths measures keys secs=0 m p f=0
	line=$(extra_rows | awk -F'|' -v l="$1" '$1 == l')
	IFS='|' read -r label paths measures keys <<<"$line"
	for m in ${measures//,/ }; do secs=$((secs + $(measure_secs "$m"))); done
	for p in ${paths//,/ }; do f=$(awk -v a="$f" -v b="$(path_factor "$p")" 'BEGIN { print a + b }'); done
	awk -v n="$N" -v s="$secs" -v f="$f" 'BEGIN { printf "%.1f", n * s * 1.1 * f / 3600 }'
}

standalones() { for t in $STANDALONE; do echo "$t"; done; }

cmd=${1:-}
shift || true
case "$cmd" in
check)
	check_switches
	exp_hint
	echo "paced cost cell env: $(cost_env)"
	echo "rome rows: $(rome_spec)"
	echo "solomon rows: $(solomon_spec)"
	echo "rivals: $RIVALS (no plain-HTTP/3 rival row in the matrix; naive runs only if build-rivals.sh built it)"
	echo "paths: $ALL_PATHS; measures: $MEASURES; n=$N; client CPUs in the cost cell: $CLIENT_CPUS"
	while IFS='|' read -r label paths measures keys; do
		[ -n "$label" ] || continue
		case "$keys" in *" "*) echo "restricted row $label: KEYS cannot contain spaces" >&2; exit 1 ;; esac
		echo "restricted row: Solomon $label on $paths × $measures: $label=$keys (≈ $(extra_hours "$label") h)"
	done < <(extra_rows)
	for t in $(standalones); do
		name=${t%%:*}
		if [ -x "$ROOT/scripts/lab/$name" ]; then state="present"; else state="NOT in this checkout yet"; fi
		echo "standalone: $name (≈ ${t#*:} h), $state"
	done
	;;
plan)
	hosts=${1:?plan HOSTS}
	# Jobs: each path (its matrix rows and its socks cost row), each restricted row and each standalone script. The
	# longest goes first to the least loaded host (LPT); host 1 also runs the paced cost cell (≈0.2 h).
	{
		for p in ${ALL_PATHS//,/ }; do echo "$(path_hours "$p") path $p"; done
		while IFS='|' read -r label _; do [ -n "$label" ] && echo "$(extra_hours "$label") extra $label"; done < <(extra_rows)
		for t in $(standalones); do echo "${t#*:} standalone ${t%%:*}"; done
	} | sort -rn >"${TMPDIR:-/tmp}/final-plan.$$"
	declare -a load paths jobs
	for ((h = 0; h < hosts; h++)); do load[h]=0; paths[h]=""; jobs[h]=""; done
	load[0]=0.2
	total=0
	while read -r hrs kind name; do
		best=0
		for ((h = 1; h < hosts; h++)); do
			if awk -v a="${load[h]}" -v b="${load[best]}" 'BEGIN { exit !(a < b) }'; then best=$h; fi
		done
		load[best]=$(awk -v a="${load[best]}" -v b="$hrs" 'BEGIN { printf "%.1f", a + b }')
		total=$(awk -v a="$total" -v b="$hrs" 'BEGIN { printf "%.1f", a + b }')
		o="OUT-h$((best + 1))"
		case "$kind" in
		path) paths[best]+="${paths[best]:+,}$name" ;;
		extra) jobs[best]+=" && sudo scripts/lab/final.sh extra $o-x-${name// /_} '$name'" ;;
		standalone) jobs[best]+=" && sudo scripts/lab/final.sh standalone $o-${name%.sh} $name" ;;
		esac
	done <"${TMPDIR:-/tmp}/final-plan.$$"
	rm -f "${TMPDIR:-/tmp}/final-plan.$$"
	echo "estimated total ≈ ${total} h ($(($(own_rows) + $(tr ',' '\n' <<<"$RIVALS" | grep -c .))) matrix rows: $FINAL_ROWS and the rivals; n=$N; 9 paths; restricted rows and standalone scripts as listed by check), plus ≈1 h of socks cost runs and ≈0.2 h of the paced cost cell"
	for ((h = 0; h < hosts; h++)); do
		o="OUT-h$((h + 1))" wg="" cmds=""
		[ "$h" = 0 ] && wg="WG_COST=1 "
		if [ -n "${paths[h]}" ]; then
			cmds="sudo ${wg}scripts/lab/final.sh run $o ${paths[h]} && sudo scripts/lab/final.sh socks $o-socks ${paths[h]}"
		fi
		cmds="${cmds}${jobs[h]}"
		echo "host $((h + 1)) (≈ ${load[h]} h): ${cmds# && }"
	done
	echo "then: scripts/lab/final.sh merge FINAL <every OUT directory of every host>"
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
extra)
	out=${1:?extra OUT LABEL}
	label=${2:?extra OUT LABEL}
	line=$(extra_rows | awk -F'|' -v l="$label" '$1 == l')
	[ -n "$line" ] || { echo "no restricted row $label in EXTRA_ROWS" >&2; exit 2; }
	IFS='|' read -r label paths measures keys <<<"$line"
	check_switches
	WG_COST=0 matrix "$out" "" -rome "" -solomon "$label=$keys" -paths "$paths" -measures "$measures"
	;;
standalone)
	out=${1:?standalone OUT NAME}
	name=${2:?standalone OUT NAME}
	[ -x "$ROOT/scripts/lab/$name" ] || { echo "scripts/lab/$name is not in this checkout" >&2; exit 2; }
	mkdir -p "$out"
	"$ROOT/scripts/lab/$name" "$out"
	;;
merge)
	final=$(realpath -m "${1:?merge FINAL OUT [OUT...]}")
	shift
	[ $# -gt 0 ] || { echo "merge FINAL OUT [OUT...]" >&2; exit 2; }
	abs=() others=()
	for d in "$@"; do
		d=$(realpath -m "$d")
		if [ -f "$d/settings.json" ]; then abs+=("$d"); else others+=("$d"); fi
	done
	[ ${#abs[@]} -gt 0 ] || { echo "no matrix directory (with settings.json) among $*" >&2; exit 2; }
	dirs=$(IFS=,; echo "${abs[*]}")
	(cd "$ROOT/core" && go run -tags 'fieldlab advlab' ./internal/fieldlab/cmd/cuven-matrix -merge "$dirs" -out "$final")
	copybar "$final" "$final"
	# The standalone scripts' outputs: each directory's top-level summaries (.json, .md) into FINAL/standalone/<dir>.
	for d in "${others[@]}"; do
		dst="$final/standalone/$(basename "$d")"
		mkdir -p "$dst"
		found=0
		for f in "$d"/*.json "$d"/*.md; do
			[ -f "$f" ] && cp "$f" "$dst/" && found=1
		done
		[ "$found" = 1 ] || echo "warning: $d has no summary .json or .md" >&2
	done
	echo "$final: MATRIX.md, COPYBAR.md (Rome), COPYBAR-solomon.md (Solomon), COPYBAR-today.md, COPYBAR-solomon-today.md, COPYBAR-socks.md"
	;;
*)
	sed -n '2,29p' "$0"
	exit 2
	;;
esac
