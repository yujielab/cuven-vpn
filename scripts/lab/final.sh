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
#   scripts/lab/final.sh plan HOSTS               # each host's (path, row) jobs and its estimated hours
#   sudo scripts/lab/final.sh run OUT [PATHS]     # the matrix (PATHS: comma list; default all 9)
#   sudo scripts/lab/final.sh socks OUT [PATHS]   # Rome's SOCKS lab client in the cost cells (same PATHS as run)
#   sudo scripts/lab/final.sh extra OUT LABEL [PATHS] # one restricted row (EXTRA_ROWS) on its paths (or PATHS of them)
#   sudo scripts/lab/final.sh standalone OUT NAME # one standalone script (STANDALONE): scripts/lab/NAME OUT
#   scripts/lab/final.sh merge FINAL OUT [OUT...] # one table and every copy-bar file from all the OUT directories;
#                                                 # standalone OUTs (no settings.json): summaries to FINAL/standalone/
#
# One host: run OUT, socks OUT-socks, merge FINAL OUT OUT-socks. Several hosts (same commit, same machine type): plan
# N prints each host's commands, one job per (path, row), so 20-45 hosts finish in 1-2 h; copy every OUT directory to
# one place and merge them all. RIVALS=" " leaves the rivals out (the own-row run, merged with the rivals' saved
# OUT directories: docs/research/final-run-runbook.md). A cut run resumes when the same command runs again
# (cuven-matrix checkpoints); -stop-after works as in README.md for capped job sessions.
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
# The switches built into Rome (core/rome/exp's builtin table, the relay's -rome-quic-cc losstol and
# -rome-resume-session-kb 8192 defaults) are on in every Rome row and left this list (rome-builtin2, 12/9): the
# "Rome" row measures the defaults. What is left are the HELD switches (docs/research/rome-builtin.md), on top of
# the defaults: pmtu1500 and nofullpad (each adds a tell), procs=1 (an iPhone's single-core ceiling unmeasured),
# gc-relay=50 (process-wide: Cuven Solomon's sessions on the relay, unmeasured), recover-probe and
# recover-probe-relay (a 200 ms probe series into an outage is a tell). procs=1 overrides the fair cost
# cell's GOMAXPROCS for Rome-all's client. A built-in switch is turned off for an A/B with name=off (no commas).
ROME_ALL_SWITCHES=${ROME_ALL_SWITCHES:-"
  pmtu1500 rexp:nofullpad cexp:procs=1 rexp:gc-relay=50 cexp:recover-probe rexp:recover-probe-relay
"}
#
# Solomon all's switches ("Solomon all" in the tables): cuven-matrix -solomon keys, on top of today's 标准 (obf:1,transport:0,cc:0).
#   exp:ID       a saved 实验性功能 id the app turns on (mobile.ExperimentalSet), e.g. exp:fast-resume
#   relay:-flag=value   one relay flag;  env:KEY=VALUE   for the client engine and the relay
#   obf:N transport:N cc:N hs:0|1 fq:0|1 losstol:0|1 shaping:N   the app's mode settings (a later key wins)
# Per each session's report (lead, 12/9): connect, reconnect, cc, idle, loss, goodput, UDP-TERM (标准 only, as TCP 加速).
SOLOMON_ALL_SWITCHES=${SOLOMON_ALL_SWITCHES:-"
  env:CUVEN_SPECULATIVE=1 env:CUVEN_SPECULATIVE_GRANTED=1 relay:-tcp-termination-speculative relay:-handshake-replay
  env:CUVEN_BROWSER_OPENING=1
  relay:-cover-pause-silent relay:-quic-probe-ceiling=200 env:CUVEN_QUIC_PROBE_CEILING=200
  env:CUVEN_STALL_TCP_LEG=1 env:CUVEN_FAST_STALL=1 env:CUVEN_TERM_WATCH=1
  env:CUVEN_R18_SOLCC=drain+confirm+ltmax=40+ltpolice+ltfast env:CUVEN_R18_DOWN_LOSSTOL=1
  exp:idle-keepers exp:idle-hibernate env:CUVEN_R18_PROCS=1 relay:-tcp-termination-readahead
  env:CUVEN_R18_GAPHOLD=1 env:CUVEN_R18_LOSSY_CAPSULE=3
  env:CUVEN_R18_LEANWIRE=1 env:CUVEN_R18_CODEL_SHARE=0.25
  env:CUVEN_R18_UDPTERM=1 relay:-udp-termination env:CUVEN_R18_UDPFEC=1 relay:-udp-termination-fec
"}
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
STANDALONE=${STANDALONE:-"
  final-idle.sh:0.6 final-block.sh:1.0 final-tell.sh:0.5 final-ipblock.sh:0.1
"}
# ---------------------------------------------------------------------------------------------------------------

ALL_PATHS=clean,loss1,loss3,loss10,rtt150,rtt300,policed,bloated,udpblock
MEASURES=down,up,connect,reconnect,page,cost,rpm,rpm-up,h3,realtime
# RIVALS: the rival rows, comma-separated; " " (a space) runs none, as FINAL_ROWS=" " runs no own row. The own-row
# run after the rivals' run (runbook) sets RIVALS=" " and merges with the rivals' saved OUT directories.
RIVALS=${RIVALS:-hysteria2-bbr,hysteria2-brutal,tuic-v5,wireguard,vless-reality-vision,naive}
SOLOMON_BASE="obf:1,transport:0,cc:0"
# FINAL_ROWS: which of the own rows run (the switched rows are needed by both bars; the defaults only feed
# COPYBAR-today.md, COPYBAR-solomon-today.md and the "vs today" columns). Leaving the defaults out saves 2 of 10 rows.
# smart-all is "Solomon 智能 all" (lead 12/9: the app's 模式 offers 智能 · 标准 · 高安全, and 智能 may become the default):
# 智能模式 as the app starts it (cuven-matrix smart:1: mobile.SetSolomonMode("smart") without highSecurity, and
# ExperimentalSet's "smart" condition) plus every SOLOMON_ALL_SWITCHES key 智能 allows. The harness leaves out
# the keys of features 智能 never gets (TCP 加速, UDP 加速 and what rides on them) with a note on stderr
# (core/internal/fieldlab/matrix/smart.go). One more own row: ≈ 6.8 host-hours at N=10 over the 9 paths.
FINAL_ROWS=${FINAL_ROWS:-"rome-all rome solomon-all solomon smart-all"}
N=${N:-10}
CLIENT_CPUS=${CLIENT_CPUS:-2}
# Adaptive n (owner, 12/9; core/internal/fieldlab/seq and matrix/adaptive.go): ADAPTIVE_PAIR, the rivals' saved OUT
# directories (comma-separated), turns it on for the own rows a copy bar judges (rome-all, rome, solomon-all, solomon,
# smart-all). Each of their cells stops at a look (4, 6, 8, 10 kept runs for goodput, CPU, memory, RPM and HTTP/3)
# once the bar is decided against the saved rivals, paired by seed, at Bonferroni-split one-sided levels (0.001 per
# interim look). ADAPTIVE_EXTEND's cells (measure@path) look at 10, 30, 45 and 60 runs for ADAPTIVE_EXTEND_ROWS, with
# the open rivals (at most ADAPTIVE_TOPUP, the closest) measured in the same job on the same seeds past their saved
# runs. Nothing about how a run is measured changes. Unset: every cell runs to N.
ADAPTIVE_PAIR=${ADAPTIVE_PAIR:-}
ADAPTIVE_EXTEND=${ADAPTIVE_EXTEND:-"connect@loss3 connect@loss10 reconnect@loss3 reconnect@loss10"}
ADAPTIVE_EXTEND_ROWS=${ADAPTIVE_EXTEND_ROWS:-"solomon-all"}
ADAPTIVE_TOPUP=${ADAPTIVE_TOPUP:-2}

row_name() { # a FINAL_ROWS token's row name in the tables
	case "$1" in
	rome-all) echo "Rome-all" ;; rome) echo "Rome" ;; solomon-all) echo "Solomon all" ;; solomon) echo "Solomon 标准" ;;
	smart-all) echo "Solomon 智能 all" ;; *) echo "$1" ;;
	esac
}

# adaptive_args prints cuven-matrix's adaptive flags, one per line (none when ADAPTIVE_PAIR is unset).
adaptive_args() {
	[ -n "$ADAPTIVE_PAIR" ] || return 0
	local t rows=() d dirs=()
	for d in ${ADAPTIVE_PAIR//,/ }; do
		[ -f "$d/settings.json" ] || { echo "ADAPTIVE_PAIR: $d has no settings.json (a rivals' OUT directory)" >&2; exit 2; }
		dirs+=("$(realpath "$d")")
	done
	for t in $ADAPTIVE_EXTEND_ROWS; do rows+=("$(row_name "$t")"); done
	printf '%s\n' -adaptive-pair "$(IFS=,; echo "${dirs[*]}")" -adaptive-extend "$(echo $ADAPTIVE_EXTEND | tr ' ' ',')" \
		-adaptive-extend-rows "$(IFS=,; echo "${rows[*]}")" -adaptive-topup "$ADAPTIVE_TOPUP"
}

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
	case " $FINAL_ROWS " in *" smart-all "*)
		local smart="智能 all=$SOLOMON_BASE,smart:1"
		for t in $SOLOMON_ALL_SWITCHES; do smart+=",$t"; done
		spec+="${spec:+;}$smart"
		;;
	esac
	echo "${spec:-none}"
}

own_rows() { wc -w <<<"$FINAL_ROWS"; }
rivals() { tr ',' '\n' <<<"$RIVALS" | tr -d '[:space:]' | grep . || true; } # one per line; none for " "
rival_count() { rivals | grep -c . || true; }

# exp_hint prints, for each env: key whose switch also has a 实验性功能 row (core/mobile/experimental_*.go), the exp:ID
# that turns it on as the app does: the app's own path, which the run then measures.
exp_hint() {
	local t k id
	for t in $SOLOMON_ALL_SWITCHES; do
		[ "${t%%:*}" = env ] || continue
		k=${t#env:}
		k=${k%%=*}
		case "$k" in
		CUVEN_LOSSREPAIR) id=lossrepair ;;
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
	# MATRIX_RIVALS=0: no rival row in this job, so matrix.sh skips building them (the binaries only run as rival rows).
	# FINAL_DRY=1 prints the command instead (plan's split is checked against it: core/internal/fieldlab/matrix).
	local build=1 t
	[ -n "${rivals//[[:space:],]/}" ] || build=0
	# Adaptive n's extended cells measure their open rivals in this job (top-ups): it needs the rival binaries.
	if [ -n "$ADAPTIVE_PAIR" ]; then
		for t in $ADAPTIVE_EXTEND_ROWS; do case " $FINAL_ROWS " in *" $t "*) build=1 ;; esac; done
	fi
	if [ "${FINAL_DRY:-0}" = 1 ]; then
		# One argument per line (none holds a new line), then --end--.
		printf '%s\n' MATRIX_COST="${WG_COST:-0}" MATRIX_RIVALS="$build" matrix.sh "$out" -n "$N" -client-cpus "$CLIENT_CPUS" -rivals "$rivals" ${FINAL_MATRIX_ARGS:-} "$@" --end--
		return
	fi
	# shellcheck disable=SC2086
	MATRIX_RIVALS=$build MATRIX_COST=${WG_COST:-0} MATRIX_COST_ENV="$(cost_env)" "$ROOT/scripts/lab/matrix.sh" "$out" -n "$N" -client-cpus "$CLIENT_CPUS" -rivals "$rivals" ${FINAL_MATRIX_ARGS:-} "$@"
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
	local rows=$(($(own_rows) + $(rival_count)))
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
	# Jobs: one per (path, row), so many hosts finish together. A row is an own row of FINAL_ROWS, a rival of RIVALS,
	# Rome's socks cost row or a restricted row (EXTRA_ROWS); each standalone script is a job. A row never splits
	# within a path: merge refuses a row seen in two directories, and a row's runs pair with every other row's by
	# seed (speed.RunSeed), whichever host ran it. The longest job goes first to the least loaded host (LPT); host 1
	# carries the paced cost cell (≈0.2 h). A host's jobs of one row share one OUT directory (OUT-hK-<row>), since a
	# directory's settings name its rows.
	plan_rows() { # hours, kind, row, path: tab-separated
		local p f tok r line label paths measures keys secs m
		for p in ${ALL_PATHS//,/ }; do
			f=$(path_factor "$p")
			for tok in $FINAL_ROWS; do
				# Adaptive n: an extended row's extended measures on this path are a job of their own, planned at the
				# cap (worst case: 60 own runs and ADAPTIVE_TOPUP rivals' 50 top-ups each); the row's other measures
				# at n (smooth cells stop earlier). Without ADAPTIVE_PAIR the row is one job at n.
				local ext="" e secs=190
				if [ -n "$ADAPTIVE_PAIR" ] && case " $ADAPTIVE_EXTEND_ROWS " in *" $tok "*) true ;; *) false ;; esac; then
					for e in $ADAPTIVE_EXTEND; do [ "${e#*@}" = "$p" ] && ext+="${ext:+,}${e%@*}"; done
				fi
				local m es
				for m in ${ext//,/ }; do # one job per extended measure: sequential runs cannot split
					es=$(measure_secs "$m")
					secs=$((secs - es))
					awk -v f="$f" -v s="$es" -v k="$ADAPTIVE_TOPUP" -v t="$tok" -v p="$p" -v x="$m" 'BEGIN { printf "%.3f\trow\t%s@%s\t%s\n", (60 + 50 * k) * s * 1.1 * f / 3600, t, x, p }'
				done
				local rest=""
				if [ -n "$ext" ]; then
					for m in ${MEASURES//,/ }; do case ",$ext," in *",$m,"*) ;; *) rest+="${rest:+,}$m" ;; esac; done
				fi
				awk -v n="$N" -v f="$f" -v s="$secs" -v t="$tok" -v p="$p" -v x="${rest:+#$rest}" 'BEGIN { printf "%.3f\trow\t%s%s\t%s\n", n * s * 1.1 * f / 3600, t, x, p }'
			done
			for r in $(rivals); do
				awk -v n="$N" -v f="$f" -v t="$r" -v p="$p" 'BEGIN { printf "%.3f\trival\t%s\t%s\n", n * 190 * 1.1 * f / 3600, t, p }'
			done
			[ "${FINAL_SOCKS:-1}" = 0 ] ||
				awk -v n="$N" -v f="$f" -v s="$(measure_secs cost)" -v p="$p" 'BEGIN { printf "%.3f\tsocks\tsocks\t%s\n", n * s * 1.1 * f / 3600, p }'
		done
		while IFS='|' read -r label paths measures keys; do
			[ -n "$label" ] || continue
			secs=0
			for m in ${measures//,/ }; do secs=$((secs + $(measure_secs "$m"))); done
			for p in ${paths//,/ }; do
				awk -v n="$N" -v f="$(path_factor "$p")" -v s="$secs" -v l="$label" -v p="$p" 'BEGIN { printf "%.3f\textra\t%s\t%s\n", n * s * 1.1 * f / 3600, l, p }'
			done
		done < <(extra_rows)
		for t in $(standalones); do printf '%s\tstandalone\t%s\t-\n' "${t#*:}" "${t%%:*}"; done
	}
	plan_rows | sort -t$'\t' -s -k1,1rn | awk -F'\t' -v ad="$ADAPTIVE_PAIR" -v H="$hosts" -v rows="$FINAL_ROWS" -v riv="$RIVALS" -v n="$N" '
	BEGIN { for (h = 1; h <= H; h++) load[h] = 0; load[1] = 0.2; total = 0.2 }
	{
		best = 1
		for (h = 2; h <= H; h++) if (load[h] < load[best] - 1e-9) best = h
		load[best] += $1; total += $1; jobs++
		if ($1 > longest) longest = $1
		key = $2 SUBSEP $3
		if (!((best, key) in paths)) { order[best, ++nk[best]] = key }
		if ($4 != "-") paths[best, key] = (((best, key) in paths) && paths[best, key] != "") ? paths[best, key] "," $4 : $4
		else paths[best, key] = ""
	}
	END {
		if (riv ~ /^[ ,]*$/) riv = "none"
		max = 0
		for (h = 1; h <= H; h++) if (load[h] > max) max = load[h]
		printf "estimated total ≈ %.1f host-hours in %d jobs (own rows: %s; rivals: %s; n=%d; socks, restricted rows and standalone scripts as listed by check; the paced cost cell); longest job ≈ %.1f h; longest host ≈ %.1f h\n", total, jobs, rows, riv, n, longest, max
		wg = 0
		for (h = 1; h <= H; h++) {
			cmds = ""
			for (i = 1; i <= nk[h]; i++) {
				split(order[h, i], kv, SUBSEP); kind = kv[1]; name = kv[2]; ps = paths[h, order[h, i]]
				o = "OUT-h" h
				if (kind == "row" || kind == "rival") {
					w = ""
					if (!wg) { w = "WG_COST=1 "; wg = 1 }
					if (kind == "row") {
						# name: TOKEN, TOKEN@MEASURES (an extended job) or TOKEN#MEASURES (the rest of an extended row)
						tok = name; ms = ""; od = name
						if (index(name, "@")) { tok = substr(name, 1, index(name, "@") - 1); ms = substr(name, index(name, "@") + 1); od = tok "-x-" ms; gsub(/,/, "+", od) }
						else if (index(name, "#")) { tok = substr(name, 1, index(name, "#") - 1); ms = substr(name, index(name, "#") + 1); od = tok "-rest" }
						c = "sudo " w (ad != "" ? "ADAPTIVE_PAIR=" ad " " : "") (ms != "" ? "FINAL_MEASURES=" ms " " : "") "FINAL_ROWS=" tok " RIVALS=\" \" scripts/lab/final.sh run " o "-" od " " ps
					}
					else c = "sudo " w "FINAL_ROWS=\" \" RIVALS=" name " scripts/lab/final.sh run " o "-" name " " ps
				} else if (kind == "socks") c = "sudo scripts/lab/final.sh socks " o "-socks " ps
				else if (kind == "extra") { d = name; gsub(/ /, "_", d); c = "sudo scripts/lab/final.sh extra " o "-x-" d " \x27" name "\x27 " ps }
				else { d = name; sub(/\.sh$/, "", d); c = "sudo scripts/lab/final.sh standalone " o "-" d " " name }
				cmds = cmds (cmds == "" ? "" : " && ") c
			}
			printf "host %d (≈ %.1f h): %s\n", h, load[h], cmds
		}
	}'
	echo "then: scripts/lab/final.sh merge FINAL <every OUT directory of every host, and the rivals' saved OUT directories when RIVALS=\" \">"
	;;
run)
	out=${1:?run OUT [PATHS]}
	check_switches
	# FINAL_MEASURES: a subset of MEASURES (plan gives an extended cell's measures a job of their own). Never put "down"
	# and "cost" in different jobs of one row and path: cost carries the download goodput when both run.
	adaptive_args >/dev/null # refuses a directory that is not a rivals' OUT
	mapfile -t adaptive < <(adaptive_args)
	matrix "$out" "$RIVALS" -rome "$(rome_spec)" -solomon "$(solomon_spec)" -paths "${2:-$ALL_PATHS}" -measures "${FINAL_MEASURES:-$MEASURES}" "${adaptive[@]}"
	;;
socks)
	out=${1:?socks OUT [PATHS]}
	WG_COST=0 matrix "$out" "" -solomon none -rome "Rome-socks=impl:lab,carrier:auto" -paths "${2:-$ALL_PATHS}" -measures cost
	;;
extra)
	out=${1:?extra OUT LABEL [PATHS]}
	label=${2:?extra OUT LABEL [PATHS]}
	only=${3:-}
	line=$(extra_rows | awk -F'|' -v l="$label" '$1 == l')
	[ -n "$line" ] || { echo "no restricted row $label in EXTRA_ROWS" >&2; exit 2; }
	IFS='|' read -r label paths measures keys <<<"$line"
	if [ -n "$only" ]; then # PATHS: the row's own paths that plan put on this host
		for p in ${only//,/ }; do
			case ",$paths," in *",$p,"*) ;; *) echo "restricted row $label does not run on $p (its paths: $paths)" >&2; exit 2 ;; esac
		done
		paths=$only
	fi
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
	sed -n '2,31p' "$0"
	exit 2
	;;
esac
