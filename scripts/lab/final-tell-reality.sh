#!/usr/bin/env bash
# The Reality arm of the stealth cell (called by final-tell.sh; usable alone): VLESS-Reality-Vision's opening against
# Chromium's own opening over TLS/TCP to the same site, judged like the HTTP/3 arms (each protocol against the browser
# traffic it imitates, on opening AUC).
#
#   sudo scripts/lab/final-tell-reality.sh OUT
#
# In a network namespace of its own ("cuventell": loopback with netem 50 ms each way, a 100 ms round trip like the
# HTTP/3 arms' forwarder, when the kernel has sch_netem; otherwise plain loopback for both arms, stated in the output):
#   site     cuven-advlab site: the tell check's generated decoy site over TLS 1.3 on TCP (h2), 127.0.0.1:8443;
#   server   xray VLESS-Reality-Vision on 127.0.0.1:443, dest 127.0.0.1:8443, serverName relay.test;
#   browser  headless Chromium loading https://relay.test/ at 127.0.0.1:443 over TCP (QUIC off): Reality hands an
#            unauthenticated visitor to the real site, so the browser sees exactly what a visitor of the server sees;
#   reality  an xray client (Vision flow, Chrome fingerprint) with a SOCKS5 inbound; the workload is one HTTPS fetch
#            of the same site through it.
# Each opening is captured with tcpdump on the namespace's loopback (server port 443), reduced with cuven-advlab pcap
# and scored with cuven-advlab classify (TCP segments without data dropped; first WINDOW of each trace).
#
# Needs root, ip, tc, tcpdump, Go, Chromium (CUVEN_CHROMIUM) and xray (FIELDLAB_BIN/xray, from build-rivals.sh).
# Writes OUT/reality.md and OUT/reality.json. About 5 s a round; TELL_N=100 ≈ 9 min.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
N=${TELL_N:-100}
WINDOW=${TELL_REALITY_WINDOW:-1s}
CHROMIUM=${CUVEN_CHROMIUM:-/opt/pw-browsers/chromium-1243/chrome-linux64/chrome}
BIN=${FIELDLAB_BIN:-$HOME/.cache/cuven-fieldlab/bin}
XRAY=${XRAY:-$BIN/xray}
NS=cuventell
out=$(realpath -m "${1:?final-tell-reality.sh OUT}")

for tool in ip tc tcpdump go; do command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 1; }; done
[ -x "$CHROMIUM" ] || { echo "missing: Chromium at $CHROMIUM" >&2; exit 1; }
[ -x "$XRAY" ] || { echo "missing: xray at $XRAY (scripts/lab/build-rivals.sh)" >&2; exit 1; }

work=$(mktemp -d)
pids=()
cleanup() {
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	ip netns del "$NS" 2>/dev/null || true
	[ -n "${TELL_KEEP:-}" ] || rm -rf "$work"; [ -n "${TELL_KEEP:-}" ] && echo "kept $work" >&2
}
trap cleanup EXIT
mkdir -p "$out/traces-browser-tcp" "$out/traces-reality"
(cd "$ROOT/core" && go build -tags advlab -o "$work/adv" ./cmd/cuven-advlab)

ip netns del "$NS" 2>/dev/null || true
ip netns add "$NS"
ip -n "$NS" link set lo up
# 50 ms each way when the kernel has netem; otherwise loopback timing for both arms (still a fair pair), stated below.
if tc -n "$NS" qdisc add dev lo root netem delay 50ms 2>/dev/null; then
	path="netem 50 ms each way (100 ms round trip)"
else
	path="loopback, no added delay (this kernel has no netem); both arms alike"
fi
inns() { ip netns exec "$NS" "$@"; }

# Background processes start through ip netns exec directly (it execs them), so $! is the process itself.
ip netns exec "$NS" "$work/adv" site -listen 127.0.0.1:8443 >"$work/site.log" 2>&1 &
pids+=($!)

# Reality keys: xray x25519 prints "Private key:/Public key:" (older) or "PrivateKey:/Password:" (newer).
keys=$("$XRAY" x25519)
priv=$(awk -F': *' 'tolower($1) ~ /private ?key/ {print $2; exit}' <<<"$keys")
pub=$(awk -F': *' 'tolower($1) ~ /public ?key|password/ {print $2; exit}' <<<"$keys")
[ -n "$priv" ] && [ -n "$pub" ] || { echo "cannot read xray x25519 output: $keys" >&2; exit 1; }
uuid=$(cat /proc/sys/kernel/random/uuid)
cat >"$work/server.json" <<EOF
{"log":{"loglevel":"warning"},
 "inbounds":[{"listen":"127.0.0.1","port":443,"protocol":"vless",
   "settings":{"clients":[{"id":"$uuid","flow":"xtls-rprx-vision"}],"decryption":"none"},
   "streamSettings":{"network":"tcp","security":"reality",
     "realitySettings":{"dest":"127.0.0.1:8443","serverNames":["relay.test"],"privateKey":"$priv","shortIds":[""]}}}],
 "outbounds":[{"protocol":"freedom"}]}
EOF
cat >"$work/client.json" <<EOF
{"log":{"loglevel":"warning"},
 "inbounds":[{"listen":"127.0.0.1","port":1080,"protocol":"socks","settings":{"udp":false}}],
 "outbounds":[{"protocol":"vless",
   "settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"$uuid","flow":"xtls-rprx-vision","encryption":"none"}]}]},
   "streamSettings":{"network":"tcp","security":"reality",
     "realitySettings":{"serverName":"relay.test","fingerprint":"chrome","publicKey":"$pub","shortId":""}}}]}
EOF
ip netns exec "$NS" "$XRAY" run -c "$work/server.json" >"$work/server.log" 2>&1 &
pids+=($!)
sleep 1

# capture ARM I CMD...: one opening of ARM, captured on the server port, reduced to OUT/traces-ARM/I.jsonl.
capture() {
	local arm=$1 i=$2
	shift 2
	local pcap="$work/$arm-$i.pcap"
	ip netns exec "$NS" tcpdump -Z root -i lo -U -s 0 -w "$pcap" 'tcp port 443' 2>"$pcap.log" &
	local dump=$! t
	# Capture only once tcpdump says it is listening (a fixed wait lost whole openings).
	for ((t = 0; t < 100; t++)); do
		grep -q "listening on" "$pcap.log" 2>/dev/null && break
		sleep 0.05
	done
	sleep 0.2
	"$@" >/dev/null 2>&1 || echo "$arm round $i: workload failed" >&2
	sleep 0.3
	kill -INT "$dump" 2>/dev/null || true
	wait "$dump" 2>/dev/null || true
	local trace="$out/traces-$arm/$(printf %04d "$i").jsonl"
	"$work/adv" pcap -port 443 -name "tell/$arm/$i" -label "$arm" -in "$pcap" -out "$trace"
	rm -f "$pcap" "$pcap.log"
	# A trace is its header line and one line per record: an empty capture must stop the run, never be scored.
	[ "$(wc -l <"$trace")" -ge 2 ]
}

browser() {
	local profile
	profile=$(mktemp -d)
	inns timeout 30 "$CHROMIUM" --headless=new --no-sandbox --disable-gpu --no-first-run \
		--disable-background-networking --disable-component-update --disable-sync --disable-quic \
		--user-data-dir="$profile" --ignore-certificate-errors --no-proxy-server \
		--host-resolver-rules="MAP relay.test:443 127.0.0.1:443, MAP * ~NOTFOUND" \
		--disable-features=OptimizationHints,MediaRouter --virtual-time-budget=5000 --dump-dom https://relay.test/
	rm -rf "$profile"
}

reality() {
	ip netns exec "$NS" "$XRAY" run -c "$work/client.json" >"$work/client.log" 2>&1 &
	local client=$!
	sleep 0.5
	inns curl --noproxy '' -sk --max-time 20 --socks5-hostname 127.0.0.1:1080 https://127.0.0.1:8443/ -o /dev/null
	kill "$client" 2>/dev/null || true
	wait "$client" 2>/dev/null || true
}

# Each round's opening is captured again (up to 3 tries) when tcpdump caught nothing; a round that never captures
# stops the run.
for ((i = 1; i <= N; i++)); do
	for arm in browser-tcp reality; do
		fn=${arm%-tcp}
		ok=0
		for try in 1 2 3; do
			if capture "$arm" "$i" "$fn"; then
				ok=1
				break
			fi
			echo "$arm round $i: empty capture (try $try)" >&2
		done
		[ "$ok" = 1 ] || { echo "$arm round $i: tcpdump captured nothing in 3 tries" >&2; exit 1; }
	done
done

"$work/adv" classify -pos "$out/traces-reality" -neg "$out/traces-browser-tcp" -data -window "$WINDOW" \
	-features opening,first:2,first:6,first:10,all >"$out/reality.txt"
{
	echo "## Reality against Chromium over TLS/TCP (n=$N per arm, first $WINDOW, data segments; path: $path)"
	echo
	echo "| Pair | Features | AUC | 95 % interval |"
	echo "|---|---|---|---|"
	sed -E 's/^(.+): AUC ([0-9.]+) \[([0-9.]+), ([0-9.]+)\].*/| reality vs browser-tcp | \1 | \2 | \3 – \4 |/' "$out/reality.txt"
} >"$out/reality.md"
{
	printf '{"n":%s,"window":"%s","path":"%s","rows":[' "$N" "$WINDOW" "$path"
	sed -E 's/^(.+): AUC ([0-9.]+) \[([0-9.]+), ([0-9.]+)\].*/{"pair":"reality vs browser-tcp","features":"\1","auc":\2,"lo":\3,"hi":\4}/' "$out/reality.txt" | paste -sd, -
	printf ']}\n'
} >"$out/reality.json"
cat "$out/reality.md"
