#!/usr/bin/env bash
# The IP-block campaign (R18 robustness, sub-track ipblock). Root; rivals built by scripts/lab/build-rivals.sh.
#   run.sh OUT CELL     CELL: addr | addrE | port | udp | cold | addr3 | port3 | udp3 | cold3 (…3: the n=3 rows) | probe
# Rerun the same command to continue a cut run (runs append to OUT/runs.jsonl).
set -euo pipefail
OUT=$1; CELL=$2
ROOT=$(cd "$(dirname "$0")/../../../.." && pwd)
BIN=${FIELDLAB_BIN:-$HOME/.cache/cuven-fieldlab/bin}
mkdir -p "$OUT"
[ -x "$OUT/cuven-ipblock" ] || (cd "$ROOT" && go build -tags 'fieldlab advlab' -o "$OUT/cuven-ipblock" ./internal/fieldlab/cmd/cuven-ipblock)
[ -x "$OUT/cuven-wg-relay" ] || (cd "$ROOT" && go build -tags fieldlab -o "$OUT/cuven-wg-relay" ./cmd/cuven-wg-relay)
for ns in $(ip netns list 2>/dev/null | awk '/^fl-/{print $1}'); do ip netns del "$ns" 2>/dev/null || true; done
P="env:CUVEN_BLOCK_HOP=1,env:CUVEN_TERM_WATCH=1,env:CUVEN_SILENCE_PROBE=1"
E="$P,env:CUVEN_BLOCK_HOP_EARLY=1"
STD="obf:1,transport:0,cc:0"
case $CELL in
addr)  N=10; KIND=addr; ROWS="solomon-2addr;标准 2 addresses, no TCP 加速=$STD,exp:no-tcp-term,addr2:1;标准 2 addresses + hop=$STD,addr2:1,$P;标准 2 addresses + hop + fast stall=$STD,addr2:1,$P,env:CUVEN_FAST_STALL=1;标准 2 relays + hop=$STD,relay2:1,$P;标准 2 relays=$STD,relay2:1" ;;
addrE) N=10; KIND=addr; ROWS="标准 2 addresses + hop early=$STD,addr2:1,$E;标准 2 relays + hop early=$STD,relay2:1,$E;urltest-hy2;urltest-hy2-10s" ;;
addr3) N=3; KIND=addr; ROWS="solomon;hysteria2-bbr-name;hysteria2-bbr;tuic-v5;wireguard;vless-reality-vision" ;;
port)  N=10; KIND=port; ROWS="标准 + hop ports=$STD,hop:1,$P;标准 + hop ports + fast stall=$STD,hop:1,$P,env:CUVEN_FAST_STALL=1;标准 + hop ports + hop early=$STD,hop:1,$E;标准 + hop ports closed to Initials + hop early=$STD,hop:short,$E;hysteria2-bbr-hop;hysteria2-bbr-hop5" ;;
port3) N=3; KIND=port; ROWS="solomon;hysteria2-bbr;tuic-v5;wireguard;vless-reality-vision" ;;
udp)   N=10; KIND=udp; ROWS="solomon;标准 + hop=$STD,$P;标准 + hop early=$STD,$E;vless-reality-vision" ;;
udp3)  N=3; KIND=udp; ROWS="hysteria2-bbr;tuic-v5;wireguard" ;;
cold)  N=10; KIND=cold; ROWS="solomon-2addr;标准 2 addresses + hop=$STD,addr2:1,$P;urltest-hy2;hysteria2-bbr-name" ;;
cold3) N=3; KIND=cold; ROWS="solomon;hysteria2-bbr;tuic-v5;wireguard;vless-reality-vision" ;;
probe) N=3; KIND=probe; ROWS="标准 + hop ports=$STD,hop:1,$P;标准 + hop ports closed to Initials=$STD,hop:short,$P;hysteria2-bbr-hop;solomon" ;;
*) echo "unknown cell $CELL" >&2; exit 2 ;;
esac
cd "$ROOT"
exec "$OUT/cuven-ipblock" -bin "$BIN" -relay "$OUT/cuven-wg-relay" -out "$OUT" -kinds $KIND -n $N -rows "$ROWS" ${STOP_AFTER:+-stop-after $STOP_AFTER}
