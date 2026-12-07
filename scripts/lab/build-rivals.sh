#!/usr/bin/env bash
# Builds the matrix's pinned rivals into BIN (default ~/.cache/cuven-fieldlab/bin) from the source pins in
# core/internal/fieldlab/versions.txt, checking each module's go.sum h1 hash (and the hysteria tag's commit) against
# the pin before building. Nothing is vendored or shipped; the binaries run only as lab processes.
#
#   scripts/lab/build-rivals.sh [BIN]
#
# NaiveProxy's client has no source pin (a Chromium build): give its release asset as NAIVE_URL and NAIVE_SHA256
# (a .tar.xz from github.com/klzgrad/naiveproxy/releases); without them the naive row is reported "not run".
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VERSIONS="$ROOT/core/internal/fieldlab/versions.txt"
BIN=${1:-${FIELDLAB_BIN:-$HOME/.cache/cuven-fieldlab/bin}}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$BIN"
export GOTOOLCHAIN=auto

pin() { # field 3 (module), 4 (version), 5 (h1 or commit) of versions.txt's "source NAME" row
	awk -v n="$1" -v f="$2" '$1=="source" && $2==n {print $f; exit}' "$VERSIONS"
}

check_h1() { # module version: the proxy's h1 must equal the pin
	local mod=$1 ver=$2 want=$3 got
	got=$(cd "$WORK" && go mod download -json "$mod@$ver" | awk -F'"' '/"Sum"/ {print $4}')
	if [ "$got" != "$want" ]; then
		echo "build-rivals: $mod@$ver h1 $got != pinned $want" >&2
		exit 1
	fi
}

gobuild() { # name module version tags pkg output
	local name=$1 mod=$2 ver=$3 tags=$4 pkg=$5 out=$6
	if [ -x "$BIN/$out" ] && [ -f "$BIN/.$out.pin" ] && [ "$(cat "$BIN/.$out.pin")" = "$mod@$ver" ]; then
		echo "$out: cached ($mod@$ver)"; return
	fi
	check_h1 "$mod" "$ver" "$(pin "$name" 5)"
	local gobin="$WORK/gobin-$name"
	mkdir -p "$gobin"
	(cd "$WORK" && GOBIN="$gobin" go install ${tags:+-tags "$tags"} "$pkg@$ver")
	mv "$gobin"/* "$BIN/$out"
	echo "$mod@$ver" > "$BIN/.$out.pin"
	echo "$out: built $mod@$ver"
}

# sing-box (TUIC v5; also Trojan and Shadowsocks rows)
gobuild sing-box "$(pin sing-box 3)" "$(pin sing-box 4)" with_quic,with_utls,with_gvisor "$(pin sing-box 3)/cmd/sing-box" sing-box
# xray (VLESS+REALITY+Vision)
gobuild xray "$(pin xray 3)" "$(pin xray 4)" "" "$(pin xray 3)/main" xray
# wireguard-go (the WireGuard rival) and wg(8) from the system package
gobuild wireguard-go "$(pin wireguard-go 3)" "$(pin wireguard-go 4)" "" "$(pin wireguard-go 3)" wireguard
if command -v wg >/dev/null; then cp "$(command -v wg)" "$BIN/wg"; else echo "wg: apt-get install wireguard-tools" >&2; fi

# hysteria: a git tag whose app module uses replace directives, so it is built from the tag's checkout.
HY_COMMIT=$(awk '$1=="source" && $2=="hysteria" {for(i=1;i<=NF;i++) if($i=="(commit") {gsub(/\)|,/,"",$(i+1)); print $(i+1)}}' "$VERSIONS")
HY_VER=$(pin hysteria 4)
if [ -x "$BIN/hysteria" ] && [ "$(cat "$BIN/.hysteria.pin" 2>/dev/null)" = "$HY_COMMIT" ]; then
	echo "hysteria: cached ($HY_COMMIT)"
else
	check_h1 "$(pin hysteria 3)" "$HY_VER" "$(pin hysteria 5)"
	git clone -q --depth 1 -b "app/$HY_VER" https://github.com/apernet/hysteria "$WORK/hysteria"
	got=$(git -C "$WORK/hysteria" rev-parse HEAD)
	[ "$got" = "$HY_COMMIT" ] || { echo "build-rivals: hysteria app/$HY_VER is $got, pinned $HY_COMMIT" >&2; exit 1; }
	(cd "$WORK/hysteria" && go build -trimpath -o "$BIN/hysteria" ./app)
	echo "$HY_COMMIT" > "$BIN/.hysteria.pin"
	echo "hysteria: built app/$HY_VER ($HY_COMMIT)"
fi

# NaiveProxy server: Caddy with klzgrad's forwardproxy through xcaddy, all three pinned.
CADDY_VER=$(pin caddy 4)
FP_MOD=$(pin forwardproxy 3) FP_VER=$(pin forwardproxy 4)
if [ -x "$BIN/caddy-naive" ] && [ "$(cat "$BIN/.caddy-naive.pin" 2>/dev/null)" = "$CADDY_VER+$FP_VER" ]; then
	echo "caddy-naive: cached"
else
	check_h1 "$(pin caddy 3)" "$CADDY_VER" "$(pin caddy 5)"
	check_h1 "$FP_MOD" "$FP_VER" "$(pin forwardproxy 5)"
	(cd "$WORK" && GOBIN="$WORK/xb" go install github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.7)
	(cd "$WORK" && "$WORK/xb/xcaddy" build "$CADDY_VER" --output "$BIN/caddy-naive" \
		--with "github.com/caddyserver/forwardproxy=$FP_MOD@$FP_VER")
	echo "$CADDY_VER+$FP_VER" > "$BIN/.caddy-naive.pin"
	echo "caddy-naive: built caddy $CADDY_VER + forwardproxy $FP_VER"
fi
# NaiveProxy client: a pinned release asset, if given.
if [ -n "${NAIVE_URL:-}" ] && [ -n "${NAIVE_SHA256:-}" ]; then
	curl -fsSL -o "$WORK/naive.tar.xz" "$NAIVE_URL"
	echo "$NAIVE_SHA256  $WORK/naive.tar.xz" | sha256sum -c -
	tar -xJf "$WORK/naive.tar.xz" -C "$WORK"
	find "$WORK" -type f -name naive -perm -u+x -exec cp {} "$BIN/naive" \;
	echo "naive: $NAIVE_URL ($NAIVE_SHA256)"
elif [ ! -x "$BIN/naive" ]; then
	echo "naive: no NAIVE_URL/NAIVE_SHA256; the naive row will be reported not run" >&2
fi
command -v certutil >/dev/null || echo "certutil missing (naive's client needs it): apt-get install libnss3-tools" >&2
echo "rivals in $BIN:"; ls -l "$BIN"
