#!/usr/bin/env bash
# Tests for scripts/vps. They run cuven-install.sh and cuvenctl against a
# fake root directory (CUVEN_TEST_ROOT) with stub system commands
# (stub.sh), so they need neither root nor systemd, WireGuard or a network.
# They use the real cuven-wg-relay for keys, certificates and payloads.
#
#   scripts/vps/test/run.sh [path/to/cuven-wg-relay]
#
# Without an argument (or $CUVEN_RELAY_BIN) the relay is built from core/.
# All scripts are checked with shellcheck when it is installed; set
# CUVEN_REQUIRE_SHELLCHECK=1 to fail without it.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
vps=$(dirname "$here")
repo=$(cd "$vps/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

relay=${1:-${CUVEN_RELAY_BIN:-}}
if [[ -z $relay ]]; then
    echo "Building cuven-wg-relay"
    (cd "$repo/core" && go build -o "$work/cuven-wg-relay" ./cmd/cuven-wg-relay)
    relay=$work/cuven-wg-relay
fi
relay=$(cd "$(dirname "$relay")" && pwd)/$(basename "$relay")
[[ -x $relay ]] || {
    echo "cuven-wg-relay not found at $relay" >&2
    exit 1
}

STUB_REAL_WG=$(command -v wg || true)
export STUB_REAL_WG
base_path=$PATH
stub_commands=(systemctl ss wg ip iptables ip6tables getent useradd userdel groupdel ufw firewall-cmd curl
    qrencode chown sysctl modprobe timedatectl apt-get dnf wg-quick)

case $(uname -m) in
aarch64 | arm64) arch=arm64 ;;
*) arch=amd64 ;;
esac

# ---- helpers ---------------------------------------------------------------

fail() {
    printf '    %s\n' "$@" >&2
    exit 1
}

# new_env gives the current test a fresh fake root, stubs and state.
new_env() {
    env=$work/$1
    root=$env/root
    mkdir -p "$root/run" "$env/state" "$env/tmp" "$env/bin"
    local command
    for command in "${stub_commands[@]}"; do
        ln -s "$here/stub.sh" "$env/bin/$command"
    done
    export CUVEN_TEST_ROOT=$root STUB_STATE=$env/state STUB_LOG=$env/log TMPDIR=$env/tmp
    export PATH="$env/bin:$base_path"
    : >"$STUB_LOG"
}

# expect_status runs a command with its output in $env/out and $env/err.
expect_status() {
    local want=$1 got=0
    shift
    "$@" >"$env/out" 2>"$env/err" || got=$?
    if [[ $got != "$want" ]]; then
        fail "expected exit status $want, got $got from: $*" "stdout: $(head -c 2000 "$env/out")" \
            "stderr: $(head -c 2000 "$env/err")"
    fi
}

expect_grep() {
    grep -qE -- "$1" "$2" || fail "$2 does not match /$1/:" "$(head -c 3000 "$2")"
}

expect_no_grep() {
    if grep -qE -- "$1" "$2"; then
        fail "$2 unexpectedly matches /$1/"
    fi
}

expect_mode() {
    local mode
    mode=$(stat -c %a "$1")
    [[ $mode == "$2" ]] || fail "$1 has mode $mode instead of $2"
}

expect_eq() {
    [[ $1 == "$2" ]] || fail "$3: got '$1', want '$2'"
}

install_cuven() {
    bash "$vps/cuven-install.sh" --binary "$relay" --cuvenctl "$vps/cuvenctl" --yes "$@"
}

ctl() { "$root/usr/local/sbin/cuvenctl" "$@"; }

# decode prints the JSON of a CUVEN1 payload.
decode() {
    local text=${1#CUVEN1:}
    text=$(printf '%s' "$text" | tr '_-' '/+')
    case $((${#text} % 4)) in
    2) text+='==' ;;
    3) text+='=' ;;
    esac
    printf '%s' "$text" | base64 -d
}

# field prints a string or number field of a payload's JSON.
field() {
    sed -nE "s/.*\"$2\":\"?([^\",]*)\"?[,}].*/\1/p" <<<"$1"
}

addresses() {
    sed -nE 's/.*"a":\[([^]]*)\].*/\1/p' <<<"$1"
}

conf_value() {
    awk -v key="$2" '$1 == key && $2 == "=" { print $3; exit }' "$1"
}

# relay_keys prints how many keys the real relay loads from a key file.
relay_keys() {
    local log=$env/relay.log pid
    "$relay" -listen 127.0.0.1:0 -upstream 127.0.0.1:9 -key-file "$1" >"$log" 2>&1 &
    pid=$!
    for _ in $(seq 50); do
        grep -q 'listening' "$log" && break
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    sed -nE 's/.* and ([0-9]+) key\(s\).*/\1/p' "$log"
    grep -q 'listening' "$log" || cat "$log" >&2
}

# expect_no_secrets fails when a secret is in a file that the group or
# others can read, or when temporary key directories are left.
expect_no_secrets() {
    local file secret
    while IFS= read -r -d '' file; do
        for secret in "$@"; do
            [[ -z $secret ]] || ! grep -qF -- "$secret" "$file" || fail "a secret is in the readable file $file"
        done
    done < <(find "$root" -type f -perm /044 -print0)
    [[ -z $(find "$root/run" "$TMPDIR" -mindepth 1 -type d -name 'cuvenctl.*' -print -quit) ]] ||
        fail "temporary key files were left behind"
}

# ---- tests -----------------------------------------------------------------

test_syntax() {
    local script
    for script in "$vps/cuven-install.sh" "$vps/cuvenctl" "$here"/*.sh; do
        bash -n "$script" || fail "bash -n $script"
    done
    if command -v shellcheck >/dev/null; then
        shellcheck "$vps/cuven-install.sh" "$vps/cuvenctl" "$here"/*.sh || fail "shellcheck found problems"
    elif [[ ${CUVEN_REQUIRE_SHELLCHECK:-0} == 1 ]]; then
        fail "shellcheck is not installed"
    else
        echo "    (shellcheck not installed; skipped)"
    fi
}

test_shared_helpers_identical() {
    local block='/^# BEGIN SHARED HELPERS/,/^# END SHARED HELPERS/p'
    diff <(sed -n "$block" "$vps/cuven-install.sh") <(sed -n "$block" "$vps/cuvenctl") >"$work/shared.diff" ||
        fail "the shared helper blocks differ:" "$(cat "$work/shared.diff")"
    (($(sed -n "$block" "$vps/cuvenctl" | wc -l) > 50)) || fail "shared helper block not found"
}

test_installer_arguments() {
    new_env arguments
    local bad
    for bad in "--port 0" "--port 65536" "--port x" "--host 1.2.3" "--host 01.2.3.4" "--host [::1]" \
        "--host fe80::1%eth0" "--host 1::2::3" "--host 1:2:3:4:5:6:7:8:9" "--domain localhost" \
        "--domain 1.2.3.4" "--domain -a.example.com" "--name bad/name" "--name 012345678901234567890123456789012" \
        "--version 1.2.3" "--version latest" "--binary /nonexistent" "--frobnicate" "--yes=1" "--domain" "--host=" \
        "--domain a.example.com --no-domain" "--port 51820" "positional"; do
        # shellcheck disable=SC2086 # The options are split on purpose.
        expect_status 2 bash "$vps/cuven-install.sh" $bad
        expect_grep '^error: ' "$env/err"
    done
    expect_status 0 bash "$vps/cuven-install.sh" --help
    expect_grep 'Usage: cuven-install.sh' "$env/out"
    [[ ! -e $root/etc/cuven ]] || fail "argument errors changed files"
}

test_ip_validation() {
    local address
    # The helpers are sourced from the installer's shared block.
    # shellcheck source=/dev/null
    source <(sed -n '/^# BEGIN SHARED HELPERS/,/^# END SHARED HELPERS/p' "$vps/cuven-install.sh")
    for address in 1.2.3.4 255.255.255.255 0.0.0.0 ::1 :: 2001:db8::1 2001:DB8:0:0:0:0:0:1 ::ffff:1.2.3.4 \
        1:2:3:4:5:6:7:8 1:: ::8 1:2:3:4:5:6:7:: fd66:66::2; do
        valid_ip "$address" || fail "valid address $address was refused"
    done
    for address in '' 1.2.3 1.2.3.4.5 256.1.1.1 01.1.1.1 1.2.3.04 ' 1.2.3.4' 1:2:3:4:5:6:7:8:9 1::2::3 \
        :1:2 1:2: 1:2:3:4:5:6:7:8:: 12345::1 g::1 '::1%lo' '[::1]' ::1.2.3 1.2.3.4:: ::: 1:2:3:4:5:6:1.2.3.4:1; do
        ! valid_ip "$address" || fail "invalid address '$address' was accepted"
    done
    valid_domain relay.example.com || fail "valid domain refused"
    for address in Relay.example.com localhost 1.2.3.4 a..b -a.b a-.b .a.b a.b. "$(printf 'a%.0s' {1..64}).com"; do
        ! valid_domain "$address" || fail "invalid domain '$address' was accepted"
    done
}

test_unsubstituted_placeholders() {
    new_env placeholders
    expect_status 1 bash "$vps/cuven-install.sh" --yes --host 203.0.113.10
    expect_grep 'not from a GitHub release' "$env/err"
    expect_status 1 bash "$vps/cuven-install.sh" --yes --host 203.0.113.10 --binary "$relay" --version v1.0.0
    expect_grep 'not from a GitHub release' "$env/err"
    [[ ! -e $root/usr/local/bin/cuven-wg-relay && ! -e $root/etc/cuven ]] || fail "files were installed"
    expect_no_grep '^curl ' "$STUB_LOG"
}

test_release_download() {
    new_env release
    local release=$env/release installer=$env/cuven-install.sh
    mkdir -p "$release"
    cp "$relay" "$release/cuven-wg-relay-linux-$arch"
    cp "$vps/cuvenctl" "$release/cuvenctl"
    echo "unrelated" >"$release/Cuven-unsigned.ipa"
    (cd "$release" && sha256sum "cuven-wg-relay-linux-$arch" cuvenctl Cuven-unsigned.ipa >SHA256SUMS)
    sed -e 's/@CUVEN_VERSION@/v9.8.7/g' -e 's#@CUVEN_REPO@#example-owner/cuven-vpn#g' "$vps/cuven-install.sh" >"$installer"
    export STUB_RELEASE_DIR=$release

    expect_status 0 bash "$installer" --yes --host 203.0.113.10
    expect_grep '^curl .*https://github.com/example-owner/cuven-vpn/releases/download/v9.8.7/SHA256SUMS$' "$STUB_LOG"
    expect_grep "^curl .*/v9.8.7/cuven-wg-relay-linux-$arch\$" "$STUB_LOG"
    expect_grep '^curl .*/v9.8.7/cuvenctl$' "$STUB_LOG"
    cmp -s "$relay" "$root/usr/local/bin/cuven-wg-relay" || fail "installed relay differs from the release asset"
    expect_mode "$root/usr/local/bin/cuven-wg-relay" 755
    expect_mode "$root/usr/local/sbin/cuvenctl" 755
    expect_grep '^version=v9.8.7$' "$root/etc/cuven/cuven.conf"

    # --version selects another release.
    : >"$STUB_LOG"
    expect_status 0 bash "$installer" --yes --version v9.8.8-rc.1
    expect_grep '^curl .*/releases/download/v9.8.8-rc.1/SHA256SUMS$' "$STUB_LOG"

    # A modified asset is refused and nothing is replaced.
    printf 'tampered' >>"$release/cuvenctl"
    local before
    before=$(sha256sum <"$root/usr/local/sbin/cuvenctl")
    expect_status 1 bash "$installer" --yes
    expect_grep 'SHA-256 verification .* failed' "$env/err"
    expect_eq "$(sha256sum <"$root/usr/local/sbin/cuvenctl")" "$before" "cuvenctl after a failed verification"

    # A missing checksum line is refused.
    cp "$vps/cuvenctl" "$release/cuvenctl"
    (cd "$release" && sha256sum cuvenctl >SHA256SUMS)
    expect_status 1 bash "$installer" --yes
    expect_grep "0 entries for cuven-wg-relay-linux-$arch" "$env/err"

    # --binary downloads only cuvenctl and checks only its line.
    : >"$STUB_LOG"
    expect_status 0 bash "$installer" --yes --binary "$relay"
    expect_no_grep "^curl .*cuven-wg-relay-linux" "$STUB_LOG"
    expect_grep '^curl .*/cuvenctl$' "$STUB_LOG"
}

# check_payload decodes a payload and compares it with the server state. It
# sets PAYLOAD_JSON.
check_payload() {
    local payload=$1 name=$2 address=$3 public
    [[ $payload =~ ^CUVEN1:[A-Za-z0-9_-]+$ ]] || fail "malformed payload"
    ((${#payload} <= 2048)) || fail "payload longer than 2048 bytes"
    PAYLOAD_JSON=$(decode "$payload")
    expect_eq "$(field "$PAYLOAD_JSON" v)" 1 "payload v"
    expect_eq "$(field "$PAYLOAD_JSON" t)" wg "payload t"
    expect_eq "$(field "$PAYLOAD_JSON" n)" "$name" "payload n"
    expect_eq "$(field "$PAYLOAD_JSON" p)" 443 "payload p"
    expect_eq "$(field "$PAYLOAD_JSON" pk)" \
        "$(conf_value "$root/etc/wireguard/wg-cuven.conf" PrivateKey | wg pubkey)" "payload pk"
    public=$(field "$PAYLOAD_JSON" k | wg pubkey)
    grep -qF "PublicKey = $public" "$root/etc/wireguard/wg-cuven.conf" || fail "no peer for the payload's private key"
    awk -F '\t' -v n="$name" -v k="$public" -v a="$address" '$1 == n && $2 == k && $3 == a { f = 1 } END { exit !f }' \
        "$root/etc/cuven/clients" || fail "client list lacks $name with its public key and $address"
    grep -qF "PresharedKey = $(field "$PAYLOAD_JSON" psk)" "$root/etc/wireguard/wg-cuven.conf" ||
        fail "payload psk is not the peer's preshared key"
    grep -qxF "$(field "$PAYLOAD_JSON" rk) # $name" "$root/etc/cuven/relay-keys" ||
        fail "payload rk is not in relay-keys as '<key> # $name'"
    if grep -rqF -- "$(field "$PAYLOAD_JSON" k)" "$root"; then
        fail "the client private key is stored on the server"
    fi
}

test_install_self_signed() {
    new_env self-signed
    expect_status 0 install_cuven --host 203.0.113.10 --name ci
    local conf=$root/etc/wireguard/wg-cuven.conf unit=$root/etc/systemd/system/cuven-relay.service

    expect_mode "$root/etc/cuven" 750
    expect_mode "$root/etc/cuven/tls" 750
    expect_mode "$root/etc/cuven/relay-keys" 600
    expect_mode "$root/etc/cuven/clients" 600
    expect_mode "$root/etc/cuven/cuven.conf" 600
    expect_mode "$root/etc/cuven/tls/key.pem" 600
    expect_mode "$root/etc/cuven/tls/cert.pem" 644
    expect_mode "$root/etc/wireguard" 700
    expect_mode "$conf" 600
    expect_mode "$unit" 644
    expect_mode "$root/etc/sysctl.d/99-cuven.conf" 644
    expect_grep "^chown cuven-relay:cuven-relay $root/etc/cuven/tls/key.pem\$" "$STUB_LOG"
    expect_grep "^chown cuven-relay:cuven-relay $root/etc/cuven/relay-keys\$" "$STUB_LOG"
    expect_grep '^useradd --system --user-group --no-create-home .* cuven-relay$' "$STUB_LOG"

    expect_grep '^ExecStart=/usr/local/bin/cuven-wg-relay -https3 -listen :443 -upstream 127.0.0.1:51820 -tcp-decoy=true -key-file /etc/cuven/relay-keys -tls-cert /etc/cuven/tls/cert.pem -tls-key /etc/cuven/tls/key.pem$' "$unit"
    local setting
    for setting in User=cuven-relay NoNewPrivileges=yes ProtectSystem=strict ProtectHome=yes PrivateTmp=yes \
        CapabilityBoundingSet=CAP_NET_BIND_SERVICE AmbientCapabilities=CAP_NET_BIND_SERVICE \
        StateDirectory=cuven-relay 'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX' Restart=on-failure; do
        grep -qxF "$setting" "$unit" || fail "unit lacks $setting"
    done

    expect_grep '^Address = 10\.66\.66\.1/24$' "$conf"
    expect_grep '^ListenPort = 51820$' "$conf"
    expect_grep '^MTU = 1280$' "$conf"
    expect_grep '^PostUp = /usr/local/sbin/cuvenctl firewall-up$' "$conf"
    expect_grep '^PostDown = /usr/local/sbin/cuvenctl firewall-down$' "$conf"
    expect_grep '^AllowedIPs = 10\.66\.66\.2/32$' "$conf"
    expect_eq "$(grep -c '^\[Peer\]' "$conf")" 1 "peer count"

    expect_grep '^net.ipv4.ip_forward = 1$' "$root/etc/sysctl.d/99-cuven.conf"
    expect_no_grep 'ipv6' "$root/etc/sysctl.d/99-cuven.conf"
    expect_grep '^systemctl enable wg-quick@wg-cuven.service$' "$STUB_LOG"
    expect_grep '^systemctl restart wg-quick@wg-cuven.service$' "$STUB_LOG"
    expect_grep '^systemctl daemon-reload$' "$STUB_LOG"
    expect_grep '^systemctl enable cuven-relay.service$' "$STUB_LOG"
    expect_grep '^systemctl restart cuven-relay.service$' "$STUB_LOG"
    [[ -e $STUB_STATE/enabled/cuven-relay.service ]] || fail "relay not enabled"

    # The QR code was printed; the payload text was not.
    expect_grep '^qrencode -t ANSIUTF8 -l L$' "$STUB_LOG"
    expect_grep '\[QR code\]' "$env/out"
    expect_grep 'holds the client.s secret keys' "$env/err"
    expect_no_grep 'CUVEN1:' "$env/out"
    expect_no_grep 'CUVEN1:' "$env/err"
    expect_no_grep 'CUVEN1:' "$STUB_LOG"

    local payload pin
    payload=$(cat "$STUB_STATE/qr-input")
    check_payload "$payload" ci 10.66.66.2
    pin=$("$relay" -print-pin -tls-cert "$root/etc/cuven/tls/cert.pem")
    expect_eq "$(field "$PAYLOAD_JSON" pin)" "$pin" "payload pin"
    expect_eq "$(field "$PAYLOAD_JSON" h)" 203.0.113.10 "payload h"
    expect_eq "$(field "$PAYLOAD_JSON" sni)" "" "payload sni"
    expect_eq "$(addresses "$PAYLOAD_JSON")" '"10.66.66.2/32"' "payload a"
    expect_eq "$(relay_keys "$root/etc/cuven/relay-keys")" 1 "relay keys loaded"

    expect_no_secrets "$(field "$PAYLOAD_JSON" k)" "$(field "$PAYLOAD_JSON" psk)" "$(field "$PAYLOAD_JSON" rk)" \
        "$(conf_value "$conf" PrivateKey)" "$(sed -n 2p "$root/etc/cuven/tls/key.pem")"
}

test_clients() {
    new_env clients
    expect_status 0 install_cuven --host 203.0.113.10
    local conf=$root/etc/wireguard/wg-cuven.conf name payload
    for name in alpha beta gamma; do
        expect_status 0 ctl add-client "$name" --payload-only
    done
    expect_eq "$(wc -l <"$env/out")" 1 "--payload-only output lines"
    payload=$(cat "$env/out")
    check_payload "$payload" gamma 10.66.66.5
    expect_grep 'secret keys' "$env/err"
    expect_eq "$(relay_keys "$root/etc/cuven/relay-keys")" 4 "relay keys after adding"

    expect_status 1 ctl add-client beta
    expect_grep 'already exists' "$env/err"
    expect_status 2 ctl add-client 'bad name'
    expect_status 2 ctl add-client x --show-text --payload-only
    expect_status 2 ctl add-client
    expect_status 2 ctl add-client a b
    expect_status 2 ctl add-client x --frobnicate

    expect_status 0 ctl remove beta
    expect_no_grep 'beta' "$root/etc/cuven/clients"
    expect_no_grep '# beta$' "$root/etc/cuven/relay-keys"
    expect_no_grep 'Client = beta' "$conf"
    expect_no_grep '10\.66\.66\.4/' "$conf"
    expect_no_grep '10\.66\.66\.4/' "$STUB_STATE/peers"
    expect_grep '^wg set wg-cuven peer .* remove$' "$STUB_LOG"
    expect_eq "$(relay_keys "$root/etc/cuven/relay-keys")" 3 "relay keys after removing"
    expect_status 1 ctl remove beta
    expect_grep 'no client named beta' "$env/err"

    # The freed address is reused; --show-text prints the QR code and the text.
    expect_status 0 ctl add-client delta --show-text
    expect_grep '\[QR code\]' "$env/out"
    payload=$(grep '^CUVEN1:' "$env/out")
    check_payload "$payload" delta 10.66.66.4
    expect_eq "$(cat "$STUB_STATE/qr-input")" "$payload" "QR content"

    # Removing and adding does not pile up blank lines or lose other peers.
    for name in e1 e2 e3; do
        expect_status 0 ctl add-client "$name"
        expect_status 0 ctl remove "$name"
    done
    [[ -z $(awk 'prev == "" && $0 == "" && NR > 1 { print NR } { prev = $0 }' "$conf") ]] ||
        fail "consecutive blank lines in $conf"
    expect_eq "$(grep -c '^\[Peer\]' "$conf")" 4 "peers left"

    expect_status 0 ctl list
    expect_grep '^NAME +IPV4' "$env/out"
    expect_grep '^gamma +10\.66\.66\.5 +- ' "$env/out"
    expect_eq "$(grep -c 'never$' "$env/out")" 4 "listed clients"
    expect_no_grep 'not up' "$env/err"
    # With wg-cuven down the clients are still listed, without handshakes.
    mv "$STUB_STATE/active/wg-quick@wg-cuven.service" "$env/wg-active"
    expect_status 0 ctl list
    expect_grep '^NAME +IPV4' "$env/out"
    expect_eq "$(grep -cE '^(alpha|gamma|delta|iphone) .* unknown$' "$env/out")" 4 "clients listed while wg-cuven is down"
    expect_no_grep 'no clients' "$env/out"
    expect_grep 'interface wg-cuven is not up' "$env/err"
    mv "$env/wg-active" "$STUB_STATE/active/wg-quick@wg-cuven.service"
    expect_status 0 ctl status
    expect_grep '^relay \(cuven-relay.service\): active$' "$env/out"
    expect_grep '^certificate: self-signed, pin [0-9a-f]{64} ' "$env/out"
    expect_grep '^clients: 4 \(relay keys: 4 of 32\)$' "$env/out"
    expect_status 2 ctl list extra
    expect_status 2 ctl frobnicate
    expect_status 0 ctl help

    expect_no_secrets "$(field "$PAYLOAD_JSON" k)" "$(field "$PAYLOAD_JSON" psk)" "$(field "$PAYLOAD_JSON" rk)"
}

test_key_limit() {
    new_env limit
    expect_status 0 install_cuven --host 203.0.113.10
    local n
    for n in $(seq 2 32); do
        expect_status 0 ctl add-client "c$n" --payload-only
    done
    expect_eq "$(relay_keys "$root/etc/cuven/relay-keys")" 32 "relay keys at the limit"
    cp "$root/etc/cuven/relay-keys" "$env/keys.before"
    expect_status 1 ctl add-client c33
    expect_grep 'at most 32 keys' "$env/err"
    cmp -s "$env/keys.before" "$root/etc/cuven/relay-keys" || fail "relay-keys changed"
    expect_grep $'^c32\t[^\t]+\t10\\.66\\.66\\.33\t' "$root/etc/cuven/clients"
}

test_last_client_stops_relay() {
    new_env last-client
    expect_status 0 install_cuven --host 203.0.113.10
    expect_status 0 ctl remove iphone
    expect_grep '^systemctl disable --now cuven-relay.service$' "$STUB_LOG"
    [[ ! -e $STUB_STATE/active/cuven-relay.service ]] || fail "relay still running without keys"
    expect_eq "$(sed '/^#/d' "$root/etc/cuven/relay-keys")" "" "relay keys left"
    : >"$STUB_LOG"
    expect_status 0 ctl add-client iphone2
    expect_grep '^systemctl enable cuven-relay.service$' "$STUB_LOG"
    [[ -e $STUB_STATE/active/cuven-relay.service ]] || fail "relay not restarted"
    # The address of the removed client is free again.
    expect_grep $'^iphone2\t[^\t]+\t10\\.66\\.66\\.2\t' "$root/etc/cuven/clients"
}

test_rollback() {
    new_env rollback
    expect_status 0 install_cuven --host 203.0.113.10
    local file
    for file in wireguard/wg-cuven.conf cuven/relay-keys cuven/clients; do
        cp "$root/etc/$file" "$env/${file##*/}.before"
    done
    STUB_FAIL_WG_SET=1 expect_status 1 ctl add-client broken
    expect_grep 'could not add the WireGuard peer' "$env/err"
    for file in wireguard/wg-cuven.conf cuven/relay-keys cuven/clients; do
        cmp -s "$env/${file##*/}.before" "$root/etc/$file" || fail "$file was not restored"
    done
    expect_mode "$root/etc/cuven/relay-keys" 600
    expect_no_secrets
    # A relay that does not restart still gets the QR code shown, then fails.
    STUB_FAIL_RESTART=cuven-relay.service expect_status 1 ctl add-client late
    expect_grep '\[QR code\]' "$env/out"
    expect_grep 'did not start' "$env/err"
}

test_reinstall() {
    new_env reinstall
    expect_status 0 install_cuven --host 203.0.113.10
    expect_status 0 ctl add-client second
    local conf=$root/etc/wireguard/wg-cuven.conf key pin peers
    key=$(conf_value "$conf" PrivateKey)
    pin=$("$relay" -print-pin -tls-cert "$root/etc/cuven/tls/cert.pem")
    peers=$(sed -n '/^\[Peer\]/,$p' "$conf")
    : >"$STUB_LOG"
    expect_status 0 install_cuven
    expect_grep 'from the previous installation' "$env/err"
    expect_grep 'Client iphone already exists' "$env/err"
    expect_grep 'Keeping the existing self-signed certificate' "$env/err"
    expect_eq "$(conf_value "$conf" PrivateKey)" "$key" "server key after reinstall"
    expect_eq "$("$relay" -print-pin -tls-cert "$root/etc/cuven/tls/cert.pem")" "$pin" "pin after reinstall"
    expect_eq "$(sed -n '/^\[Peer\]/,$p' "$conf")" "$peers" "peers after reinstall"
    expect_no_grep '^systemctl restart wg-quick' "$STUB_LOG"
    expect_grep '^systemctl restart cuven-relay.service$' "$STUB_LOG"
    expect_no_grep '^qrencode' "$STUB_LOG"
    expect_eq "$(grep -c '^host=203.0.113.10$' "$root/etc/cuven/cuven.conf")" 1 "host kept"

    # A port change with clients needs confirmation, which --yes gives.
    expect_status 1 setsid -w bash "$vps/cuven-install.sh" --binary "$relay" --cuvenctl "$vps/cuvenctl" --port 8443
    expect_grep 'Pass --yes' "$env/err"
    expect_grep '^port=443$' "$root/etc/cuven/cuven.conf"
    expect_status 0 install_cuven --port 8443
    expect_grep '^ExecStart=.* -listen :8443 ' "$root/etc/systemd/system/cuven-relay.service"
}

test_ipv6() {
    new_env ipv6
    export STUB_IPV6=1
    expect_status 0 install_cuven --host 203.0.113.10
    local conf=$root/etc/wireguard/wg-cuven.conf payload
    expect_grep '^Address = 10\.66\.66\.1/24, fd66:66::1/64$' "$conf"
    expect_grep '^AllowedIPs = 10\.66\.66\.2/32, fd66:66::2/128$' "$conf"
    expect_grep '^net.ipv6.conf.all.forwarding = 1$' "$root/etc/sysctl.d/99-cuven.conf"
    expect_grep '^ipv6=1$' "$root/etc/cuven/cuven.conf"
    payload=$(cat "$STUB_STATE/qr-input")
    check_payload "$payload" iphone 10.66.66.2
    expect_eq "$(addresses "$PAYLOAD_JSON")" '"10.66.66.2/32","fd66:66::2/128"' "payload a"
    expect_grep $'^iphone\t[^\t]+\t10\\.66\\.66\\.2\tfd66:66::2\t' "$root/etc/cuven/clients"
    expect_grep $'\t10\\.66\\.66\\.2/32,fd66:66::2/128$' "$STUB_STATE/peers"

    : >"$STUB_LOG"
    expect_status 0 ctl firewall-up
    expect_grep '^ip6tables -w -t nat -A CUVEN-POSTROUTING -s fd66:66::/64 -o eth0 -j MASQUERADE$' "$STUB_LOG"
}

test_domain() {
    new_env domain
    echo "relay.example.com 203.0.113.99" >"$STUB_STATE/hosts"
    expect_status 0 install_cuven --host 203.0.113.10 --domain Relay.Example.COM
    local unit=$root/etc/systemd/system/cuven-relay.service payload
    expect_grep '^ExecStart=/usr/local/bin/cuven-wg-relay -https3 -listen :443 -upstream 127.0.0.1:51820 -tcp-decoy=true -key-file /etc/cuven/relay-keys -acme-domain relay.example.com$' "$unit"
    expect_grep 'resolves to 203.0.113.99 but not to 203.0.113.10' "$env/err"
    expect_grep '^domain=relay.example.com$' "$root/etc/cuven/cuven.conf"
    [[ ! -e $root/etc/cuven/tls/key.pem ]] || fail "a self-signed key was created in domain mode"
    payload=$(cat "$STUB_STATE/qr-input")
    check_payload "$payload" iphone 10.66.66.2
    expect_eq "$(field "$PAYLOAD_JSON" sni)" relay.example.com "payload sni"
    expect_eq "$(field "$PAYLOAD_JSON" pin)" "" "payload pin"

    expect_status 1 install_cuven --domain relay.example.com --port 8443
    expect_grep 'needs port 443' "$env/err"
    expect_status 1 install_cuven --port 8443
    expect_grep 'needs port 443' "$env/err"

    # Switching back to a self-signed certificate breaks existing QR codes,
    # so it needs confirmation.
    expect_status 1 setsid -w bash "$vps/cuven-install.sh" --binary "$relay" --cuvenctl "$vps/cuvenctl" --no-domain
    expect_grep 'certificate changes .*Pass --yes' "$env/err"
    expect_status 0 install_cuven --no-domain
    expect_grep '^ExecStart=.* -tls-cert /etc/cuven/tls/cert.pem -tls-key /etc/cuven/tls/key.pem$' "$unit"
    expect_grep '^domain=$' "$root/etc/cuven/cuven.conf"
}

test_address_detection() {
    new_env detect-public
    expect_status 0 install_cuven
    expect_grep '^host=45.76.10.20$' "$root/etc/cuven/cuven.conf"
    expect_no_grep 'ipify' "$STUB_LOG"

    new_env detect-nat
    export STUB_ADDRESS4=10.0.0.5 STUB_PUBLIC_IP4=198.51.100.200
    expect_status 0 install_cuven
    expect_grep '^curl -4 .*https://api.ipify.org$' "$STUB_LOG"
    expect_grep '^host=198.51.100.200$' "$root/etc/cuven/cuven.conf"
}

test_packages() {
    new_env packages
    # Hide wg-quick, also a real one, by mirroring every other command of
    # the standard directories.
    local dir file system=$env/system
    mkdir -p "$system"
    rm "$env/bin/wg-quick"
    for dir in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
        for file in "$dir"/*; do
            [[ ! -x $file || -e $system/${file##*/} || ${file##*/} == wg-quick ]] || ln -s "$file" "$system/${file##*/}"
        done
    done
    PATH="$env/bin:$system"
    command -v wg-quick >/dev/null && fail "wg-quick is still on PATH"
    expect_status 0 install_cuven --host 203.0.113.10
    expect_grep '^apt-get update -q$' "$STUB_LOG"
    expect_grep '^apt-get install -y -q --no-install-recommends .* wireguard-tools qrencode iptables ca-certificates curl iproute2$' "$STUB_LOG"
}

test_port_in_use() {
    new_env port-busy
    STUB_PORT_BUSY=1 expect_status 1 install_cuven --host 203.0.113.10
    expect_grep 'port 443 is already in use' "$env/err"
    expect_grep 'nginx' "$env/err"

    # WireGuard's UDP 51820 is checked before anything is installed.
    STUB_WG_PORT_OWNER=wg0 expect_status 1 install_cuven --host 203.0.113.10
    expect_grep 'UDP 51820, which the WireGuard interface wg-cuven needs, is used by the WireGuard interface wg0\.' \
        "$env/err"
    STUB_WG_PORT_OWNER=program expect_status 1 install_cuven --host 203.0.113.10
    expect_grep 'UDP 51820, .* already in use by another program' "$env/err"
    expect_grep 'openvpn' "$env/err"
    local path
    for path in etc/cuven etc/wireguard/wg-cuven.conf etc/sysctl.d/99-cuven.conf usr/local/bin/cuven-wg-relay \
        usr/local/sbin/cuvenctl; do
        [[ ! -e $root/$path ]] || fail "a refused installation created $path"
    done
    expect_no_grep '^useradd ' "$STUB_LOG"
}

test_firewall() {
    new_env firewall
    expect_status 0 install_cuven --host 203.0.113.10
    : >"$STUB_LOG"
    expect_status 0 ctl firewall-up
    local rule
    for rule in 'iptables -w -A CUVEN-INPUT -p udp --dport 51820 ! -i lo -j DROP' \
        'iptables -w -I INPUT -j CUVEN-INPUT' \
        'iptables -w -A CUVEN-FORWARD -i wg-cuven -o wg-cuven -j DROP' \
        'iptables -w -A CUVEN-FORWARD -i wg-cuven -j ACCEPT' \
        'iptables -w -A CUVEN-FORWARD -o wg-cuven -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT' \
        'iptables -w -A CUVEN-FORWARD -o wg-cuven -j DROP' \
        'iptables -w -I FORWARD -j CUVEN-FORWARD' \
        'iptables -w -t nat -A CUVEN-POSTROUTING -s 10.66.66.0/24 -o eth0 -j MASQUERADE' \
        'iptables -w -t nat -I POSTROUTING -j CUVEN-POSTROUTING' \
        'ip6tables -w -A CUVEN-INPUT -p udp --dport 51820 ! -i lo -j DROP'; do
        grep -qxF -- "$rule" "$STUB_LOG" || fail "firewall-up did not run: $rule"
    done
    expect_no_grep '^ip6tables .*CUVEN-FORWARD -i' "$STUB_LOG"
    : >"$STUB_LOG"
    expect_status 0 ctl firewall-down
    expect_grep '^iptables -w -t filter -X CUVEN-INPUT$' "$STUB_LOG"
    expect_grep '^iptables -w -t nat -X CUVEN-POSTROUTING$' "$STUB_LOG"
    expect_grep '^ip6tables -w -t filter -X CUVEN-FORWARD$' "$STUB_LOG"
    expect_no_grep ' -A ' "$STUB_LOG"
    expect_status 2 ctl firewall-up extra
}

test_ufw() {
    new_env ufw
    export STUB_UFW=1
    expect_status 0 install_cuven --host 203.0.113.10
    expect_grep "^ufw allow 443/udp comment Cuven relay$" "$STUB_LOG"
    expect_grep "^ufw allow 443/tcp comment Cuven relay$" "$STUB_LOG"
    expect_grep '^firewall=ufw$' "$root/etc/cuven/cuven.conf"
    expect_status 0 ctl uninstall --yes
    expect_grep '^ufw delete allow 443/udp$' "$STUB_LOG"
    expect_grep '^ufw delete allow 443/tcp$' "$STUB_LOG"

    # A port change closes the previous port.
    new_env ufw-port
    expect_status 0 install_cuven --host 203.0.113.10
    : >"$STUB_LOG"
    expect_status 0 install_cuven --port 8443
    expect_grep '^ufw allow 8443/udp comment Cuven relay$' "$STUB_LOG"
    expect_grep '^ufw delete allow 443/udp$' "$STUB_LOG"
    expect_grep '^ufw delete allow 443/tcp$' "$STUB_LOG"
}

test_firewalld() {
    new_env firewalld
    export STUB_FIREWALLD=1
    expect_status 0 install_cuven --host 203.0.113.10
    expect_grep '^firewall-cmd --permanent --add-port=443/udp --add-port=443/tcp$' "$STUB_LOG"
    expect_grep '^firewall-cmd --permanent --zone=trusted --add-interface=wg-cuven$' "$STUB_LOG"
    expect_grep '^firewall-cmd --reload$' "$STUB_LOG"
    expect_grep '^firewall=firewalld$' "$root/etc/cuven/cuven.conf"
    expect_grep '^firewalld_masquerade=1$' "$root/etc/cuven/cuven.conf"
    expect_no_grep 'remove-port' "$STUB_LOG"

    # A port change closes the previous port, so uninstalling leaves none open.
    : >"$STUB_LOG"
    expect_status 0 install_cuven --port 8443
    expect_grep '^firewall-cmd --permanent --add-port=8443/udp --add-port=8443/tcp$' "$STUB_LOG"
    expect_grep '^firewall-cmd --permanent --remove-port=443/udp --remove-port=443/tcp$' "$STUB_LOG"
    [[ $(grep -n -- '--remove-port=443/udp' "$STUB_LOG" | cut -d: -f1) -lt \
        $(grep -n -- '--reload$' "$STUB_LOG" | tail -n 1 | cut -d: -f1) ]] ||
        fail "the previous port was closed after the reload"
    : >"$STUB_LOG"
    expect_status 0 ctl uninstall --yes
    expect_grep '^firewall-cmd --permanent --remove-port=8443/udp --remove-port=8443/tcp$' "$STUB_LOG"
    expect_grep '^firewall-cmd --permanent --remove-masquerade$' "$STUB_LOG"
    expect_grep '^firewall-cmd --reload$' "$STUB_LOG"
}

test_uninstall() {
    new_env uninstall
    expect_status 0 install_cuven --host 203.0.113.10
    expect_status 1 setsid -w "$root/usr/local/sbin/cuvenctl" uninstall
    expect_grep 'Pass --yes' "$env/err"
    [[ -f $root/etc/cuven/relay-keys ]] || fail "uninstall without confirmation removed files"
    expect_status 2 ctl uninstall --force
    expect_status 0 ctl uninstall --yes
    local path
    for path in etc/cuven etc/wireguard/wg-cuven.conf etc/systemd/system/cuven-relay.service \
        etc/sysctl.d/99-cuven.conf usr/local/bin/cuven-wg-relay usr/local/sbin/cuvenctl var/lib/cuven-relay; do
        [[ ! -e $root/$path ]] || fail "uninstall left $path"
    done
    expect_grep '^systemctl disable --now cuven-relay.service$' "$STUB_LOG"
    expect_grep '^systemctl disable --now wg-quick@wg-cuven.service$' "$STUB_LOG"
    expect_grep '^userdel cuven-relay$' "$STUB_LOG"
    expect_grep '^iptables -w -t filter -X CUVEN-INPUT$' "$STUB_LOG"
}

# ---- runner ----------------------------------------------------------------

tests=(
    test_syntax test_shared_helpers_identical test_installer_arguments test_ip_validation
    test_unsubstituted_placeholders test_release_download test_install_self_signed test_clients test_key_limit
    test_last_client_stops_relay test_rollback test_reinstall test_ipv6 test_domain test_address_detection
    test_packages test_port_in_use test_firewall test_ufw test_firewalld test_uninstall
)
failed=()
for test in "${tests[@]}"; do
    if [[ -n ${CUVEN_TEST_FILTER:-} && $test != *$CUVEN_TEST_FILTER* ]]; then
        continue
    fi
    # set -e only works in a subshell whose status is not tested.
    set +e
    (
        set -euo pipefail
        "$test"
    )
    status=$?
    set -e
    if ((status == 0)); then
        printf 'ok   %s\n' "$test"
    else
        printf 'FAIL %s\n' "$test"
        failed+=("$test")
    fi
done
if ((${#failed[@]} > 0)); then
    printf '%d test(s) failed: %s\n' "${#failed[@]}" "${failed[*]}"
    exit 1
fi
echo "all tests passed"
