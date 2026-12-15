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
# The tests below pin the opt-in rules and the unit's other flags with TCP
# termination's new-install default off; test_tcp_term_default turns it on.
export CUVEN_TCP_TERM_NEW_DEFAULT=0
# Likewise with Rome's new-install default off; test_rome_2in1 turns it on.
export CUVEN_ROME_NEW_DEFAULT=0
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

# fresh_domain prints --no-domain for a first installation whose arguments
# choose no domain: with --yes the installer needs --domain or --no-domain.
fresh_domain() {
    [[ ! -e $root/etc/cuven/cuven.conf && " $* " != *" --domain "* && " $* " != *" --no-domain "* &&
        " $* " != *" --wildcard-domain "* ]] || return 0
    printf '%s\n' --no-domain
}

install_cuven() {
    # shellcheck disable=SC2046
    bash "$vps/cuven-install.sh" --binary "$relay" --cuvenctl "$vps/cuvenctl" --yes $(fresh_domain "$@") "$@"
}

ctl() { "$root/usr/local/sbin/cuvenctl" "$@"; }

# old_relay writes $env/relay-old, the real relay as a build from before
# agile's -quic-cc, -tunnel-cc-allow, -hop-prefix and -hop-ports: its -h lacks
# them, everything else runs the real binary. install_old installs with it.
old_relay() {
    cat >"$env/relay-old" <<WRAP
#!/usr/bin/env bash
if [[ \${1:-} == -h ]]; then
    "$relay" -h 2>&1 | grep -Ev '^  -(quic-cc|tunnel-cc-allow|hop-prefix|hop-ports|decoy-site-seed)( |\$)' || true
    exit 0
fi
exec "$relay" "\$@"
WRAP
    chmod 755 "$env/relay-old"
}
install_old() {
    # shellcheck disable=SC2046
    bash "$vps/cuven-install.sh" --binary "$env/relay-old" --cuvenctl "$vps/cuvenctl" --yes $(fresh_domain "$@") "$@"
}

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

# fake_sysctl sets a value of the fake kernel that the installer reads from
# $root/proc/sys (dotted name, as sysctl takes it).
fake_sysctl() {
    local path=$root/proc/sys/${1//.//}
    mkdir -p "${path%/*}"
    printf '%s\n' "$2" >"$path"
}

# stock_kernel gives the fake root the values of a stock Debian 12 kernel:
# CUBIC, fq_codel, small buffers, and tcp_bbr as a module that is not loaded
# (modprobe loads it with STUB_BBR=module).
stock_kernel() {
    fake_sysctl net.core.rmem_max 212992
    fake_sysctl net.core.wmem_max 212992
    fake_sysctl net.ipv4.tcp_rmem $'4096\t131072\t6291456'
    fake_sysctl net.ipv4.tcp_wmem $'4096\t16384\t4194304'
    fake_sysctl net.ipv4.tcp_slow_start_after_idle 1
    fake_sysctl net.ipv4.tcp_available_congestion_control 'reno cubic'
    fake_sysctl net.ipv4.tcp_allowed_congestion_control 'reno cubic'
    fake_sysctl net.ipv4.tcp_congestion_control cubic
    fake_sysctl net.core.default_qdisc fq_codel
}

# expect_lines fails unless every argument is a whole line of the file $1.
expect_lines() {
    local file=$1 line
    shift
    for line in "$@"; do
        grep -qxF -- "$line" "$file" || fail "$file lacks the line: $line" "$(cat "$file")"
    done
}

# relay_keys prints how many keys the real relay loads from a key file. It
# loads a private copy: the relay's rule for group-readable key files depends
# on the owner, which the tests cannot set.
relay_keys() {
    local log=$env/relay.log pid copy=$env/relay-keys.copy
    install -m 0600 "$1" "$copy"
    "$relay" -listen 127.0.0.1:0 -upstream 127.0.0.1:9 -key-file "$copy" >"$log" 2>&1 &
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

# expect_no_secrets fails when a secret is in a file that others, or a group
# other than the relay's, can read, or when temporary key directories are
# left. relay-keys and enroll-keys belong to the relay's group.
expect_no_secrets() {
    local file secret
    while IFS= read -r -d '' file; do
        for secret in "$@"; do
            [[ -z $secret ]] || ! grep -qF -- "$secret" "$file" || fail "a secret is in the readable file $file"
        done
    done < <(find "$root" -type f \( -perm /004 -o -perm /040 ! -name relay-keys ! -name enroll-keys \) -print0)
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
        shellcheck "$vps/cuven-install.sh" "$vps/cuvenctl" "$here"/*.sh "$here"/../../release/*.sh || fail "shellcheck found problems"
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
        "--domain a.example.com --no-domain" "--port 51820" "positional" "--quic-bbr --no-quic-bbr" "--quic-bbr=1" \
        "--no-quic-bbr=yes"; do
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

# A first installation must choose a domain (the default) or the bare-IP
# fallback; with --yes or without a terminal neither is assumed.
test_domain_choice_required() {
    new_env domain-choice
    expect_status 2 bash "$vps/cuven-install.sh" --binary "$relay" --cuvenctl "$vps/cuvenctl" --yes --host 203.0.113.10
    expect_grep 'choose how clients reach this server: --domain NAME' "$env/err"
    expect_status 2 setsid -w bash "$vps/cuven-install.sh" --binary "$relay" --cuvenctl "$vps/cuvenctl" --host 203.0.113.10
    expect_grep 'choose how clients reach this server' "$env/err"
    [[ ! -e $root/etc/cuven ]] || fail "files were installed"
    # An existing bare-IP installation keeps its choice without either option.
    expect_status 0 install_cuven --host 203.0.113.10
    expect_status 0 bash "$vps/cuven-install.sh" --binary "$relay" --cuvenctl "$vps/cuvenctl" --yes
    expect_grep 'no domain: clients send no server name' "$env/err"
}

test_unsubstituted_placeholders() {
    new_env placeholders
    expect_status 1 bash "$vps/cuven-install.sh" --yes --no-domain --host 203.0.113.10
    expect_grep 'not from a GitHub release' "$env/err"
    expect_status 1 bash "$vps/cuven-install.sh" --yes --no-domain --host 203.0.113.10 --binary "$relay" --version v1.0.0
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

    expect_status 0 bash "$installer" --yes --no-domain --host 203.0.113.10
    expect_grep '^curl .*https://github.com/example-owner/cuven-vpn/releases/download/v9.8.7/SHA256SUMS$' "$STUB_LOG"
    expect_grep "^curl .*/v9.8.7/cuven-wg-relay-linux-$arch\$" "$STUB_LOG"
    expect_grep '^curl .*/v9.8.7/cuvenctl$' "$STUB_LOG"
    cmp -s "$relay" "$root/usr/local/bin/cuven-wg-relay" || fail "installed relay differs from the release asset"
    expect_mode "$root/usr/local/bin/cuven-wg-relay" 755
    expect_mode "$root/usr/local/sbin/cuvenctl" 755
    expect_grep '^version=v9.8.7$' "$root/etc/cuven/cuven.conf"

    # --version selects another release.
    : >"$STUB_LOG"
    expect_status 0 bash "$installer" --yes --no-domain --version v9.8.8-rc.1
    expect_grep '^curl .*/releases/download/v9.8.8-rc.1/SHA256SUMS$' "$STUB_LOG"

    # A modified asset is refused and nothing is replaced.
    printf 'tampered' >>"$release/cuvenctl"
    local before
    before=$(sha256sum <"$root/usr/local/sbin/cuvenctl")
    expect_status 1 bash "$installer" --yes --no-domain
    expect_grep 'SHA-256 verification .* failed' "$env/err"
    expect_eq "$(sha256sum <"$root/usr/local/sbin/cuvenctl")" "$before" "cuvenctl after a failed verification"

    # A missing checksum line is refused.
    cp "$vps/cuvenctl" "$release/cuvenctl"
    (cd "$release" && sha256sum cuvenctl >SHA256SUMS)
    expect_status 1 bash "$installer" --yes --no-domain
    expect_grep "0 entries for cuven-wg-relay-linux-$arch" "$env/err"

    # --binary downloads only cuvenctl and checks only its line.
    : >"$STUB_LOG"
    expect_status 0 bash "$installer" --yes --no-domain --binary "$relay"
    expect_no_grep "^curl .*cuven-wg-relay-linux" "$STUB_LOG"
    expect_grep '^curl .*/cuvenctl$' "$STUB_LOG"
}

# PRIV-4 (DESIGN19): a release whose SHA256SUMS is signed is verified against the
# pinned keys; a tampered binary, SHA256SUMS, signature or a lower sequence is
# refused, as is an unsigned release once a signed one was installed. The pinned
# keys are placeholders, so the real installer refuses every signed release. The
# test signs with a throwaway key made here and never kept.
test_release_signature() {
    new_env release-sig
    local release=$env/release installer=$env/cuven-install.sh key=$env/release-key.pem pub sign
    sign=$here/../../release/sign-release.sh
    mkdir -p "$release"
    cp "$relay" "$release/cuven-wg-relay-linux-$arch"
    "$sign" keygen "$key" >/dev/null
    pub=$("$sign" public "$key")
    # tsign signs a test release: --unattested, and from a sequence record reset to 0 so the test can go back.
    tsign() {
        printf '0\n' >"${key%/*}/release.seq"
        CUVEN_SIGN_TEST_ONLY=1 "$sign" sign --unattested "$@" "$key" >/dev/null 2>&1
    }
    # The release's cuvenctl pins the same test key, as a real release pins the owner's, and accepts the
    # "unattested" header that only test signatures carry.
    local pin="s#^RELEASE_KEYS=(.*#RELEASE_KEYS=(PLACEHOLDER-OWNER-RELEASE-KEY-CURRENT $pub)#"
    local relax="s#^\\(RELEASE_HEADER_RE=.*{1,64})\\)\\\$'\$#\\1( unattested)?\$'#"
    sed -e "$pin" "$vps/cuvenctl" >"$env/cuvenctl.strict"
    sed -e "$pin" -e "$relax" "$vps/cuvenctl" >"$release/cuvenctl"
    sed -e 's/@CUVEN_VERSION@/v9.8.7/g' -e 's#@CUVEN_REPO@#example-owner/cuven-vpn#g' \
        -e "$pin" -e "$relax" "$vps/cuven-install.sh" >"$installer"
    grep -qF "$pub" "$installer" || fail "the test key was not pinned"
    grep -qF '( unattested)?$' "$installer" || fail "the test header was not allowed"
    grep -qF '( unattested)?$' "$release/cuvenctl" || fail "the test header was not allowed in cuvenctl"

    # sign-release.sh: --unattested only with CUVEN_SIGN_TEST_ONLY=1 and never with a pinned key; the sequence
    # record is kept in both modes, for the release line rather than the key; keygen names keys .gitignore excludes.
    expect_status 1 "$sign" sign --unattested "$release" v9.8.7 5 "$key"
    expect_grep 'is for tests only' "$env/err"
    [[ ! -e $release/SHA256SUMS ]] || fail "a refused --unattested wrote SHA256SUMS"
    local pinned=$env/pinned-checkout
    mkdir -p "$pinned/scripts/release" "$pinned/scripts/vps"
    cp "$sign" "$pinned/scripts/release/"
    cp "$installer" "$pinned/scripts/vps/cuven-install.sh"
    cp "$release/cuvenctl" "$pinned/scripts/vps/cuvenctl"
    CUVEN_SIGN_TEST_ONLY=1 expect_status 1 "$pinned/scripts/release/sign-release.sh" sign --unattested "$release" v9.8.7 5 "$key"
    expect_grep 'refuses a key pinned in RELEASE_KEYS' "$env/err"
    expect_status 1 "$sign" keygen "$env/other.pem"
    expect_grep 'NAME-release-key.pem' "$env/err"
    expect_eq "$(<"$env/release.seq")" 0 "sequence record created by keygen"
    "$sign" keygen "$env/next-release-key.pem" >/dev/null
    tsign "$release" v9.8.7 7
    expect_eq "$(<"${key%/*}/release.seq")" 7 "sequence record after a test signature"
    CUVEN_SIGN_TEST_ONLY=1 expect_status 1 "$sign" sign --unattested "$release" v9.8.7 7 "$env/next-release-key.pem"
    expect_grep 'sequence 7 is not above 7, the highest signed for this release line' "$env/err"
    CUVEN_SIGN_TEST_ONLY=1 expect_status 0 "$sign" sign --unattested --seq-file "$env/line.seq" --first-release "$release" v9.8.7 8 "$env/next-release-key.pem"
    expect_eq "$(<"$env/line.seq")" 8 "--seq-file record"
    expect_grep '^# cuven-release v1 seq=8 version=v9.8.7 unattested$' "$release/SHA256SUMS"
    # A missing record (a typo, or keys moved without it) is refused unless --first-release.
    CUVEN_SIGN_TEST_ONLY=1 expect_status 1 "$sign" sign --unattested --seq-file "$env/typo.seq" "$release" v9.8.7 9 "$key"
    expect_grep 'no sequence record at' "$env/err"
    CUVEN_SIGN_TEST_ONLY=1 expect_status 0 "$sign" sign --unattested --seq-file "$env/typo.seq" --first-release "$release" v9.8.7 1 "$key"
    expect_grep 'sequence record .*typo.seq: 0; signing sequence 1' "$env/err"
    # The shipped header pattern refuses a test signature even under a pinned key.
    tsign "$release" v9.8.7 5
    expect_status 1 bash "$env/cuvenctl.strict" verify-release "$release" v9.8.7
    expect_grep 'does not verify under the pinned release keys' "$env/err"
    expect_status 0 bash "$release/cuvenctl" verify-release "$release" v9.8.7
    export STUB_RELEASE_DIR=$release
    local settings=$root/etc/cuven/cuven.conf

    # Signed with the pinned key: installed, sequence recorded.
    tsign "$release" v9.8.7 5
    expect_status 0 bash "$installer" --yes --no-domain --host 203.0.113.10
    expect_grep 'Release v9.8.7 is signed \(sequence 5\)' "$env/err"
    expect_grep '^release_seq=5$' "$settings"
    expect_grep '^curl .*/v9.8.7/SHA256SUMS.sig$' "$STUB_LOG"
    local before
    before=$(sha256sum <"$root/usr/local/bin/cuven-wg-relay")

    # A tampered binary.
    printf 'x' >>"$release/cuven-wg-relay-linux-$arch"
    expect_status 1 bash "$installer" --yes --no-domain
    expect_grep 'SHA-256 verification .* failed' "$env/err"
    # A tampered SHA256SUMS that matches the tampered binary.
    sed -i "s/^[0-9a-f]\{64\}  cuven-wg-relay-linux-$arch\$/$(sha256sum <"$release/cuven-wg-relay-linux-$arch" | cut -d ' ' -f 1)  cuven-wg-relay-linux-$arch/" "$release/SHA256SUMS"
    expect_status 1 bash "$installer" --yes --no-domain
    expect_grep 'does not verify under the pinned release keys' "$env/err"
    cp "$relay" "$release/cuven-wg-relay-linux-$arch"
    # A tampered signature.
    tsign "$release" v9.8.7 5
    local sig
    sig=$(<"$release/SHA256SUMS.sig")
    printf '%s\n' "${sig:0:10}$([[ ${sig:10:1} == A ]] && echo B || echo A)${sig:11}" >"$release/SHA256SUMS.sig"
    expect_status 1 bash "$installer" --yes --no-domain
    expect_grep 'does not verify under the pinned release keys' "$env/err"
    # A header for another version.
    tsign "$release" v9.9.9 6
    expect_status 1 bash "$installer" --yes --no-domain
    expect_grep 'does not verify' "$env/err"
    expect_eq "$(sha256sum <"$root/usr/local/bin/cuven-wg-relay")" "$before" "relay after refused releases"
    # A lower sequence is a rollback; the same sequence reinstalls.
    tsign "$release" v9.8.6 4
    expect_status 1 bash "$installer" --yes --no-domain --version v9.8.6
    expect_grep 'sequence 4, below 5 installed before: a rollback' "$env/err"
    tsign "$release" v9.8.7 5
    expect_status 0 bash "$installer" --yes --no-domain
    # An unsigned release after a signed one.
    rm "$release/SHA256SUMS.sig"
    (cd "$release" && sha256sum "cuven-wg-relay-linux-$arch" cuvenctl >SHA256SUMS)
    expect_status 1 bash "$installer" --yes --no-domain
    expect_grep 'is not signed, but this server installed a signed release before \(sequence 5\)' "$env/err"

    # cuvenctl verify-release with the same pinned key.
    tsign "$release" v9.8.7 5
    expect_status 0 bash "$release/cuvenctl" verify-release "$release" v9.8.7
    expect_grep 'signed release v9.8.7, sequence 5: 2 file\(s\) verified' "$env/out"
    expect_status 1 bash "$vps/cuvenctl" verify-release "$release" v9.8.7
    expect_grep 'does not verify under the pinned release keys' "$env/err"
    cp "$release/cuvenctl" "$env/cuvenctl.good"
    printf 'x' >>"$release/cuvenctl"
    expect_status 1 bash "$env/cuvenctl.good" verify-release "$release" v9.8.7
    expect_grep 'cuvenctl does not match the signed SHA256SUMS' "$env/err"
    cp "$env/cuvenctl.good" "$release/cuvenctl"

    # cuvenctl upgrade: the installed cuvenctl verifies the release's installer and sequence before running it.
    cp "$installer" "$release/cuven-install.sh"
    tsign "$release" v9.8.7 6
    : >"$STUB_LOG"
    expect_status 0 ctl upgrade "$release" v9.8.7
    expect_grep 'Release v9.8.7 verified \(sequence 6\); running its installer' "$env/err"
    expect_grep '^release_seq=6$' "$settings"
    expect_grep '^curl .*/v9.8.7/SHA256SUMS.sig$' "$STUB_LOG"
    # DIR's installer as a symbolic link to the signed one is followed once, into the private copy.
    mv "$release/cuven-install.sh" "$env/installer-target.sh"
    ln -s "$env/installer-target.sh" "$release/cuven-install.sh"
    expect_status 0 ctl upgrade "$release" v9.8.7
    rm "$release/cuven-install.sh"
    mv "$env/installer-target.sh" "$release/cuven-install.sh"
    # A swap after verification: a sha256sum that rewrites DIR's installer as soon as it has hashed it. The
    # private copy was checked and runs; the forged file in DIR never does.
    mkdir -p "$env/swap-bin"
    {
        printf '#!/bin/bash\n%q "$@"\nstatus=$?\n' "$(command -v sha256sum)"
        # shellcheck disable=SC2016 # $status belongs to the stub.
        printf 'printf %q >>%q\nexit $status\n' "touch $env/forged-ran" "$release/cuven-install.sh"
    } >"$env/swap-bin/sha256sum"
    chmod +x "$env/swap-bin/sha256sum"
    PATH="$env/swap-bin:$PATH" expect_status 0 ctl upgrade "$release" v9.8.7
    grep -qF forged-ran "$release/cuven-install.sh" || fail "the swap stub did not run"
    [[ ! -e $env/forged-ran ]] || fail "a file swapped after verification ran"
    [[ -z $(find "$root/run" -maxdepth 1 -name 'cuvenctl.*' 2>/dev/null) ]] || fail "upgrade left its private copy"
    # cuvenctl upgrade runs the installer with --yes: a server without Rome gets it only with --rome.
    cp "$installer" "$release/cuven-install.sh"
    tsign "$release" v9.8.7 6
    CUVEN_ROME_NEW_DEFAULT=1 expect_status 0 ctl upgrade "$release" v9.8.7
    expect_grep '^rome=0$' "$settings"
    expect_grep '^rome_offered=0$' "$settings"
    expect_grep 'Cuven Rome is available: re-run with --rome' "$env/err"
    expect_status 2 ctl upgrade "$release" v9.8.7 --frobnicate
    CUVEN_ROME_NEW_DEFAULT=1 expect_status 0 ctl upgrade "$release" v9.8.7 --rome
    expect_grep '^rome=1$' "$settings"
    expect_grep ' -rome-users /etc/cuven/rome-users$' "$root/etc/systemd/system/cuven-relay.service"
    # The reverse: DIR holds a forged installer when it is copied and the genuine one afterwards (a cp that
    # restores it). The check must judge the copy, which is what runs: refused, and the forged script never runs.
    printf '\ntouch "%s/forged-ran"\n' "$env" >>"$release/cuven-install.sh"
    {
        printf '#!/bin/bash\n%q "$@"\nstatus=$?\n' "$(command -v cp)"
        # shellcheck disable=SC2016 # $1, $3 and $status belong to the stub.
        printf '[[ $1 != --dereference || $3 != %q ]] || %q %q %q\nexit $status\n' "$release/cuven-install.sh" \
            "$(command -v cp)" "$installer" "$release/cuven-install.sh"
    } >"$env/swap-bin/cp"
    chmod +x "$env/swap-bin/cp"
    rm "$env/swap-bin/sha256sum"
    PATH="$env/swap-bin:$PATH" expect_status 1 ctl upgrade "$release" v9.8.7
    expect_grep 'cuven-install.sh does not match the signed SHA256SUMS' "$env/err"
    cmp -s "$installer" "$release/cuven-install.sh" || fail "the restoring cp stub did not run"
    [[ ! -e $env/forged-ran ]] || fail "a file forged at copy time ran"
    rm "$env/swap-bin/cp"
    cp "$installer" "$release/cuven-install.sh"
    # A forged installer (its own keys) is never run.
    printf '\ntouch "%s/forged-ran"\n' "$env" >>"$release/cuven-install.sh"
    expect_status 1 ctl upgrade "$release" v9.8.7
    expect_grep 'cuven-install.sh does not match the signed SHA256SUMS' "$env/err"
    [[ ! -e $env/forged-ran ]] || fail "a forged installer ran"
    cp "$installer" "$release/cuven-install.sh"
    # A lower sequence, or no signature, is refused.
    tsign "$release" v9.8.7 5
    expect_status 1 ctl upgrade "$release" v9.8.7
    expect_grep 'sequence 5, below 6 installed: a rollback' "$env/err"
    rm "$release/SHA256SUMS.sig"
    expect_status 1 ctl upgrade "$release" v9.8.7
    expect_grep 'has no SHA256SUMS and SHA256SUMS.sig' "$env/err"
    rm "$release/cuven-install.sh"
    tsign "$release" v9.8.7 6

    # The shipped installer and cuvenctl either keep placeholder keys or require signatures: pinning the real keys
    # and setting RELEASE_SIGNED_REQUIRED=1 go in the same commit.
    if grep -qE '^RELEASE_KEYS=\(.*[A-Za-z0-9+/]{43}=' "$vps/cuven-install.sh"; then
        grep -qx 'RELEASE_SIGNED_REQUIRED=1' "$vps/cuven-install.sh" || fail "real release keys are pinned but signatures are not required"
    fi

    # A fresh server: the placeholders refuse every signed release (fail closed); an unsigned release still
    # installs with a warning while signatures are not required, and not once they are.
    new_env release-sig-fresh
    export STUB_RELEASE_DIR=$release
    local real=$env/cuven-install.sh required=$env/cuven-install-required.sh
    sed -e 's/@CUVEN_VERSION@/v9.8.7/g' -e 's#@CUVEN_REPO@#example-owner/cuven-vpn#g' "$vps/cuven-install.sh" >"$real"
    expect_status 1 bash "$real" --yes --no-domain --host 203.0.113.10
    expect_grep 'does not verify under the pinned release keys' "$env/err"
    rm "$release/SHA256SUMS.sig"
    (cd "$release" && sha256sum "cuven-wg-relay-linux-$arch" cuvenctl >SHA256SUMS)
    sed 's/^RELEASE_SIGNED_REQUIRED=0$/RELEASE_SIGNED_REQUIRED=1/' "$real" >"$required"
    expect_status 1 bash "$required" --yes --no-domain --host 203.0.113.10
    expect_grep 'has no SHA256SUMS.sig and signatures are required' "$env/err"
    expect_status 0 bash "$real" --yes --no-domain --host 203.0.113.10
    expect_grep 'release v9.8.7 is not signed; it is checked against its SHA256SUMS only' "$env/err"
    expect_grep '^release_seq=0$' "$root/etc/cuven/cuven.conf"

    # A signed release on a host without OpenSSL: the installer installs the openssl package before it checks the
    # signature (here the stub installs nothing, so the check then refuses and says why).
    new_env release-sig-no-openssl
    export STUB_RELEASE_DIR=$release
    tsign "$release" v9.8.7 6
    local dir file system=$env/system
    mkdir -p "$system"
    for dir in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
        for file in "$dir"/*; do
            [[ ! -x $file || -e $system/${file##*/} || ${file##*/} == openssl ]] || ln -s "$file" "$system/${file##*/}"
        done
    done
    PATH="$env/bin:$system" expect_status 1 bash "$installer" --yes --no-domain --host 203.0.113.10
    expect_grep '^apt-get install -y -q --no-install-recommends openssl$' "$STUB_LOG"
    expect_grep 'needs OpenSSL 3' "$env/err"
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
    expect_status 0 install_cuven --host 203.0.113.10 --single-device --name ci
    local conf=$root/etc/wireguard/wg-cuven.conf unit=$root/etc/systemd/system/cuven-relay.service

    expect_mode "$root/etc/cuven" 750
    expect_mode "$root/etc/cuven/tls" 750
    expect_mode "$root/etc/cuven/relay-keys" 640
    expect_mode "$root/etc/cuven/enroll-keys" 640
    expect_mode "$root/etc/cuven/codes" 600
    expect_mode "$root/etc/cuven/revoked" 600
    expect_mode "$root/etc/cuven/lock" 600
    expect_mode "$root/etc/cuven/clients" 600
    expect_mode "$root/etc/cuven/cuven.conf" 600
    expect_mode "$root/etc/cuven/tls/key.pem" 600
    expect_mode "$root/etc/cuven/tls/cert.pem" 644
    expect_mode "$root/etc/wireguard" 700
    expect_mode "$conf" 600
    expect_mode "$unit" 644
    expect_mode "$root/etc/sysctl.d/99-cuven.conf" 644
    expect_grep "^chown cuven-relay:cuven-relay $root/etc/cuven/tls/key.pem\$" "$STUB_LOG"
    expect_grep "^chown root:cuven-relay $root/etc/cuven/relay-keys $root/etc/cuven/enroll-keys\$" "$STUB_LOG"
    expect_grep '^useradd --system --user-group --no-create-home .* cuven-relay$' "$STUB_LOG"

    expect_grep '^ExecStart=/usr/local/bin/cuven-wg-relay -https3 -listen :443 -upstream 127.0.0.1:51820 -tcp-decoy=true -key-file /etc/cuven/relay-keys -enroll-key-file /etc/cuven/enroll-keys -enroll-socket /run/cuven-enroll.sock -max-peers 512 -max-peers-per-ip 16 -max-sessions-per-key 4 -tls-cert /etc/cuven/tls/cert.pem -tls-key /etc/cuven/tls/key.pem -decoy-site-seed /etc/cuven/site-seed -early-data -flow-duplication -pq-psk-rotation -pq-psk-socket /run/cuven-enroll.sock$' "$unit"
    # Split envelopes (DESIGN19 option C) are the relay's default: the unit needs no flag for them.
    "$relay" -h 2>&1 | grep -A4 -- '^  -split-envelopes$' | grep -qF '(default true)' ||
        fail "the relay does not offer split envelopes by default"
    local setting
    for setting in User=cuven-relay NoNewPrivileges=yes ProtectSystem=strict ProtectHome=yes PrivateTmp=yes \
        CapabilityBoundingSet=CAP_NET_BIND_SERVICE AmbientCapabilities=CAP_NET_BIND_SERVICE \
        StateDirectory=cuven-relay 'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX' Restart=always Type=notify \
        "ExecReload=/bin/kill -HUP \$MAINPID" StartLimitIntervalSec=60 StartLimitBurst=10 \
        'After=network-online.target wg-quick@wg-cuven.service cuven-enroll.socket' \
        'Wants=network-online.target wg-quick@wg-cuven.service cuven-enroll.socket'; do
        grep -qxF "$setting" "$unit" || fail "unit lacks $setting"
    done
    check_enroll_units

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
    expect_grep '^systemctl enable --now cuven-enroll.socket$' "$STUB_LOG"
    expect_grep '^systemctl enable cuven-relay.service$' "$STUB_LOG"
    # A fresh relay has no key until the first client exists, so that client starts it.
    expect_grep '^systemctl start cuven-relay.service$' "$STUB_LOG"
    expect_grep '^reload-status ok$' "$STUB_LOG"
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
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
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
    expect_grep '^NAME +CODE +MODEL +IPV4' "$env/out"
    expect_grep '^gamma +- +- +10\.66\.66\.5 +- ' "$env/out"
    expect_eq "$(grep -c 'never$' "$env/out")" 4 "listed clients"
    expect_no_grep 'not up' "$env/err"
    # With wg-cuven down the clients are still listed, without handshakes.
    mv "$STUB_STATE/active/wg-quick@wg-cuven.service" "$env/wg-active"
    expect_status 0 ctl list
    expect_grep '^NAME +CODE +MODEL +IPV4' "$env/out"
    expect_eq "$(grep -cE '^(alpha|gamma|delta|iphone) .* unknown$' "$env/out")" 4 "clients listed while wg-cuven is down"
    expect_no_grep 'no clients' "$env/out"
    expect_grep 'interface wg-cuven is not up' "$env/err"
    mv "$env/wg-active" "$STUB_STATE/active/wg-quick@wg-cuven.service"
    expect_status 0 ctl status
    expect_grep '^relay \(cuven-relay.service\): active$' "$env/out"
    expect_grep '^certificate: self-signed, pin [0-9a-f]{64} ' "$env/out"
    expect_grep '^enrollment helper \(cuven-enroll.socket\): active$' "$env/out"
    expect_grep '^clients: 4 of 253 \(0 from multi-device codes\); codes: 0 \(0 open\); relay keys: 4 of 256$' "$env/out"
    # Adding and removing reloads the relay instead of restarting it.
    expect_no_grep '^systemctl restart cuven-relay' <(sed -n '/add-client alpha/,$p' "$STUB_LOG")
    expect_grep '^systemctl reload cuven-relay.service$' "$STUB_LOG"
    expect_status 2 ctl list extra
    expect_status 2 ctl frobnicate
    expect_status 0 ctl help

    expect_no_secrets "$(field "$PAYLOAD_JSON" k)" "$(field "$PAYLOAD_JSON" psk)" "$(field "$PAYLOAD_JSON" rk)"
}

test_key_limit() {
    new_env limit
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    local n
    for n in $(seq 2 6); do
        expect_status 0 ctl add-client "c$n" --payload-only
    done
    expect_grep $'^c6\t[^\t]+\t10\\.66\\.66\\.7\t' "$root/etc/cuven/clients"
    # Keys of an environment or credential count towards the relay's 256.
    for n in $(seq 7 255); do
        printf '%s\n' "$("$relay" -generate-key)"
    done >>"$root/etc/cuven/relay-keys"
    expect_eq "$(grep -cv '^#' "$root/etc/cuven/relay-keys")" 255 "relay keys"
    expect_status 0 ctl add-client c256 --payload-only
    cp "$root/etc/cuven/relay-keys" "$env/keys.before"
    expect_status 1 ctl add-client c257
    expect_grep 'at most 256 keys' "$env/err"
    cmp -s "$env/keys.before" "$root/etc/cuven/relay-keys" || fail "relay-keys changed"

    # 253 clients and devices fill 10.66.66.2-254.
    new_env limit-clients
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    for n in $(seq 3 254); do
        printf 'f%s\t%s\t10.66.66.%s\t-\t2026-11-30T10:00:00Z\n' "$n" "$(wg genkey | wg pubkey)" "$n"
    done >>"$root/etc/cuven/clients"
    cp "$root/etc/cuven/clients" "$env/clients.before"
    expect_status 1 ctl add-client full
    expect_grep 'no free tunnel address is left in 10\.66\.66\.0/24 \(253 clients\)' "$env/err"
    cmp -s "$env/clients.before" "$root/etc/cuven/clients" || fail "clients changed"
}

test_last_client_stops_relay() {
    new_env last-client
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    expect_status 0 ctl remove iphone
    expect_grep '^systemctl disable --now cuven-relay.service$' "$STUB_LOG"
    [[ ! -e $STUB_STATE/active/cuven-relay.service ]] || fail "relay still running without keys"
    expect_eq "$(sed '/^#/d' "$root/etc/cuven/relay-keys")" "" "relay keys left"
    expect_grep 'no relay key and no code is left' "$env/err"
    : >"$STUB_LOG"
    expect_status 0 ctl add-client iphone2
    expect_grep '^systemctl enable cuven-relay.service$' "$STUB_LOG"
    [[ -e $STUB_STATE/active/cuven-relay.service ]] || fail "relay not restarted"
    # The address of the removed client is free again.
    expect_grep $'^iphone2\t[^\t]+\t10\\.66\\.66\\.2\t' "$root/etc/cuven/clients"

    # With a code left, removing the last client keeps the relay running.
    expect_status 0 ctl code add family --payload-only
    : >"$STUB_LOG"
    expect_status 0 ctl remove iphone2
    expect_no_grep '^systemctl disable' "$STUB_LOG"
    expect_grep '^systemctl reload cuven-relay.service$' "$STUB_LOG"
    [[ -e $STUB_STATE/active/cuven-relay.service ]] || fail "relay stopped while a code is left"
}

test_rollback() {
    new_env rollback
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    local file
    for file in wireguard/wg-cuven.conf cuven/relay-keys cuven/clients; do
        cp "$root/etc/$file" "$env/${file##*/}.before"
    done
    STUB_FAIL_WG_SET=1 expect_status 1 ctl add-client broken
    expect_grep 'could not add the WireGuard peer' "$env/err"
    for file in wireguard/wg-cuven.conf cuven/relay-keys cuven/clients; do
        cmp -s "$env/${file##*/}.before" "$root/etc/$file" || fail "$file was not restored"
    done
    expect_mode "$root/etc/cuven/relay-keys" 640
    expect_no_secrets
    # A relay that does not confirm the new keys still gets the QR code shown, then fails.
    STUB_RELOAD=none expect_status 1 ctl add-client late
    expect_grep '\[QR code\]' "$env/out"
    expect_grep 'cuven-relay.service did not confirm the change' "$env/err"
}

test_reinstall() {
    new_env reinstall
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    expect_status 0 ctl add-client second
    local conf=$root/etc/wireguard/wg-cuven.conf key pin peers
    key=$(conf_value "$conf" PrivateKey)
    pin=$("$relay" -print-pin -tls-cert "$root/etc/cuven/tls/cert.pem")
    peers=$(sed -n '/^\[Peer\]/,$p' "$conf")
    : >"$STUB_LOG"
    expect_status 0 install_cuven
    expect_grep 'from the previous installation' "$env/err"
    expect_grep 'nothing new was added' "$env/err"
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
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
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
    expect_grep '^ip6tables -w -t nat -A CUVEN-POSTROUTING -s fd66:66::/64 -o eth0 -j MASQUERADE --random-fully$' "$STUB_LOG"
}

test_domain() {
    new_env domain
    echo "relay.example.com 203.0.113.99" >"$STUB_STATE/hosts"
    expect_status 0 install_cuven --host 203.0.113.10 --domain Relay.Example.COM --single-device
    local unit=$root/etc/systemd/system/cuven-relay.service payload
    expect_grep '^ExecStart=/usr/local/bin/cuven-wg-relay -https3 -listen :443 -upstream 127.0.0.1:51820 -tcp-decoy=true -key-file /etc/cuven/relay-keys -enroll-key-file /etc/cuven/enroll-keys -enroll-socket /run/cuven-enroll.sock -max-peers 512 -max-peers-per-ip 16 -max-sessions-per-key 4 -acme-domain relay.example.com -decoy-site-seed /etc/cuven/site-seed -early-data -flow-duplication -pq-psk-rotation -pq-psk-socket /run/cuven-enroll.sock$' "$unit"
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
    expect_grep '^ExecStart=.* -tls-cert /etc/cuven/tls/cert.pem -tls-key /etc/cuven/tls/key.pem -decoy-site-seed /etc/cuven/site-seed -early-data -flow-duplication -pq-psk-rotation -pq-psk-socket /run/cuven-enroll.sock$' "$unit"
    expect_grep '^domain=$' "$root/etc/cuven/cuven.conf"
}

# test_wildcard: --wildcard-domain (C17/I19, opt-in) with DNS-01 (token root
# 0600, systemd credential, deleted by --no-wildcard and uninstall) and with
# your own certificate; one random label per relay in the QR codes.
test_wildcard() {
    new_env wildcard
    local unit=$root/etc/systemd/system/cuven-relay.service settings=$root/etc/cuven/cuven.conf
    local token=$root/etc/cuven/dns-token label payload json
    printf 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-ab\n' >"$env/token"
    printf 'two tokens\n' >"$env/bad-token"
    for bad in "--dns-provider cloudflare" "--wildcard-domain example.com" \
        "--wildcard-domain example.com --dns-provider route53 --dns-token-file $env/token" \
        "--wildcard-domain example.com --dns-provider cloudflare --dns-token-file $env/bad-token" \
        "--wildcard-domain example.com --dns-provider cloudflare --dns-token-file $env/none" \
        "--wildcard-domain example.com --domain relay.example.com --dns-provider cloudflare --dns-token-file $env/token" \
        "--wildcard-domain example.com --no-wildcard --dns-provider cloudflare --dns-token-file $env/token" \
        "--wildcard-domain example.com --dns-token-file $env/token --wildcard-cert $env/token --wildcard-key $env/token"; do
        # shellcheck disable=SC2086 # The options are split on purpose.
        expect_status 2 install_cuven $bad
        expect_grep '^error: ' "$env/err"
    done
    expect_status 2 install_cuven --wildcard-domain example.com --dns-provider cloudflare
    expect_grep 'needs --dns-token-file' "$env/err"
    [[ ! -e $root/etc/cuven ]] || fail "argument errors changed files"

    expect_status 0 install_cuven --host 203.0.113.10 --single-device \
        --wildcard-domain Example.COM --dns-provider cloudflare --dns-token-file "$env/token"
    expect_grep '^ExecStart=.* -acme-wildcard example.com -dns-provider cloudflare -decoy-site-seed /etc/cuven/site-seed -early-data -flow-duplication -pq-psk-rotation -pq-psk-socket /run/cuven-enroll.sock$' "$unit"
    expect_grep '^LoadCredential=dns-token:/etc/cuven/dns-token$' "$unit"
    expect_no_grep 'tls-cert' "$unit"
    expect_eq "$(cat "$token")" AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-ab "token"
    expect_mode "$token" 600
    local file
    for file in "$env/out" "$env/err" "$settings" "$unit"; do
        expect_no_grep 'AbCdEfGh' "$file"
    done
    expect_grep 'DNS:Edit on example.com only' "$env/err"
    expect_grep '^wildcard_domain=example.com$' "$settings"
    expect_grep '^wildcard_mode=dns$' "$settings"
    label=$(sed -n 's/^wildcard_label=//p' "$settings")
    [[ $label =~ ^[a-z][a-z0-9]{7,11}$ ]] || fail "bad label '$label'"
    payload=$(cat "$STUB_STATE/qr-input")
    check_payload "$payload" iphone 10.66.66.2
    expect_eq "$(field "$PAYLOAD_JSON" sni)" "$label.example.com" "payload sni"
    expect_eq "$(field "$PAYLOAD_JSON" pin)" "" "payload pin"
    expect_status 0 ctl status
    expect_grep "wildcard for \*\.example\.com \(DNS-01 through Cloudflare; QR codes carry the name $label\.example\.com\)" "$env/out"

    # A rerun keeps the token and the label; DNS-01 refuses hopping.
    expect_status 0 install_cuven
    expect_grep "^wildcard_label=$label$" "$settings"
    [[ -s $token ]] || fail "a rerun deleted the token"
    expect_status 2 install_cuven --hop-ports 20000-20099
    expect_grep 'endpoint hopping needs a certificate file' "$env/err"

    # Rome on a DNS-01 wildcard server (review item 13): the link names the label, with no pin (there is no cert.pem
    # to pin, and the certificate renews).
    expect_status 0 install_cuven --rome
    json=$(decode_rome "$(cat "$STUB_STATE/qr-input")")
    expect_eq "$(field "$json" sni)" "$label.example.com" "Rome link sni (DNS-01 wildcard)"
    expect_eq "$(field "$json" pin)" "" "Rome link pin (DNS-01 wildcard)"

    # Your own wildcard certificate: same label, no token, hopping allowed.
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=example.com \
        -addext 'subjectAltName=DNS:*.example.com,DNS:example.com' -keyout "$env/wild.key" -out "$env/wild.pem" 2>/dev/null
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=other.test \
        -addext 'subjectAltName=DNS:*.other.test' -keyout "$env/other.key" -out "$env/other.pem" 2>/dev/null
    expect_status 1 install_cuven --wildcard-domain example.com --wildcard-cert "$env/other.pem" --wildcard-key "$env/other.key"
    expect_grep 'does not cover \*.example.com' "$env/err"
    expect_status 0 install_cuven --wildcard-domain example.com --wildcard-cert "$env/wild.pem" --wildcard-key "$env/wild.key" \
        --hop-ports 20000-20099
    [[ ! -e $token ]] || fail "the token was kept without DNS-01"
    expect_grep '^ExecStart=.* -tls-cert /etc/cuven/tls/cert.pem -tls-key /etc/cuven/tls/key.pem( |$)' "$unit"
    expect_grep ' -hop-ports 20000-20099( |$)' "$unit"
    expect_no_grep 'LoadCredential|acme-wildcard' "$unit"
    expect_grep "^wildcard_label=$label$" "$settings"
    expect_grep '^wildcard_mode=cert$' "$settings"
    cmp -s "$env/wild.pem" "$root/etc/cuven/tls/cert.pem" || fail "the certificate was not installed"
    expect_mode "$root/etc/cuven/tls/key.pem" 600
    # With your own wildcard certificate a Rome link names the label too: a pin of the CA-issued leaf would break at
    # its first renewal.
    expect_status 0 ctl rome add cert-user --payload-only
    json=$(decode_rome "$(cat "$env/out")")
    expect_eq "$(field "$json" sni)" "$label.example.com" "Rome link sni (own wildcard certificate)"
    expect_eq "$(field "$json" pin)" "" "Rome link pin (own wildcard certificate)"
    expect_status 0 install_cuven --no-rome

    # --no-wildcard: back to a self-signed certificate and a pin.
    expect_status 0 install_cuven --no-wildcard --no-hop
    expect_grep '^wildcard_domain=$' "$settings"
    cmp -s "$env/wild.pem" "$root/etc/cuven/tls/cert.pem" && fail "your certificate was kept as the self-signed one"
    expect_status 0 ctl status
    expect_grep 'certificate: self-signed, pin' "$env/out"

    # --no-wildcard and uninstall delete the token.
    expect_status 0 install_cuven --wildcard-domain example.com --dns-provider cloudflare --dns-token-file "$env/token"
    expect_no_grep "^wildcard_label=$label$" "$settings"
    [[ -s $token ]] || fail "no token"
    expect_status 0 install_cuven --no-wildcard
    [[ ! -e $token ]] || fail "--no-wildcard kept the token"
    expect_status 0 install_cuven --wildcard-domain example.com --dns-provider cloudflare --dns-token-file "$env/token"
    expect_status 0 ctl uninstall --yes
    [[ ! -e $token ]] || fail "uninstall kept the token"
}

# test_tcp_term_default: with the new-install default on, a new installation
# runs -tcp-termination unless --no-tcp-termination is given; a rerun keeps the
# stored setting; a relay build without the flag drops the default with a
# warning instead of refusing.
test_tcp_term_default() {
    new_env tcp-term-default
    local unit=$root/etc/systemd/system/cuven-relay.service settings=$root/etc/cuven/cuven.conf
    CUVEN_TCP_TERM_NEW_DEFAULT=1 expect_status 0 install_cuven --host 203.0.113.10 --single-device
    expect_grep '^ExecStart=.* -upstream 127\.0\.0\.1:51820 .* -tcp-termination( |$)' "$unit"
    expect_grep '^tcp_termination=1$' "$settings"
    # UDP-TERM and its loss repair come with the TCP-TERM default (built into 标准, SGT 12/9).
    expect_grep '^ExecStart=.* -tcp-termination -udp-termination -udp-termination-fec( |$)' "$unit"
    # Ordered retransmission goes with TCP termination (built in, R21).
    expect_grep '^ExecStart=.* -udp-termination-fec -ordered-retransmit( |$)' "$unit"
    expect_grep '^udp_termination=1$' "$settings"
    expect_status 0 install_cuven --no-tcp-termination
    expect_no_grep 'tcp-termination' "$unit"
    CUVEN_TCP_TERM_NEW_DEFAULT=1 expect_status 0 install_cuven
    expect_no_grep 'tcp-termination' "$unit"
    expect_grep '^tcp_termination=0$' "$settings"

    new_env tcp-term-default-opt-out
    unit=$root/etc/systemd/system/cuven-relay.service settings=$root/etc/cuven/cuven.conf
    CUVEN_TCP_TERM_NEW_DEFAULT=1 expect_status 0 install_cuven --host 203.0.113.10 --single-device --no-tcp-termination
    expect_no_grep 'tcp-termination' "$unit"
    expect_grep '^tcp_termination=0$' "$settings"

    new_env tcp-term-default-old-relay
    unit=$root/etc/systemd/system/cuven-relay.service settings=$root/etc/cuven/cuven.conf
    cat >"$env/relay-noterm" <<WRAP
#!/usr/bin/env bash
if [[ \${1:-} == -h ]]; then
    "$relay" -h 2>&1 | grep -Ev '^  -tcp-termination( |\$)' || true
    exit 0
fi
exec "$relay" "\$@"
WRAP
    chmod 755 "$env/relay-noterm"
    CUVEN_TCP_TERM_NEW_DEFAULT=1 expect_status 0 bash "$vps/cuven-install.sh" --binary "$env/relay-noterm" \
        --cuvenctl "$vps/cuvenctl" --yes --host 203.0.113.10 --single-device --no-domain
    expect_grep 'no -tcp-termination; TCP termination stays off' "$env/err"
    expect_no_grep 'tcp-termination' "$unit"
    expect_grep '^tcp_termination=0$' "$settings"
}

# test_tcp_term_early_data: --tcp-termination (on by default for a new install since r17-trmdefault) and --early-data
# (on by default for a new install) pass their relay flags, are kept on rerun, are cleared by their --no- forms,
# show in cuvenctl status, and are refused by a relay build without them.
test_tcp_term_early_data() {
    new_env tcp-term
    local unit=$root/etc/systemd/system/cuven-relay.service settings=$root/etc/cuven/cuven.conf
    expect_status 2 install_cuven --tcp-termination --no-tcp-termination
    expect_status 2 install_cuven --early-data --no-early-data
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    # A new install accepts 0-RTT by default (REL-1b); tcp termination stays opt-in.
    expect_no_grep 'tcp-termination' "$unit"
    expect_grep ' -early-data( |$)' "$unit"
    expect_grep '^tcp_termination=0$' "$settings"
    expect_grep '^early_data=1$' "$settings"
    expect_status 0 install_cuven --tcp-termination --early-data
    expect_grep '^ExecStart=.* -upstream 127\.0\.0\.1:51820 .* -tcp-termination( |$)' "$unit"
    expect_grep ' -early-data( |$)' "$unit"
    expect_grep 'destination address, port and bytes' "$env/err"
    expect_grep '中继会看到经它终结的 TCP 连接的目的地址、端口和字节流（在进程内存中），目的网站看到服务器的 TCP' "$env/err"
    expect_grep 'no forward secrecy' "$env/err"
    expect_grep '^tcp_termination=1$' "$settings"
    expect_grep '^early_data=1$' "$settings"
    # TCP-TERM's egress check reads the host's addresses over netlink.
    expect_grep '^RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK$' "$unit"
    expect_status 0 ctl status
    expect_grep '^tcp termination \(experimental\): on$' "$env/out"
    expect_grep '^0-RTT for 快速恢复连接 \(experimental\): on$' "$env/out"
    expect_status 0 install_cuven
    expect_grep ' -tcp-termination( |$)' "$unit"
    expect_grep ' -early-data( |$)' "$unit"
    expect_status 0 install_cuven --no-tcp-termination
    expect_no_grep 'tcp-termination' "$unit"
    expect_grep '^RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX$' "$unit"
    expect_grep ' -early-data( |$)' "$unit"
    expect_status 0 install_cuven --no-early-data
    expect_no_grep ' -early-data( |$)' "$unit"
    expect_grep ' -early-data=false( |$)' "$unit"
    expect_status 0 ctl status
    expect_grep '^tcp termination \(experimental\): off$' "$env/out"
    expect_grep '^0-RTT for 快速恢复连接 \(experimental\): off$' "$env/out"

    # A relay build without the flags: refused, not silently dropped.
    cat >"$env/relay-noterm" <<WRAP
#!/usr/bin/env bash
if [[ \${1:-} == -h ]]; then
    "$relay" -h 2>&1 | grep -Ev '^  -(tcp-termination|early-data)( |\$)' || true
    exit 0
fi
exec "$relay" "\$@"
WRAP
    chmod 755 "$env/relay-noterm"
    # The refusal comes before the new binary replaces the old one: binary,
    # unit, settings and release_seq are all unchanged.
    local seq
    seq=$(grep '^release_seq=' "$settings")
    cp "$unit" "$env/unit-before"
    expect_status 1 bash "$vps/cuven-install.sh" --binary "$env/relay-noterm" --cuvenctl "$vps/cuvenctl" --yes --tcp-termination
    expect_grep 'no -tcp-termination' "$env/err"
    expect_grep '^tcp_termination=0$' "$settings"
    expect_grep "^$seq\$" "$settings"
    cmp -s "$relay" "$root/usr/local/bin/cuven-wg-relay" || fail "a refused run replaced the relay binary"
    cmp -s "$env/unit-before" "$unit" || fail "a refused run changed the unit"
    [[ -z $(find "$root/usr/local/bin" -name '.cuven-wg-relay.*') ]] || fail "a refused run left its temporary binary"
    expect_status 1 bash "$vps/cuven-install.sh" --binary "$env/relay-noterm" --cuvenctl "$vps/cuvenctl" --yes --early-data
    expect_grep 'no -early-data' "$env/err"
}

# test_udp_term: --udp-termination (实验性, opt-in) needs --tcp-termination, passes -udp-termination, is kept on
# rerun, is cleared by --no-udp-termination, shows in cuvenctl status, and is refused by a relay build without it.
test_udp_term() {
    new_env udp-term
    local unit=$root/etc/systemd/system/cuven-relay.service settings=$root/etc/cuven/cuven.conf
    expect_status 2 install_cuven --udp-termination --no-udp-termination
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    expect_no_grep 'udp-termination' "$unit"
    expect_grep '^udp_termination=0$' "$settings"
    expect_status 0 ctl status
    expect_grep '^udp termination \(experimental\): off$' "$env/out"
    # Without TCP-TERM: refused, nothing changed.
    expect_status 1 install_cuven --no-tcp-termination --udp-termination
    expect_grep 'needs --tcp-termination' "$env/err"
    expect_grep '^udp_termination=0$' "$settings"
    expect_status 0 install_cuven --tcp-termination --udp-termination
    expect_grep '^ExecStart=.* -tcp-termination -udp-termination( |$)' "$unit"
    expect_grep 'destination address, port and datagrams' "$env/err"
    expect_grep '中继会看到经它终结的 UDP 流的目的地址、端口和数据报' "$env/err"
    expect_grep '^udp_termination=1$' "$settings"
    expect_status 0 ctl status
    expect_grep '^udp termination \(experimental\): on$' "$env/out"
    expect_status 0 install_cuven
    expect_grep ' -udp-termination( |$)' "$unit"
    # UDP-TERM follows TCP-TERM: turning TCP-TERM off turns it off too (built into 标准 with TCP-TERM, SGT 12/9).
    expect_status 0 install_cuven --no-tcp-termination
    expect_no_grep 'udp-termination' "$unit"
    expect_grep '^udp_termination=0$' "$settings"
    expect_status 0 install_cuven --tcp-termination --udp-termination
    expect_grep ' -udp-termination( |$)' "$unit"
    expect_status 0 install_cuven --no-udp-termination
    expect_no_grep 'udp-termination' "$unit"
    expect_grep ' -tcp-termination( |$)' "$unit"
    expect_grep '^udp_termination=0$' "$settings"

    # A relay build without the flag: refused before anything changes.
    cat >"$env/relay-noutm" <<WRAP
#!/usr/bin/env bash
if [[ \${1:-} == -h ]]; then
    "$relay" -h 2>&1 | grep -Ev '^  -udp-termination( |\$)' || true
    exit 0
fi
exec "$relay" "\$@"
WRAP
    chmod 755 "$env/relay-noutm"
    cp "$unit" "$env/unit-before"
    expect_status 1 bash "$vps/cuven-install.sh" --binary "$env/relay-noutm" --cuvenctl "$vps/cuvenctl" --yes --udp-termination
    expect_grep 'no -udp-termination' "$env/err"
    expect_grep '^udp_termination=0$' "$settings"
    cmp -s "$env/unit-before" "$unit" || fail "a refused run changed the unit"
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
    expect_grep '^apt-get install -y -q --no-install-recommends .* wireguard-tools qrencode iptables ca-certificates curl iproute2 openssl$' "$STUB_LOG"
}

# Entry/exit split: --exit-address must be a second address of this server;
# the forward path SNATs to it and the relay's own dials leave from it.
test_exit_address() {
    new_env exit-address
    export STUB_EXTRA_ADDRESS4=203.0.113.20
    expect_status 1 install_cuven --host 203.0.113.10 --exit-address 198.51.100.7 --single-device
    expect_grep 'is not an address of this server' "$env/err"
    expect_status 1 install_cuven --host 203.0.113.10 --exit-address 203.0.113.10 --single-device
    expect_grep 'is the entry address' "$env/err"
    expect_status 2 install_cuven --host 203.0.113.10 --exit-address 203.0.113.20,203.0.113.21 --single-device
    expect_status 0 install_cuven --host 203.0.113.10 --exit-address 203.0.113.20 --single-device
    expect_grep '^exit_address=203\.0\.113\.20$' "$root/etc/cuven/cuven.conf"
    expect_grep '-exit-address 203\.0\.113\.20' "$root/etc/systemd/system/cuven-relay.service"
    # -exit-address reads the host's addresses over netlink.
    expect_grep '^RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK$' "$root/etc/systemd/system/cuven-relay.service"
    : >"$STUB_LOG"
    expect_status 0 ctl firewall-up
    expect_grep '^iptables -w -t nat -A CUVEN-POSTROUTING -s 10\.66\.66\.0/24 -o eth0 -j SNAT --to-source 203\.0\.113\.20 --random-fully$' "$STUB_LOG"
    expect_status 0 install_cuven --no-exit-address
    expect_grep '^exit_address=$' "$root/etc/cuven/cuven.conf"
    expect_no_grep '-exit-address' "$root/etc/systemd/system/cuven-relay.service"
    expect_grep '^RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX$' "$root/etc/systemd/system/cuven-relay.service"
    : >"$STUB_LOG"
    expect_status 0 ctl firewall-up
    expect_grep '^iptables -w -t nat -A CUVEN-POSTROUTING -s 10\.66\.66\.0/24 -o eth0 -j MASQUERADE --random-fully$' "$STUB_LOG"
}

# S32: other tunnel software on the host is named in a warning; the install goes on.
test_other_tunnels() {
    new_env other-tunnels
    STUB_OTHER_TUNNEL=1 expect_status 0 install_cuven --host 203.0.113.10 --single-device
    expect_grep 'other tunnel or proxy software listens on this server \(hysteria,openvpn\)' "$env/err"
    new_env no-other-tunnels
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    expect_no_grep 'other tunnel or proxy software' "$env/err"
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
        'iptables -w -t nat -A CUVEN-POSTROUTING -s 10.66.66.0/24 -o eth0 -j MASQUERADE --random-fully' \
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
    stock_kernel
    export STUB_BBR=module
    expect_status 0 install_cuven --host 203.0.113.10
    [[ -f $root/etc/modules-load.d/cuven.conf ]] || fail "the installer did not load BBR at boot"
    expect_status 1 setsid -w "$root/usr/local/sbin/cuvenctl" uninstall
    expect_grep 'Pass --yes' "$env/err"
    [[ -f $root/etc/cuven/relay-keys ]] || fail "uninstall without confirmation removed files"
    expect_status 2 ctl uninstall --force
    : >"$STUB_LOG"
    expect_status 0 ctl uninstall --yes
    local path
    for path in etc/cuven etc/wireguard/wg-cuven.conf etc/systemd/system/cuven-relay.service \
        etc/systemd/system/cuven-enroll.socket etc/systemd/system/cuven-enroll@.service \
        etc/systemd/system/wg-quick@wg-cuven.service.d etc/wireguard/.cuven-txn \
        etc/sysctl.d/99-cuven.conf etc/modules-load.d/cuven.conf usr/local/bin/cuven-wg-relay usr/local/sbin/cuvenctl \
        var/lib/cuven-relay; do
        [[ ! -e $root/$path ]] || fail "uninstall left $path"
    done
    expect_grep 'network tuning stay until the next reboot' "$env/err"
    expect_grep '^systemctl disable --now cuven-relay.service$' "$STUB_LOG"
    expect_grep '^systemctl disable --now wg-quick@wg-cuven.service$' "$STUB_LOG"
    expect_grep '^userdel cuven-relay$' "$STUB_LOG"
    expect_grep '^iptables -w -t filter -X CUVEN-INPUT$' "$STUB_LOG"
    # The enrollment helper goes first: socket, instances, units, then the
    # files, all before the user and /etc/cuven.
    local order
    order=$(grep -nE '^(systemctl disable --now cuven-enroll.socket|systemctl stop cuven-enroll@\*\.service|systemctl reset-failed cuven-enroll@\*|systemctl daemon-reload|systemctl disable --now cuven-relay.service|userdel cuven-relay)$' \
        "$STUB_LOG" | cut -d: -f2- | uniq | tr '\n' '|')
    expect_eq "$order" 'systemctl disable --now cuven-enroll.socket|systemctl stop cuven-enroll@*.service|systemctl reset-failed cuven-enroll@*|systemctl daemon-reload|systemctl disable --now cuven-relay.service|systemctl daemon-reload|userdel cuven-relay|' \
        "uninstall order"
}

# ---- network tuning ----------------------------------------------------------

# A stock kernel gets BBR for the relay's TCP port (allowed for the
# unprivileged relay, loaded at boot, fq pacing), larger buffer limits and no
# slow start after idle; the system's default congestion control and
# TCP_NOTSENT_LOWAT stay. A re-run writes the same files.
test_tuning() {
    new_env tuning
    stock_kernel
    export STUB_BBR=module
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    local file=$root/etc/sysctl.d/99-cuven.conf modules=$root/etc/modules-load.d/cuven.conf
    expect_grep '^modprobe tcp_bbr$' "$STUB_LOG"
    expect_grep "^sysctl -q -p $file\$" "$STUB_LOG"
    expect_lines "$file" 'net.ipv4.ip_forward = 1' 'net.core.rmem_max = 16777216' 'net.core.wmem_max = 16777216' \
        'net.ipv4.tcp_rmem = 4096 131072 16777216' 'net.ipv4.tcp_wmem = 4096 16384 16777216' \
        'net.ipv4.tcp_slow_start_after_idle = 0' 'net.ipv4.tcp_allowed_congestion_control = reno cubic bbr' \
        'net.core.default_qdisc = fq'
    expect_no_grep 'tcp_congestion_control|notsent_lowat' "$file"
    expect_mode "$modules" 644
    expect_grep '^tcp_bbr$' "$modules"
    expect_grep "Network tuning .*: socket buffer limits of at least 16 MiB, no TCP slow start after idle, BBR for the relay's TCP port, fq queueing from the next boot \(other programs keep cubic\)\.$" \
        "$env/err"
    expect_no_grep 'QUIC congestion control' "$env/err"
    expect_no_grep ' -bbr' "$root/etc/systemd/system/cuven-relay.service"
    # The fake kernel now has the file's values, which read as Cuven's own.
    expect_eq "$(cat "$root/proc/sys/net/ipv4/tcp_allowed_congestion_control")" 'reno cubic bbr' "allowed after apply"
    cp "$file" "$env/sysctl.first"
    : >"$STUB_LOG"
    expect_status 0 install_cuven
    cmp -s "$file" "$env/sysctl.first" || fail "a re-run changed $file:" "$(diff "$env/sysctl.first" "$file" || true)"
    expect_no_grep '^modprobe' "$STUB_LOG"
    expect_grep '^tcp_bbr$' "$modules"
    expect_grep "BBR for the relay's TCP port \(other programs keep cubic\)" "$env/err"
}

# Values above the targets are never lowered, a qdisc someone chose stays,
# and built-in BBR needs no module file. Values that already equal the
# targets are written too, so that they survive a reboot.
test_tuning_raise_only() {
    new_env tuning-raise-only
    fake_sysctl net.core.rmem_max 67108864
    fake_sysctl net.core.wmem_max 16777216
    fake_sysctl net.ipv4.tcp_rmem $'4096\t87380\t33554432'
    fake_sysctl net.ipv4.tcp_wmem $'8192\t65536\t8388608'
    fake_sysctl net.ipv4.tcp_slow_start_after_idle 0
    fake_sysctl net.ipv4.tcp_available_congestion_control 'reno cubic bbr'
    fake_sysctl net.ipv4.tcp_allowed_congestion_control 'reno bbr'
    fake_sysctl net.ipv4.tcp_congestion_control bbr
    fake_sysctl net.core.default_qdisc cake
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    local file=$root/etc/sysctl.d/99-cuven.conf
    expect_no_grep 'rmem|qdisc' "$file"
    expect_lines "$file" 'net.core.wmem_max = 16777216' 'net.ipv4.tcp_wmem = 8192 65536 16777216' \
        'net.ipv4.tcp_slow_start_after_idle = 0' 'net.ipv4.tcp_allowed_congestion_control = reno bbr'
    expect_no_grep '^modprobe' "$STUB_LOG"
    [[ ! -e $root/etc/modules-load.d/cuven.conf ]] || fail "a module file for built-in BBR"
    expect_grep "BBR for the relay's TCP port \(other programs keep bbr\)" "$env/err"
}

# cuvenctl uninstall removes the files but the kernel keeps their values until
# the next reboot. Installing again before that writes the same files: values
# that equal the targets must not read as the host's own, or the next reboot
# would lose them while the summary says they apply.
test_tuning_after_uninstall() {
    new_env tuning-after-uninstall
    stock_kernel
    export STUB_BBR=module
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    local file=$root/etc/sysctl.d/99-cuven.conf modules=$root/etc/modules-load.d/cuven.conf
    cp "$file" "$env/sysctl.first"
    cp "$modules" "$env/modules.first"
    expect_status 0 ctl uninstall --yes
    [[ ! -e $file && ! -e $modules ]] || fail "uninstall left the tuning files"
    expect_eq "$(cat "$root/proc/sys/net/core/rmem_max")" 16777216 "rmem_max after uninstall"
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    cmp -s "$file" "$env/sysctl.first" ||
        fail "installing after uninstall wrote a different $file:" "$(diff "$env/sysctl.first" "$file" || true)"
    cmp -s "$modules" "$env/modules.first" ||
        fail "installing after uninstall wrote a different $modules:" "$(diff "$env/modules.first" "$modules" || true)"
    expect_grep "Network tuning .*: socket buffer limits of at least 16 MiB, no TCP slow start after idle, BBR for the relay's TCP port \(other programs keep cubic\)\.$" \
        "$env/err"
}

# The allowed list is written whole and the kernel refuses all of it at boot
# when one of its algorithms is missing, so every listed algorithm that is a
# loadable module is loaded at boot too; built-in ones need nothing.
test_tuning_module_algorithms() {
    new_env tuning-module-algorithms
    stock_kernel
    export STUB_BBR=module
    # htcp: a module someone loaded and allowed at runtime only. cubic is
    # built in; its parameters still show under /sys/module.
    fake_sysctl net.ipv4.tcp_available_congestion_control 'reno cubic htcp'
    fake_sysctl net.ipv4.tcp_allowed_congestion_control 'reno cubic htcp'
    mkdir -p "$root/sys/module/tcp_htcp" "$root/sys/module/tcp_cubic/parameters"
    echo live >"$root/sys/module/tcp_htcp/initstate"
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    local file=$root/etc/sysctl.d/99-cuven.conf modules=$root/etc/modules-load.d/cuven.conf
    expect_lines "$file" 'net.ipv4.tcp_allowed_congestion_control = reno cubic htcp bbr'
    expect_eq "$(grep -v '^#' "$modules" | tr '\n' ' ')" 'tcp_htcp tcp_bbr ' "modules loaded at boot"
    expect_mode "$modules" 644
}

# Without BBR the rest still applies, and a module file of an earlier run
# goes; in a container nothing applies and the installer continues.
test_tuning_without_bbr() {
    new_env tuning-no-bbr
    stock_kernel
    mkdir -p "$root/etc/modules-load.d"
    printf 'tcp_bbr\n' >"$root/etc/modules-load.d/cuven.conf"
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    local file=$root/etc/sysctl.d/99-cuven.conf
    expect_grep '^modprobe tcp_bbr$' "$STUB_LOG"
    expect_lines "$file" 'net.core.rmem_max = 16777216' 'net.ipv4.tcp_slow_start_after_idle = 0'
    expect_no_grep 'congestion|qdisc' "$file"
    [[ ! -e $root/etc/modules-load.d/cuven.conf ]] || fail "the module file stayed without BBR"
    expect_grep "this kernel has no BBR, so the relay's TCP port uses cubic\.$" "$env/err"
    # No tuning warning; the fingerprint advice (FP-3, and the summary's no-decoy warning) and the 0-RTT notice of a
    # new install's default -early-data are the only ones.
    [[ $(grep '^warning' "$env/err" | grep -vc '^warning: no domain:\|^warning: 没有域名\|^warning: no decoy site:\|^warning: 没有伪装站点\|^warning: 0-RTT 的连接请求没有前向保密。$\|^warning: the connect request sent in 0-RTT has no forward secrecy\.$') == 0 ]] ||
        fail "unexpected warning" "$(grep '^warning' "$env/err")"

    new_env tuning-container
    stock_kernel
    # The host loaded BBR; the container cannot change kernel settings.
    fake_sysctl net.ipv4.tcp_available_congestion_control 'reno cubic bbr'
    export STUB_SYSCTL=readonly
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    expect_grep '^warning: could not apply all of .*/etc/sysctl.d/99-cuven.conf \(kernel settings are read-only in containers\)' \
        "$env/err"
    expect_grep "Network tuning .*: not all applied \(read-only kernel settings, see the warning above\); the relay's TCP port uses cubic\.$" \
        "$env/err"
    expect_grep '^systemctl start cuven-relay.service$' "$STUB_LOG"
    expect_lines "$root/etc/sysctl.d/99-cuven.conf" 'net.ipv4.tcp_allowed_congestion_control = reno cubic bbr'
}

# --quic-bbr is --quic-cc bbr1: a relay with -quic-cc gets "-quic-cc bbr1", an
# older one its -bbr. Omitted it stays as it was; --no-quic-bbr removes it.
test_quic_bbr() {
    new_env quic-bbr
    local unit=$root/etc/systemd/system/cuven-relay.service settings=$root/etc/cuven/cuven.conf
    expect_status 0 install_cuven --host 203.0.113.10 --single-device --quic-bbr
    expect_grep ' -quic-cc bbr1( |$)' "$unit"
    expect_no_grep ' -bbr( |$)' "$unit"
    expect_grep '^quic_bbr=1$' "$settings"
    expect_grep 'QUIC congestion control: bbr1 \(experimental' "$env/err"
    expect_status 0 install_cuven
    expect_grep ' -quic-cc bbr1( |$)' "$unit"
    expect_status 0 ctl list
    expect_no_grep 'unknown setting' "$env/err"
    expect_status 0 install_cuven --no-quic-bbr
    expect_no_grep ' -quic-cc\| -bbr' "$unit"
    expect_grep '^quic_bbr=0$' "$settings"
    expect_no_grep 'QUIC congestion control' "$env/err"
    # A relay build without -quic-cc still gets -bbr.
    old_relay
    expect_status 0 install_old --quic-bbr
    expect_grep '^ExecStart=/usr/local/bin/cuven-wg-relay -https3 .* -tls-key /etc/cuven/tls/key.pem -bbr -early-data -flow-duplication -pq-psk-rotation -pq-psk-socket /run/cuven-enroll.sock$' "$unit"
    expect_grep 'QUIC congestion control: bbr1 \(experimental' "$env/err"
}

# --quic-cc and --tunnel-cc-allow (D17-E4) pass through to a relay that has the
# flags; on an older build bbr1 falls back to -bbr and the rest only warns.
# bbr3 is refused until the relay's BBRv3 passes its gate (BBR3_GATE).
test_quic_cc() {
    new_env quic-cc
    local unit=$root/etc/systemd/system/cuven-relay.service settings=$root/etc/cuven/cuven.conf
    expect_status 0 install_cuven --host 203.0.113.10 --single-device --quic-cc bbr1 --tunnel-cc-allow bbr3,breaker
    expect_grep ' -quic-cc bbr1( |$)' "$unit"
    expect_grep ' -tunnel-cc-allow breaker,bbr3( |$)' "$unit"
    expect_grep '^quic_cc=bbr1$' "$settings"
    expect_grep '^quic_bbr=1$' "$settings"
    expect_grep '^tunnel_cc_allow=breaker,bbr3$' "$settings"
    expect_grep 'controllers clients may ask for: breaker,bbr3' "$env/err"
    expect_status 0 install_cuven --tunnel-cc-allow default
    expect_grep '^tunnel_cc_allow=$' "$settings"
    expect_no_grep 'tunnel-cc-allow' "$unit"
    # bbr3: refused while its gate is closed; a stored bbr3 runs NewReno.
    expect_status 1 install_cuven --quic-cc bbr3
    expect_grep 'not available yet \(its gate has not passed\)' "$env/err"
    sed -i 's/^quic_cc=.*/quic_cc=bbr3/' "$settings"
    expect_status 0 install_cuven
    expect_grep 'BBRv3 has not passed its gate; the relay runs NewReno' "$env/err"
    expect_grep '^quic_cc=newreno$' "$settings"
    expect_no_grep ' -quic-cc\| -bbr' "$unit"
    # Settings from before quic_cc keep their quic_bbr choice.
    sed -i -e '/^quic_cc=/d' -e 's/^quic_bbr=0$/quic_bbr=1/' "$settings"
    expect_status 0 install_cuven
    expect_grep ' -quic-cc bbr1( |$)' "$unit"
    expect_grep '^quic_cc=bbr1$' "$settings"
    expect_status 0 ctl list
    expect_no_grep 'unknown setting' "$env/err"
    expect_status 0 install_cuven --quic-cc newreno
    expect_no_grep ' -quic-cc\| -bbr' "$unit"
    expect_no_grep 'QUIC congestion control' "$env/err"
    # An older relay build: bbr1 falls back to -bbr; the allow list only warns, and the summary reports what runs.
    old_relay
    expect_status 0 install_old --quic-cc bbr1 --tunnel-cc-allow breaker
    expect_grep ' -bbr -early-data -flow-duplication -pq-psk-rotation -pq-psk-socket /run/cuven-enroll.sock$' "$unit"
    expect_no_grep 'tunnel-cc-allow breaker' "$unit"
    expect_grep 'no -tunnel-cc-allow; --tunnel-cc-allow takes effect after an update' "$env/err"
    expect_no_grep 'downlink controllers clients may ask for' "$env/err"
    expect_grep '^tunnel_cc_allow=breaker$' "$settings"
    # Invalid values.
    expect_status 2 install_cuven --quic-cc cubic
    expect_status 2 install_cuven --quic-cc bbr1 --quic-bbr
    expect_status 2 install_cuven --tunnel-cc-allow all
    printf 'quic_cc=cubic\n' >>"$settings"
    expect_status 1 ctl list
}

# FP-3 (DESIGN19): the installer recommends a domain and a decoy and warns
# plainly on a bare IP and on a domain without a decoy; the bare-IP install still
# works as before.
test_fingerprint_advice() {
    new_env fp-advice-site
    # PROBE-2: a new install serves the generated default site, so the plain-404 warning is not given.
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    expect_grep 'Decoy: a small website generated for this server' "$env/err"
    expect_no_grep 'no decoy site: every request' "$env/err"
    expect_grep ' -decoy-site-seed /etc/cuven/site-seed( |$)' "$root/etc/systemd/system/cuven-relay.service"
    [[ -s $root/etc/cuven/site-seed ]] || fail "no site seed"
    # G1-1: a new install writes a 33-byte generator-v2 seed — the version byte 02 then 32 random bytes, 66 hex
    # characters — so a deployed relay serves decoy v2, not v1.
    grep -Eq '^02[0-9a-f]{64}$' "$root/etc/cuven/site-seed" ||
        fail "site seed is not the 66-hex v2 form (02 + 32 bytes): $(cat "$root/etc/cuven/site-seed")"
    expect_grep '^default_site=1$' "$root/etc/cuven/cuven.conf"
    new_env fp-advice
    expect_status 0 install_cuven --help
    expect_grep '^The default is your own domain: --domain NAME' "$env/out"
    expect_status 0 install_cuven --host 203.0.113.10 --single-device --no-default-site
    expect_grep '没有域名' "$env/err"
    expect_grep 'no domain: clients send no server name \(SNI\)' "$env/err"
    expect_grep 'no decoy site: every request that is not an authorized Cuven carrier gets a plain 404' "$env/err"
    expect_grep 'Easier to identify: bare IP without a server name' "$env/err"
    expect_grep 'Cuven Solomon is installed' "$env/err"
    # A decoy alone does not hide the missing name.
    expect_status 0 install_cuven --decoy-url https://127.0.0.1:8443
    expect_grep 'no domain: clients send no server name' "$env/err"
    new_env fp-advice-domain
    expect_status 0 install_cuven --host 203.0.113.10 --domain relay.example.com --single-device
    expect_no_grep 'no domain' "$env/err"
    expect_grep 'no decoy: probes get the relay' "$env/err"
    expect_status 0 install_cuven --decoy-url https://127.0.0.1:8443
    expect_no_grep 'Easier to identify\|no decoy\|no domain' "$env/err"
}

# PRIV-2 (DESIGN19): cuvenctl status shows per-peer handshake times and transfer
# counters only with --peers; the installer's --peer-scrub passes -peer-scrub.
test_peer_privacy() {
    new_env peer-privacy
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    expect_status 0 ctl status
    expect_grep '^interface: wg-cuven$' "$env/out"
    expect_grep '^peers: 1 \(status --peers shows' "$env/out"
    expect_no_grep 'latest handshake\|transfer:\|^peer: ' "$env/out"
    expect_status 0 ctl status --peers
    expect_grep '^peer: ' "$env/out"
    expect_grep 'latest handshake' "$env/out"
    expect_status 2 ctl status --all
    local unit=$root/etc/systemd/system/cuven-relay.service settings=$root/etc/cuven/cuven.conf
    expect_no_grep 'peer-scrub' "$unit"
    local quiet=$root/etc/systemd/system/cuven-enroll@.service.d/cuven-quiet.conf
    [[ ! -e $quiet ]] || fail "the helper's journal drop-in exists without --peer-scrub"
    expect_status 0 install_cuven --peer-scrub
    expect_grep ' -peer-scrub( |$)' "$unit"
    expect_grep '^peer_scrub=1$' "$settings"
    expect_grep '^LogLevelMax=notice$' "$quiet"
    expect_grep 'Peer scrub: idle peers' "$env/err"
    expect_status 0 install_cuven
    expect_grep ' -peer-scrub( |$)' "$unit"
    expect_status 0 install_cuven --no-peer-scrub
    expect_no_grep 'peer-scrub' "$unit"
    expect_grep '^peer_scrub=0$' "$settings"
    [[ ! -e $quiet ]] || fail "the helper's journal drop-in stays after --no-peer-scrub"
    expect_status 2 install_cuven --peer-scrub --no-peer-scrub
    # --flow-duplication (LOSSY-E, on by default for a new install) passes -flow-duplication and is kept across
    # upgrades. --no-flow-duplication passes -flow-duplication=false, since the relay's own default is on.
    expect_grep ' -flow-duplication( |$)' "$unit"
    expect_grep '^flow_duplication=1$' "$settings"
    expect_status 0 install_cuven --flow-duplication
    expect_grep ' -flow-duplication( |$)' "$unit"
    expect_no_grep 'flow-duplication=false' "$unit"
    expect_grep '^flow_duplication=1$' "$settings"
    expect_status 0 install_cuven
    expect_grep ' -flow-duplication( |$)' "$unit"
    expect_status 0 install_cuven --no-flow-duplication
    expect_no_grep ' -flow-duplication( |$)' "$unit"
    expect_grep ' -flow-duplication=false( |$)' "$unit"
    expect_grep '^flow_duplication=0$' "$settings"
    expect_status 0 install_cuven # an existing install keeps its saved off
    expect_grep ' -flow-duplication=false( |$)' "$unit"
    expect_status 2 install_cuven --flow-duplication --no-flow-duplication
    # A relay build without -peer-scrub: a warning, no drop-in and no summary line claiming the scrub.
    old_relay
    sed -i 's/decoy-site-seed)( |/decoy-site-seed|peer-scrub)( |/' "$env/relay-old"
    grep -qF 'peer-scrub)' "$env/relay-old" || fail "the old relay still offers -peer-scrub"
    expect_status 0 install_old --peer-scrub
    expect_grep 'has no -peer-scrub' "$env/err"
    expect_no_grep 'Peer scrub: idle peers' "$env/err"
    [[ ! -e $quiet ]] || fail "the helper's journal drop-in without a relay that scrubs"
    # Uninstalling removes the drop-in directory.
    expect_status 0 install_cuven --peer-scrub
    expect_status 0 ctl uninstall --yes
    [[ ! -e ${quiet%/*} ]] || fail "uninstall left the helper's drop-in directory"
}

# PRIV-2 (DESIGN19 R21): --conntrack-timeout is off by default (host-wide, the operator's call). When on it writes
# the host-wide conntrack timeout to 99-cuven.conf, loads nf_conntrack at boot (so the sysctl exists before
# systemd-sysctl applies the file), names the host-wide sysctl in the summary, and is kept across a plain re-run.
test_conntrack_timeout() {
    new_env conntrack-timeout
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    local file=$root/etc/sysctl.d/99-cuven.conf modules=$root/etc/modules-load.d/cuven.conf settings=$root/etc/cuven/cuven.conf
    # Off by default.
    expect_no_grep 'nf_conntrack_tcp_timeout_established' "$file"
    expect_grep '^conntrack_timeout=0$' "$settings"
    expect_no_grep 'Conntrack timeout:' "$env/err"
    [[ ! -e $modules ]] || expect_no_grep '^nf_conntrack$' "$modules"
    # Opt-in: the host-wide line, the module loaded now and at boot, and a summary that names the sysctl.
    expect_status 0 install_cuven --conntrack-timeout
    expect_grep '^net.netfilter.nf_conntrack_tcp_timeout_established = 7440$' "$file"
    expect_grep '^conntrack_timeout=1$' "$settings"
    expect_grep '^modprobe nf_conntrack$' "$STUB_LOG"
    expect_grep '^nf_conntrack$' "$modules"
    expect_grep 'Conntrack timeout: HOST-WIDE net.netfilter.nf_conntrack_tcp_timeout_established = 7440' "$env/err"
    # Kept across a plain re-run (an existing install keeps its saved choice).
    expect_status 0 install_cuven
    expect_grep '^net.netfilter.nf_conntrack_tcp_timeout_established = 7440$' "$file"
    expect_grep '^conntrack_timeout=1$' "$settings"
    # Opt-out removes the line, the module and the summary.
    expect_status 0 install_cuven --no-conntrack-timeout
    expect_no_grep 'nf_conntrack_tcp_timeout_established' "$file"
    expect_grep '^conntrack_timeout=0$' "$settings"
    expect_no_grep 'Conntrack timeout:' "$env/err"
    [[ ! -e $modules ]] || expect_no_grep '^nf_conntrack$' "$modules"
    # Mutually exclusive.
    expect_status 2 install_cuven --conntrack-timeout --no-conntrack-timeout
    # G1-5: --conntrack-timeout lowers only; it never overrides a shorter timeout the operator already set.
    fake_sysctl net.netfilter.nf_conntrack_tcp_timeout_established 3600
    expect_status 0 install_cuven --conntrack-timeout
    expect_no_grep 'nf_conntrack_tcp_timeout_established' "$file"
    expect_grep 'Conntrack timeout: left your shorter' "$env/err"
    expect_grep '^conntrack_timeout=1$' "$settings"
    # G1-4: --no-conntrack-timeout after an opt-in resets the running kernel from 7440 back to the default (sysctl -p
    # never touches the removed key), only when it still holds 7440.
    fake_sysctl net.netfilter.nf_conntrack_tcp_timeout_established 7440
    : >"$STUB_LOG"
    expect_status 0 install_cuven --no-conntrack-timeout
    expect_grep 'sysctl -w net.netfilter.nf_conntrack_tcp_timeout_established=432000' "$STUB_LOG"
    expect_grep '^conntrack_timeout=0$' "$settings"
}

# cuvenctl perf (D17-A6a) prints the relay's CPU, softirq and the default interface's traffic over its window
# from /proc and the relay's cgroup, and writes nothing.
test_perf() {
    new_env perf
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    ln -s "$here/stub.sh" "$env/bin/sleep"
    local cg=sys/fs/cgroup/system.slice/cuven-relay.service after=$STUB_STATE/perf-after
    mkdir -p "$root/proc/net" "$root/$cg" "$after/proc/net" "$after/$cg"
    printf 'cpu  10 0 10 1000 0 0 1000 0 0 0\n' >"$root/proc/stat"
    printf 'cpu  10 0 10 1000 0 0 1500 0 0 0\n' >"$after/proc/stat"
    printf 'Inter-|\n face |\n  eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n' >"$root/proc/net/dev"
    printf 'Inter-|\n face |\n  eth0: 125000000 0 0 0 0 0 0 0 62500000 0 0 0 0 0 0 0\n' >"$after/proc/net/dev"
    printf 'usage_usec 1000000\nuser_usec 1\n' >"$root/$cg/cpu.stat"
    printf 'usage_usec 2000000\nuser_usec 1\n' >"$after/$cg/cpu.stat"
    local before
    before=$(find "$root/etc" "$root/var" -type f -newer "$root/proc/stat" 2>/dev/null | wc -l)
    expect_status 0 ctl perf 10
    expect_lines "$env/out" 'seconds 10' 'eth0_rx_mbit 100.0' 'eth0_tx_mbit 50.0' 'relay_cpu_pct 10.0' \
        'relay_cpu_pct_per_100mbit 10.00' 'helper_cpu_pct unknown' 'softirq_cpu_pct 50.0'
    # Older kernels print large counters right after the colon.
    printf 'Inter-|\n face |\n  eth0:125000000 0 0 0 0 0 0 0 62500000 0 0 0 0 0 0 0\n' >"$after/proc/net/dev"
    printf 'Inter-|\n face |\n  eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n' >"$root/proc/net/dev"
    expect_status 0 ctl perf 10
    expect_lines "$env/out" 'eth0_rx_mbit 100.0' 'eth0_tx_mbit 50.0'
    printf 'Inter-|\n face |\n  ens3: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n' >"$root/proc/net/dev"
    expect_status 1 ctl perf 10
    expect_grep 'cannot read the counters of eth0' "$env/err"
    [[ $(find "$root/etc" "$root/var" -type f -newer "$root/proc/stat" 2>/dev/null | wc -l) == "$before" ]] ||
        fail "cuvenctl perf wrote a file"
    expect_status 2 ctl perf 4
    expect_status 2 ctl perf 301
    expect_status 2 ctl perf 10 20
}

# --decoy-dir copies a static site the relay serves to non-clients, --decoy-url
# proxies to an origin instead, --no-decoy removes both (R-06).
test_decoy() {
    new_env decoy
    local site=$env/site unit=$root/etc/systemd/system/cuven-relay.service settings=$root/etc/cuven/cuven.conf
    mkdir -p "$site/assets"
    printf '<html>hello</html>\n' >"$site/index.html"
    printf 'x\n' >"$site/assets/app.js"
    ln -s /etc/shadow "$site/leak"
    expect_status 0 install_cuven --host 203.0.113.10 --single-device --decoy-dir "$site"
    expect_grep ' -decoy-dir /etc/cuven/decoy( |$)' "$unit"
    expect_grep '^decoy_dir=1$' "$settings"
    [[ -f $root/etc/cuven/decoy/index.html && -f $root/etc/cuven/decoy/assets/app.js ]] || fail "decoy not copied"
    [[ ! -e $root/etc/cuven/decoy/leak && ! -L $root/etc/cuven/decoy/leak ]] || fail "decoy kept a symbolic link"
    expect_mode "$root/etc/cuven/decoy/index.html" 644
    expect_status 0 install_cuven
    expect_grep ' -decoy-dir /etc/cuven/decoy( |$)' "$unit"
    expect_status 0 install_cuven --decoy-url http://127.0.0.1:8080
    expect_grep ' -decoy-url http://127.0.0.1:8080( |$)' "$unit"
    expect_no_grep 'decoy-dir' "$unit"
    [[ ! -e $root/etc/cuven/decoy ]] || fail "decoy copy kept after --decoy-url"
    expect_grep '^decoy_url=http://127.0.0.1:8080$' "$settings"
    expect_status 0 ctl list
    expect_no_grep 'unknown setting' "$env/err"
    expect_status 0 install_cuven --no-decoy
    expect_no_grep 'decoy-' "$unit"
    expect_grep '^decoy_dir=0$' "$settings"
    expect_grep '^decoy_url=$' "$settings"
    local args
    for args in "--decoy-dir $site --decoy-url http://a.example" "--decoy-url ftp://a.example" \
        "--decoy-url http://a.example/x;rm" "--decoy-dir $env/missing" "--no-decoy --decoy-url http://a.example"; do
        # shellcheck disable=SC2086 # The arguments are split on purpose.
        expect_status 2 install_cuven $args
    done
}

# --hop-prefix and --hop-ports set up endpoint hopping through cuvenctl
# firewall-up (R-07, experimental): only new packets from outside to local
# addresses are redirected or dropped; --no-hop removes it, and so does
# uninstall. A relay build without the hop flags gets none; one with them
# gets both. A prefix holding one of the server's own addresses is refused.
test_hop() {
    new_env hop
    local unit=$root/etc/systemd/system/cuven-relay.service settings=$root/etc/cuven/cuven.conf
    expect_status 0 install_cuven --host 203.0.113.10 --single-device --hop-prefix 2A01:4F8:1:2::/64 --hop-ports 20000-20099
    expect_grep '^hop_prefix=2a01:4f8:1:2::/64$' "$settings"
    expect_grep '^hop_ports=20000-20099$' "$settings"
    expect_grep 'open UDP 20000-20099 in your provider' "$env/err"
    # This relay build offers hopping: the unit carries both.
    expect_grep ' -hop-prefix 2a01:4f8:1:2::/64( |$)' "$unit"
    expect_grep ' -hop-ports 20000-20099( |$)' "$unit"
    expect_no_grep 'does not offer endpoint hopping yet' "$env/err"
    : >"$STUB_LOG"
    STUB_IPV6_GLOBAL="2a01:4f8:1:2::77 2a01:4f8:9::1" expect_status 0 ctl firewall-up
    expect_grep '^ip -6 route replace local 2a01:4f8:1:2::/64 dev lo$' "$STUB_LOG"
    expect_grep '^iptables -w -t nat -A CUVEN-HOP -p udp --dport 20000:20099 -m addrtype --dst-type LOCAL ! -i wg-cuven -j REDIRECT --to-ports 443$' "$STUB_LOG"
    expect_grep '^iptables -w -t mangle -A CUVEN-HOP-NEW -p udp --dport 20000:20099 -m conntrack --ctstate NEW -m addrtype --dst-type LOCAL ! -i wg-cuven -m u32 ' "$STUB_LOG"
    expect_grep '^ip6tables -w -t mangle -A CUVEN-HOP-NEW ! -d 2a01:4f8:1:2::/64 -j RETURN$' "$STUB_LOG"
    # The host's own address inside the prefix is exempt; one outside it needs no rule.
    expect_grep '^ip6tables -w -t mangle -A CUVEN-HOP-NEW -d 2a01:4f8:1:2::77 -j RETURN$' "$STUB_LOG"
    expect_no_grep 'CUVEN-HOP-NEW -d 2a01:4f8:9::1' "$STUB_LOG"
    expect_grep '^ip6tables -w -t mangle -A CUVEN-HOP-NEW -p tcp -m conntrack --ctstate NEW,INVALID -m addrtype --dst-type LOCAL ! -i wg-cuven -j DROP$' "$STUB_LOG"
    expect_grep '^ip6tables -w -t mangle -A CUVEN-HOP-NEW -p icmpv6 --icmpv6-type echo-request -m conntrack --ctstate NEW,INVALID ' "$STUB_LOG"
    expect_no_grep ' -t raw -A ' "$STUB_LOG"
    # The tunnel's own rules come first.
    local tunnel hop
    tunnel=$(grep -n 'CUVEN-INPUT -p udp --dport 51820' "$STUB_LOG" | head -n 1 | cut -d: -f1)
    hop=$(grep -n 'CUVEN-HOP -p udp' "$STUB_LOG" | head -n 1 | cut -d: -f1)
    ((tunnel < hop)) || fail "hop rules before the tunnel's own"
    # The settings keep the hop across an upgrade; --no-hop removes it and its route.
    expect_status 0 install_cuven
    expect_grep '^hop_ports=20000-20099$' "$settings"
    : >"$STUB_LOG"
    expect_status 0 install_cuven --no-hop
    expect_grep '^hop_prefix=$' "$settings"
    expect_grep '^ip -6 route del local 2a01:4f8:1:2::/64 dev lo$' "$STUB_LOG"
    expect_no_grep 'CUVEN-HOP -p udp' "$STUB_LOG"
    # A relay build without the hop flags sets up the system part and says when the relay will offer it.
    old_relay
    expect_status 0 install_old --hop-ports 20000-20099
    expect_grep 'does not offer endpoint hopping yet' "$env/err"
    expect_no_grep 'hop-ports' "$unit"
    expect_grep '^hop_ports=20000-20099$' "$settings"
    # Documentation and other special prefixes are refused as the relay's -hop-prefix refuses them.
    local special
    for special in 2001:db8:1:2::/64 2002:c000:204:1::/64 fd00:1:2:3::/64 fe80:0:0:1::/64 3fff:0:1:2::/64 \
        3fff:fff:1:2::/64 2001:0:1:2::/64 2001:1ff:1:2::/64; do
        expect_status 2 install_cuven --hop-prefix "$special"
        expect_grep 'is not a global unicast IPv6 /64 outside private and special ranges' "$env/err"
    done
    # The boundaries the relay accepts.
    expect_status 0 install_cuven --hop-prefix 3fff:1000:1:2::/64
    expect_status 0 install_cuven --hop-prefix 2001:200:1:2::/64
    # A stored prefix the relay now refuses turns hopping off instead of writing a unit that cannot start.
    sed -i 's|^hop_prefix=.*|hop_prefix=3fff:0:1:2::/64|' "$settings"
    expect_status 0 install_cuven
    expect_grep 'the stored hop prefix 3fff:0:1:2::/64 is one the relay refuses' "$env/err"
    expect_grep '^hop_prefix=$' "$settings"
    expect_grep '^hop_ports=$' "$settings"
    expect_no_grep 'hop-prefix\|hop-ports' "$unit"
    # A prefix that holds this server's own address is refused.
    STUB_IPV6_GLOBAL="2a01:4f8:5:6::10" expect_status 1 install_cuven --hop-prefix 2a01:4f8:5:6::/64
    expect_grep 'holds this server' "$env/err"
    local args
    for args in "--hop-ports 50000-51820" "--hop-ports 52000-51000" "--hop-ports 100-200" "--hop-ports 20000-30000" \
        "--hop-prefix 2001:db8::/48" "--hop-prefix 2a01:4f8:1:2::1/64" "--no-hop --hop-ports 20000-20010"; do
        # shellcheck disable=SC2086 # The arguments are split on purpose.
        expect_status 2 install_cuven $args
    done
    expect_status 1 install_cuven --port 20005 --hop-ports 20000-20010

    # --domain and hopping: the relay refuses -acme-domain with -hop-*, so the installer refuses the combination
    # before any change, whichever side is new; a stored combination (from before this check) drops hopping.
    new_env hop-domain
    unit=$root/etc/systemd/system/cuven-relay.service settings=$root/etc/cuven/cuven.conf
    expect_status 2 install_cuven --domain relay.example.com --single-device --hop-ports 20000-20099
    expect_grep 'endpoint hopping needs a self-signed certificate' "$env/err"
    [[ ! -e $settings ]] || fail "a refused --domain with hopping wrote settings"
    expect_status 0 install_cuven --host 203.0.113.10 --single-device --hop-ports 20000-20099
    local before
    before=$(sha256sum <"$settings")
    expect_status 2 install_cuven --domain relay.example.com
    expect_grep 'endpoint hopping needs a self-signed certificate' "$env/err"
    expect_eq "$(sha256sum <"$settings")" "$before" "settings after a refused --domain"
    expect_status 0 install_cuven --domain relay.example.com --no-hop
    expect_grep '^hop_ports=$' "$settings"
    expect_status 2 install_cuven --hop-prefix 2a01:4f8:1:2::/64
    expect_grep 'endpoint hopping needs a self-signed certificate' "$env/err"
    sed -i 's|^hop_ports=.*|hop_ports=20000-20099|' "$settings"
    expect_status 0 install_cuven
    expect_grep 'endpoint hopping does not work with --domain relay.example.com' "$env/err"
    expect_grep '^hop_ports=$' "$settings"
    expect_no_grep 'hop-ports\|hop-prefix' "$unit"
    expect_grep 'acme-domain' "$unit"
}

# --r2-host records the R2 bucket's hostname for endpoint bulletins; the app
# source stays GitHub (owner decision 5).
test_r2() {
    new_env r2
    local settings=$root/etc/cuven/cuven.conf
    expect_status 0 install_cuven --host 203.0.113.10 --single-device --r2-host Bulletins.Example.com
    expect_grep '^r2_host=bulletins.example.com$' "$settings"
    expect_grep 'keeps loading modules from GitHub' "$env/err"
    expect_status 0 install_cuven --no-r2
    expect_grep '^r2_host=$' "$settings"
    expect_status 2 install_cuven --r2-host 'bad host'
}

# --pq-psk turns the rotation on (on by default for a new install; refused while
# PQ_PSK_GATE is 0). Turning it off restores the configured pre-shared keys, so no device stays
# locked out on a rotated key. The helper unit keeps its tmpfs directory.
test_pq_psk() {
    new_env pq-psk
    local unit=$root/etc/systemd/system/cuven-relay.service settings=$root/etc/cuven/cuven.conf
    # With the gate at 0 (a copy of the installer), --pq-psk is refused and an
    # earlier pq_psk=1 is turned off.
    local gated=$env/cuven-install-gated.sh
    sed 's/^PQ_PSK_GATE=1$/PQ_PSK_GATE=0/' "$vps/cuven-install.sh" >"$gated"
    grep -q '^PQ_PSK_GATE=0$' "$gated" || fail "the installer has no PQ_PSK_GATE=1 line"
    expect_status 1 bash "$gated" --binary "$relay" --cuvenctl "$vps/cuvenctl" --yes --no-domain --host 203.0.113.10 \
        --single-device --pq-psk
    expect_grep '尚未通过形式化验证与故障注入测试' "$env/err"
    # A new install turns it on (built into the clients); --no-pq-psk turns it off, and a rerun keeps that.
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    expect_grep '^pq_psk=1$' "$settings"
    expect_grep ' -pq-psk-rotation -pq-psk-socket /run/cuven-enroll.sock' "$unit"
    expect_status 0 install_cuven --no-pq-psk
    expect_grep '^pq_psk=0$' "$settings"
    expect_no_grep 'pq-psk-rotation' "$unit"
    expect_status 0 install_cuven
    expect_grep '^pq_psk=0$' "$settings"
    # --pq-psk turns it on and is kept by later runs.
    expect_status 0 install_cuven --pq-psk
    expect_grep '^pq_psk=1$' "$settings"
    expect_grep ' -pq-psk-rotation -pq-psk-socket /run/cuven-enroll.sock' "$unit"
    expect_status 0 install_cuven
    expect_grep ' -pq-psk-rotation ' "$unit"
    : >"$STUB_LOG"
    expect_status 0 bash "$gated" --binary "$relay" --cuvenctl "$vps/cuvenctl" --yes
    expect_grep 'turned off until it passes its gates' "$env/err"
    expect_grep '^pq_psk=0$' "$settings"
    expect_grep '^wg syncconf wg-cuven /proc/self/fd/3$' "$STUB_LOG"
    expect_grep '^RuntimeDirectory=cuven-pq$' "$root/etc/systemd/system/cuven-enroll@.service"
    # D17-A1h: neither the relay nor the root helper may leave a core dump.
    expect_grep '^LimitCORE=0$' "$root/etc/systemd/system/cuven-enroll@.service"
    expect_grep '^LimitCORE=0$' "$unit"
    # --no-pq-psk turns it off and restores the keys.
    sed -i 's/^pq_psk=0$/pq_psk=1/' "$settings"
    local peers_before
    peers_before=$(<"$STUB_STATE/peers")
    : >"$STUB_LOG"
    expect_status 0 install_cuven --no-pq-psk
    expect_grep '^pq_psk=0$' "$settings"
    expect_no_grep 'pq-psk-rotation' "$unit"
    expect_grep '^wg syncconf wg-cuven /proc/self/fd/3$' "$STUB_LOG"
    expect_grep '^wg-quick strip wg-cuven$' "$STUB_LOG"
    [[ $(<"$STUB_STATE/peers") == "$peers_before" ]] || fail "restoring the keys changed the peers"
    # A failed strip never reaches syncconf (an empty configuration would drop every peer): wg-quick restarts.
    sed -i 's/^pq_psk=0$/pq_psk=1/' "$settings"
    touch "$STUB_STATE/strip-fails"
    : >"$STUB_LOG"
    expect_status 0 install_cuven --no-pq-psk
    rm -f "$STUB_STATE/strip-fails"
    expect_no_grep '^wg syncconf' "$STUB_LOG"
    expect_grep '^systemctl restart wg-quick@wg-cuven.service$' "$STUB_LOG"
    [[ $(<"$STUB_STATE/peers") == "$peers_before" ]] || fail "the restart changed the peers"
    # Without a rotation to undo, nothing is synced.
    : >"$STUB_LOG"
    expect_status 0 install_cuven --no-pq-psk
    expect_no_grep '^wg syncconf' "$STUB_LOG"
    expect_status 2 install_cuven --pq-psk --no-pq-psk
    # The persona escape hatch is recorded; a relay without the flag only warns.
    expect_status 0 install_cuven --no-server-persona
    expect_grep '^no_server_persona=1$' "$settings"
    expect_status 0 install_cuven --server-persona
    expect_grep '^no_server_persona=0$' "$settings"
    expect_no_grep 'server-persona' "$unit"
}

# ---- multi-device codes ------------------------------------------------------

# check_enroll_units checks the enrollment helper's units and the wg-quick
# drop-in for boot recovery.
check_enroll_units() {
    local socket=$root/etc/systemd/system/cuven-enroll.socket service=$root/etc/systemd/system/cuven-enroll@.service
    local dropin=$root/etc/systemd/system/wg-quick@wg-cuven.service.d/cuven-recover.conf setting
    expect_mode "$socket" 644
    expect_mode "$service" 644
    for setting in ListenStream=/run/cuven-enroll.sock SocketUser=root SocketGroup=cuven-relay SocketMode=0660 \
        Accept=yes MaxConnections=4 RemoveOnStop=yes WantedBy=sockets.target; do
        grep -qxF "$setting" "$socket" || fail "the socket unit lacks $setting"
    done
    for setting in 'ExecStart=/usr/local/bin/cuven-wg-relay -enroll-helper' StandardInput=socket StandardOutput=socket \
        StandardError=journal User=root 'CapabilityBoundingSet=CAP_NET_ADMIN CAP_CHOWN' \
        'ReadWritePaths=-/etc/cuven -/etc/wireguard' 'RestrictAddressFamilies=AF_UNIX AF_NETLINK' IPAddressDeny=any \
        NoNewPrivileges=yes ProtectSystem=strict RuntimeMaxSec=20 CollectMode=inactive-or-failed UMask=0077 \
        'Description=Cuven Solomon device enrollment helper' SystemCallFilter=@system-service; do
        grep -qxF "$setting" "$service" || fail "the helper unit lacks $setting"
    done
    expect_no_grep 'CAP_DAC_READ_SEARCH' "$service"
    grep -qxF 'ExecStartPre=-/usr/local/bin/cuven-wg-relay -enroll-admin recover' "$dropin" ||
        fail "the wg-quick drop-in lacks the recovery"
}

# check_enroll_payload decodes a multi-device code and compares it with the
# server state. It sets PAYLOAD_JSON.
check_enroll_payload() {
    local payload=$1 name=$2
    [[ $payload =~ ^CUVEN1:[A-Za-z0-9_-]+$ ]] || fail "malformed payload"
    ((${#payload} <= 400)) || fail "the code is longer than 400 characters"
    PAYLOAD_JSON=$(decode "$payload")
    expect_eq "$(field "$PAYLOAD_JSON" v)" 1 "payload v"
    expect_eq "$(field "$PAYLOAD_JSON" t)" enroll "payload t"
    expect_eq "$(field "$PAYLOAD_JSON" n)" "$name" "payload n"
    expect_eq "$(field "$PAYLOAD_JSON" p)" 443 "payload p"
    expect_eq "$(field "$PAYLOAD_JSON" pk)" \
        "$(conf_value "$root/etc/wireguard/wg-cuven.conf" PrivateKey | wg pubkey)" "payload pk"
    awk -F '\t' -v n="$name" -v k="$(field "$PAYLOAD_JSON" k)" '$1 == n && $7 == k { f = 1 } END { exit !f }' \
        "$root/etc/cuven/codes" || fail "codes lacks $name with the payload's secret"
    grep -q " # $name\$" "$root/etc/cuven/enroll-keys" || fail "enroll-keys lacks the key of $name"
    if grep -rqF -- "$(field "$PAYLOAD_JSON" k)" "$root/etc/cuven/enroll-keys" "$root/var" "$STUB_LOG"; then
        fail "the code secret is outside the codes file"
    fi
}

# code_window prints the seconds between a code's creation and the end of its
# window, or "-".
code_window() {
    local until created
    IFS=$'\t' read -r _ _ _ _ until created _ < <(awk -F '\t' -v n="$1" '$1 == n' "$root/etc/cuven/codes")
    if [[ $until == - ]]; then
        printf -- '-\n'
        return
    fi
    printf '%s\n' "$(($(date -u -d "$until" +%s) - $(date -u -d "$created" +%s)))"
}

# seed_device adds a device of code $1 the way the enrollment helper does and
# prints its name.
seed_device() {
    local code=$1 used k name n=2 private public file
    used=$(awk -F '\t' -v c="$code" '$1 == c { print $4 }' "$root/etc/cuven/codes")
    k=$((used + 1))
    while awk -F '\t' -v n="$code.$k" '$1 == n { f = 1 } END { exit !f }' "$root/etc/cuven/clients"; do
        k=$((k + 1))
    done
    name=$code.$k
    while grep -q $'\t'"10\\.66\\.66\\.$n"$'\t' "$root/etc/cuven/clients"; do
        n=$((n + 1))
    done
    private=$(wg genkey)
    public=$(wg pubkey <<<"$private")
    printf '\n[Peer]\n# Client = %s\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.66.66.%s/32\n' \
        "$name" "$public" "$(wg genpsk)" "$n" >>"$root/etc/wireguard/wg-cuven.conf"
    printf '%s\t%s\t10.66.66.%s\t-\t2026-11-30T18:41:11Z\t%s\tiPhone\n' "$name" "$public" "$n" "$code" \
        >>"$root/etc/cuven/clients"
    printf '%s # %s\n' "$("$relay" -generate-key)" "$name" >>"$root/etc/cuven/relay-keys"
    printf '%s\t10.66.66.%s/32\n' "$public" "$n" >>"$STUB_STATE/peers"
    file=$root/etc/cuven/codes
    awk -F '\t' -v OFS='\t' -v c="$code" '$1 == c { $4 = $4 + 1 } 1' "$file" >"$env/codes.new"
    cat "$env/codes.new" >"$file"
    printf '%s\n' "$name"
}

device_key() {
    awk -F '\t' -v n="$1" '$1 == n { print $2 }' "$root/etc/cuven/clients"
}

# decode_rome prints the JSON of a ROME1 link.
decode_rome() {
    local text=${1#ROME1:}
    text=$(printf '%s' "$text" | tr '_-' '/+')
    case $((${#text} % 4)) in
    2) text+='==' ;;
    3) text+='=' ;;
    esac
    printf '%s' "$text" | base64 -d
}

# expect_2in1 checks that the QR input holds a 2-in-1 code named $1 whose "r"
# is the stored link of that code's own Rome user, and that the QR code fits.
expect_2in1() {
    local payload json link users=$root/etc/cuven/rome-users
    payload=$(cat "$STUB_STATE/qr-input")
    [[ $payload == CUVEN1:* ]] || fail "the QR code holds $payload"
    # QR fits: the payload decoder's limit, inside a version-40 L code's 2953 bytes.
    ((${#payload} <= 2048)) || fail "the 2-in-1 code has ${#payload} bytes"
    json=$(decode "$payload")
    expect_eq "$(field "$json" t)" enroll "code kind"
    expect_eq "$(field "$json" n)" "$1" "code name"
    link=$(field "$json" r)
    [[ $link == ROME1:* ]] || fail "the code has no Rome link: $json"
    expect_eq "$link" "$(cat "$root/etc/cuven/rome-links/$1")" "stored link of $1"
    expect_eq "$(field "$(decode_rome "$link")" n)" "$1" "Rome user name"
    expect_eq "$(grep -c "# $1\$" "$users")" 1 "Rome users named $1"
    expect_eq "$(grep "# $1\$" "$users" | cut -d ' ' -f 1)" "$(field "$(decode_rome "$link")" u)" "key ID of $1"
    expect_mode "$root/etc/cuven/rome-links/$1" 600
}

test_rome_2in1() {
    new_env rome-2in1
    export CUVEN_ROME_NEW_DEFAULT=1
    local unit=$root/etc/systemd/system/cuven-relay.service users=$root/etc/cuven/rome-users conf=$root/etc/cuven/cuven.conf
    # A fresh install serves both, and its first code is 2-in-1 with its own Rome user (no extra user home).
    expect_status 0 install_cuven --host 203.0.113.10 --name family
    # Rome 0-RTT is off unless asked (DESIGN20: one replayable flight per ticket).
    expect_grep '^ExecStart=/usr/local/bin/cuven-wg-relay .* -rome-users /etc/cuven/rome-users$' "$unit"
    expect_grep '^rome=1$' "$conf"
    expect_grep '^rome_offered=1$' "$conf"
    expect_grep '^rome_0rtt=0$' "$conf"
    expect_2in1 family
    expect_eq "$(grep -cv '^#' "$users")" 1 "Rome users after a fresh install"
    expect_mode "$root/etc/cuven/rome-links" 700
    expect_grep '^OnCalendar=\*:0/5$' "$root/etc/systemd/system/cuven-rome-sweep.timer"
    expect_grep '^ExecStart=/usr/local/sbin/cuvenctl rome sweep$' "$root/etc/systemd/system/cuven-rome-sweep.service"
    expect_grep 'enable --now cuven-rome-sweep.timer' "$STUB_LOG"
    expect_grep 'sets up both Cuven Solomon and Cuven Rome' "$env/err"
    expect_grep 'older than the 2-in-1 code reject its QR code \(unknown key "r"\)' "$env/err"
    expect_no_grep 'ROME1:|CUVEN1:' "$env/out"
    expect_no_grep 'ROME1:|CUVEN1:' "$env/err"
    # The relay confirmed the users file.
    grep -q " rome-users=$(sha256sum <"$users" | cut -d ' ' -f 1) " "$root/var/lib/cuven-relay/reload-status" ||
        fail "the reload status does not hold the users file's digest"

    # --rome-0rtt opts in, and a plain re-run keeps the choice.
    expect_status 0 install_cuven --rome-0rtt
    expect_grep ' -rome-users /etc/cuven/rome-users -rome-0rtt$' "$unit"
    expect_status 0 install_cuven
    expect_grep '^rome_0rtt=1$' "$conf"
    expect_status 0 install_cuven --no-rome-0rtt
    expect_grep '^rome_0rtt=0$' "$conf"
    # code show prints the same 2-in-1 code; --solomon-only and --rome-only one half.
    cp "$STUB_STATE/qr-input" "$env/first"
    expect_status 0 ctl code show family
    cmp -s "$env/first" "$STUB_STATE/qr-input" || fail "code show printed another 2-in-1 code"
    expect_status 0 ctl code show family --solomon-only --payload-only
    expect_no_grep '"r":' <(decode "$(cat "$env/out")")
    expect_eq "$(field "$(decode "$(cat "$env/out")")" n)" family "Solomon-only code"
    expect_status 0 ctl code show family --rome-only --payload-only
    expect_eq "$(cat "$env/out")" "$(cat "$root/etc/cuven/rome-links/family")" "--rome-only"
    expect_status 2 ctl code show family --rome-only --solomon-only

    # A 2-in-1 code over 2048 characters is refused, never truncated (a hand-made link with every field at
    # its largest stands in for the code's own; servers write at most about 1450).
    local hosts='' sni name json_link i
    for i in 1 2 3 4 5 6 7 8; do hosts+="${hosts:+,}\"2001:db8:ffff:ffff:ffff:ffff:ffff:fff$i\""; done
    sni=$(printf 'a%.0s' {1..62}).$(printf 'b%.0s' {1..62}).$(printf 'c%.0s' {1..62}).$(printf 'd%.0s' {1..63})
    name=$(printf '长%.0s' {1..64})
    json_link="{\"v\":1,\"t\":\"rome\",\"n\":\"$name\",\"h\":[$hosts],\"p\":65535,\"sni\":\"$sni\",\"pin\":\"$(printf 'ab%.0s' {1..32})\",\"u\":\"oKGio6SlpqeoqaqrrK2urw\",\"k\":\"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA\",\"spk\":\"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk\",\"c\":1}"
    cp "$root/etc/cuven/rome-links/family" "$env/family-link"
    printf 'ROME1:%s\n' "$(printf '%s' "$json_link" | base64 -w0 | tr '+/' '-_' | tr -d '=')" >"$root/etc/cuven/rome-links/family"
    : >"$STUB_STATE/qr-input"
    expect_status 1 ctl code show family
    expect_grep 'would be longer than 2048 characters; show one half with --solomon-only or --rome-only' "$env/err"
    [[ ! -s $STUB_STATE/qr-input ]] || fail "an oversize code was printed"
    expect_status 0 ctl code show family --solomon-only --payload-only
    cp "$env/family-link" "$root/etc/cuven/rome-links/family"

    # code add: 2-in-1 by default; --solomon-only adds no Rome user.
    expect_status 0 ctl code add office --max 2
    expect_2in1 office
    expect_status 0 ctl code add guest --solomon-only --payload-only
    expect_no_grep '"r":' <(decode "$(cat "$env/out")")
    [[ ! -e $root/etc/cuven/rome-links/guest ]] || fail "--solomon-only stored a link"
    expect_no_grep '# guest$' "$users"
    # A later code show gives guest its Rome user.
    expect_status 0 ctl code show guest
    expect_2in1 guest

    # Revoking a code removes its Rome user and link; the others stay.
    expect_status 0 ctl code revoke office --yes
    expect_no_grep '# office$' "$users"
    [[ ! -e $root/etc/cuven/rome-links/office ]] || fail "code revoke kept the link"
    expect_grep 'Removed Rome user office' "$env/err"
    expect_grep '# family$' "$users"
    grep -q " rome-users=$(sha256sum <"$users" | cut -d ' ' -f 1) " "$root/var/lib/cuven-relay/reload-status" ||
        fail "the relay did not take up the removal"

    # Past its window, rome sweep suspends the code's Rome user; code open resumes it.
    sed -i -E 's/^(guest\t[a-z]+\t[0-9]+\t[0-9]+\t)[^\t]+/\12020-01-01T00:00:00Z/' "$root/etc/cuven/codes"
    expect_status 0 ctl rome sweep
    expect_grep '^[^#].* disabled # guest$' "$users"
    expect_no_grep 'disabled # family$' "$users"
    expect_status 0 ctl rome sweep
    expect_eq "$(cat "$env/err")" "" "a second sweep"
    # A code past its window that has no Rome user gets none.
    expect_status 0 ctl code add late --expires 1h --payload-only --solomon-only
    sed -i -E 's/^(late\t[a-z]+\t[0-9]+\t[0-9]+\t)[^\t]+/\12020-01-01T00:00:00Z/' "$root/etc/cuven/codes"
    expect_status 0 ctl code show late --payload-only
    expect_grep 'past its window' "$env/err"
    expect_no_grep '# late$' "$users"
    expect_status 0 ctl code open guest --expires 1d
    expect_no_grep 'disabled # guest$' "$users"
    expect_grep 'can connect again' "$env/err"

    # --no-rome on a fresh install serves Solomon only.
    new_env rome-2in1-off
    export CUVEN_ROME_NEW_DEFAULT=1
    expect_status 0 install_cuven --host 203.0.113.10 --no-rome
    expect_no_grep ' -rome-' "$root/etc/systemd/system/cuven-relay.service"
    expect_grep '^rome=0$' "$root/etc/cuven/cuven.conf"
    expect_no_grep '"r":' <(decode "$(cat "$STUB_STATE/qr-input")")
    [[ ! -e $root/etc/systemd/system/cuven-rome-sweep.timer ]] || fail "a sweep timer without Rome"
    # Uninstall removes the links and the timer.
    new_env rome-2in1-uninstall
    export CUVEN_ROME_NEW_DEFAULT=1
    expect_status 0 install_cuven --host 203.0.113.10
    expect_status 0 ctl uninstall --yes
    [[ ! -e $root/etc/cuven && ! -e $root/etc/systemd/system/cuven-rome-sweep.timer ]] || fail "uninstall left Rome's links or timer"
}

test_rome_upgrade_offer() {
    new_env rome-offer
    local conf=$root/etc/cuven/cuven.conf users=$root/etc/cuven/rome-users
    # An install from before the default, without Rome.
    CUVEN_ROME_NEW_DEFAULT=0 expect_status 0 install_cuven --host 203.0.113.10
    expect_grep '^rome=0$' "$conf"
    # With --yes (install_cuven passes it, as cuvenctl upgrade does) Rome is not turned on, and not marked asked.
    export CUVEN_ROME_NEW_DEFAULT=1
    expect_status 0 install_cuven
    expect_grep 'Cuven Rome is available: re-run with --rome' "$env/err"
    expect_grep '^rome=0$' "$conf"
    expect_grep '^rome_offered=0$' "$conf"
    expect_no_grep ' -rome-' "$root/etc/systemd/system/cuven-relay.service"
    # --rome turns it on.
    expect_status 0 install_cuven --rome
    expect_grep '^rome=1$' "$conf"
    expect_grep '^rome_offered=1$' "$conf"
    expect_grep ' -rome-users /etc/cuven/rome-users$' "$root/etc/systemd/system/cuven-relay.service"
    expect_grep '^rome_0rtt=0$' "$conf"
    expect_grep 'cuvenctl code show NAME prints its 2-in-1 QR code' "$env/err"
    [[ ! -s $users ]] || expect_no_grep '^[^#]' "$users"
    # The existing code gets its Rome user when it is next shown.
    expect_status 0 ctl code show home
    expect_2in1 home
    # --no-rome turns it off, and a later run does not ask again.
    expect_status 0 install_cuven --no-rome
    expect_grep '^rome=0$' "$conf"
    [[ ! -e $root/etc/systemd/system/cuven-rome-sweep.timer ]] || fail "--no-rome kept the sweep timer"
    expect_status 0 install_cuven
    expect_grep '^rome=0$' "$conf"
    expect_no_grep 'Also serve Cuven Rome' "$env/err"
    # With Rome off, code show prints a Solomon-only code and says why.
    expect_status 0 ctl code show home --payload-only
    expect_no_grep '"r":' <(decode "$(cat "$env/out")")
    # Revoking it still removes its (now unused) Rome user.
    expect_status 0 ctl code revoke home --yes
    expect_no_grep '# home$' "$users"
    [[ ! -e $root/etc/cuven/rome-links/home ]] || fail "code revoke kept the link with Rome off"
    # Without a terminal and without --yes nothing is asked or stored.
    new_env rome-offer-notty
    CUVEN_ROME_NEW_DEFAULT=0 expect_status 0 install_cuven --host 203.0.113.10
    CUVEN_ROME_NEW_DEFAULT=1 expect_status 0 setsid bash "$vps/cuven-install.sh" --binary "$relay" --cuvenctl "$vps/cuvenctl"
    expect_grep '^rome=0$' "$root/etc/cuven/cuven.conf"
    expect_grep '^rome_offered=0$' "$root/etc/cuven/cuven.conf"
}

test_rome() {
    new_env rome
    local unit=$root/etc/systemd/system/cuven-relay.service users=$root/etc/cuven/rome-users link json line
    # Without --rome nothing of Rome is set up.
    expect_status 0 install_cuven --host 203.0.113.10
    expect_no_grep ' -rome-' "$unit"
    expect_grep '^RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX$' "$unit"
    expect_grep '^rome=0$' "$root/etc/cuven/cuven.conf"
    [[ ! -e $users ]] || fail "a Rome users file without --rome"
    expect_status 1 ctl rome list
    expect_grep 'Cuven Rome is off on this server' "$env/err"

    # --rome adds the users file, the relay flags and a first user, whose link is shown once as a QR code.
    : >"$STUB_LOG"
    expect_status 0 install_cuven --rome
    expect_grep '^ExecStart=/usr/local/bin/cuven-wg-relay .* -rome-users /etc/cuven/rome-users$' "$unit"
    # Rome's egress check reads the host's addresses over netlink.
    expect_grep '^RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK$' "$unit"
    expect_grep '^rome=1$' "$root/etc/cuven/cuven.conf"
    expect_grep '^rome_0rtt=0$' "$root/etc/cuven/cuven.conf"
    expect_grep '^rome_turbo_mbps=0$' "$root/etc/cuven/cuven.conf"
    expect_mode "$users" 640
    expect_grep '^chown root:cuven-relay .*/etc/cuven/rome-users$' "$STUB_LOG"
    expect_grep '^Rome user home$' "$env/err"
    expect_grep '^Cuven Rome: on the same ports, 1 user\(s\), no turbo, no 0-RTT\.' "$env/err"
    link=$(cat "$STUB_STATE/qr-input")
    [[ $link == ROME1:* ]] || fail "the QR code holds $link"
    expect_no_grep 'ROME1:' "$env/out"
    expect_no_grep 'ROME1:' "$env/err"
    json=$(decode_rome "$link")
    expect_eq "$(field "$json" n)" home "link name"
    expect_eq "$(field "$json" pin)" "$("$relay" -print-pin -tls-cert "$root/etc/cuven/tls/cert.pem")" "link pin"
    grep -q '"h":\["203.0.113.10"\]' <<<"$json" || fail "link hosts: $json"
    expect_eq "$(field "$json" p)" 443 "link port"
    line=$(grep '# home$' "$users")
    expect_eq "${line%% *}" "$(field "$json" u)" "key ID in the users file"
    expect_no_secrets "$(field "$json" k)"
    # The relay confirmed the users file.
    grep -q " rome-users=$(sha256sum <"$users" | cut -d ' ' -f 1) " "$root/var/lib/cuven-relay/reload-status" ||
        fail "the reload status does not hold the users file's digest"

    expect_status 0 ctl rome add laptop --payload-only --rate 50 --turbo 100 --sessions 2
    expect_eq "$(wc -l <"$env/out")" 1 "--payload-only output lines"
    json=$(decode_rome "$(cat "$env/out")")
    expect_eq "$(field "$json" n)" laptop "link name"
    expect_grep ' sessions=2 rate=6250000 turbo=12500000 # laptop$' "$users"
    expect_grep 'the server offers no turbo' "$env/err"
    expect_grep 'private key of Rome user laptop' "$env/err"
    expect_no_secrets "$(field "$json" k)"
    expect_status 1 ctl rome add laptop
    expect_grep 'already exists' "$env/err"
    local bad
    for bad in "" "bad/name" "x --rate 0" "x --rate 100001" "x --turbo x" "x --sessions 65" "x --sessions 0" \
        "x --show-text --payload-only" "x y" "x --frobnicate" "x --rate"; do
        # shellcheck disable=SC2086 # The arguments are split on purpose.
        expect_status 2 ctl rome add $bad
    done
    expect_status 2 ctl rome
    expect_status 2 ctl rome frobnicate
    expect_status 2 ctl rome remove
    expect_status 1 ctl rome remove nobody
    expect_grep 'no Rome user named nobody' "$env/err"

    expect_status 0 ctl rome list
    expect_grep '^Rome users: 2 \(server turbo: none\)$' "$env/out"
    expect_grep '^  home +active +sessions 4 +rate - +turbo - +key [A-Za-z0-9_-]{22}$' "$env/out"
    expect_grep '^  laptop +active +sessions 2 +rate 50 Mbit/s +turbo 100 Mbit/s +key ' "$env/out"
    expect_status 0 ctl rome disable laptop
    expect_grep ' turbo=12500000 disabled # laptop$' "$users"
    expect_status 0 ctl rome list
    expect_grep '^  laptop +disabled ' "$env/out"
    expect_status 0 ctl rome enable laptop
    expect_grep ' turbo=12500000 # laptop$' "$users"
    expect_status 0 ctl status
    expect_grep '^Cuven Rome: on, 2 user\(s\), turbo off, 0-RTT off$' "$env/out"
    expect_status 0 ctl rome remove laptop
    expect_no_grep 'laptop' "$users"
    expect_grep 'its sessions ended' "$env/err"

    # Rome users keep the relay running without any code or client.
    expect_status 0 ctl code revoke home --yes
    expect_no_grep '^systemctl disable' "$STUB_LOG"
    [[ -e $STUB_STATE/active/cuven-relay.service ]] || fail "the relay stopped while a Rome user is left"
    # A Rome-only server turning Rome off has nothing left to serve: the relay
    # stops rather than keep serving Rome with its old flags; --rome brings it back.
    : >"$STUB_LOG"
    expect_status 0 install_cuven --no-rome
    expect_grep '^systemctl disable --now cuven-relay.service$' "$STUB_LOG"
    : >"$STUB_LOG"
    expect_status 0 install_cuven --rome
    expect_grep '^systemctl restart cuven-relay.service$' "$STUB_LOG"
    expect_status 0 ctl code revoke home --yes # the reinstall's first code: Rome-only again
    : >"$STUB_LOG"
    expect_status 0 ctl rome remove home
    expect_grep '^systemctl disable --now cuven-relay.service$' "$STUB_LOG"
    expect_grep 'no relay key, no code and no Rome user is left' "$env/err"

    # A turbo cap and no 0-RTT; Rome without users gets a first user again.
    expect_status 0 install_cuven --rome-turbo-mbps 200 --no-rome-0rtt
    expect_grep '^ExecStart=/usr/local/bin/cuven-wg-relay .* -rome-users /etc/cuven/rome-users -rome-turbo-max-mbps 200$' "$unit"
    expect_grep '^rome_turbo_mbps=200$' "$root/etc/cuven/cuven.conf"
    expect_grep '^Cuven Rome: on the same ports, 1 user\(s\), turbo up to 200 Mbit/s per user, no 0-RTT\.' "$env/err"
    expect_eq "$(grep -cv '^#' "$users")" 1 "Rome users after the reinstall"
    expect_status 0 ctl rome add fast --payload-only --turbo 300
    expect_grep 'cap of 200 Mbit/s is lower than --turbo 300' "$env/err"
    # An upgrade with users adds none.
    expect_status 0 install_cuven
    expect_eq "$(grep -cv '^#' "$users")" 2 "Rome users after the upgrade"

    # --no-rome keeps the users for later.
    expect_status 0 install_cuven --no-rome
    expect_no_grep ' -rome-' "$unit"
    expect_eq "$(grep -cv '^#' "$users")" 2 "Rome users kept"
    expect_status 1 ctl rome add x
    expect_grep 'Cuven Rome is off' "$env/err"
    # The name goes into the link's n: control and bidi characters are refused (the name is ASCII letters, digits,
    # '.', '_' and '-'), checked before Rome's state.
    expect_status 2 ctl rome add $'bad\x01name'
    expect_status 2 ctl rome add $'bad\u202ename'

    for bad in "--rome --no-rome" "--rome-0rtt --no-rome-0rtt" "--rome-turbo-mbps 100001" "--rome-turbo-mbps x" \
        "--rome-turbo-mbps" "--rome=1" "--no-rome=yes"; do
        # shellcheck disable=SC2086 # The options are split on purpose.
        expect_status 2 bash "$vps/cuven-install.sh" $bad
        expect_grep '^error: ' "$env/err"
    done

    # A relay build without Rome: asked for, it is refused before the configuration changes.
    new_env rome-old
    cat >"$env/relay-old" <<WRAP
#!/usr/bin/env bash
if [[ \${1:-} == -h ]]; then
    "$relay" -h 2>&1 | grep -Ev '^  -rome-' || true
    exit 0
fi
exec "$relay" "\$@"
WRAP
    chmod 755 "$env/relay-old"
    expect_status 1 bash "$vps/cuven-install.sh" --binary "$env/relay-old" --cuvenctl "$vps/cuvenctl" --yes --no-domain --host 203.0.113.10 --rome
    expect_grep 'this relay build has no Cuven Rome' "$env/err"
    [[ ! -e $root/etc/cuven/cuven.conf ]] || fail "the settings were written"
    [[ ! -e $root/usr/local/bin/cuven-wg-relay ]] || fail "the refused relay build was installed"
    # On an installed server the refusal leaves the installed relay as it was.
    expect_status 0 install_cuven --host 203.0.113.10 --rome
    expect_status 1 bash "$vps/cuven-install.sh" --binary "$env/relay-old" --cuvenctl "$vps/cuvenctl" --yes --rome
    cmp -s "$relay" "$root/usr/local/bin/cuven-wg-relay" || fail "a refused upgrade replaced the relay binary"

    # Entry/exit split: Rome's flows leave from the exit address too, and a build
    # that cannot do that is refused rather than leaving from the entry address.
    new_env rome-exit
    unit=$root/etc/systemd/system/cuven-relay.service
    export STUB_EXTRA_ADDRESS4=203.0.113.20
    expect_status 0 install_cuven --host 203.0.113.10 --exit-address 203.0.113.20 --rome
    expect_grep '^ExecStart=.* -exit-address 203\.0\.113\.20 .*-rome-exit4 203\.0\.113\.20( |$)' "$unit"
    expect_no_grep '-rome-exit6' "$unit"
    cat >"$env/relay-noexit" <<WRAP
#!/usr/bin/env bash
if [[ \${1:-} == -h ]]; then
    "$relay" -h 2>&1 | grep -Ev '^  -rome-exit' || true
    exit 0
fi
exec "$relay" "\$@"
WRAP
    chmod 755 "$env/relay-noexit"
    expect_status 1 bash "$vps/cuven-install.sh" --binary "$env/relay-noexit" --cuvenctl "$vps/cuvenctl" --yes
    expect_grep 'cannot send Cuven Rome.s flows from the exit address' "$env/err"
    cmp -s "$relay" "$root/usr/local/bin/cuven-wg-relay" || fail "a refused upgrade replaced the relay binary"
    unset STUB_EXTRA_ADDRESS4
}

# test_mirage: PROBE-1's installer side. A new domain install gets Mirage
# pass-through by default, with Caddy as the website origin; --no-mirage
# removes the origin; a bare IP never gets it; a relay build without the flag
# keeps the setting for later.
test_mirage() {
    new_env mirage
    local unit=$root/etc/systemd/system/cuven-relay.service origin=$root/etc/systemd/system/cuven-origin.service
    local settings=$root/etc/cuven/cuven.conf caddyfile=$root/etc/cuven-origin/Caddyfile
    cat >"$env/relay-mirage" <<WRAP
#!/usr/bin/env bash
if [[ \${1:-} == -h ]]; then
    "$relay" -h 2>&1 || true
    printf '  -mirage-origin-cert string\n'
    exit 0
fi
exec "$relay" "\$@"
WRAP
    chmod 755 "$env/relay-mirage"
    printf '#!/usr/bin/env bash\nexit 0\n' >"$env/bin/caddy"
    chmod 755 "$env/bin/caddy"
    local install=(bash "$vps/cuven-install.sh" --binary "$env/relay-mirage" --cuvenctl "$vps/cuvenctl" --yes)

    # A new install with a domain: on by default.
    : >"$STUB_LOG"
    expect_status 0 "${install[@]}" --host 203.0.113.10 --domain relay.example.com --single-device
    expect_grep '^mirage=1$' "$settings"
    # Compat by default (today's apps send no token): the origin runs, the relay only counts.
    expect_grep '^ExecStart=.* -mirage-origin 127\.0\.0\.1:8443 -twin-origin-private( |$)' "$unit"
    expect_no_grep ' -mirage strict' "$unit"
    expect_grep '^mirage_strict=0$' "$settings"
    expect_grep '^ExecStart=.*/caddy run --config /etc/cuven-origin/Caddyfile --adapter caddyfile$' "$origin"
    expect_grep '^DynamicUser=yes$' "$origin"
    expect_grep '^BindReadOnlyPaths=/etc/cuven-origin/empty:/srv/cuven-decoy$' "$origin"
    expect_grep '^https://relay\.example\.com:8443 \{$' "$caddyfile"
    expect_grep '^http://relay\.example\.com \{$' "$caddyfile"
    expect_grep 'header >Alt-Svc "h3=\\":443\\"; ma=2592000"' "$caddyfile"
    expect_grep '^systemctl restart cuven-origin\.service$' "$STUB_LOG"
    expect_grep 'Mirage pass-through \(experimental\)' "$env/err"
    # --mirage-strict splices, for apps that send the token; refused without --mirage.
    expect_status 0 "${install[@]}" --mirage-strict
    expect_grep '^ExecStart=.* -mirage-origin 127\.0\.0\.1:8443 -twin-origin-private -mirage strict( |$)' "$unit"
    expect_grep '^mirage_strict=1$' "$settings"
    # Rome cannot be served with strict (its token-less hellos would go to the origin): refused, and not offered.
    expect_status 1 "${install[@]}" --rome
    expect_grep 'cannot be served with --mirage-strict' "$env/err"
    CUVEN_ROME_NEW_DEFAULT=1 expect_status 0 "${install[@]}"
    expect_grep '^rome=0$' "$settings"
    expect_no_grep 'Also serve Cuven Rome' "$env/err"
    expect_status 0 "${install[@]}" --no-mirage-strict
    expect_no_grep ' -mirage strict' "$unit"

    # An upgrade keeps it; a decoy URL is proxied by the origin.
    expect_status 0 "${install[@]}" --decoy-url https://www.example.org
    expect_grep '^mirage=1$' "$settings"
    expect_grep 'reverse_proxy https://www\.example\.org \{' "$caddyfile"

    # --no-mirage removes the origin and the relay's flags.
    : >"$STUB_LOG"
    expect_status 0 "${install[@]}" --no-mirage
    expect_grep '^mirage=0$' "$settings"
    [[ ! -e $origin ]] || fail "the origin unit was kept after --no-mirage"
    [[ ! -e $caddyfile ]] || fail "the Caddyfile was kept after --no-mirage"
    expect_no_grep '-mirage-origin' "$unit"
    expect_grep '^systemctl disable --now cuven-origin\.service$' "$STUB_LOG"
    # An upgrade does not turn it back on.
    expect_status 0 "${install[@]}"
    expect_grep '^mirage=0$' "$settings"

    # A bare IP: never on its own, refused when asked for.
    new_env mirage-ip
    expect_status 1 install_cuven --host 203.0.113.10 --no-domain --single-device --mirage
    expect_grep '\-\-mirage needs --domain' "$env/err"
    expect_status 1 install_cuven --host 203.0.113.10 --no-domain --single-device --mirage-strict
    expect_grep '\-\-mirage-strict needs --mirage' "$env/err"
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    expect_grep '^mirage=0$' "$root/etc/cuven/cuven.conf"

    # A relay build without -mirage-origin-cert: kept for after an update, no origin yet.
    new_env mirage-old
    cat >"$env/relay-nomirage" <<WRAP
#!/usr/bin/env bash
if [[ \${1:-} == -h ]]; then
    "$relay" -h 2>&1 | grep -Ev '^  -mirage-origin-cert( |\$)' || true
    exit 0
fi
exec "$relay" "\$@"
WRAP
    chmod 755 "$env/relay-nomirage"
    expect_status 0 bash "$vps/cuven-install.sh" --binary "$env/relay-nomirage" --cuvenctl "$vps/cuvenctl" --yes \
        --host 203.0.113.10 --domain relay.example.com --single-device
    expect_grep '^mirage=1$' "$root/etc/cuven/cuven.conf"
    [[ ! -e $root/etc/systemd/system/cuven-origin.service ]] || fail "an origin without a relay that splices to it"
    expect_grep 'takes effect with a relay build that has -mirage-origin-cert' "$env/err"
}

test_installer_first_code() {
    new_env first-code
    expect_status 0 install_cuven --host 203.0.113.10
    expect_grep '^qrencode -t ANSIUTF8 -l L$' "$STUB_LOG"
    expect_grep '\[QR code\]' "$env/out"
    expect_no_grep 'CUVEN1:' "$env/out"
    expect_no_grep 'CUVEN1:' "$env/err"
    expect_no_grep 'CUVEN1:' "$STUB_LOG"
    expect_grep '^Multi-device code home: up to 5 devices; new devices can join until [0-9-]{10} [0-9:]{5} UTC\.$' "$env/err"
    expect_grep 'Every device that$' "$env/err"
    expect_grep '^Cuven Solomon is installed' "$env/err"
    check_enroll_payload "$(cat "$STUB_STATE/qr-input")" home
    expect_eq "$(field "$PAYLOAD_JSON" h)" 203.0.113.10 "payload h"
    expect_eq "$(field "$PAYLOAD_JSON" pin)" "$("$relay" -print-pin -tls-cert "$root/etc/cuven/tls/cert.pem")" "payload pin"
    expect_grep $'^home\topen\t5\t0\t' "$root/etc/cuven/codes"
    expect_eq "$(code_window home)" 604800 "default window"
    expect_eq "$(grep -cv '^#' "$root/etc/cuven/clients")" 0 "clients"
    # The code alone starts the relay.
    expect_grep '^systemctl start cuven-relay.service$' "$STUB_LOG"
    [[ -e $STUB_STATE/active/cuven-relay.service ]] || fail "the relay is not running for the code"
    expect_no_secrets "$(field "$PAYLOAD_JSON" k)"

    new_env first-code-options
    expect_status 0 install_cuven --host 203.0.113.10 --name family --devices 3 --expires 1h
    expect_grep $'^family\topen\t3\t0\t' "$root/etc/cuven/codes"
    expect_eq "$(code_window family)" 3600 "--expires 1h"
    check_enroll_payload "$(cat "$STUB_STATE/qr-input")" family

    new_env first-code-never
    expect_status 0 install_cuven --host 203.0.113.10 --expires never --devices 253
    expect_grep $'^home\topen\t253\t0\t-\t' "$root/etc/cuven/codes"

    new_env first-single
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    check_payload "$(cat "$STUB_STATE/qr-input")" iphone 10.66.66.2
    expect_eq "$(grep -cv '^#' "$root/etc/cuven/codes")" 0 "codes"

    local bad
    for bad in "--devices 0" "--devices 254" "--devices x" "--expires 0d" "--expires 366d" "--expires 8761h" \
        "--expires 1w" "--expires=" "--name fa.mily" "--name abcdefghijklmnopqrstuvwxy" "--single-device --devices 3" \
        "--single-device --expires 1d" "--single-device=1"; do
        # shellcheck disable=SC2086 # The options are split on purpose.
        expect_status 2 bash "$vps/cuven-install.sh" $bad
        expect_grep '^error: ' "$env/err"
    done
    expect_status 0 bash "$vps/cuven-install.sh" --help
    expect_grep 'Cuven Solomon' "$env/out"
    expect_grep '--single-device' "$env/out"
}

test_upgrade_creates_no_code() {
    new_env upgrade
    expect_status 0 install_cuven --host 203.0.113.10
    cp "$root/etc/cuven/codes" "$env/codes.before"
    : >"$STUB_LOG"
    expect_status 0 install_cuven
    cmp -s "$env/codes.before" "$root/etc/cuven/codes" || fail "an upgrade changed the codes"
    expect_grep 'nothing new was added' "$env/err"
    expect_no_grep '^qrencode' "$STUB_LOG"
    expect_grep '^systemctl restart cuven-relay.service$' "$STUB_LOG"
    # --name adds a new code on an upgrade; a name in use adds nothing.
    expect_status 0 install_cuven --name office --devices 2
    expect_grep $'^office\topen\t2\t0\t' "$root/etc/cuven/codes"
    : >"$STUB_LOG"
    expect_status 0 install_cuven --name office
    expect_grep 'office already exists' "$env/err"
    expect_no_grep '^qrencode' "$STUB_LOG"
    expect_eq "$(grep -cv '^#' "$root/etc/cuven/codes")" 2 "codes after upgrades"
}

test_codes() {
    new_env codes
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    local payload n
    : >"$STUB_LOG"
    expect_status 0 ctl code add family --max 3 --expires 2d --show-text
    expect_grep '\[QR code\]' "$env/out"
    payload=$(grep '^CUVEN1:' "$env/out")
    check_enroll_payload "$payload" family
    expect_eq "$(cat "$STUB_STATE/qr-input")" "$payload" "QR content"
    expect_grep '^Multi-device code family: up to 3 devices; new devices can join until ' "$env/err"
    expect_grep 'cuvenctl code close family$' "$env/err"
    expect_eq "$(code_window family)" 172800 "--expires 2d"
    # A key change reloads the running relay.
    expect_grep '^systemctl reload cuven-relay.service$' "$STUB_LOG"
    expect_no_grep '^systemctl (re)?start cuven-relay' "$STUB_LOG"

    : >"$STUB_LOG"
    expect_status 0 ctl code show family --payload-only
    expect_eq "$(cat "$env/out")" "$payload" "code show"
    expect_no_grep '^systemctl reload' "$STUB_LOG"

    expect_status 0 ctl list
    expect_grep '^CODE +STATE +DEVICES +NEW DEVICES UNTIL$' "$env/out"
    expect_grep '^family +open +0/3 +[0-9-]{10} [0-9:]{5} UTC$' "$env/out"
    expect_grep '^NAME +CODE +MODEL +IPV4 +IPV6 +ADDED +LATEST HANDSHAKE$' "$env/out"
    expect_grep '^iphone +- +- +10\.66\.66\.2 ' "$env/out"
    expect_status 0 ctl code list
    expect_grep '^family +open +0/3 ' "$env/out"
    expect_no_grep '^iphone' "$env/out"

    expect_status 0 ctl code close family
    expect_grep 'Code family is closed' "$env/err"
    expect_grep $'^family\tclosed\t3\t0\t' "$root/etc/cuven/codes"
    expect_status 0 ctl code list
    expect_grep '^family +closed +0/3 ' "$env/out"
    expect_status 0 ctl code open family --max 10 --expires never
    expect_grep $'^family\topen\t10\t0\t-\t' "$root/etc/cuven/codes"
    expect_grep 'new devices can join until the code is closed' "$env/err"
    expect_status 0 ctl code open family --max=4
    expect_grep $'^family\topen\t4\t0\t-\t' "$root/etc/cuven/codes"

    # Limits and argument errors.
    expect_status 1 ctl code open family --max 254
    expect_grep 'max must be from 1 to 253' "$env/err"
    expect_status 1 ctl code open family --max 0
    for n in 8761h 0d 366d 1w 0h; do
        expect_status 1 ctl code add x --expires "$n"
        expect_grep 'expires must be 1h to 8760h, 1d to 365d or never' "$env/err"
    done
    expect_status 0 ctl code add y --expires 8760h --payload-only
    expect_status 0 ctl code add z --expires 365d --payload-only
    expect_eq "$(code_window z)" 31536000 "--expires 365d"
    expect_status 2 ctl code add fa.mily
    expect_status 2 ctl code add abcdefghijklmnopqrstuvwxy
    expect_status 2 ctl code add
    expect_status 2 ctl code add a b
    expect_status 2 ctl code add a --frobnicate
    expect_status 2 ctl code add a --max
    expect_status 2 ctl code add a --show-text --payload-only
    expect_status 2 ctl code close a --max 3
    expect_status 2 ctl code revoke a --yes=1
    expect_status 2 ctl code
    expect_status 2 ctl code frobnicate
    expect_status 2 ctl code list extra
    expect_status 1 ctl code show nope
    expect_grep 'there is no code named nope \(see cuvenctl list\)' "$env/err"
    expect_status 1 ctl code close nope
    expect_grep 'there is no code named nope' "$env/err"

    # --max below the devices already added is refused.
    seed_device family >/dev/null
    seed_device family >/dev/null
    expect_status 1 ctl code open family --max 1
    expect_grep 'max must be from 2 \(devices already added\) to 253' "$env/err"

    # At most 64 codes.
    for n in $(seq 4 64); do
        printf 'c%s\topen\t5\t0\t-\t2026-11-30T10:00:00Z\t%s\n' "$n" "$("$relay" -generate-key)"
    done >>"$root/etc/cuven/codes"
    cp "$root/etc/cuven/codes" "$env/codes.before"
    expect_status 1 ctl code add toomany
    expect_grep 'at most 64 codes' "$env/err"
    cmp -s "$env/codes.before" "$root/etc/cuven/codes" || fail "codes changed"

    # Revoking a code needs confirmation; --devices also revokes its devices.
    expect_status 1 setsid -w "$root/usr/local/sbin/cuvenctl" code revoke family --devices
    expect_grep 'Delete code family and revoke its 2 devices \(family\.1, family\.2\)\?.*Pass --yes' "$env/err"
    : >"$STUB_LOG"
    expect_status 0 ctl code revoke family --devices --yes
    expect_grep '^Revoked code family: its QR code no longer works, and its 2 devices were disconnected\.$' "$env/err"
    expect_no_grep $'^family\t' "$root/etc/cuven/codes"
    expect_no_grep '# family$' "$root/etc/cuven/enroll-keys"
    expect_no_grep 'family\.' "$root/etc/cuven/clients"
    expect_no_grep 'family\.' "$root/etc/cuven/relay-keys"
    expect_no_grep 'Client = family\.' "$root/etc/wireguard/wg-cuven.conf"
    expect_eq "$(wc -l <"$STUB_STATE/peers")" 1 "peers after code revoke"
    expect_grep '^systemctl reload cuven-relay.service$' "$STUB_LOG"
    expect_status 1 ctl code revoke family --yes
    expect_grep 'there is no code named family' "$env/err"
}

test_device_revoke() {
    new_env device-revoke
    expect_status 0 install_cuven --host 203.0.113.10
    local a b c d e key
    a=$(seed_device home)
    b=$(seed_device home)
    c=$(seed_device home)
    expect_eq "$a $b $c" "home.1 home.2 home.3" "seeded devices"
    key=$(device_key "$a")
    : >"$STUB_LOG"
    expect_status 0 ctl device revoke "$a"
    expect_grep '^Revoked home\.1 \(code home\): its WireGuard peer and relay key were removed and its connections$' "$env/err"
    expect_grep 'This key can no longer join with the code\.' "$env/err"
    expect_grep 'Anyone who still has the code can add a new device while the code is open and not full' "$env/err"
    expect_grep 'Code home has used 3 of 5 places \(revoked devices keep their place; --reuse-slot gives it back\)\.' "$env/err"
    expect_grep '^systemctl reload cuven-relay.service$' "$STUB_LOG"
    expect_no_grep $'^home\\.1\t' "$root/etc/cuven/clients"
    expect_no_grep '# home\.1$' "$root/etc/cuven/relay-keys"
    # A base64 key holds + and /, so it is matched as a fixed string.
    ! grep -qF -- "$key" "$root/etc/wireguard/wg-cuven.conf" || fail "the peer is still in wg-cuven.conf"
    ! grep -qF -- "$key" "$STUB_STATE/peers" || fail "the peer is still on the interface"
    expect_eq "$(awk -F '\t' '$3 == "home.1" { print $1 "|" $2 }' "$root/etc/cuven/revoked")" "$key|home" "tombstone"
    expect_grep $'^home\topen\t5\t3\t' "$root/etc/cuven/codes"
    expect_status 0 ctl list
    expect_grep '^home +open +3/5 .*   \(1 revoked\)$' "$env/out"
    expect_no_grep '^home\.1 ' "$env/out"
    expect_grep '^home\.2 +home +iPhone ' "$env/out"

    expect_status 0 ctl device revoke "$b" --reuse-slot
    expect_grep 'Code home has used 2 of 5 places \(the place of home\.2 was given back\)\.' "$env/err"
    expect_grep $'^home\topen\t5\t2\t' "$root/etc/cuven/codes"

    # remove NAME of a device is device revoke.
    key=$(device_key "$c")
    expect_status 0 ctl remove "$c"
    expect_grep '^Revoked home\.3 \(code home\)' "$env/err"
    expect_eq "$(awk -F '\t' '$3 == "home.3" { print $1 "|" $2 }' "$root/etc/cuven/revoked")" "$key|home" "tombstone of home.3"
    d=$(seed_device home)
    expect_status 0 ctl device revoke "$d" --close-code
    expect_grep 'Code home is closed, so no new device can join it\.' "$env/err"
    expect_grep $'^home\tclosed\t' "$root/etc/cuven/codes"
    expect_eq "$(grep -cv '^#' "$root/etc/cuven/revoked")" 4 "tombstones"

    # Errors.
    expect_status 1 ctl device revoke nope
    expect_grep 'there is no device named nope' "$env/err"
    expect_status 0 ctl add-client phone --payload-only
    expect_status 1 ctl device revoke phone
    expect_grep 'phone is a single-device client' "$env/err"
    expect_status 2 ctl device revoke
    expect_status 2 ctl device revoke a b
    expect_status 2 ctl device revoke a --max 3
    expect_status 2 ctl device
    expect_status 2 ctl device frobnicate

    # Without a confirmed reload the command fails and says so.
    e=$(seed_device home)
    STUB_RELOAD=fail expect_status 1 ctl device revoke "$e"
    expect_grep 'the relay could not load the new keys and keeps the previous ones' "$env/err"
    expect_grep 'may still accept its relay key' "$env/err"
    expect_no_grep '^Revoked' "$env/err"
}

test_name_namespace() {
    new_env namespace
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    expect_status 1 ctl code add iphone
    expect_grep 'the name iphone is already used by a code or a client' "$env/err"
    expect_status 0 ctl code add family --payload-only
    expect_status 1 ctl add-client family
    expect_grep 'the name family is already used by a code or a client' "$env/err"
    seed_device family >/dev/null
    expect_status 1 ctl add-client family.1
    expect_grep 'a client named family\.1 already exists' "$env/err"
    # Without --devices the devices stay, shown with their revoked code.
    expect_status 0 ctl code revoke family --yes
    expect_grep '^Revoked code family: its QR code no longer works\.$' "$env/err"
    expect_status 0 ctl list
    expect_grep '^family\.1 +family\* +iPhone ' "$env/out"
    expect_grep '^\* code revoked$' "$env/out"
    expect_status 1 ctl code add family
    expect_grep 'the name family is already used by a code or a client' "$env/err"
    expect_status 1 ctl add-client family
    expect_status 0 ctl device revoke family.1
    expect_grep 'which was revoked earlier' "$env/err"
    expect_eq "$(grep -cv '^#' "$root/etc/cuven/revoked")" 0 "tombstones of a revoked code"
    expect_status 0 ctl code add family --payload-only
}

test_reload_confirm() {
    new_env reload
    expect_status 0 install_cuven --host 203.0.113.10
    : >"$STUB_LOG"
    expect_status 0 ctl code add a --payload-only
    expect_grep '^systemctl reload cuven-relay.service$' "$STUB_LOG"
    expect_no_grep '^systemctl (re)?start cuven-relay' "$STUB_LOG"
    grep -q " relay-keys=$(sha256sum <"$root/etc/cuven/relay-keys" | cut -d ' ' -f 1) enroll-keys=$(sha256sum <"$root/etc/cuven/enroll-keys" | cut -d ' ' -f 1) " \
        "$root/var/lib/cuven-relay/reload-status" || fail "the reload status does not hold the current digests"

    STUB_RELOAD=fail expect_status 1 ctl code add b --payload-only
    expect_grep '^error: the relay could not load the new keys and keeps the previous ones; see: journalctl -u cuven-relay.service$' "$env/err"
    STUB_RELOAD=none expect_status 1 ctl code add c --payload-only
    expect_grep '^error: cuven-relay.service did not confirm the change; see: journalctl -u cuven-relay.service$' "$env/err"
    # The relay owns the status file's directory: a FIFO there does not block
    # cuvenctl under the lock, and a link is not followed, even to a status
    # line that would confirm the change.
    STUB_RELOAD=fifo expect_status 1 timeout 30 "$root/usr/local/sbin/cuvenctl" code add c2 --payload-only
    expect_grep '^error: cuven-relay.service did not confirm the change' "$env/err"
    [[ -p $root/var/lib/cuven-relay/reload-status ]] || fail "the status file is not the FIFO"
    STUB_RELOAD='link' expect_status 1 ctl code add c3 --payload-only
    expect_grep '^error: cuven-relay.service did not confirm the change' "$env/err"
    grep -q ' result=ok ' "$STUB_STATE/reload-status" || fail "the linked status file has no status line"
    rm -f "$root/var/lib/cuven-relay/reload-status"
    # A relay that is not running is started, not reloaded.
    rm "$STUB_STATE/active/cuven-relay.service"
    : >"$STUB_LOG"
    expect_status 0 ctl code add d --payload-only
    expect_grep '^systemctl start cuven-relay.service$' "$STUB_LOG"
    expect_no_grep '^systemctl reload' "$STUB_LOG"
    rm "$STUB_STATE/active/cuven-relay.service"
    STUB_FAIL_RESTART=cuven-relay.service expect_status 1 ctl code revoke d --yes
    expect_grep 'did not confirm the change' "$env/err"
}

test_key_file_modes() {
    new_env key-modes
    expect_status 0 install_cuven --host 203.0.113.10
    expect_mode "$root/etc/cuven/relay-keys" 640
    expect_mode "$root/etc/cuven/enroll-keys" 640
    expect_mode "$root/etc/cuven/codes" 600
    expect_mode "$root/etc/cuven/revoked" 600
    expect_mode "$root/etc/cuven/lock" 600
    expect_mode "$root/etc/cuven/clients" 600
    expect_grep "^chown root:cuven-relay $root/etc/cuven/relay-keys $root/etc/cuven/enroll-keys\$" "$STUB_LOG"
    # An upgrade from a relay-keys file that the relay user owned with mode 0600.
    chmod 0600 "$root/etc/cuven/relay-keys"
    : >"$STUB_LOG"
    expect_status 0 install_cuven
    expect_mode "$root/etc/cuven/relay-keys" 640
    expect_grep "^chown root:cuven-relay $root/etc/cuven/relay-keys $root/etc/cuven/enroll-keys\$" "$STUB_LOG"
    # cuvenctl and the admin operations keep the modes.
    expect_status 0 ctl add-client x --payload-only
    expect_status 0 ctl code add y --payload-only
    expect_mode "$root/etc/cuven/relay-keys" 640
    expect_mode "$root/etc/cuven/enroll-keys" 640
    expect_mode "$root/etc/cuven/codes" 600
    expect_eq "$(relay_keys "$root/etc/cuven/relay-keys")" 1 "relay keys loaded"
}

test_txn_recover() {
    new_env txn
    expect_status 0 install_cuven --host 203.0.113.10
    local codes=$root/etc/cuven/codes
    cp "$codes" "$env/codes.before"
    mkdir -m 0700 "$root/etc/cuven/.txn" "$root/etc/wireguard/.cuven-txn"
    cp "$codes" "$root/etc/cuven/.txn/codes"
    printf '# Cuven Solomon transaction manifest v1\n1\t0600\t%s\t%s\tetc/cuven/codes\tetc/cuven/.txn/codes\n' \
        "$(id -u)" "$(id -g)" >"$root/etc/cuven/.txn/manifest"
    printf 'half written\n' >"$codes"
    expect_status 0 ctl code list
    expect_grep 'recovered an interrupted change' "$env/err"
    expect_grep '^home +open +0/5 ' "$env/out"
    cmp -s "$env/codes.before" "$codes" || fail "codes was not restored"
    expect_mode "$codes" 600
    [[ ! -e $root/etc/cuven/.txn && ! -e $root/etc/wireguard/.cuven-txn ]] || fail "the transaction directories are left"
    # Backups without a manifest are removed and the files stay as they are.
    mkdir -m 0700 "$root/etc/cuven/.txn"
    printf 'stale\n' >"$root/etc/cuven/.txn/codes"
    expect_status 0 ctl list
    expect_no_grep 'recovered' "$env/err"
    [[ ! -e $root/etc/cuven/.txn ]] || fail "the leftover backups are left"
    cmp -s "$env/codes.before" "$codes" || fail "codes changed"
}

# The installer rewrites wg-cuven.conf under the lock of cuvenctl and the
# enrollment helper: a device that joins meanwhile keeps its peer, and a
# change that a crash interrupted is recovered first, so that its recovery
# cannot revert the rewrite later.
test_installer_lock() {
    new_env installer-lock
    expect_status 0 install_cuven --host 203.0.113.10
    local conf=$root/etc/wireguard/wg-cuven.conf waited=0
    STUB_HELPER_COMMIT=home.1 expect_status 0 install_cuven
    while [[ ! -e $STUB_STATE/helper-committed ]] && ((waited < 100)); do
        sleep 0.1
        waited=$((waited + 1))
    done
    [[ -e $STUB_STATE/helper-committed ]] || fail "the enrollment helper did not get the lock"
    expect_grep '^# Client = home\.1$' "$conf"

    cp "$conf" "$env/conf.before"
    mkdir -m 0700 "$root/etc/cuven/.txn" "$root/etc/wireguard/.cuven-txn"
    cp "$conf" "$root/etc/wireguard/.cuven-txn/wg-cuven.conf"
    printf '# Cuven Solomon transaction manifest v1\n1\t0600\t%s\t%s\tetc/wireguard/wg-cuven.conf\tetc/wireguard/.cuven-txn/wg-cuven.conf\n' \
        "$(id -u)" "$(id -g)" >"$root/etc/cuven/.txn/manifest"
    printf '\n[Peer]\n# Client = home.2\nPublicKey = %s\nAllowedIPs = 10.66.66.201/32\n' "$(wg genkey | wg pubkey)" >>"$conf"
    expect_status 0 install_cuven
    expect_grep 'recovered an interrupted change' "$env/err"
    cmp -s "$env/conf.before" "$conf" || fail "the installer kept the peer of an interrupted change"
    [[ ! -e $root/etc/cuven/.txn && ! -e $root/etc/wireguard/.cuven-txn ]] || fail "the transaction directories are left"
    expect_status 0 ctl list
    expect_no_grep 'recovered' "$env/err"
}

# ---- runner ----------------------------------------------------------------

# test_extra_address checks that --extra-address reaches the relay as -alternate-endpoint (sent inside the tunnel)
# and never a code (security review M6), --no-extra-address drops it, and the address checks of L11.
test_extra_address() {
    new_env extra_address
    expect_status 0 install_cuven --host 203.0.113.10 --extra-address 198.51.100.7,2001:db8::7 --single-device
    expect_grep '^extra_address=198\.51\.100\.7,2001:db8::7$' "$root/etc/cuven/cuven.conf"
    expect_grep '-alternate-endpoint 198\.51\.100\.7:443 -alternate-endpoint \[2001:db8::7\]:443' \
        "$root/etc/systemd/system/cuven-relay.service"
    expect_status 0 ctl add-client phone --payload-only
    [[ $(decode "$(cat "$env/out")") != *'"ha"'* ]] || fail "a client code carries alternates"
    [[ $(decode "$(cat "$env/out")") != *198.51.100.7* ]] || fail "a client code carries an alternate address"
    expect_status 0 ctl code add office --payload-only
    [[ $(decode "$(cat "$env/out")") != *198.51.100.7* ]] || fail "an enrolment code carries an alternate address"
    expect_status 0 install_cuven --host 203.0.113.10 --no-extra-address --single-device
    expect_grep '^extra_address=$' "$root/etc/cuven/cuven.conf"
    expect_no_grep '-alternate-endpoint' "$root/etc/systemd/system/cuven-relay.service"
    # L11: the value is checked whole before it is split; nothing but one or two dialable addresses passes.
    local bad
    for bad in 'relay.example.com' ' ' '198.51.100.7 198.51.100.8' '198.51.100.7, 198.51.100.8' '::' '0.0.0.0' \
        $'198.51.100.7\nextra=1' '198.51.100.7,198.51.100.7' '198.51.100.7,198.51.100.8,198.51.100.9' '127.0.0.1' \
        'fe80::1' '224.0.0.1' '::ffff:198.51.100.7' '198.51.100.7,' ',198.51.100.7'; do
        expect_status 2 bash "$vps/cuven-install.sh" --binary "$relay" --cuvenctl "$vps/cuvenctl" --yes --no-domain \
            --host 203.0.113.10 --extra-address "$bad"
    done
    expect_grep '^extra_address=$' "$root/etc/cuven/cuven.conf"
}

# test_extra_address_auto: IP-block by default — with no --extra-address, the installer auto-detects a usable
# second address of this host (IPv6 preferred), advertises it as a relay alternate (-alternate-endpoint, never in a
# code), degrades cleanly to none, and respects --no-extra-address. Auto-detect runs only when --host is itself a
# local global address.
test_extra_address_auto() {
    new_env extra_auto
    export STUB_ADDRESS4=45.76.10.20 STUB_IPV6_GLOBAL=2001:db8::50
    expect_status 0 install_cuven --host 45.76.10.20 --single-device
    expect_grep '^extra_address=2001:db8::50$' "$root/etc/cuven/cuven.conf"
    expect_grep '\-alternate-endpoint \[2001:db8::50\]:443' "$root/etc/systemd/system/cuven-relay.service"
    expect_status 0 ctl add-client phone --payload-only
    [[ $(decode "$(cat "$env/out")") != *'"ha"'* ]] || fail "a code carries alternates after auto-detect (M6)"

    # Opt-out suppresses auto-detect even when a second address exists.
    new_env extra_auto_optout
    export STUB_ADDRESS4=45.76.10.20 STUB_IPV6_GLOBAL=2001:db8::50
    expect_status 0 install_cuven --host 45.76.10.20 --no-extra-address --single-device
    expect_grep '^extra_address=$' "$root/etc/cuven/cuven.conf"
    expect_no_grep '\-alternate-endpoint' "$root/etc/systemd/system/cuven-relay.service"

    # Only the primary address on the host: degrade cleanly to none.
    new_env extra_auto_none
    export STUB_ADDRESS4=45.76.10.20 STUB_IPV6_GLOBAL=
    expect_status 0 install_cuven --host 45.76.10.20 --single-device
    expect_grep '^extra_address=$' "$root/etc/cuven/cuven.conf"
    expect_no_grep '\-alternate-endpoint' "$root/etc/systemd/system/cuven-relay.service"

    # --host not a local address (NAT or resolved name): no auto-detect, no guesswork.
    new_env extra_auto_remote
    export STUB_ADDRESS4=45.76.10.20 STUB_IPV6_GLOBAL=2001:db8::50
    expect_status 0 install_cuven --host 203.0.113.10 --single-device
    expect_grep '^extra_address=$' "$root/etc/cuven/cuven.conf"
    expect_no_grep '\-alternate-endpoint' "$root/etc/systemd/system/cuven-relay.service"
    unset STUB_ADDRESS4 STUB_IPV6_GLOBAL
}

tests=(
    test_syntax test_shared_helpers_identical test_installer_arguments test_ip_validation test_extra_address test_extra_address_auto
    test_domain_choice_required test_unsubstituted_placeholders test_release_download test_install_self_signed test_clients test_key_limit
    test_last_client_stops_relay test_rollback test_reinstall test_ipv6 test_domain test_wildcard test_tcp_term_early_data test_udp_term test_tcp_term_default test_address_detection
    test_packages test_port_in_use test_other_tunnels test_exit_address test_firewall test_ufw test_firewalld test_uninstall
    test_tuning test_tuning_raise_only test_tuning_after_uninstall test_tuning_module_algorithms
    test_tuning_without_bbr test_quic_bbr test_quic_cc test_fingerprint_advice test_release_signature test_peer_privacy test_conntrack_timeout test_perf test_decoy test_hop test_r2 test_pq_psk test_installer_first_code test_upgrade_creates_no_code test_codes test_device_revoke test_name_namespace
    test_reload_confirm test_key_file_modes test_txn_recover test_installer_lock test_rome test_mirage
    test_rome_2in1 test_rome_upgrade_offer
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
