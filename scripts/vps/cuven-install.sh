#!/usr/bin/env bash
# One-click installer for a Cuven Solomon server: kernel WireGuard (interface
# wg-cuven) behind cuven-wg-relay in HTTPS/3 mode. It adds a first
# multi-device code and prints its QR code. Run it as root on Debian 11-13 or
# Ubuntu 20.04-24.04
# (RHEL-family systems with dnf are best effort), amd64 or arm64:
#
#   curl -fsSL https://github.com/@CUVEN_REPO@/releases/latest/download/cuven-install.sh | sudo bash -s -- [options]
#
# Run it with --help for the options. Running it again upgrades the binaries
# and keeps the server keys, the certificate, the codes and the clients.
set -euo pipefail

# The release workflow substitutes these two values.
CUVEN_VERSION='@CUVEN_VERSION@'
CUVEN_REPO='@CUVEN_REPO@'

# BEGIN SHARED HELPERS: keep this block identical in cuven-install.sh and
# cuvenctl (scripts/vps/test/run.sh checks it).

# CUVEN_TEST_ROOT is for the test suite only: it prefixes every file path
# and lifts the root requirement, so nothing outside that directory changes.
ROOT=${CUVEN_TEST_ROOT:-}
if [[ -n $ROOT && ($ROOT != /* || ! -d $ROOT) ]]; then
    printf 'error: CUVEN_TEST_ROOT must be an existing absolute directory\n' >&2
    exit 1
fi
if [[ -z $ROOT ]]; then
    # sudo and su may leave out the sbin directories.
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fi
export PATH LC_ALL=C

# Not every script uses every name.
# shellcheck disable=SC2034
{
    RELAY_BIN=$ROOT/usr/local/bin/cuven-wg-relay
    CTL_BIN=$ROOT/usr/local/sbin/cuvenctl
    CONF_DIR=$ROOT/etc/cuven
    SETTINGS=$CONF_DIR/cuven.conf
    DECOY_DEST=$CONF_DIR/decoy
    RELAY_KEYS=$CONF_DIR/relay-keys
    SITE_SEED=$CONF_DIR/site-seed
    CLIENTS=$CONF_DIR/clients
    TLS_DIR=$CONF_DIR/tls
    TLS_CERT=$TLS_DIR/cert.pem
    TLS_KEY=$TLS_DIR/key.pem
    DNS_TOKEN=$CONF_DIR/dns-token
    WG_DIR=$ROOT/etc/wireguard
    WG_CONF=$WG_DIR/wg-cuven.conf
    CODES=$CONF_DIR/codes
    ENROLL_KEYS=$CONF_DIR/enroll-keys
    ROME_USERS=$CONF_DIR/rome-users
    ROME_LINKS=$CONF_DIR/rome-links
    ROME_SWEEP_SERVICE_FILE=$ROOT/etc/systemd/system/cuven-rome-sweep.service
    ROME_SWEEP_TIMER_FILE=$ROOT/etc/systemd/system/cuven-rome-sweep.timer
    ORIGIN_DIR=$ROOT/etc/cuven-origin
    ORIGIN_UNIT_FILE=$ROOT/etc/systemd/system/cuven-origin.service
    REVOKED=$CONF_DIR/revoked
    LOCK_FILE=$CONF_DIR/lock
    TXN_DIR=$CONF_DIR/.txn
    WG_TXN_DIR=$WG_DIR/.cuven-txn
    UNIT_FILE=$ROOT/etc/systemd/system/cuven-relay.service
    ENROLL_SOCKET_FILE=$ROOT/etc/systemd/system/cuven-enroll.socket
    ENROLL_SERVICE_FILE=$ROOT/etc/systemd/system/cuven-enroll@.service
    ENROLL_DROPIN_DIR=$ROOT/etc/systemd/system/cuven-enroll@.service.d
    WG_DROPIN_DIR=$ROOT/etc/systemd/system/wg-quick@wg-cuven.service.d
    SYSCTL_FILE=$ROOT/etc/sysctl.d/99-cuven.conf
    MODULES_FILE=$ROOT/etc/modules-load.d/cuven.conf
    STATE_DIR=$ROOT/var/lib/cuven-relay
    RUN_DIR=$ROOT/run

    WG_IF=wg-cuven
    WG_PORT=51820
    RELAY_USER=cuven-relay
    RELAY_UNIT=cuven-relay.service
    WG_UNIT=wg-quick@wg-cuven.service
    ENROLL_UNIT=cuven-enroll.socket
    ROME_SWEEP_TIMER=cuven-rome-sweep.timer
    NET4=10.66.66
    NET6=fd66:66:
    # The relay accepts 256 keys over HTTPS; hosts 2-254 give 253 clients
    # and devices; a server holds at most 64 multi-device codes.
    MAX_RELAY_KEYS=256
    MAX_CLIENTS=253
    MAX_CODES=64
}

log() { printf '%s\n' "$*" >&2; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

valid_name() { [[ $1 =~ ^[A-Za-z0-9._-]{1,32}$ ]]; }

# valid_code_name accepts a multi-device code name. It holds no '.', so the
# name of a device (<code>.<n>) splits unambiguously.
valid_code_name() { [[ $1 =~ ^[A-Za-z0-9_-]{1,24}$ ]]; }

# valid_devices accepts a device limit of a code: 1 to 253.
valid_devices() { [[ $1 =~ ^[1-9][0-9]{0,2}$ ]] && (($1 <= MAX_CLIENTS)); }

# valid_expires accepts a new-device window: 1h-8760h, 1d-365d or never.
valid_expires() {
    [[ $1 == never ]] && return 0
    [[ $1 =~ ^([1-9][0-9]{0,3})h$ ]] && ((BASH_REMATCH[1] <= 8760)) && return 0
    [[ $1 =~ ^([1-9][0-9]{0,2})d$ ]] && ((BASH_REMATCH[1] <= 365))
}

valid_port() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (($1 <= 65535)); }

# valid_turbo_mbps accepts the Rome turbo cap in Mbit/s: 0 (no turbo) to
# 100000, as cuven-wg-relay -rome-turbo-max-mbps takes it.
valid_turbo_mbps() { [[ $1 =~ ^(0|[1-9][0-9]{0,5})$ ]] && (($1 <= 100000)); }

valid_ipv4() {
    local octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
    [[ $1 =~ ^$octet\.$octet\.$octet\.$octet$ ]]
}

# ipv6_groups prints the number of groups in a colon-separated list of 1-4
# hexadecimal digits each, and fails on an empty group.
ipv6_groups() {
    local list=$1 count=0 group
    if [[ -n $list ]]; then
        while :; do
            group=${list%%:*}
            [[ $group =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
            count=$((count + 1))
            [[ $list == *:* ]] || break
            list=${list#*:}
        done
    fi
    printf '%s\n' "$count"
}

# valid_ipv6 accepts a numeric IPv6 address without brackets or zone.
valid_ipv6() {
    local address=$1 head tail count_head count_tail
    [[ $address == *:* && $address =~ ^[0-9A-Fa-f:.]+$ ]] || return 1
    if [[ $address == *.* ]]; then
        valid_ipv4 "${address##*:}" || return 1
        address="${address%:*}:0:0"
    fi
    if [[ $address == *::* ]]; then
        head=${address%%::*}
        tail=${address#*::}
        [[ $tail != *::* ]] || return 1
        count_head=$(ipv6_groups "$head") || return 1
        count_tail=$(ipv6_groups "$tail") || return 1
        ((count_head + count_tail <= 7))
    else
        count_head=$(ipv6_groups "$address") || return 1
        ((count_head == 8))
    fi
}

valid_ip() { valid_ipv4 "$1" || valid_ipv6 "$1"; }

# valid_domain accepts a lowercase DNS name with at least two labels whose
# last label is not all digits, as cuven-wg-relay -acme-domain requires.
valid_domain() {
    local label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
    ((${#1} <= 253)) && [[ $1 =~ ^($label\.)+$label$ && ! ${1##*.} =~ ^[0-9]+$ ]]
}

# valid_decoy_url accepts an http or https origin URL without spaces, quotes
# or shell characters, as cuven-wg-relay -decoy-url takes it.
valid_decoy_url() {
    ((${#1} <= 200)) && [[ $1 =~ ^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]]
}

# valid_hop_prefix accepts an IPv6 /64 written as its first four groups,
# such as 2a01:4f8:1:2::/64 (DESIGN15 I8 AnyIP hopping).
valid_hop_prefix() {
    local group='[0-9a-f]{1,4}'
    [[ $1 =~ ^$group:$group:$group:$group::/64$ ]]
}

# ipv6_expand prints an IPv6 address (no zone, no embedded IPv4) as 32 lowercase
# hex digits, or fails.
ipv6_expand() {
    local address=${1,,} out=() head=() tail=() group i
    valid_ipv6 "$address" && [[ $address != *.* ]] || return 1
    if [[ $address == *::* ]]; then
        [[ -z ${address%%::*} ]] || IFS=: read -r -a head <<<"${address%%::*}"
        [[ -z ${address#*::} ]] || IFS=: read -r -a tail <<<"${address#*::}"
        out=("${head[@]}")
        for ((i = ${#head[@]} + ${#tail[@]}; i < 8; i++)); do out+=(0); done
        out+=("${tail[@]}")
    else
        IFS=: read -r -a out <<<"$address"
    fi
    ((${#out[@]} == 8)) || return 1
    for group in "${out[@]}"; do printf '%04x' "$((16#$group))"; done
    printf '\n'
}

# ipv6_in_prefix64 reports whether an IPv6 address lies in a /64 prefix.
ipv6_in_prefix64() {
    local address prefix
    address=$(ipv6_expand "$1") && prefix=$(ipv6_expand "${2%/64}") || return 1
    [[ ${address:0:16} == "${prefix:0:16}" ]]
}

# host_ipv6_in_prefix prints the host's global IPv6 addresses inside a /64.
host_ipv6_in_prefix() {
    local line fields address
    while IFS= read -r line; do
        read -r -a fields <<<"$line"
        [[ ${#fields[@]} -ge 4 && ${fields[2]} == inet6 ]] || continue
        address=${fields[3]%/*}
        ! ipv6_in_prefix64 "$address" "$1" || printf '%s\n' "$address"
    done < <(ip -o -6 addr show scope global 2>/dev/null || true)
}

# valid_exit_addresses accepts one or two comma-separated addresses (valid_ip),
# at most one IPv4 and one IPv6: the exit addresses of an entry/exit split.
valid_exit_addresses() {
    local list=$1 address v4=0 v6=0
    [[ $list =~ ^[^,]+(,[^,]+)?$ ]] || return 1
    for address in ${list//,/ }; do
        if valid_ipv4 "$address"; then
            ((v4++ == 0)) || return 1
        elif valid_ipv6 "$address"; then
            ((v6++ == 0)) || return 1
        else
            return 1
        fi
    done
}

# valid_extra_addresses accepts one or two comma-separated numeric IP addresses, distinct, that a client can dial:
# the relay's alternate addresses (备用服务器地址), sent inside the tunnel (-alternate-endpoint), never in codes. They
# need not differ in family (two IPv4 relays are fine). The whole value is checked before it is split (security
# review L11): no space, newline or other character outside an address, so nothing else reaches the settings file.
valid_extra_addresses() {
    local list=$1 address seen=, parts
    [[ $list =~ ^[0-9A-Fa-f:.]+(,[0-9A-Fa-f:.]+)?$ ]] || return 1
    IFS=, read -ra parts <<<"$list"
    ((${#parts[@]} >= 1 && ${#parts[@]} <= 2)) || return 1
    for address in "${parts[@]}"; do
        valid_ip "$address" || return 1
        dialable_ip "$address" || return 1
        [[ $seen != *",${address,,},"* ]] || return 1
        seen+=${address,,},
    done
}

# dialable_ip refuses the addresses no client can reach a relay at: unspecified, loopback, multicast, link-local
# and broadcast (the address is valid_ip already).
dialable_ip() {
    local a=${1,,}
    if valid_ipv4 "$a"; then
        [[ ! $a =~ ^(0|127)\. && ! $a =~ ^(22[4-9]|23[0-9]|24[0-9]|25[0-5])\. && ! $a =~ ^169\.254\. ]]
        return
    fi
    [[ ! $a =~ ^(0*:)*:?0*$ && ! $a =~ ^(0*:)*:?0*1$ && ! $a =~ ^ff && ! $a =~ ^fe[89ab][0-9a-f]?: && ! $a =~ ^::ffff: ]]
}

# exit_address_for prints the exit address of a family (4 or 6) from the list
# $1, if any.
exit_address_for() {
    local address
    for address in ${1//,/ }; do
        case $2 in
        4) valid_ipv4 "$address" && printf '%s\n' "$address" ;;
        6) valid_ipv6 "$address" && printf '%s\n' "$address" ;;
        esac
    done
    return 0
}

# valid_port_range accepts FIRST-LAST, 1024 <= FIRST <= LAST <= 65535, at most
# 4096 ports, without WireGuard's port.
valid_port_range() {
    [[ $1 =~ ^([1-9][0-9]{3,4})-([1-9][0-9]{3,4})$ ]] || return 1
    local first=${BASH_REMATCH[1]} last=${BASH_REMATCH[2]}
    ((first >= 1024 && first <= last && last <= 65535 && last - first < 4096)) &&
        ((WG_PORT < first || WG_PORT > last))
}

# load_settings reads the settings that cuven-install.sh writes. It fails
# when the file does not exist and exits on an invalid file.
load_settings() {
    S_HOST='' S_PORT='' S_DOMAIN='' S_IPV6=0 S_VERSION='' S_FIREWALL=none S_MASQUERADE=0 S_QUIC_BBR=0
    S_DECOY_DIR=0 S_DECOY_URL='' S_HOP_PREFIX='' S_HOP_PORTS='' S_R2_HOST='' S_PQ_PSK=0 S_NO_PERSONA=0
    S_QUIC_CC='' S_TUNNEL_CC_ALLOW='' S_RELEASE_SEQ=0 S_PEER_SCRUB=0 S_CONNTRACK_TIMEOUT=0 S_FLOW_DUP=0 S_EXIT_ADDRESS='' S_TCP_TERM=0 S_UDP_TERM=0 S_EARLY_DATA=0 S_ROME=0 S_ROME_OFFERED=0 S_ROME_0RTT=1 S_ROME_TURBO=0 S_MIRAGE=0 S_MIRAGE_STRICT=0 S_EXTRA_ADDRESS=''
    # A new install (no settings yet) gets the generated default site; an existing one keeps what it had.
    S_DEFAULT_SITE=1
    S_WILDCARD_DOMAIN='' S_WILDCARD_LABEL='' S_WILDCARD_MODE=''
    [[ -f $SETTINGS ]] || return 1
    S_DEFAULT_SITE=0
    local line key value
    while IFS= read -r line || [[ -n $line ]]; do
        [[ -z $line || $line == '#'* ]] && continue
        [[ $line == *=* ]] || die "$SETTINGS: invalid line"
        key=${line%%=*} value=${line#*=}
        case $key in
        host) valid_ip "$value" || die "$SETTINGS: invalid host" ;;
        port) valid_port "$value" || die "$SETTINGS: invalid port" ;;
        domain) [[ -z $value ]] || valid_domain "$value" || die "$SETTINGS: invalid domain" ;;
        ipv6 | firewalld_masquerade | quic_bbr | decoy_dir | pq_psk | no_server_persona | peer_scrub | conntrack_timeout | flow_duplication | tcp_termination | udp_termination | early_data | default_site | rome | rome_offered | rome_0rtt | mirage | mirage_strict) [[ $value =~ ^[01]$ ]] || die "$SETTINGS: invalid $key" ;;
        rome_turbo_mbps) valid_turbo_mbps "$value" || die "$SETTINGS: invalid rome_turbo_mbps" ;;
        decoy_url) [[ -z $value ]] || valid_decoy_url "$value" || die "$SETTINGS: invalid decoy_url" ;;
        hop_prefix) [[ -z $value ]] || valid_hop_prefix "$value" || die "$SETTINGS: invalid hop_prefix" ;;
        hop_ports) [[ -z $value ]] || valid_port_range "$value" || die "$SETTINGS: invalid hop_ports" ;;
        r2_host) [[ -z $value ]] || valid_domain "$value" || die "$SETTINGS: invalid r2_host" ;;
        exit_address) [[ -z $value ]] || valid_exit_addresses "$value" || die "$SETTINGS: invalid exit_address" ;;
        extra_address) [[ -z $value ]] || valid_extra_addresses "$value" || die "$SETTINGS: invalid extra_address" ;;
        version) [[ $value =~ ^[A-Za-z0-9._+-]*$ ]] || die "$SETTINGS: invalid version" ;;
        firewall) [[ $value =~ ^(none|ufw|firewalld)$ ]] || die "$SETTINGS: invalid firewall" ;;
        quic_cc) [[ $value =~ ^(|newreno|bbr1|bbr3)$ ]] || die "$SETTINGS: invalid quic_cc" ;;
        release_seq) [[ $value =~ ^(0|[1-9][0-9]{0,8})$ ]] || die "$SETTINGS: invalid release_seq" ;;
        tunnel_cc_allow) [[ $value =~ ^(|none|breaker|bbr3|breaker,bbr3)$ ]] || die "$SETTINGS: invalid tunnel_cc_allow" ;;
        wildcard_domain) [[ -z $value ]] || valid_domain "$value" || die "$SETTINGS: invalid wildcard_domain" ;;
        wildcard_label) [[ -z $value ]] || valid_wildcard_label "$value" || die "$SETTINGS: invalid wildcard_label" ;;
        wildcard_mode) [[ $value =~ ^(|dns|cert)$ ]] || die "$SETTINGS: invalid wildcard_mode" ;;
        esac
        # shellcheck disable=SC2034 # Not every script uses every setting.
        case $key in
        host) S_HOST=$value ;;
        port) S_PORT=$value ;;
        domain) S_DOMAIN=$value ;;
        ipv6) S_IPV6=$value ;;
        version) S_VERSION=$value ;;
        firewall) S_FIREWALL=$value ;;
        firewalld_masquerade) S_MASQUERADE=$value ;;
        quic_bbr) S_QUIC_BBR=$value ;;
        decoy_dir) S_DECOY_DIR=$value ;;
        decoy_url) S_DECOY_URL=$value ;;
        hop_prefix) S_HOP_PREFIX=$value ;;
        hop_ports) S_HOP_PORTS=$value ;;
        r2_host) S_R2_HOST=$value ;;
        pq_psk) S_PQ_PSK=$value ;;
        no_server_persona) S_NO_PERSONA=$value ;;
        quic_cc) S_QUIC_CC=$value ;;
        tunnel_cc_allow) S_TUNNEL_CC_ALLOW=$value ;;
        release_seq) S_RELEASE_SEQ=$value ;;
        peer_scrub) S_PEER_SCRUB=$value ;;
        conntrack_timeout) S_CONNTRACK_TIMEOUT=$value ;;
        flow_duplication) S_FLOW_DUP=$value ;;
        tcp_termination) S_TCP_TERM=$value ;;
        udp_termination) S_UDP_TERM=$value ;;
        early_data) S_EARLY_DATA=$value ;;
        default_site) S_DEFAULT_SITE=$value ;;
        wildcard_domain) S_WILDCARD_DOMAIN=$value ;;
        wildcard_label) S_WILDCARD_LABEL=$value ;;
        wildcard_mode) S_WILDCARD_MODE=$value ;;
        exit_address) S_EXIT_ADDRESS=$value ;;
        extra_address) S_EXTRA_ADDRESS=$value ;;
        rome) S_ROME=$value ;;
        rome_offered) S_ROME_OFFERED=$value ;;
        mirage) S_MIRAGE=$value ;;
        mirage_strict) S_MIRAGE_STRICT=$value ;;
        rome_0rtt) S_ROME_0RTT=$value ;;
        rome_turbo_mbps) S_ROME_TURBO=$value ;;
        *) warn "$SETTINGS: ignoring unknown setting $key" ;;
        esac
    done <"$SETTINGS"
    [[ -n $S_HOST && -n $S_PORT ]] || die "$SETTINGS lacks host or port"
    [[ -z $S_WILDCARD_DOMAIN || ( -n $S_WILDCARD_LABEL && -n $S_WILDCARD_MODE ) ]] ||
        die "$SETTINGS: wildcard_domain needs wildcard_label and wildcard_mode"
}

# valid_wildcard_label accepts the relay's random server-name label (C17/I19):
# a lowercase letter, then 7 to 11 lowercase letters or digits.
valid_wildcard_label() { [[ $1 =~ ^[a-z][a-z0-9]{7,11}$ ]]; }

# server_name prints the name clients send (SNI): the random label under the
# wildcard domain, else the --domain name, else nothing.
server_name() {
    if [[ -n $S_WILDCARD_DOMAIN ]]; then
        printf '%s\n' "$S_WILDCARD_LABEL.$S_WILDCARD_DOMAIN"
    elif [[ -n $S_DOMAIN ]]; then
        printf '%s\n' "$S_DOMAIN"
    fi
}

# write_file atomically replaces path with standard input, owned by owner
# with mode. The temporary file is created with mode 0600 before the content
# is written.
write_file() {
    local path=$1 mode=$2 owner=$3 temporary
    temporary=$(mktemp "${path%/*}/.${path##*/}.XXXXXX") || return 1
    if cat >"$temporary" && chmod "$mode" "$temporary" && chown "$owner" "$temporary" &&
        mv -f "$temporary" "$path"; then
        return 0
    fi
    rm -f "$temporary"
    return 1
}

# remove_secret_file overwrites a file before unlinking it where shred
# exists. On journaling or copy-on-write file systems this is best effort.
remove_secret_file() {
    [[ -e $1 || -L $1 ]] || return 0
    if [[ -f $1 && ! -L $1 ]] && command -v shred >/dev/null; then
        shred -u -- "$1" 2>/dev/null && return 0
    fi
    rm -f -- "$1"
}

# default_iface prints the interface of the default route of family 4 or 6.
default_iface() {
    ip "-$1" route show default 2>/dev/null |
        awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }'
}

# count_relay_keys prints the number of key lines in the relay key file.
count_relay_keys() {
    [[ -f $RELAY_KEYS ]] || {
        printf '0\n'
        return 0
    }
    awk '{ sub(/#.*/, ""); if ($0 ~ /[^ \t\r]/) n++ } END { print n + 0 }' "$RELAY_KEYS"
}

# count_codes prints the number of multi-device codes.
count_codes() {
    [[ -f $CODES ]] || {
        printf '0\n'
        return 0
    }
    awk -F '\t' '$0 !~ /^#/ && NF >= 7 { n++ } END { print n + 0 }' "$CODES"
}

# count_rome_users prints the number of users in the Rome users file.
count_rome_users() {
    [[ -f $ROME_USERS ]] || {
        printf '0\n'
        return 0
    }
    awk '{ sub(/#.*/, ""); if ($0 ~ /[^ \t\r]/) n++ } END { print n + 0 }' "$ROME_USERS"
}

# name_taken succeeds when a client, a code or the code of a device has the
# name: codes and clients share one namespace.
name_taken() {
    { cat -- "$CLIENTS" "$CODES" 2>/dev/null || true; } |
        awk -F '\t' -v name="$1" '!/^#/ && ($1 == name || $6 == name) { found = 1 } END { exit !found }'
}

# client_count prints the number of clients in the client list.
client_count() {
    [[ -f $CLIENTS ]] || {
        printf '0\n'
        return 0
    }
    awk -F '\t' '$0 !~ /^#/ && NF >= 4 { n++ } END { print n + 0 }' "$CLIENTS"
}

# confirm asks on the terminal unless --yes was given; without a terminal it
# refuses.
confirm() {
    local answer
    [[ ${ASSUME_YES:-0} == 1 ]] && return 0
    if ! { printf '%s [y/N] ' "$1" >/dev/tty; } 2>/dev/null; then
        die "$1 Pass --yes to confirm without a terminal."
    fi
    read -r answer </dev/tty || answer=''
    [[ $answer == [yY] || $answer == [yY][eE][sS] ]]
}

# wait_for_relay waits until the relay listens on its UDP port.
wait_for_relay() {
    local port=$1 attempt
    for attempt in $(seq 1 50); do
        if systemctl is-active --quiet "$RELAY_UNIT" &&
            [[ -n $(ss -Hlnu "sport = :$port" 2>/dev/null) ]]; then
            return 0
        fi
        ((attempt == 50)) || sleep 0.2
    done
    return 1
}
# Signed relay releases (DESIGN19 PRIV-4). The owner signs a release's
# SHA256SUMS offline with an Ed25519 key (scripts/release/sign-release.sh). Its
# first line is "# cuven-release v1 seq=N version=V", so a signature binds the
# file list to one version and a sequence that never goes back; the signature
# is SHA256SUMS.sig, the 64 raw bytes in standard base64. RELEASE_KEYS are the
# pinned public keys, raw 32 bytes in standard base64: the current key and the
# next one, for rotation. A placeholder never verifies, so until the owner pins
# the real keys every signed release is refused (fail closed).
RELEASE_KEYS=(PLACEHOLDER-OWNER-RELEASE-KEY-CURRENT PLACEHOLDER-OWNER-RELEASE-KEY-NEXT)
RELEASE_HEADER_RE='^# cuven-release v1 seq=([1-9][0-9]{0,8}) version=([A-Za-z0-9._+-]{1,64})$'

# openssl_ed25519 succeeds when this host's OpenSSL can verify Ed25519 over raw
# data (OpenSSL 3: pkeyutl -rawin). OpenSSL 1.1 cannot, and then no signed
# release can be verified here.
openssl_ed25519() {
    command -v openssl >/dev/null && openssl pkeyutl -help 2>&1 | grep -q -- '-rawin'
}

# verify_release prints the sequence of SUMS ($1) when its first line is the
# release header for VERSION ($3) and SIG ($2) verifies under a pinned key, and
# fails otherwise. It needs OpenSSL 3 (Ed25519 with -rawin).
verify_release() {
    local sums=$1 sig=$2 version=$3 header seq key dir verified=1
    header=$(head -n 1 -- "$sums" 2>/dev/null) || return 1
    [[ $header =~ $RELEASE_HEADER_RE ]] || return 1
    seq=${BASH_REMATCH[1]}
    [[ ${BASH_REMATCH[2]} == "$version" ]] || return 1
    command -v openssl >/dev/null || return 1
    dir=$(mktemp -d) || return 1
    if base64 -d <"$sig" >"$dir/sig" 2>/dev/null && [[ $(wc -c <"$dir/sig") == 64 ]]; then
        for key in "${RELEASE_KEYS[@]}"; do
            [[ $key =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]] || continue
            printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA%s\n-----END PUBLIC KEY-----\n' "$key" >"$dir/key.pem"
            if openssl pkeyutl -verify -pubin -inkey "$dir/key.pem" -rawin -in "$sums" -sigfile "$dir/sig" >/dev/null 2>&1; then
                verified=0
                break
            fi
        done
    fi
    rm -rf -- "$dir"
    ((verified == 0)) || return 1
    printf '%s\n' "$seq"
}

# END SHARED HELPERS

# auto_extra_address prints one usable global address of this host to advertise as a relay alternate (备用服务器地址,
# IP-block by default): a global IPv6 distinct from the primary if there is one, else a second global IPv4. It
# prints nothing (returns 1) when the host has no usable second address, so the caller degrades to none. $1 is the
# primary --host, which is never chosen. Loopback, link-local, ULA and other non-global scopes are excluded by
# `scope global`; dialable_ip drops anything a client cannot reach.
auto_extra_address() {
    local primary=${1,,} family line fields addr
    # Only auto-provision when the primary is itself a global address of this host, so the address we pick is
    # genuinely a SECOND address and not the host's only one behind a NAT or a resolved name. Operators whose
    # --host is not a local address use --extra-address by hand.
    host_has_address "$primary" || return 1
    for family in -6 -4; do
        while IFS= read -r line; do
            read -r -a fields <<<"$line"
            [[ ${#fields[@]} -ge 4 ]] || continue
            addr=${fields[3]%/*}
            [[ ${addr,,} != "$primary" ]] || continue
            if ! valid_ip "$addr" || ! dialable_ip "$addr"; then
                continue
            fi
            printf '%s\n' "$addr"
            return 0
        done < <(ip -o "$family" addr show scope global 2>/dev/null || true)
    done
    return 1
}

# hop_prefix_routable succeeds for a four-group /64 (valid_hop_prefix) that the
# relay's -hop-prefix accepts. It mirrors flags_hop.go's parseHopPrefix, a little
# stricter: global unicast in 2000::/3 (which leaves out ULA, link-local, NAT64,
# discard and 5f00::/16), outside documentation (2001:db8::/32, 3fff::/20),
# Teredo and benchmarking (2001::/23) and 6to4 (2002::/16). A relay that refuses
# the prefix does not start, so the two must agree: TestInstallerHopPrefix runs
# this function against parseHopPrefix and fails when the relay refuses a prefix
# the installer accepts.
hop_prefix_routable() {
    local first second
    IFS=: read -r first second _ <<<"${1,,}"
    first=$((16#$first)) second=$((16#$second))
    ((first >= 16#2000 && first <= 16#3fff)) || return 1
    ((first != 16#2002)) || return 1
    ((first != 16#2001 || (second != 16#0db8 && second >= 16#0200))) || return 1
    ((first != 16#3fff || second >= 16#1000)) || return 1
    return 0
}

usage() {
    cat <<'EOF'
Usage: cuven-install.sh [options]

Installs a Cuven Solomon server: kernel WireGuard (interface wg-cuven, UDP
51820 on loopback only) behind cuven-wg-relay in HTTPS/3 mode on UDP and TCP
443, adds a first multi-device code and prints its QR code: every device that
scans it with Cuven Solomon registers its own keys. Run it as root.

The default is your own domain: --domain NAME, a name that resolves to this
server, gets a publicly trusted (Let's Encrypt) certificate, so the relay shows
a name and a real certificate; add --decoy-dir PATH or --decoy-url URL so probes
see an ordinary website. A first installation asks for the domain on the
terminal and, without one, offers a free name for this server's IPv4 address
(--auto-domain: A-B-C-D.sslip.io, a real server name with a Let's Encrypt
certificate, no DNS work). With --yes or without a terminal it needs
--domain NAME, --auto-domain or --no-domain. A bare IP (--no-domain) is the fallback: it works fully, but it is
easier to identify (clients send no server name, the certificate is
self-signed, and without a decoy probes get the relay's plain 404).

Options:
  --domain NAME     get a Let's Encrypt certificate for NAME, which must
                    already resolve to this server; the QR code carries the
                    name. Without it the relay uses a self-signed
                    certificate and the QR code carries its pin.
  --auto-domain     a free name for the server's IPv4 address under sslip.io
                    (A-B-C-D.sslip.io) with a Let's Encrypt certificate:
                    clients send a real server name without your own domain.
                    Needs port 443 and an IPv4 address; otherwise the bare IP
  --no-domain       fallback: use the bare IP with a self-signed certificate
                    (easier to identify); also switches an installation that
                    uses --domain back to it
  --wildcard-domain NAME
                    opt-in instead of --domain: clients send a random name
                    under NAME (one per relay, 8 to 12 characters), which
                    certificate transparency logs never show. With
                    --dns-provider the relay gets a wildcard certificate
                    for *.NAME through DNS-01 and keeps it renewed; with
                    --wildcard-cert you supply one
  --dns-provider P  with --wildcard-domain, the DNS-01 provider: cloudflare
  --dns-token-file PATH
                    with --dns-provider, a file holding the provider's API
                    token, copied to /etc/cuven/dns-token (root, 0600).
                    Create a token for that one zone with DNS:Edit only:
                    whoever controls this server can edit the zone's DNS
  --wildcard-cert PATH, --wildcard-key PATH
                    with --wildcard-domain, your own certificate chain for
                    *.NAME and its key (PEM), instead of --dns-provider;
                    rerun the installer with new files before it expires
  --no-wildcard     turn --wildcard-domain off: back to a self-signed
                    certificate, and the DNS token is deleted
  --host IP         public IPv4 or IPv6 address the clients connect to
                    (default: detected)
  --port N          relay port (default 443; not 51820; must be 443 with
                    --domain)
  --name NAME       name of the first code (default home; 1 to 24 characters
                    from A-Z a-z 0-9 _ -), or with --single-device of the
                    first client (default iphone)
  --devices N       device limit of the first code (1 to 253, default 5)
  --expires DUR     how long new devices can join the first code: 1h to
                    8760h, 1d to 365d or never (default 7d)
  --single-device   add a single-device client instead of a code
  --quic-bbr        experimental: the relay sends over HTTP/3 with BBR instead
                    of NewReno (lower queueing delay under random loss, but
                    slower on clean paths and under rate limits)
  --no-quic-bbr     switch the relay back to NewReno (the default)
  --quic-cc CC      experimental: the relay's HTTP/3 congestion control for
                    sessions that ask for none: newreno (the default), bbr1
                    (the same as --quic-bbr) or bbr3 (refused until the
                    relay's BBRv3 passes its gate)
  --tunnel-cc-allow LIST
                    experimental: the downlink controllers clients may ask
                    for per session: none, breaker, bbr3 or breaker,bbr3;
                    default returns to the relay's own (once the relay
                    supports it: breaker, plus bbr3 when that build's BBRv3
                    passed its gate)
  --decoy-dir PATH  serve this static website to anyone who is not a Cuven
                    client (copied to /etc/cuven/decoy); a real-looking site
                    makes probes of the relay see an ordinary web server
  --decoy-url URL   instead reverse proxy those requests to this http or
                    https origin, for example a web server on this host
  --no-decoy        go back to the relay's built-in default answer (a plain
                    404); also turns off the generated default site unless
                    --default-site is given too
  --default-site    with no --decoy-dir or --decoy-url, serve a small website
                    generated for this server, different on every install,
                    with its own 404 page (default for new installs)
  --no-default-site the relay's plain 404 instead
  --hop-prefix P    experimental endpoint hopping: a routed IPv6 /64 of this
                    server (such as 2a01:4f8:1:2::/64) that the relay accepts
                    on as a whole; clients hop only if the relay offers it
  --hop-ports A-B   experimental endpoint hopping: redirect this UDP port
                    range (1024-65535, at most 4096 ports) to the relay port;
                    open it in your provider's firewall by hand
  --no-hop          remove the hop prefix and port range
  --r2-host NAME    the hostname of your Cloudflare R2 bucket, for signed
                    endpoint bulletins (实验性); the app keeps loading modules
                    from GitHub until you switch it
  --no-r2           forget the R2 hostname
  --exit-address A[,A6]
                    separate the exit from the entry: clients still connect
                    to --host, but the tunnel's traffic leaves from A (and
                    A6 for IPv6), a second address of this server, so
                    destinations and blocklists see only it. Needs a second
                    IP from your provider; each must be an address of this
                    server, not --host
  --no-exit-address traffic leaves from the entry address again
  --extra-address A[,A2]
                    one or two alternate numeric addresses of this relay that
                    connected devices fail over to if --host is IP-blocked.
                    They are sent inside the tunnel after a device's first
                    connect, never written into codes. Unlike --exit-address
                    these may be on other hosts (a second relay sharing the
                    keys and certificate), so they are not checked against
                    this server. With neither this nor --no-extra-address, and
                    when --host is a global address of this host, the installer
                    auto-detects one usable second address (a global IPv6, else
                    a second global IPv4) and advertises it — IP-block failover
                    by default; it degrades to none when the host has only one
  --no-extra-address  advertise no alternates (opt out of auto-detection) and
                    drop any stored list
  --pq-psk          let clients rotate their WireGuard pre-shared key with
                    ML-KEM-768 (后量子前向安全; on by default for a new
                    installation, an existing one keeps its setting; it
                    passed its formal model and fault-injection gates in CI,
                    not yet in the field). The rotation rides the
                    client's own connection when the relay was built with
                    Go 1.24 or later (release builds are), which negotiates
                    the hybrid X25519MLKEM768 key exchange
  --peer-scrub      privacy: clear each WireGuard peer's handshake time and
                    transfer counters about five minutes after its session
                    ends (otherwise the kernel keeps them until a reboot)
  --no-peer-scrub   keep them (the default)
  --conntrack-timeout  privacy, HOST-WIDE: expire an idle established TCP
                    connection's tracking entry sooner (after no traffic for
                    ~2 h instead of the ~5-day default), for every program on
                    the server, not only the relay (sets
                    net.netfilter.nf_conntrack_tcp_timeout_established = 7440 in
                    /etc/sysctl.d/99-cuven.conf; the kernel default is 432000).
                    Off by default: it is the operator's call because it changes
                    the whole host
  --no-conntrack-timeout  leave the kernel's conntrack timeout alone (the default)
  --flow-duplication  experimental: send one spaced copy of the messages
                    that start flows to clients that ask for it (their own
                    switch), within 3 % of the bytes sent; helps page loads
                    on lossy networks (DESIGN19 LOSSY-E, not yet measured)
                    On by default for a new installation; an existing one
                    keeps its setting
  --no-flow-duplication  turn it off
  --tcp-termination the relay terminates the TCP connections of clients that
                    ask for it (标准模式 only) and dials their destinations
                    itself. The relay then sees each one's destination
                    address, port and bytes (in its memory) and websites see
                    the server's TCP. On by default for new installations;
                    an existing installation keeps its setting
  --no-tcp-termination  turn it off
  --udp-termination needs --tcp-termination: the relay also sends the UDP
                    datagrams (DNS excepted) of 标准模式 clients that ask for
                    it from its own sockets, with loss repair, under an egress
                    policy and per-client caps. The relay then sees each UDP
                    flow's destination address, port and datagrams (in its
                    memory). On by default with TCP termination for a new
                    installation; a rerun keeps the setting
  --no-udp-termination  turn it off
  --early-data      accept 0-RTT for 快速恢复连接 (one round trip less on
                    reconnects within 10 minutes); the connect request sent in
                    0-RTT has no forward secrecy. On by default for a new
                    install; an existing install keeps its saved choice
  --no-early-data   turn it off
  --no-pq-psk       turn the rotation off and restore every peer's
                    configured pre-shared key (the default)
  --no-server-persona  escape hatch: the relay answers probes with Go's own
                    server parameters instead of a mainstream server's
                    (cuven-wg-relay -server-persona=false); only if a client
                    misbehaves with the persona
  --server-persona  back to the persona (the default)
  --rome            serve Cuven Rome, a proxy protocol for Cuven's Rome
                    client, on the same ports with the same certificate and
                    decoy (the default for a new install; an existing install
                    without it is asked once on a terminal, never with --yes). Every code
                    gets its own Rome user and a 2-in-1 QR code that sets up
                    both; apps older than it reject that code. When Rome has
                    no user yet, the run adds one named home and prints its
                    link; add more with cuvenctl rome add
  --no-rome         do not serve Cuven Rome (its users are kept)
  --rome-turbo-mbps N
                    the highest 极速模式 (turbo, a fixed-rate sender)
                    downlink a Rome user may be granted, 0 to 100000 Mbit/s;
                    0, the default, offers no turbo. A user also needs its own
                    cap (cuvenctl rome add NAME --turbo MBPS). Turbo is unfair
                    to other traffic on the path and easier to detect
  --rome-0rtt       Rome: accept 0-RTT (off by default; an on-path observer
                    can replay one flight per ticket)
  --no-rome-0rtt    Rome: refuse ticket logins in QUIC 0-RTT data (the
                    default for a new install, or when Rome is newly turned on)
  --mirage          Mirage pass-through (experimental; the default for a new
                    install with --domain): connections without a device token
                    go to a real website server on this host (Caddy, installed
                    and run as cuven-origin.service, with its own Let's Encrypt
                    certificate through port 80), which serves the decoy; a
                    prober talks to that server, not to the relay
  --no-mirage       turn it off: such connections get the relay's own answers
  --mirage-strict   with --mirage, splice the TCP port's connections without a
                    device token to the origin (experimental, off by default:
                    only apps that send the token can then use the TCP carrier;
                    without it the relay only counts tokens). Cuven Rome
                    cannot be served with it (pass --no-rome)
  --no-mirage-strict  back to counting only (the default)
  --version vX.Y.Z  release to download (default: this installer's release)
  --binary PATH     install this cuven-wg-relay binary instead of downloading
                    (built with Go 1.24 or later for --pq-psk in the carrier)
  --cuvenctl PATH   install this cuvenctl script instead of downloading
  --yes             do not ask for confirmation
  -h, --help        show this help

Omitted options keep the values of a previous installation. An upgrade adds
no code or client unless --name names a new one. Every run also tunes the
kernel for the relay (/etc/sysctl.d/99-cuven.conf): BBR for the relay's TCP
port where the kernel has it, larger TCP and UDP buffer limits, and no TCP
slow start after idle; cuvenctl uninstall removes it.
Manage codes and clients afterwards with cuvenctl (cuvenctl help).
EOF
}

OPT_DOMAIN='' OPT_NO_DOMAIN=0 OPT_AUTO_DOMAIN=0 OPT_HOST='' OPT_PORT='' OPT_NAME='' OPT_VERSION=''
OPT_BINARY='' OPT_CUVENCTL='' OPT_DEVICES='' OPT_EXPIRES='' OPT_SINGLE=0 ASSUME_YES=0
OPT_QUIC_BBR=0 OPT_NO_QUIC_BBR=0 OPT_QUIC_CC='' OPT_TUNNEL_CC_ALLOW=''
OPT_WILDCARD_DOMAIN='' OPT_DNS_PROVIDER='' OPT_DNS_TOKEN_FILE='' OPT_WILDCARD_CERT='' OPT_WILDCARD_KEY='' OPT_NO_WILDCARD=0
OPT_PQ_PSK=0 OPT_NO_PQ_PSK=0 OPT_PEER_SCRUB=0 OPT_NO_PEER_SCRUB=0 OPT_CONNTRACK_TIMEOUT=0 OPT_NO_CONNTRACK_TIMEOUT=0 OPT_FLOW_DUP=0 OPT_NO_FLOW_DUP=0 OPT_TCP_TERM=0 OPT_NO_TCP_TERM=0 OPT_UDP_TERM=0 OPT_NO_UDP_TERM=0 OPT_EARLY_DATA=0 OPT_NO_EARLY_DATA=0 OPT_PERSONA=0 OPT_NO_PERSONA=0 OPT_DEFAULT_SITE=0 OPT_NO_DEFAULT_SITE=0
OPT_ROME=0 OPT_NO_ROME=0 OPT_ROME_TURBO='' OPT_ROME_0RTT=0 OPT_NO_ROME_0RTT=0 OPT_MIRAGE=0 OPT_NO_MIRAGE=0 OPT_MIRAGE_STRICT=0 OPT_NO_MIRAGE_STRICT=0
# PQ_PSK_GATE is 1 once D-25's gates pass in CI (the formal model and
# scripts/vps/test/pq-chaos.sh); at 0, --pq-psk is refused. Both passed on
# 3908bf6: Formal models (ProVerif), and pq-chaos.sh in the VPS job, Actions
# run 47044612785. The rotation stays off unless --pq-psk asks for it.
PQ_PSK_GATE=1
# TCP_TERM_NEW_DEFAULT (TCP-TERM default, DECISIONS #7): 1 turns -tcp-termination
# on for a new installation unless --no-tcp-termination is given; clients ask
# for it only in 标准模式, so 高安全 and 智能 never use it. An existing
# installation keeps what it has. A relay build without the flag drops the
# default with a warning instead of refusing the install. 0 restores opt-in.
TCP_TERM_NEW_DEFAULT=${CUVEN_TCP_TERM_NEW_DEFAULT:-1}
# ROME_NEW_DEFAULT (one-click Solomon + Rome): 1 serves Cuven Rome on a new
# installation unless --no-rome is given, and every code gets its own Rome
# user (the 2-in-1 QR code). An existing installation without Rome is offered
# it once (ROME_OFFERED); --yes accepts. A relay build without Rome drops the
# default with a warning. 0 restores opt-in (--rome).
ROME_NEW_DEFAULT=${CUVEN_ROME_NEW_DEFAULT:-1}
TCP_TERM_DEFAULTED=0
# BBR3_GATE is 1 once the relay's BBRv3 passes its gate (agile flips
# bbr3.GatePassed and patch 19 installs it); until then a relay refuses to start
# with -quic-cc bbr3, so --quic-cc bbr3 is refused here and a stored bbr3 runs
# NewReno. --tunnel-cc-allow bbr3 is harmless: the relay offers only what it can.
BBR3_GATE=0
# RELEASE_SIGNED_REQUIRED is 1 once the owner pins the release keys (DESIGN19
# PRIV-4, Q13): every downloaded release must then carry a valid SHA256SUMS.sig.
# At 0 an unsigned release is accepted with a warning, but only while this
# server has never installed a signed one; a signed release is always verified.
RELEASE_SIGNED_REQUIRED=0
OPT_DECOY_DIR='' OPT_DECOY_URL='' OPT_NO_DECOY=0 OPT_HOP_PREFIX='' OPT_HOP_PORTS='' OPT_NO_HOP=0 OPT_R2_HOST='' OPT_NO_R2=0
OPT_EXIT_ADDRESS='' OPT_NO_EXIT_ADDRESS=0
OPT_EXTRA_ADDRESS='' OPT_NO_EXTRA_ADDRESS=0

parse_args() {
    local option value
    while (($# > 0)); do
        option=$1
        value=''
        case $option in
        --*=*)
            value=${option#*=}
            option=${option%%=*}
            ;;
        --domain | --host | --port | --name | --version | --binary | --cuvenctl | --devices | --expires | --decoy-dir | --decoy-url | --hop-prefix | --hop-ports | --r2-host | --quic-cc | --tunnel-cc-allow | --exit-address | --extra-address | --wildcard-domain | --dns-provider | --dns-token-file | --wildcard-cert | --wildcard-key | --rome-turbo-mbps)
            (($# >= 2)) || usage_error "$option requires a value"
            value=$2
            shift
            ;;
        esac
        case $option in
        --domain | --host | --port | --name | --version | --binary | --cuvenctl | --devices | --expires | --decoy-dir | --decoy-url | --hop-prefix | --hop-ports | --r2-host | --quic-cc | --tunnel-cc-allow | --exit-address | --extra-address | --wildcard-domain | --dns-provider | --dns-token-file | --wildcard-cert | --wildcard-key | --rome-turbo-mbps)
            [[ -n $value ]] || usage_error "$option requires a value"
            ;;
        esac
        case $option in
        --domain) OPT_DOMAIN=${value,,} ;;
        --host) OPT_HOST=$value ;;
        --port) OPT_PORT=$value ;;
        --name) OPT_NAME=$value ;;
        --version) OPT_VERSION=$value ;;
        --binary) OPT_BINARY=$value ;;
        --cuvenctl) OPT_CUVENCTL=$value ;;
        --devices) OPT_DEVICES=$value ;;
        --expires) OPT_EXPIRES=$value ;;
        --decoy-dir) OPT_DECOY_DIR=$value ;;
        --decoy-url) OPT_DECOY_URL=$value ;;
        --hop-prefix) OPT_HOP_PREFIX=${value,,} ;;
        --hop-ports) OPT_HOP_PORTS=$value ;;
        --r2-host) OPT_R2_HOST=${value,,} ;;
        --exit-address) OPT_EXIT_ADDRESS=${value,,} ;;
        --extra-address) OPT_EXTRA_ADDRESS=${value,,} ;;
        --quic-cc) OPT_QUIC_CC=${value,,} ;;
        --tunnel-cc-allow) OPT_TUNNEL_CC_ALLOW=${value,,} ;;
        --rome-turbo-mbps) OPT_ROME_TURBO=$value ;;
        --wildcard-domain) OPT_WILDCARD_DOMAIN=${value,,} ;;
        --dns-provider) OPT_DNS_PROVIDER=${value,,} ;;
        --dns-token-file) OPT_DNS_TOKEN_FILE=$value ;;
        --wildcard-cert) OPT_WILDCARD_CERT=$value ;;
        --wildcard-key) OPT_WILDCARD_KEY=$value ;;
        --no-domain | --auto-domain | --single-device | --quic-bbr | --no-quic-bbr | --no-decoy | --no-hop | --no-r2 | --no-exit-address | --no-extra-address | --pq-psk | --no-pq-psk | --peer-scrub | --no-peer-scrub | --conntrack-timeout | --no-conntrack-timeout | --flow-duplication | --no-flow-duplication | --tcp-termination | --no-tcp-termination | --udp-termination | --no-udp-termination | --early-data | --no-early-data | --server-persona | --no-server-persona | --default-site | --no-default-site | --no-wildcard | --rome | --no-rome | --rome-0rtt | --no-rome-0rtt | --mirage | --no-mirage | --mirage-strict | --no-mirage-strict | --yes | -h | --help)
            [[ $1 != *=* ]] || usage_error "$option takes no value"
            case $option in
            --no-domain) OPT_NO_DOMAIN=1 ;;
            --auto-domain) OPT_AUTO_DOMAIN=1 ;;
            --single-device) OPT_SINGLE=1 ;;
            --quic-bbr) OPT_QUIC_BBR=1 ;;
            --no-quic-bbr) OPT_NO_QUIC_BBR=1 ;;
            --no-decoy) OPT_NO_DECOY=1 ;;
            --no-hop) OPT_NO_HOP=1 ;;
            --no-r2) OPT_NO_R2=1 ;;
            --no-exit-address) OPT_NO_EXIT_ADDRESS=1 ;;
            --no-extra-address) OPT_NO_EXTRA_ADDRESS=1 ;;
            --pq-psk) OPT_PQ_PSK=1 ;;
            --no-pq-psk) OPT_NO_PQ_PSK=1 ;;
            --peer-scrub) OPT_PEER_SCRUB=1 ;;
            --no-peer-scrub) OPT_NO_PEER_SCRUB=1 ;;
            --conntrack-timeout) OPT_CONNTRACK_TIMEOUT=1 ;;
            --no-conntrack-timeout) OPT_NO_CONNTRACK_TIMEOUT=1 ;;
            --flow-duplication) OPT_FLOW_DUP=1 ;;
            --no-flow-duplication) OPT_NO_FLOW_DUP=1 ;;
            --tcp-termination) OPT_TCP_TERM=1 ;;
            --no-tcp-termination) OPT_NO_TCP_TERM=1 ;;
            --udp-termination) OPT_UDP_TERM=1 ;;
            --no-udp-termination) OPT_NO_UDP_TERM=1 ;;
            --early-data) OPT_EARLY_DATA=1 ;;
            --no-early-data) OPT_NO_EARLY_DATA=1 ;;
            --server-persona) OPT_PERSONA=1 ;;
            --no-server-persona) OPT_NO_PERSONA=1 ;;
            --default-site) OPT_DEFAULT_SITE=1 ;;
            --no-default-site) OPT_NO_DEFAULT_SITE=1 ;;
            --no-wildcard) OPT_NO_WILDCARD=1 ;;
            --rome) OPT_ROME=1 ;;
            --no-rome) OPT_NO_ROME=1 ;;
            --rome-0rtt) OPT_ROME_0RTT=1 ;;
            --no-rome-0rtt) OPT_NO_ROME_0RTT=1 ;;
            --mirage) OPT_MIRAGE=1 ;;
            --no-mirage) OPT_NO_MIRAGE=1 ;;
            --mirage-strict) OPT_MIRAGE_STRICT=1 ;;
            --no-mirage-strict) OPT_NO_MIRAGE_STRICT=1 ;;
            --yes) ASSUME_YES=1 ;;
            *)
                usage
                exit 0
                ;;
            esac
            ;;
        *) usage_error "unknown option ${option%%=*}" ;;
        esac
        shift
    done
    if [[ -n $OPT_DOMAIN ]]; then
        ((OPT_NO_DOMAIN == 0)) || usage_error "--domain and --no-domain cannot be combined"
        valid_domain "$OPT_DOMAIN" || usage_error "--domain must be a DNS name such as vpn.example.com"
    fi
    if ((OPT_AUTO_DOMAIN)); then
        if [[ -n $OPT_DOMAIN$OPT_WILDCARD_DOMAIN ]] || ((OPT_NO_DOMAIN)); then
            usage_error "--auto-domain cannot be combined with --domain, --wildcard-domain or --no-domain"
        fi
    fi
    check_wildcard_options
    ((OPT_QUIC_BBR == 0 || OPT_NO_QUIC_BBR == 0)) || usage_error "--quic-bbr and --no-quic-bbr cannot be combined"
    ((OPT_ROME == 0 || OPT_NO_ROME == 0)) || usage_error "--rome and --no-rome cannot be combined"
    ((OPT_MIRAGE == 0 || OPT_NO_MIRAGE == 0)) || usage_error "--mirage and --no-mirage cannot be combined"
    ((OPT_MIRAGE_STRICT == 0 || OPT_NO_MIRAGE_STRICT == 0)) || usage_error "--mirage-strict and --no-mirage-strict cannot be combined"
    ((OPT_ROME_0RTT == 0 || OPT_NO_ROME_0RTT == 0)) || usage_error "--rome-0rtt and --no-rome-0rtt cannot be combined"
    [[ -z $OPT_ROME_TURBO ]] || valid_turbo_mbps "$OPT_ROME_TURBO" ||
        usage_error "--rome-turbo-mbps must be a number from 0 to 100000"
    if [[ -n $OPT_QUIC_CC ]]; then
        ((OPT_QUIC_BBR == 0 && OPT_NO_QUIC_BBR == 0)) || usage_error "--quic-cc cannot be combined with --quic-bbr or --no-quic-bbr"
        [[ $OPT_QUIC_CC =~ ^(newreno|bbr1|bbr3)$ ]] || usage_error "--quic-cc must be newreno, bbr1 or bbr3"
        [[ $OPT_QUIC_CC != bbr3 ]] || ((BBR3_GATE)) ||
            die "--quic-cc bbr3 is not available yet (its gate has not passed); use newreno or bbr1"
    fi
    if [[ -n $OPT_TUNNEL_CC_ALLOW ]]; then
        [[ $OPT_TUNNEL_CC_ALLOW != bbr3,breaker ]] || OPT_TUNNEL_CC_ALLOW=breaker,bbr3
        [[ $OPT_TUNNEL_CC_ALLOW =~ ^(none|breaker|bbr3|breaker,bbr3|default)$ ]] ||
            usage_error "--tunnel-cc-allow must be none, breaker, bbr3, breaker,bbr3 or default"
    fi
    [[ -z $OPT_HOST ]] || valid_ip "$OPT_HOST" ||
        usage_error "--host must be a numeric IPv4 or IPv6 address without brackets"
    [[ -z $OPT_PORT ]] || valid_port "$OPT_PORT" || usage_error "--port must be a number from 1 to 65535"
    [[ $OPT_PORT != "$WG_PORT" ]] || usage_error "--port cannot be $WG_PORT: WireGuard uses UDP $WG_PORT on the server"
    if ((OPT_SINGLE)); then
        [[ -z $OPT_NAME ]] || valid_name "$OPT_NAME" ||
            usage_error "--name must be 1 to 32 characters from A-Z a-z 0-9 . _ -"
        [[ -z $OPT_DEVICES && -z $OPT_EXPIRES ]] || usage_error "--devices and --expires cannot be used with --single-device"
    else
        [[ -z $OPT_NAME ]] || valid_code_name "$OPT_NAME" ||
            usage_error "--name must be 1 to 24 characters from A-Z a-z 0-9 _ - (a code name)"
    fi
    [[ -z $OPT_DEVICES ]] || valid_devices "$OPT_DEVICES" || usage_error "--devices must be a number from 1 to $MAX_CLIENTS"
    [[ -z $OPT_EXPIRES ]] || valid_expires "$OPT_EXPIRES" || usage_error "--expires must be 1h to 8760h, 1d to 365d or never"
    [[ -z $OPT_VERSION ]] || valid_version "$OPT_VERSION" || usage_error "--version must look like v1.2.3"
    [[ -z $OPT_BINARY || -f $OPT_BINARY ]] || usage_error "--binary: $OPT_BINARY is not a file"
    [[ -z $OPT_CUVENCTL || -f $OPT_CUVENCTL ]] || usage_error "--cuvenctl: $OPT_CUVENCTL is not a file"
    [[ -z $OPT_DECOY_DIR || -z $OPT_DECOY_URL ]] || usage_error "--decoy-dir and --decoy-url cannot be combined"
    ((OPT_NO_DECOY == 0)) || [[ -z $OPT_DECOY_DIR$OPT_DECOY_URL ]] ||
        usage_error "--no-decoy cannot be combined with --decoy-dir or --decoy-url"
    [[ -z $OPT_DECOY_DIR || -d $OPT_DECOY_DIR ]] || usage_error "--decoy-dir: $OPT_DECOY_DIR is not a directory"
    [[ -z $OPT_DECOY_URL ]] || valid_decoy_url "$OPT_DECOY_URL" ||
        usage_error "--decoy-url must be an http or https URL such as http://127.0.0.1:8080"
    ((OPT_NO_HOP == 0)) || [[ -z $OPT_HOP_PREFIX$OPT_HOP_PORTS ]] ||
        usage_error "--no-hop cannot be combined with --hop-prefix or --hop-ports"
    [[ -z $OPT_HOP_PREFIX ]] || valid_hop_prefix "$OPT_HOP_PREFIX" ||
        usage_error "--hop-prefix must be an IPv6 /64 written as four groups, such as 2a01:4f8:1:2::/64"
    [[ -z $OPT_HOP_PREFIX ]] || hop_prefix_routable "$OPT_HOP_PREFIX" ||
        usage_error "--hop-prefix: $OPT_HOP_PREFIX is not a global unicast IPv6 /64 outside private and special ranges (documentation, Teredo, benchmarking, NAT64, discard, 6to4); the relay refuses it"
    [[ -z $OPT_HOP_PORTS ]] || valid_port_range "$OPT_HOP_PORTS" ||
        usage_error "--hop-ports must be FIRST-LAST within 1024-65535, at most 4096 ports, without $WG_PORT"
    ((OPT_NO_R2 == 0)) || [[ -z $OPT_R2_HOST ]] || usage_error "--r2-host and --no-r2 cannot be combined"
    ((OPT_PQ_PSK == 0 || OPT_NO_PQ_PSK == 0)) || usage_error "--pq-psk and --no-pq-psk cannot be combined"
    ((OPT_PEER_SCRUB == 0 || OPT_NO_PEER_SCRUB == 0)) || usage_error "--peer-scrub and --no-peer-scrub cannot be combined"
    ((OPT_CONNTRACK_TIMEOUT == 0 || OPT_NO_CONNTRACK_TIMEOUT == 0)) || usage_error "--conntrack-timeout and --no-conntrack-timeout cannot be combined"
    ((OPT_FLOW_DUP == 0 || OPT_NO_FLOW_DUP == 0)) || usage_error "--flow-duplication and --no-flow-duplication cannot be combined"
    ((OPT_TCP_TERM == 0 || OPT_NO_TCP_TERM == 0)) || usage_error "--tcp-termination and --no-tcp-termination cannot be combined"
    ((OPT_UDP_TERM == 0 || OPT_NO_UDP_TERM == 0)) || usage_error "--udp-termination and --no-udp-termination cannot be combined"
    ((OPT_EARLY_DATA == 0 || OPT_NO_EARLY_DATA == 0)) || usage_error "--early-data and --no-early-data cannot be combined"
    ((OPT_PERSONA == 0 || OPT_NO_PERSONA == 0)) || usage_error "--server-persona and --no-server-persona cannot be combined"
    ((OPT_DEFAULT_SITE == 0 || OPT_NO_DEFAULT_SITE == 0)) || usage_error "--default-site and --no-default-site cannot be combined"
    [[ -z $OPT_R2_HOST ]] || valid_domain "$OPT_R2_HOST" || usage_error "--r2-host must be a DNS name"
}

usage_error() {
    printf 'error: %s\nRun cuven-install.sh --help for the options.\n' "$1" >&2
    exit 2
}

valid_version() { [[ $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$ ]]; }

valid_repo() { [[ $1 =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; }

detect_platform() {
    local id='' version_id='' id_like=''
    if [[ -r /etc/os-release ]]; then
        {
            read -r id || true
            read -r version_id || true
            read -r id_like || true
        } < <(
            # shellcheck disable=SC1091 # os-release is a shell-compatible file.
            . /etc/os-release
            printf '%s\n%s\n%s\n' "${ID:-}" "${VERSION_ID:-}" "${ID_LIKE:-}"
        )
    fi
    if command -v apt-get >/dev/null; then
        PACKAGE_MANAGER=apt
        case "$id:$version_id" in
        debian:11 | debian:12 | debian:13 | ubuntu:20.04 | ubuntu:22.04 | ubuntu:24.04) ;;
        *) warn "${id:-this system} ${version_id} is not a tested release (Debian 11-13, Ubuntu 20.04-24.04); continuing" ;;
        esac
    elif command -v dnf >/dev/null; then
        PACKAGE_MANAGER=dnf
        warn "RHEL-family support (${id:-unknown} ${version_id}${id_like:+, like $id_like}) is best effort"
    else
        die "no apt-get or dnf found; this installer supports Debian, Ubuntu and RHEL-family systems"
    fi
    case $(uname -m) in
    x86_64 | amd64) ARCH=amd64 ;;
    aarch64 | arm64) ARCH=arm64 ;;
    *) die "unsupported CPU architecture $(uname -m); amd64 and arm64 are supported" ;;
    esac
}

# check_wildcard_options validates --wildcard-domain and its companions (C17/I19)
# before anything changes. The token file is read here only to check its shape.
check_wildcard_options() {
    if [[ -z $OPT_WILDCARD_DOMAIN ]]; then
        [[ -z $OPT_DNS_PROVIDER$OPT_DNS_TOKEN_FILE$OPT_WILDCARD_CERT$OPT_WILDCARD_KEY ]] ||
            usage_error "--dns-provider, --dns-token-file, --wildcard-cert and --wildcard-key need --wildcard-domain"
        return 0
    fi
    if [[ -n $OPT_DOMAIN ]] || ((OPT_NO_DOMAIN)); then
        usage_error "--wildcard-domain cannot be combined with --domain or --no-domain"
    fi
    ((OPT_NO_WILDCARD == 0)) || usage_error "--wildcard-domain and --no-wildcard cannot be combined"
    valid_domain "$OPT_WILDCARD_DOMAIN" || usage_error "--wildcard-domain must be a DNS name such as example.com"
    if [[ -n $OPT_DNS_PROVIDER ]]; then
        [[ $OPT_DNS_PROVIDER == cloudflare ]] || usage_error "--dns-provider must be cloudflare"
        [[ -z $OPT_WILDCARD_CERT$OPT_WILDCARD_KEY ]] || usage_error "--dns-provider cannot be combined with --wildcard-cert or --wildcard-key"
    else
        [[ -z $OPT_DNS_TOKEN_FILE ]] || usage_error "--dns-token-file needs --dns-provider"
        [[ -n $OPT_WILDCARD_CERT && -n $OPT_WILDCARD_KEY ]] ||
            usage_error "--wildcard-domain needs --dns-provider cloudflare, or --wildcard-cert and --wildcard-key"
    fi
    if [[ -n $OPT_DNS_TOKEN_FILE ]]; then
        # One token of the characters Cloudflare uses; its value is never printed.
        [[ -f $OPT_DNS_TOKEN_FILE && -r $OPT_DNS_TOKEN_FILE ]] || usage_error "--dns-token-file must be a readable file"
        if (($(wc -l <"$OPT_DNS_TOKEN_FILE") > 1)) || ! grep -qxE '[A-Za-z0-9_.-]{20,256}' "$OPT_DNS_TOKEN_FILE"; then
            usage_error "--dns-token-file must hold one API token on one line"
        fi
    fi
    local file
    for file in "$OPT_WILDCARD_CERT" "$OPT_WILDCARD_KEY"; do
        [[ -z $file || ( -f $file && -r $file ) ]] || usage_error "--wildcard-cert and --wildcard-key must be readable files"
    done
}

# new_wildcard_label prints a random server-name label: a letter, then 7 to 11
# letters or digits (8 to 12 characters).
new_wildcard_label() {
    local bytes length letters=abcdefghijklmnopqrstuvwxyz0123456789 label='' i
    bytes=$(od -An -tu1 -N13 /dev/urandom) || die "could not read /dev/urandom"
    read -r -a bytes <<<"$bytes"
    length=$((8 + bytes[0] % 5))
    label=${letters:bytes[1] % 26:1}
    for ((i = 2; i <= length; i++)); do
        label+=${letters:bytes[i] % 36:1}
    done
    printf '%s\n' "$label"
}

# choose_domain sets DOMAIN for a first installation given neither --domain nor
# --no-domain: an own domain with a publicly trusted certificate is the default,
# a bare IP the fallback the operator picks knowingly. It asks on the terminal;
# with --yes or without a terminal it refuses.
choose_domain() {
    local answer prompt="Domain name for this server (recommended; it must resolve to this server), or empty for other choices: "
    if [[ ${ASSUME_YES:-0} == 1 ]] || ! { printf '%s' "$prompt" >/dev/tty; } 2>/dev/null; then
        usage_error "choose how clients reach this server: --domain NAME (recommended: a domain that resolves to this server, with a Let's Encrypt certificate), --auto-domain (a free A-B-C-D.sslip.io name for the address) or --no-domain (fallback: the bare IP with a self-signed certificate; it works, but the server is easier to identify)"
    fi
    while :; do
        read -r answer </dev/tty || die "no answer on the terminal; pass --domain NAME, --auto-domain or --no-domain"
        answer=${answer,,}
        if [[ -z $answer ]]; then
            if confirm "No domain of your own: use a free name for this server's IPv4 address (A-B-C-D.sslip.io) with a Let's Encrypt certificate instead? Clients then send a real server name (recommended over the bare IP)."; then
                DOMAIN=$AUTO_DOMAIN
                return
            elif confirm "Use the bare IP with a self-signed certificate? It works, but the server is easier to identify (no server name, no publicly trusted certificate)."; then
                DOMAIN=''
                return
            fi
        elif valid_domain "$answer"; then
            DOMAIN=$answer
            return
        else
            printf 'Not a DNS name such as vpn.example.com.\n' >/dev/tty
        fi
        printf '%s' "$prompt" >/dev/tty
    done
}

# AUTO_DOMAIN marks --auto-domain until the address is known.
AUTO_DOMAIN='@auto'

# resolve_auto_domain turns the --auto-domain marker into A-B-C-D.sslip.io for
# HOST (DESIGN19 FP-3), or the bare IP when that cannot work (an IPv6 HOST).
resolve_auto_domain() {
    [[ $DOMAIN == "$AUTO_DOMAIN" ]] || return 0
    if valid_ipv4 "$HOST" && public_ipv4 "$HOST"; then
        DOMAIN="${HOST//./-}.sslip.io"
        log "Using the free server name $DOMAIN (sslip.io answers it with $HOST); clients send it as the server name"
    else
        warn "--auto-domain needs a public IPv4 address; $HOST has none, so the bare IP is used"
        DOMAIN=''
    fi
}

# resolve_options merges the options with a previous installation's settings.
resolve_options() {
    HAVE_PREVIOUS=0
    if load_settings; then
        HAVE_PREVIOUS=1
    fi
    PREV_HOST=$S_HOST PREV_PORT=$S_PORT PREV_DOMAIN=$S_DOMAIN
    CLIENTS_BEFORE=$(client_count)
    CODES_BEFORE=$(count_codes)

    PORT=${OPT_PORT:-${PREV_PORT:-443}}
    if [[ -n $OPT_DOMAIN ]]; then
        DOMAIN=$OPT_DOMAIN
    elif ((OPT_NO_DOMAIN)); then
        DOMAIN=''
    elif ((OPT_AUTO_DOMAIN)); then
        DOMAIN=$AUTO_DOMAIN
    elif ((HAVE_PREVIOUS)) || [[ -n $OPT_WILDCARD_DOMAIN ]]; then
        DOMAIN=$PREV_DOMAIN # --wildcard-domain is a choice too; it clears DOMAIN below
    else
        choose_domain
    fi
    # --wildcard-domain (C17/I19, opt-in) replaces --domain; --domain or
    # --no-wildcard turns it off. The label is kept while the domain is.
    WILDCARD_DOMAIN=$S_WILDCARD_DOMAIN WILDCARD_LABEL=$S_WILDCARD_LABEL WILDCARD_MODE=$S_WILDCARD_MODE
    if [[ -n $OPT_WILDCARD_DOMAIN ]]; then
        DOMAIN=''
        [[ $OPT_WILDCARD_DOMAIN == "$WILDCARD_DOMAIN" ]] || WILDCARD_LABEL=''
        WILDCARD_DOMAIN=$OPT_WILDCARD_DOMAIN WILDCARD_MODE=cert
        [[ -z $OPT_DNS_PROVIDER ]] || WILDCARD_MODE=dns
        [[ -n $WILDCARD_LABEL ]] || WILDCARD_LABEL=$(new_wildcard_label)
        if [[ $WILDCARD_MODE == dns && -z $OPT_DNS_TOKEN_FILE && ! -s $DNS_TOKEN ]]; then
            usage_error "--dns-provider needs --dns-token-file (no token is installed yet)"
        fi
    elif [[ -n $OPT_DOMAIN ]] || ((OPT_NO_WILDCARD || OPT_NO_DOMAIN)); then
        WILDCARD_DOMAIN='' WILDCARD_LABEL='' WILDCARD_MODE=''
    fi
    PREV_SERVER_NAME=$(server_name)
    if [[ $DOMAIN == "$AUTO_DOMAIN" && $PORT != 443 ]]; then
        ((OPT_AUTO_DOMAIN == 0)) || die "--auto-domain needs port 443: the CA validates the name with TLS-ALPN-01 on TCP 443"
        warn "port $PORT is not 443, so no free server name: the bare IP is used"
        DOMAIN=''
    fi
    if [[ -n $DOMAIN && $PORT != 443 ]]; then
        die "--domain needs port 443: the CA validates the domain with TLS-ALPN-01 on TCP 443"
    fi
    if ((OPT_SINGLE)); then
        NAME=${OPT_NAME:-iphone}
    else
        NAME=${OPT_NAME:-home}
    fi
    VERSION=${OPT_VERSION:-$CUVEN_VERSION}
    # quic_cc supersedes quic_bbr; settings written before it have only quic_bbr.
    QUIC_CC=$S_QUIC_CC
    if [[ -z $QUIC_CC ]]; then
        QUIC_CC=newreno
        ((S_QUIC_BBR == 0)) || QUIC_CC=bbr1
    fi
    ((OPT_QUIC_BBR == 0)) || QUIC_CC=bbr1
    ((OPT_NO_QUIC_BBR == 0)) || QUIC_CC=newreno
    [[ -z $OPT_QUIC_CC ]] || QUIC_CC=$OPT_QUIC_CC
    if [[ $QUIC_CC == bbr3 ]] && ((!BBR3_GATE)); then
        warn "BBRv3 has not passed its gate; the relay runs NewReno"
        QUIC_CC=newreno
    fi
    QUIC_BBR=0
    [[ $QUIC_CC != bbr1 ]] || QUIC_BBR=1
    TUNNEL_CC_ALLOW=${OPT_TUNNEL_CC_ALLOW:-$S_TUNNEL_CC_ALLOW}
    # The release sequence only grows; a local --binary keeps the last one.
    RELEASE_SEQ=$S_RELEASE_SEQ
    [[ $TUNNEL_CC_ALLOW != default ]] || TUNNEL_CC_ALLOW=''
    # What the relay unit actually runs with, for the summary (set where the unit is written).
    CC_IN_EFFECT=newreno ALLOW_IN_EFFECT='' PEER_SCRUB_IN_EFFECT=0 CONNTRACK_IN_EFFECT=0 DEFAULT_SITE_IN_EFFECT=0
    DECOY_DIR=$S_DECOY_DIR DECOY_URL=$S_DECOY_URL
    if [[ -n $OPT_DECOY_DIR ]]; then
        DECOY_DIR=1 DECOY_URL=''
    elif [[ -n $OPT_DECOY_URL ]]; then
        DECOY_DIR=0 DECOY_URL=$OPT_DECOY_URL
    elif ((OPT_NO_DECOY)); then
        DECOY_DIR=0 DECOY_URL=''
    fi
    HOP_PREFIX=${OPT_HOP_PREFIX:-$S_HOP_PREFIX} HOP_PORTS=${OPT_HOP_PORTS:-$S_HOP_PORTS}
    ((OPT_NO_HOP == 0)) || HOP_PREFIX='' HOP_PORTS=''
    # A stored prefix from an earlier run that the relay now refuses would keep it
    # from starting: hopping is dropped and the settings are rewritten.
    if [[ -n $HOP_PREFIX ]] && ! hop_prefix_routable "$HOP_PREFIX"; then
        warn "the stored hop prefix $HOP_PREFIX is one the relay refuses (a special or private range); endpoint hopping is turned off"
        HOP_PREFIX='' HOP_PORTS=''
    fi
    # The relay hops only with its own certificate (-tls-cert), never with
    # -acme-domain: it refuses to start with both. Asked for now, the
    # combination is refused before any change; stored from an earlier run
    # (installers before this check accepted it), hopping is dropped.
    if [[ -n $DOMAIN && -n $HOP_PREFIX$HOP_PORTS ]]; then
        if [[ -n $OPT_DOMAIN$OPT_HOP_PREFIX$OPT_HOP_PORTS ]]; then
            usage_error "endpoint hopping needs a self-signed certificate; use it without --domain or drop --hop-prefix/--hop-ports (--no-hop)"
        fi
        warn "endpoint hopping does not work with --domain $DOMAIN (the relay would refuse to start); endpoint hopping is turned off"
        HOP_PREFIX='' HOP_PORTS=''
    fi
    # The same holds for the relay's own wildcard certificate (DNS-01); a
    # wildcard certificate you supply (--wildcard-cert) works with hopping.
    if [[ $WILDCARD_MODE == dns && -n $HOP_PREFIX$HOP_PORTS ]]; then
        if [[ -n $OPT_DNS_PROVIDER$OPT_HOP_PREFIX$OPT_HOP_PORTS ]]; then
            usage_error "endpoint hopping needs a certificate file; use --wildcard-cert instead of --dns-provider or drop --hop-prefix/--hop-ports (--no-hop)"
        fi
        warn "endpoint hopping does not work with --dns-provider (the relay would refuse to start); endpoint hopping is turned off"
        HOP_PREFIX='' HOP_PORTS=''
    fi
    if [[ -n $OPT_HOP_PREFIX ]]; then
        # Hop addresses drop new TCP and other UDP, so the prefix must not hold
        # an address this host uses for anything else.
        local own
        own=$(host_ipv6_in_prefix "$HOP_PREFIX" | grep -vxF -- "${OPT_HOST:-$S_HOST}" | head -n 1 || true)
        [[ -z $own ]] || die "--hop-prefix $HOP_PREFIX holds this server's address $own; use a separate routed /64"
    fi
    if [[ -n $HOP_PORTS ]]; then
        local first=${HOP_PORTS%-*} last=${HOP_PORTS#*-}
        ((PORT < first || PORT > last)) || die "--hop-ports $HOP_PORTS contains the relay port $PORT"
    fi
    EXIT_ADDRESS=${OPT_EXIT_ADDRESS:-$S_EXIT_ADDRESS}
    ((OPT_NO_EXIT_ADDRESS == 0)) || EXIT_ADDRESS=''
    if [[ -n $OPT_EXIT_ADDRESS ]]; then
        valid_exit_addresses "$OPT_EXIT_ADDRESS" ||
            usage_error "--exit-address takes one or two addresses, at most one IPv4 and one IPv6, separated by a comma"
        local exit
        for exit in ${OPT_EXIT_ADDRESS//,/ }; do
            [[ $exit != "${OPT_HOST:-$S_HOST}" ]] ||
                die "--exit-address $exit is the entry address (--host); the exit must be a second address of this server"
            host_has_address "$exit" ||
                die "--exit-address $exit is not an address of this server; add it to an interface first (your provider's second IP)"
        done
    fi
    # 备用服务器地址: up to two numeric relay addresses the relay sends to connected devices inside the tunnel
    # (-alternate-endpoint); codes never carry them. --no-extra-address clears any stored list.
    EXTRA_ADDRESS=${OPT_EXTRA_ADDRESS:-$S_EXTRA_ADDRESS}
    ((OPT_NO_EXTRA_ADDRESS == 0)) || EXTRA_ADDRESS=''
    if [[ -n $OPT_EXTRA_ADDRESS ]]; then
        valid_extra_addresses "$OPT_EXTRA_ADDRESS" ||
            usage_error "--extra-address takes one or two numeric IP addresses, separated by a comma"
        local extra
        for extra in ${OPT_EXTRA_ADDRESS//,/ }; do
            [[ ${extra,,} != "${OPT_HOST:-$S_HOST}" ]] ||
                die "--extra-address $extra is the primary address (--host); an alternate must be a different relay address"
        done
    elif [[ -z $EXTRA_ADDRESS ]] && ((OPT_NO_EXTRA_ADDRESS == 0)); then
        # IP-block by default: with no stored or given alternate, advertise a usable second address of this host
        # (a global IPv6, else a second global IPv4). The relay sends it inside the tunnel; it never enters a code.
        # Degrades cleanly to none when the host has only one global address. --no-extra-address opts out.
        EXTRA_ADDRESS=$(auto_extra_address "${OPT_HOST:-$S_HOST}" || true)
        if [[ -n $EXTRA_ADDRESS ]] && ! valid_extra_addresses "$EXTRA_ADDRESS"; then
            EXTRA_ADDRESS=''
        fi
        [[ -z $EXTRA_ADDRESS ]] ||
            log "备用服务器地址: advertising this host's second address $EXTRA_ADDRESS as a relay alternate (--no-extra-address to disable)"
    fi
    DEFAULT_SITE=$S_DEFAULT_SITE
    ((OPT_NO_DECOY == 0)) || DEFAULT_SITE=0
    ((OPT_DEFAULT_SITE == 0)) || DEFAULT_SITE=1
    ((OPT_NO_DEFAULT_SITE == 0)) || DEFAULT_SITE=0
    NO_PERSONA=$S_NO_PERSONA
    ((OPT_NO_PERSONA == 0)) || NO_PERSONA=1
    ((OPT_PERSONA == 0)) || NO_PERSONA=0
    # PROBE-1, Mirage 直通: on by default for a new install with a domain (its QR codes carry device tokens; there are
    # no older apps), kept as it was on an upgrade, never on a bare IP (it needs a WebPKI name).
    MIRAGE=$S_MIRAGE
    ((HAVE_PREVIOUS)) || [[ -z $DOMAIN ]] || MIRAGE=1
    ((OPT_MIRAGE == 0)) || MIRAGE=1
    ((OPT_NO_MIRAGE == 0)) || MIRAGE=0
    if ((MIRAGE)) && [[ -z $DOMAIN ]]; then
        ((OPT_MIRAGE == 0)) || die "--mirage needs --domain: the website origin gets its own certificate for the name"
        MIRAGE=0
    fi
    # Strict (the splice) only for apps that send the device token: off until such an app ships.
    MIRAGE_STRICT=$S_MIRAGE_STRICT
    ((OPT_MIRAGE_STRICT == 0)) || MIRAGE_STRICT=1
    ((OPT_NO_MIRAGE_STRICT == 0)) || MIRAGE_STRICT=0
    if ((MIRAGE_STRICT && !MIRAGE)); then
        ((OPT_MIRAGE_STRICT == 0)) || die "--mirage-strict needs --mirage"
        MIRAGE_STRICT=0
    fi
    ROME=$S_ROME ROME_0RTT=$S_ROME_0RTT ROME_TURBO=${OPT_ROME_TURBO:-$S_ROME_TURBO} ROME_OFFERED=$S_ROME_OFFERED
    ((HAVE_PREVIOUS || !ROME_NEW_DEFAULT)) || ROME=1
    ((OPT_ROME == 0)) || ROME=1
    ((OPT_NO_ROME == 0)) || ROME=0
    if ((ROME || OPT_NO_ROME || (!HAVE_PREVIOUS && ROME_NEW_DEFAULT))); then
        ROME_OFFERED=1
    elif ((ROME_NEW_DEFAULT && !ROME_OFFERED && !MIRAGE_STRICT)); then
        offer_rome
    fi
    # Mirage strict splices token-less hellos to the origin, Rome's included, so Rome would be unreachable.
    if ((ROME && MIRAGE_STRICT)); then
        die "Cuven Rome cannot be served with --mirage-strict: its connections carry no device token, so the relay would send them to the website origin. Pass --no-rome (Solomon only) or --no-mirage-strict."
    fi
    # Rome 0-RTT is off unless asked (an on-path observer can replay one 0-RTT flight per ticket): a new
    # install, or a run that newly turns Rome on, starts from off; an existing Rome install keeps its choice.
    if ((!HAVE_PREVIOUS || (ROME && !S_ROME))); then
        ROME_0RTT=0
    fi
    ((OPT_ROME_0RTT == 0)) || ROME_0RTT=1
    ((OPT_NO_ROME_0RTT == 0)) || ROME_0RTT=0
    PQ_PSK=$S_PQ_PSK
    # 后量子前向安全 is built into the clients (they rotate when the relay grants pqr): a new install offers it;
    # an existing install keeps its saved choice. --no-pq-psk turns it off.
    ((HAVE_PREVIOUS || OPT_NO_PQ_PSK || !PQ_PSK_GATE)) || PQ_PSK=1
    if ((OPT_PQ_PSK)); then
        ((PQ_PSK_GATE)) || die "后量子密钥轮换（实验性）尚未通过形式化验证与故障注入测试，暂不可启用 (post-quantum key rotation has not passed its formal model and fault-injection gates yet; --pq-psk is refused)"
        PQ_PSK=1
    fi
    ((OPT_NO_PQ_PSK == 0)) || PQ_PSK=0
    if ((PQ_PSK && !PQ_PSK_GATE)); then
        warn "post-quantum key rotation is turned off until it passes its gates; the configured pre-shared keys are restored"
        PQ_PSK=0
    fi
    PEER_SCRUB=$S_PEER_SCRUB
    ((OPT_PEER_SCRUB == 0)) || PEER_SCRUB=1
    ((OPT_NO_PEER_SCRUB == 0)) || PEER_SCRUB=0
    # Off by default (host-wide, the operator's call); an existing install keeps its saved choice, a flag overrides.
    CONNTRACK_TIMEOUT=$S_CONNTRACK_TIMEOUT
    ((OPT_CONNTRACK_TIMEOUT == 0)) || CONNTRACK_TIMEOUT=1
    ((OPT_NO_CONNTRACK_TIMEOUT == 0)) || CONNTRACK_TIMEOUT=0
    FLOW_DUP=$S_FLOW_DUP
    # LOSSY-E: a new install duplicates by default (only for clients that ask,
    # NEG dup); an existing install keeps its saved choice.
    ((HAVE_PREVIOUS || OPT_NO_FLOW_DUP)) || FLOW_DUP=1
    ((OPT_FLOW_DUP == 0)) || FLOW_DUP=1
    ((OPT_NO_FLOW_DUP == 0)) || FLOW_DUP=0
    TCP_TERM=$S_TCP_TERM UDP_TERM=$S_UDP_TERM EARLY_DATA=$S_EARLY_DATA EARLY_DATA_DEFAULTED=0 UDP_TERM_DEFAULTED=0
    TCP_TERM_DEFAULTED=0
    if ((!HAVE_PREVIOUS && TCP_TERM_NEW_DEFAULT && !OPT_TCP_TERM && !OPT_NO_TCP_TERM)); then
        TCP_TERM=1 TCP_TERM_DEFAULTED=1
    fi
    # 快速恢复连接 (REL-1b): a new install accepts 0-RTT by default; an existing
    # install keeps its saved choice. --no-early-data turns it off.
    if ((HAVE_PREVIOUS == 0 && OPT_EARLY_DATA == 0 && OPT_NO_EARLY_DATA == 0)); then
        EARLY_DATA=1 EARLY_DATA_DEFAULTED=1
    fi
    ((OPT_TCP_TERM == 0)) || TCP_TERM=1
    ((OPT_NO_TCP_TERM == 0)) || TCP_TERM=0
    # UDP-TERM (docs/design/UDP-TERM.md): built into 标准 with TCP-TERM (lead, SGT 12/9). A new install turns it
    # on with TCP-TERM, with its loss repair; an existing install keeps its saved choice. --no-udp-termination
    # turns it off.
    if ((!HAVE_PREVIOUS && TCP_TERM && !OPT_NO_UDP_TERM && !OPT_UDP_TERM)); then
        UDP_TERM=1 UDP_TERM_DEFAULTED=1
    fi
    ((OPT_UDP_TERM == 0)) || UDP_TERM=1
    ((OPT_NO_UDP_TERM == 0)) || UDP_TERM=0
    # UDP-TERM follows TCP-TERM unless asked for by name: turning TCP-TERM off turns it off too.
    ((TCP_TERM || OPT_UDP_TERM)) || UDP_TERM=0
    ((UDP_TERM == 0 || TCP_TERM)) || die "--udp-termination needs --tcp-termination (or pass --no-udp-termination)"
    ((OPT_EARLY_DATA == 0)) || EARLY_DATA=1
    ((OPT_NO_EARLY_DATA == 0)) || EARLY_DATA=0
    R2_HOST=${OPT_R2_HOST:-$S_R2_HOST}
    ((OPT_NO_R2 == 0)) || R2_HOST=''

    if ((HAVE_PREVIOUS && CLIENTS_BEFORE + CODES_BEFORE > 0)); then
        if [[ $PORT != "$PREV_PORT" ]]; then
            confirm "The port changes from $PREV_PORT to $PORT, so the QR codes of the $CLIENTS_BEFORE existing client(s) and device(s) and $CODES_BEFORE code(s) stop working. Continue?" ||
                die "cancelled"
        fi
        # The QR codes carry the server name, or the self-signed certificate's pin without one.
        local name
        name=$(S_DOMAIN=$DOMAIN S_WILDCARD_DOMAIN=$WILDCARD_DOMAIN S_WILDCARD_LABEL=$WILDCARD_LABEL server_name)
        if [[ $name != "$PREV_SERVER_NAME" ]]; then
            confirm "The certificate changes (${PREV_SERVER_NAME:-self-signed} to ${name:-self-signed}), so the QR codes of the $CLIENTS_BEFORE existing client(s) and device(s) and $CODES_BEFORE code(s) stop working. Continue?" ||
                die "cancelled"
        fi
    fi
}

download() {
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 --connect-timeout 20 -o "$2" "$1"
}

# fetch_artifacts puts the relay binary and cuvenctl into $WORK, from the
# --binary and --cuvenctl files or from the GitHub release, verified against
# its SHA256SUMS.
fetch_artifacts() {
    local needed=() asset line lines base
    if [[ -n $OPT_BINARY ]]; then
        cp -- "$OPT_BINARY" "$WORK/cuven-wg-relay"
    else
        needed+=("cuven-wg-relay-linux-$ARCH")
    fi
    if [[ -n $OPT_CUVENCTL ]]; then
        cp -- "$OPT_CUVENCTL" "$WORK/cuvenctl"
    else
        needed+=(cuvenctl)
    fi
    if ((${#needed[@]} > 0)); then
        if ! valid_repo "$CUVEN_REPO" || ! valid_version "$VERSION"; then
            die "this copy of cuven-install.sh is not from a GitHub release, so it does not know what to download." \
                "Use the installer from the release page, or pass --binary and --cuvenctl."
        fi
        base="https://github.com/$CUVEN_REPO/releases/download/$VERSION"
        mkdir "$WORK/download"
        log "Downloading Cuven Solomon $VERSION (${needed[*]}) from $base"
        download "$base/SHA256SUMS" "$WORK/download/SHA256SUMS" || die "could not download $base/SHA256SUMS"
        : >"$WORK/download/check"
        for asset in "${needed[@]}"; do
            lines=$(grep -cE "^[0-9a-f]{64} [ *](\./)?$asset\$" "$WORK/download/SHA256SUMS" || true)
            [[ $lines == 1 ]] || die "SHA256SUMS of $VERSION has $lines entries for $asset instead of one"
            line=$(grep -E "^[0-9a-f]{64} [ *](\./)?$asset\$" "$WORK/download/SHA256SUMS")
            printf '%s  %s\n' "${line%% *}" "$asset" >>"$WORK/download/check"
            download "$base/$asset" "$WORK/download/$asset" || die "could not download $base/$asset"
        done
        check_release_signature "$base"
        (cd "$WORK/download" && sha256sum --check --strict --quiet check) ||
            die "SHA-256 verification of the downloaded files failed; nothing was installed"
        [[ -n $OPT_BINARY ]] || mv "$WORK/download/cuven-wg-relay-linux-$ARCH" "$WORK/cuven-wg-relay"
        [[ -n $OPT_CUVENCTL ]] || mv "$WORK/download/cuvenctl" "$WORK/cuvenctl"
    fi
    bash -n "$WORK/cuvenctl" || die "cuvenctl is not a valid bash script"
}

# check_release_signature verifies the downloaded SHA256SUMS against its
# signature (PRIV-4) and sets RELEASE_SEQ. A release whose sequence is below the
# one this server last installed is a rollback and is refused, as is an unsigned
# release once a signed one was installed or when signatures are required.
check_release_signature() {
    local base=$1 seq
    if download "$base/SHA256SUMS.sig" "$WORK/download/SHA256SUMS.sig" 2>/dev/null; then
        command -v openssl >/dev/null || install_openssl
        openssl_ed25519 ||
            die "release $VERSION is signed, and verifying it needs OpenSSL 3 (Ed25519 with -rawin); this host has $(openssl version 2>/dev/null || echo no OpenSSL). Nothing was installed"
        seq=$(verify_release "$WORK/download/SHA256SUMS" "$WORK/download/SHA256SUMS.sig" "$VERSION") ||
            die "the signature of release $VERSION does not verify under the pinned release keys; nothing was installed"
        ((seq >= S_RELEASE_SEQ)) ||
            die "release $VERSION has sequence $seq, below $S_RELEASE_SEQ installed before: a rollback; nothing was installed"
        RELEASE_SEQ=$seq
        log "Release $VERSION is signed (sequence $seq)"
        return 0
    fi
    ((!RELEASE_SIGNED_REQUIRED)) || die "release $VERSION has no SHA256SUMS.sig and signatures are required; nothing was installed"
    ((S_RELEASE_SEQ == 0)) ||
        die "release $VERSION is not signed, but this server installed a signed release before (sequence $S_RELEASE_SEQ); nothing was installed"
    warn "release $VERSION is not signed; it is checked against its SHA256SUMS only"
}

# record_release_seq raises release_seq in the existing settings right after the
# new binaries are in place, so a later failure in this run cannot leave a
# signed upgrade without its sequence (write_settings rewrites it again later).
record_release_seq() {
    ((RELEASE_SEQ > S_RELEASE_SEQ)) && [[ -f $SETTINGS ]] || return 0
    if grep -q '^release_seq=' "$SETTINGS"; then
        sed -i "s/^release_seq=.*/release_seq=$RELEASE_SEQ/" "$SETTINGS" || die "could not record release sequence $RELEASE_SEQ"
    else
        printf 'release_seq=%s\n' "$RELEASE_SEQ" >>"$SETTINGS" || die "could not record release sequence $RELEASE_SEQ"
    fi
}

# install_relay_binary installs the relay next to its target and runs it
# there, since /tmp may not allow execution, before replacing the old one.
install_relay_binary() {
    local temporary
    mkdir -p "${RELAY_BIN%/*}"
    temporary=$(mktemp "${RELAY_BIN%/*}/.cuven-wg-relay.XXXXXX")
    if cat "$WORK/cuven-wg-relay" >"$temporary" && chmod 0755 "$temporary" && chown root:root "$temporary" &&
        "$temporary" -generate-key >/dev/null 2>&1; then
        # The opt-ins are checked on the new binary before it replaces the old
        # one, so a refusal leaves the server as it was.
        if ! check_relay_features "$temporary"; then
            rm -f "$temporary"
            exit 1
        fi
        if mv -f "$temporary" "$RELAY_BIN"; then
            return 0
        fi
    fi
    rm -f "$temporary"
    die "the cuven-wg-relay binary does not run on this machine ($ARCH)"
}

# install_openssl installs only OpenSSL, which checking a signed release needs
# before the other packages are installed (a minimal host may lack it).
install_openssl() {
    log "Installing OpenSSL to check the release signature"
    case $PACKAGE_MANAGER in
    apt)
        { DEBIAN_FRONTEND=noninteractive apt-get update -q &&
            DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends openssl; } ||
            die "could not install OpenSSL, which checking the signed release $VERSION needs; install the openssl package and run the installer again. Nothing else was changed"
        ;;
    dnf)
        dnf install -y -q openssl ||
            die "could not install OpenSSL, which checking the signed release $VERSION needs; install the openssl package and run the installer again. Nothing else was changed"
        ;;
    esac
}

install_packages() {
    local commands=(wg wg-quick qrencode iptables curl ip ss sha256sum openssl)
    local missing=0 command
    for command in "${commands[@]}"; do
        command -v "$command" >/dev/null || missing=1
    done
    [[ -n $ROOT || -s /etc/ssl/certs/ca-certificates.crt || -s /etc/pki/tls/certs/ca-bundle.crt ]] || missing=1
    if ((missing == 0)); then
        log "Required packages are already installed"
        return 0
    fi
    log "Installing packages: wireguard-tools qrencode iptables ca-certificates curl iproute2 openssl"
    case $PACKAGE_MANAGER in
    apt)
        DEBIAN_FRONTEND=noninteractive apt-get update -q ||
            die "apt-get update failed"
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
            -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
            wireguard-tools qrencode iptables ca-certificates curl iproute2 openssl ||
            die "package installation failed"
        ;;
    dnf)
        local packages=(wireguard-tools qrencode iptables ca-certificates curl iproute openssl)
        if ! dnf install -y -q "${packages[@]}"; then
            log "Retrying with EPEL enabled"
            if ! dnf install -y -q epel-release || ! dnf install -y -q "${packages[@]}"; then
                die "package installation failed"
            fi
        fi
        ;;
    esac
}

check_wireguard() {
    if [[ -n $ROOT ]]; then
        return 0
    fi
    modprobe wireguard 2>/dev/null || true
    if [[ -d /sys/module/wireguard ]]; then
        return 0
    fi
    if ip link add dev cuvenprobe0 type wireguard 2>/dev/null; then
        ip link del dev cuvenprobe0 2>/dev/null || true
        return 0
    fi
    if command -v "${WG_QUICK_USERSPACE_IMPLEMENTATION:-wireguard-go}" >/dev/null; then
        warn "the kernel has no WireGuard module; wg-quick will use the slower userspace implementation"
        return 0
    fi
    die "this kernel has no WireGuard support (Linux 5.6 and later include it; container VPS types such as OpenVZ or LXC usually lack it)"
}

# first_address prints the first usable global address of family 4 or 6 on
# an interface: not temporary, deprecated or tentative, and for IPv6 not a
# unique local address.
first_address() {
    ip -o "-$1" addr show dev "$2" scope global 2>/dev/null |
        awk '!/ (temporary|deprecated|tentative|dadfailed)( |$)/ {
            split($4, a, "/")
            if (a[1] !~ /^f[cd]/) { print a[1]; exit }
        }'
}

public_ipv4() {
    local a b
    valid_ipv4 "$1" || return 1
    IFS=. read -r a b _ _ <<<"$1"
    ((a == 0 || a == 10 || a == 127 || a >= 224)) && return 1
    ((a == 100 && b >= 64 && b <= 127)) && return 1
    ((a == 169 && b == 254)) && return 1
    ((a == 172 && b >= 16 && b <= 31)) && return 1
    ((a == 192 && b == 168)) && return 1
    [[ $1 == 192.0.0.* || $1 == 192.0.2.* || $1 == 198.51.100.* || $1 == 203.0.113.* ]] && return 1
    ((a == 198 && (b == 18 || b == 19))) && return 1
    return 0
}

# global_ipv6 succeeds for addresses in 2000::/3.
global_ipv6() { [[ $1 =~ ^[23][0-9A-Fa-f]{3}: ]]; }

detect_addresses() {
    local egress4 egress6 address4='' address6='' answer
    egress4=$(default_iface 4)
    egress6=$(default_iface 6)
    [[ -z $egress4 ]] || address4=$(first_address 4 "$egress4")
    [[ -z $egress6 ]] || address6=$(first_address 6 "$egress6")
    IPV6=0
    if [[ -n $address6 ]] && global_ipv6 "$address6"; then
        IPV6=1
    fi

    if [[ -n $OPT_HOST ]]; then
        HOST=$OPT_HOST
    elif [[ -n $PREV_HOST ]]; then
        HOST=$PREV_HOST
        log "Using server address $HOST from the previous installation (pass --host to change it)"
    else
        HOST=''
        if [[ -n $address4 ]] && public_ipv4 "$address4"; then
            HOST=$address4
        elif [[ -n $egress4 ]]; then
            log "The IPv4 address of $egress4 is not public; asking api.ipify.org for the public address"
            answer=$(curl -4 -fsS --max-time 10 https://api.ipify.org 2>/dev/null || true)
            if valid_ipv4 "$answer"; then
                HOST=$answer
            fi
        fi
        if [[ -z $HOST && -n $address6 ]] && global_ipv6 "$address6"; then
            HOST=$address6
        elif [[ -z $HOST ]]; then
            log "Asking api64.ipify.org for the public address"
            answer=$(curl -fsS --max-time 10 https://api64.ipify.org 2>/dev/null || true)
            if valid_ip "$answer"; then
                HOST=$answer
            fi
        fi
        [[ -n $HOST ]] || die "could not detect the server's public address; pass --host IP"
        log "Detected server address $HOST (pass --host to override)"
    fi
    if [[ -n $PREV_HOST && $HOST != "$PREV_HOST" && $CLIENTS_BEFORE -gt 0 ]]; then
        warn "the server address changes from $PREV_HOST to $HOST; the QR codes of existing clients still use $PREV_HOST"
    fi
    EGRESS6=$egress6
    if ((IPV6)); then
        log "IPv6 is available: clients also get an address in ${NET6}:/64"
    fi
}

install_file() {
    local source=$1 target=$2 mode=$3
    mkdir -p "${target%/*}"
    write_file "$target" "$mode" root:root <"$source" || die "could not install $target"
}

create_user() {
    local nologin
    if getent passwd "$RELAY_USER" >/dev/null; then
        return 0
    fi
    nologin=$(command -v nologin || printf '/usr/sbin/nologin')
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell "$nologin" "$RELAY_USER" ||
        die "could not create the system user $RELAY_USER"
}

setup_directories() {
    mkdir -p "$CONF_DIR" "$TLS_DIR" "$WG_DIR" "$ROOT/etc/systemd/system" "$ROOT/etc/sysctl.d"
    chmod 0750 "$CONF_DIR" "$TLS_DIR"
    chown "root:$RELAY_USER" "$CONF_DIR" "$TLS_DIR"
    chmod 0700 "$WG_DIR"
    if [[ ! -f $RELAY_KEYS ]]; then
        printf '# Cuven relay keys, one per client, managed by cuvenctl: <key> # <client name>\n' |
            write_file "$RELAY_KEYS" 0640 "root:$RELAY_USER" || die "could not create $RELAY_KEYS"
    fi
    if [[ ! -f $ENROLL_KEYS ]]; then
        printf '# Cuven Solomon enrollment keys, managed by cuvenctl: <key> # <code>\n' |
            write_file "$ENROLL_KEYS" 0640 "root:$RELAY_USER" || die "could not create $ENROLL_KEYS"
    fi
    # Only root writes the key files; the relay reads them through its group.
    # Earlier versions gave relay-keys to the relay user with mode 0600.
    chown "root:$RELAY_USER" "$RELAY_KEYS" "$ENROLL_KEYS"
    chmod 0640 "$RELAY_KEYS" "$ENROLL_KEYS"
    if [[ ! -f $CLIENTS ]]; then
        printf '# Cuven clients (name, WireGuard public key, IPv4, IPv6, added). Client private keys are not stored.\n' |
            write_file "$CLIENTS" 0600 root:root || die "could not create $CLIENTS"
    fi
    if [[ ! -f $CODES ]]; then
        printf '# Cuven Solomon multi-device codes: name state max used until created secret\n' |
            write_file "$CODES" 0600 root:root || die "could not create $CODES"
    fi
    if [[ ! -f $REVOKED ]]; then
        printf '# Cuven Solomon revoked device keys: pubkey code name revoked-at\n' |
            write_file "$REVOKED" 0600 root:root || die "could not create $REVOKED"
    fi
    [[ -f $LOCK_FILE ]] || write_file "$LOCK_FILE" 0600 root:root </dev/null || die "could not create $LOCK_FILE"
    if ((ROME)) && [[ ! -f $ROME_USERS ]]; then
        printf '# Cuven Rome users, managed by cuvenctl: <key ID> <public key> [options] # <name>\n' |
            write_file "$ROME_USERS" 0640 "root:$RELAY_USER" || die "could not create $ROME_USERS"
    fi
    if [[ -f $ROME_USERS ]]; then
        # Whoever can write it can add users: only root does; the relay reads it through its group.
        chown "root:$RELAY_USER" "$ROME_USERS"
        chmod 0640 "$ROME_USERS"
    fi
    chown root:root "$CLIENTS" "$CODES" "$REVOKED" "$LOCK_FILE"
    chmod 0600 "$CLIENTS" "$CODES" "$REVOKED" "$LOCK_FILE"
}

detect_firewall() {
    FIREWALL=none
    if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
        FIREWALL=ufw
    elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
        FIREWALL=firewalld
    fi
}

write_settings() {
    local version=''
    if valid_version "$VERSION"; then
        version=$VERSION
    fi
    {
        printf '# Cuven server settings, written by cuven-install.sh and read by cuvenctl.\n'
        printf 'host=%s\nport=%s\ndomain=%s\nipv6=%s\nversion=%s\nfirewall=%s\nfirewalld_masquerade=%s\nquic_bbr=%s\n' \
            "$HOST" "$PORT" "$DOMAIN" "$IPV6" "$version" "$FIREWALL" "$MASQUERADE" "$QUIC_BBR"
        printf 'decoy_dir=%s\ndecoy_url=%s\nhop_prefix=%s\nhop_ports=%s\nr2_host=%s\npq_psk=%s\nno_server_persona=%s\n' \
            "$DECOY_DIR" "$DECOY_URL" "$HOP_PREFIX" "$HOP_PORTS" "$R2_HOST" "$PQ_PSK" "$NO_PERSONA"
        printf 'quic_cc=%s\ntunnel_cc_allow=%s\nrelease_seq=%s\npeer_scrub=%s\nconntrack_timeout=%s\nflow_duplication=%s\n' "$QUIC_CC" "$TUNNEL_CC_ALLOW" "$RELEASE_SEQ" "$PEER_SCRUB" "$CONNTRACK_TIMEOUT" "$FLOW_DUP"
        printf 'wildcard_domain=%s\nwildcard_label=%s\nwildcard_mode=%s\n' "$WILDCARD_DOMAIN" "$WILDCARD_LABEL" "$WILDCARD_MODE"
        printf 'exit_address=%s\ntcp_termination=%s\nudp_termination=%s\nearly_data=%s\n' "$EXIT_ADDRESS" "$TCP_TERM" "$UDP_TERM" "$EARLY_DATA"
        printf 'extra_address=%s\n' "$EXTRA_ADDRESS"
        printf 'rome=%s\nrome_offered=%s\nrome_0rtt=%s\nrome_turbo_mbps=%s\n' "$ROME" "$ROME_OFFERED" "$ROME_0RTT" "$ROME_TURBO"
        printf 'mirage=%s\nmirage_strict=%s\n' "$MIRAGE" "$MIRAGE_STRICT"
        printf 'default_site=%s\n' "$DEFAULT_SITE"
    } | write_file "$SETTINGS" 0600 root:root || die "could not write $SETTINGS"
}

# The kernel's view for setup_sysctl: tests prefix it with $ROOT.
PROC_SYS=$ROOT/proc/sys
SYS_MODULES=$ROOT/sys/module
# BUFFER_MAX is the socket buffer limit setup_sysctl raises to: the TCP
# carrier needs about 3.75 MB in flight for 100 Mbit/s at 300 ms, and
# quic-go asks for 7 MiB UDP buffers.
BUFFER_MAX=16777216

# sysctl_value prints the current value of a sysctl (dotted name) with its
# fields separated by single spaces, or fails.
sysctl_value() {
    local fields=()
    read -r -a fields 2>/dev/null <"$PROC_SYS/${1//.//}" || ((${#fields[@]} > 0)) || return 1
    ((${#fields[@]} > 0)) || return 1
    printf '%s\n' "${fields[*]}"
}

# raise_setting prints "KEY = VALUE" with the last field of KEY raised to
# TARGET when the host's is lower or equal. An equal value is written too: it
# may be one Cuven set at runtime, by an earlier run or before cuvenctl
# uninstall removed its file, and only the file brings it back after a
# reboot. It never lowers a value: a host with more keeps its own. The other
# fields of a triple (tcp_rmem: min default max) keep the host's values; an
# unreadable triple is left alone, an unreadable single value is raised.
raise_setting() {
    local key=$1 target=$2 value fields=() last
    value=$(sysctl_value "$key") || value=''
    read -r -a fields <<<"$value"
    if ((${#fields[@]} == 0)); then
        [[ $key == *_max ]] || return 0
        fields=(0)
    fi
    last=${fields[${#fields[@]} - 1]}
    [[ $last =~ ^[0-9]+$ ]] || return 0
    if ((last <= target)); then
        fields[${#fields[@]} - 1]=$target
        printf '%s = %s\n' "$key" "${fields[*]}"
    fi
}

# lower_setting is raise_setting's counterpart for a single-value key: it prints "$key = $target" when the kernel's
# current value is at or above target (or unset, i.e. the module is not loaded and the kernel default applies), so it
# only ever shortens a timeout and never overrides a lower value an operator chose — while staying idempotent, so a
# re-run keeps writing our own target (the kernel already holds it from the last run) and the file persists it across
# reboots. It prints nothing only when the current value is strictly below target.
lower_setting() {
    local key=$1 target=$2 value
    value=$(sysctl_value "$key") || value=''
    if [[ -z $value ]]; then
        printf '%s = %s\n' "$key" "$target"
        return 0
    fi
    [[ $value =~ ^[0-9]+$ ]] || return 0
    if ((value >= target)); then
        printf '%s = %s\n' "$key" "$target"
    fi
}

# has_word succeeds when the space-separated list $1 contains the word $2.
has_word() { [[ " $1 " == *" $2 "* ]]; }

# congestion_modules prints the module of every congestion control in the
# space-separated list $1 that is a loadable module (tcp_NAME with an
# initstate under /sys/module); built-in ones need none. The kernel refuses
# a whole tcp_allowed_congestion_control list when one name in it is not
# loaded, and it does not load modules for the list.
congestion_modules() {
    local names=() name
    read -r -a names <<<"$1"
    for name in "${names[@]}"; do
        if [[ $name =~ ^[A-Za-z0-9_]+$ && -e $SYS_MODULES/tcp_$name/initstate ]]; then
            printf 'tcp_%s\n' "$name"
        fi
    done
}

# setup_sysctl writes $SYSCTL_FILE: forwarding for wg-cuven, and tuning for
# the relay that other programs on the server barely notice. The relay sets
# BBR on its own TCP sockets (TCP_CONGESTION); the file only allows the
# unprivileged relay to choose it and gives BBR fq pacing, and the system
# default congestion control stays. Kernels from 4.13 on pace BBR without fq
# too. TCP_NOTSENT_LOWAT is left alone: the relay sets 16 KiB on its own
# connections. Where /proc/sys is read-only, as in containers, it warns and
# continues. TUNING describes the result for the summary.
#
# Every setting goes into the file even when the kernel already has its value:
# the kernel may have it only at runtime (cuvenctl uninstall leaves the values
# until the next reboot), and only the file keeps it after a reboot. None of
# this lowers a value or replaces a setting someone chose.
setup_sysctl() {
    local accept_ra='' buffers='' allowed='' modules='' qdisc default_cc bbr=0 fq=0 applied=1
    local conntrack=${CONNTRACK_TIMEOUT:-0} conntrack_line=''
    if ((IPV6)) && [[ -n $EGRESS6 ]]; then
        # A path, not a dotted name: interface names can contain dots.
        accept_ra=$(cat "$PROC_SYS/net/ipv6/conf/$EGRESS6/accept_ra" 2>/dev/null || true)
    fi
    buffers=$(
        raise_setting net.core.rmem_max "$BUFFER_MAX"
        raise_setting net.core.wmem_max "$BUFFER_MAX"
        raise_setting net.ipv4.tcp_rmem "$BUFFER_MAX"
        raise_setting net.ipv4.tcp_wmem "$BUFFER_MAX"
    )
    has_word "$(sysctl_value net.ipv4.tcp_available_congestion_control || true)" bbr ||
        modprobe tcp_bbr 2>/dev/null || true
    qdisc=$(sysctl_value net.core.default_qdisc || true)
    if has_word "$(sysctl_value net.ipv4.tcp_available_congestion_control || true)" bbr; then
        bbr=1
        # The host's list with bbr added, written even when it already has
        # bbr: a list set only at runtime is gone after a reboot.
        allowed=$(sysctl_value net.ipv4.tcp_allowed_congestion_control || true)
        if [[ -n $allowed ]] && ! has_word "$allowed" bbr; then
            allowed+=' bbr'
        fi
        # Every algorithm of the list that is a loadable module, bbr's
        # included, must be loaded at boot before systemd-sysctl applies the
        # list, or the kernel refuses all of it.
        modules=$(congestion_modules "${allowed:-bbr}")
        # Only the distributions' defaults give way, not a qdisc someone chose.
        case $qdisc in
        pfifo_fast | fq_codel | fq) fq=1 ;;
        esac
    fi
    if ((conntrack)); then
        # Load nf_conntrack now and at boot, so its timeout sysctl exists before systemd-sysctl applies the file;
        # otherwise the kernel keeps its default until the firewall first loads the module.
        modprobe nf_conntrack 2>/dev/null || true
        modules=${modules:+$modules$'\n'}nf_conntrack
        # Lower-only (G1-5): shorten the timeout to 7440 only when the kernel's current value is higher, so an
        # operator who already chose a shorter timeout keeps it. CONNTRACK_IN_EFFECT drives the summary.
        conntrack_line=$(lower_setting net.netfilter.nf_conntrack_tcp_timeout_established 7440)
        [[ -z $conntrack_line ]] || CONNTRACK_IN_EFFECT=1
    fi
    {
        printf '# Written by cuven-install.sh: forwarding for the Cuven WireGuard tunnel (wg-cuven)\n'
        printf '# and tuning for its relay. cuvenctl uninstall removes this file.\n'
        printf 'net.ipv4.ip_forward = 1\n'
        if ((IPV6)); then
            printf 'net.ipv6.conf.all.forwarding = 1\n'
            if [[ $accept_ra == 1 ]]; then
                printf '# Forwarding stops the kernel from accepting router advertisements unless accept_ra is 2.\n'
                printf 'net/ipv6/conf/%s/accept_ra = 2\n' "$EGRESS6"
            fi
        fi
        if [[ -n $buffers ]]; then
            printf '# Socket buffer limits, only ever raised: 16 MiB lets the TCP carrier reach 100 Mbit/s\n'
            printf '# at 300 ms and covers the 7 MiB UDP buffers of QUIC.\n'
            printf '%s\n' "$buffers"
        fi
        printf '# A TCP carrier that pauses keeps its sending rate.\n'
        printf 'net.ipv4.tcp_slow_start_after_idle = 0\n'
        if [[ -n $conntrack_line ]]; then
            printf '# HOST-WIDE (operator opt-in, --conntrack-timeout): an idle established TCP connection (no traffic)\n'
            printf '# stops being tracked after ~2 h instead of the ~5-day default, for every program on this host, not\n'
            printf '# only the relay (the kernel default is 432000 s). Written only when the current value is higher,\n'
            printf '# so an operator who chose a shorter timeout keeps it.\n'
            printf '%s\n' "$conntrack_line"
        fi
        if [[ -n $allowed ]]; then
            printf '# The relay chooses BBR for its own TCP sockets; other programs keep the default.\n'
            printf 'net.ipv4.tcp_allowed_congestion_control = %s\n' "$allowed"
        fi
        if ((fq)); then
            printf '# fq paces BBR; it applies to network interfaces set up from now on (the next boot).\n'
            printf 'net.core.default_qdisc = fq\n'
        fi
    } | write_file "$SYSCTL_FILE" 0644 root:root || die "could not write $SYSCTL_FILE"
    if [[ -n $modules ]]; then
        mkdir -p "${MODULES_FILE%/*}"
        {
            printf '# Written by cuven-install.sh: kernel modules loaded before systemd-sysctl applies %s (the\n' \
                "${SYSCTL_FILE##*/}"
            printf '# congestion controls it allows, tcp_bbr for the relay; nf_conntrack with --conntrack-timeout).\n'
            printf '# cuvenctl uninstall removes this file.\n'
            printf '%s\n' "$modules"
        } | write_file "$MODULES_FILE" 0644 root:root || die "could not write $MODULES_FILE"
    else
        rm -f -- "$MODULES_FILE"
    fi
    if ! sysctl -q -p "$SYSCTL_FILE" >/dev/null; then
        applied=0
        warn "could not apply all of $SYSCTL_FILE (kernel settings are read-only in containers);" \
            "what it could not set keeps the system's value"
    fi
    # G1-4: --no-conntrack-timeout after an opt-in. The file above no longer sets the key, so the next reboot uses
    # the kernel default, but sysctl -p never touches a removed key, so the running kernel keeps 7440. Reset it to
    # the default now, only when it still holds our value (an operator who changed it since keeps their choice).
    if ((!conntrack)) && ((${S_CONNTRACK_TIMEOUT:-0})); then
        if [[ $(sysctl_value net.netfilter.nf_conntrack_tcp_timeout_established 2>/dev/null || true) == 7440 ]]; then
            sysctl -w net.netfilter.nf_conntrack_tcp_timeout_established=432000 >/dev/null 2>&1 ||
                warn "could not reset the conntrack timeout; the running kernel keeps 7440 until the next reboot"
        fi
    fi
    default_cc=$(sysctl_value net.ipv4.tcp_congestion_control || printf 'the default')
    TUNING="socket buffer limits of at least 16 MiB, no TCP slow start after idle"
    if ((bbr)) && has_word "$(sysctl_value net.ipv4.tcp_allowed_congestion_control || true)" bbr; then
        TUNING+=", BBR for the relay's TCP port"
        [[ $fq == 0 || $qdisc == fq ]] || TUNING+=", fq queueing from the next boot"
        TUNING+=" (other programs keep $default_cc)"
    elif ((bbr)); then
        TUNING+="; BBR is not available to the relay, so its TCP port uses $default_cc"
    else
        TUNING+="; this kernel has no BBR, so the relay's TCP port uses $default_cc"
    fi
    if ((applied == 0)); then
        TUNING="not all applied (read-only kernel settings, see the warning above); the relay's TCP port uses $(
            if has_word "$(sysctl_value net.ipv4.tcp_allowed_congestion_control || true)" bbr; then
                printf 'BBR'
            else
                printf '%s' "$default_cc"
            fi
        )"
    fi
}

setup_time_sync() {
    if timedatectl set-ntp true >/dev/null 2>&1; then
        return 0
    fi
    if systemctl is-active --quiet chronyd.service 2>/dev/null || systemctl is-active --quiet chrony.service 2>/dev/null ||
        systemctl is-active --quiet ntp.service 2>/dev/null || systemctl is-active --quiet ntpd.service 2>/dev/null; then
        return 0
    fi
    warn "could not enable NTP time synchronisation; the relay rejects clients whose clock differs by more than 90 seconds"
}

# lock_state takes the lock of cuvenctl and the enrollment helper (fd 9 on
# $LOCK_FILE), then finishes a change that a crash interrupted, so that its
# recovery cannot revert what the installer writes next.
lock_state() {
    local root_arguments=()
    [[ -z $ROOT ]] || root_arguments=(-root "$ROOT")
    exec 9>>"$LOCK_FILE"
    flock -w 60 9 || die "a cuvenctl command or a device enrollment is still running; try again"
    "$RELAY_BIN" -enroll-admin "${root_arguments[@]}" -lock-fd 9 recover ||
        die "could not recover an interrupted change; see the message above"
}

setup_wireguard() {
    local private_key='' peers='' addresses changed=1
    # The lock is held from reading the peers until the new file is in place,
    # so that a device that the helper enrolls meanwhile is not dropped.
    lock_state
    if [[ -f $WG_CONF ]]; then
        if ! grep -q '^# Managed by Cuven' "$WG_CONF"; then
            confirm "$WG_CONF exists and was not created by Cuven Solomon. Replace it (a copy is kept as $WG_CONF.orig)?" ||
                die "cancelled"
            cp -p "$WG_CONF" "$WG_CONF.orig"
        else
            private_key=$(awk -F '=' '/^[[:space:]]*PrivateKey[[:space:]]*=/ {
                sub(/^[^=]*=[[:space:]]*/, ""); sub(/[[:space:]]*$/, ""); print; exit }' "$WG_CONF")
            peers=$(awk '/^[[:space:]]*\[Peer\]/ { found = 1 } found' "$WG_CONF")
        fi
    fi
    if [[ -z $private_key ]]; then
        private_key=$(wg genkey) || die "wg genkey failed"
    fi
    addresses="$NET4.1/24"
    ((IPV6 == 0)) || addresses+=", ${NET6}:1/64"
    {
        printf '# Managed by Cuven (cuven-install.sh and cuvenctl). Add and remove peers with cuvenctl.\n'
        printf '[Interface]\n'
        printf 'PrivateKey = %s\n' "$private_key"
        printf 'Address = %s\n' "$addresses"
        printf 'ListenPort = %s\n' "$WG_PORT"
        printf 'MTU = 1280\n'
        printf '# NAT, forwarding and a drop rule for UDP %s from outside loopback, so only the relay reaches WireGuard.\n' "$WG_PORT"
        printf 'PostUp = /usr/local/sbin/cuvenctl firewall-up\n'
        printf 'PostDown = /usr/local/sbin/cuvenctl firewall-down\n'
        if [[ -n $peers ]]; then
            printf '\n%s\n' "$peers"
        fi
    } | write_file "$WG_CONF.new" 0600 root:root || die "could not write $WG_CONF"
    if [[ -f $WG_CONF ]] && cmp -s "$WG_CONF" "$WG_CONF.new"; then
        changed=0
    fi
    mv -f "$WG_CONF.new" "$WG_CONF"
    exec 9>&-
    systemctl enable "$WG_UNIT" >/dev/null 2>&1 || die "could not enable $WG_UNIT"
    if ((changed)) || ! systemctl is-active --quiet "$WG_UNIT"; then
        log "Starting WireGuard interface $WG_IF"
        systemctl restart "$WG_UNIT" || die "$WG_UNIT failed to start; see: journalctl -u $WG_UNIT"
    fi
    wg show "$WG_IF" >/dev/null 2>&1 || die "WireGuard interface $WG_IF is not up; see: journalctl -u $WG_UNIT"
}

setup_tls() {
    local resolved
    if [[ $S_WILDCARD_MODE == cert && $WILDCARD_MODE != cert ]]; then
        # Your wildcard certificate is not kept as a pinned self-signed one.
        remove_secret_file "$TLS_KEY"
        rm -f -- "$TLS_CERT"
    fi
    if [[ -n $DOMAIN ]]; then
        resolved=$(getent ahosts "$DOMAIN" 2>/dev/null | awk '{ print $1 }' | sort -u | tr '\n' ' ' || true)
        if [[ -z $resolved ]]; then
            warn "$DOMAIN does not resolve yet; Let's Encrypt cannot issue the certificate until it resolves to $HOST"
        elif [[ " $resolved" != *" $HOST "* ]]; then
            warn "$DOMAIN resolves to ${resolved% } but not to $HOST; Let's Encrypt validation fails until it does"
        fi
        return 0
    fi
    if [[ $WILDCARD_MODE == dns ]]; then
        return 0 # the relay gets its certificate with DNS-01
    fi
    if [[ -n $OPT_WILDCARD_CERT ]]; then
        install_wildcard_cert
    elif [[ -s $TLS_CERT && -s $TLS_KEY ]] && "$RELAY_BIN" -print-pin -tls-cert "$TLS_CERT" >/dev/null 2>&1; then
        log "Keeping the existing ${WILDCARD_MODE:+wildcard}${WILDCARD_MODE:-self-signed} certificate"
    else
        if [[ -e $TLS_CERT || -e $TLS_KEY ]] && ((CLIENTS_BEFORE > 0)); then
            confirm "The certificate in $TLS_DIR is incomplete; a new one changes the pin, so existing QR codes stop working. Continue?" ||
                die "cancelled"
        fi
        remove_secret_file "$TLS_KEY"
        rm -f "$TLS_CERT"
        log "Creating a self-signed certificate; the QR codes carry its pin"
        # The certificate names the server's address (CN and subjectAltName), as an ordinary self-signed server's
        # does: an empty subject without a SAN is rare in the wild and breaks RFC 5280 (DESIGN19 PROBE-2).
        # HOST is always a numeric address here (--host is validated, detection yields one).
        local names=(-cert-ip "$HOST")
        "$RELAY_BIN" -generate-cert -tls-cert "$TLS_CERT" -tls-key "$TLS_KEY" "${names[@]}" >/dev/null ||
            die "could not create the self-signed certificate"
    fi
    chown "$RELAY_USER:$RELAY_USER" "$TLS_KEY"
    chmod 0600 "$TLS_KEY"
    chown root:root "$TLS_CERT"
    chmod 0644 "$TLS_CERT"
}

# install_wildcard_cert installs the --wildcard-cert chain and --wildcard-key
# as the relay's certificate after checking that the relay reads them and, with
# OpenSSL, that the certificate covers the random name.
install_wildcard_cert() {
    "$RELAY_BIN" -print-pin -tls-cert "$OPT_WILDCARD_CERT" >/dev/null 2>&1 ||
        die "--wildcard-cert is not a PEM certificate the relay reads"
    if command -v openssl >/dev/null; then
        openssl x509 -noout -checkhost "$WILDCARD_LABEL.$WILDCARD_DOMAIN" -in "$OPT_WILDCARD_CERT" 2>/dev/null |
            grep -q 'does match' || die "--wildcard-cert does not cover *.$WILDCARD_DOMAIN"
    fi
    remove_secret_file "$TLS_KEY"
    write_file "$TLS_KEY" 0600 "$RELAY_USER:$RELAY_USER" <"$OPT_WILDCARD_KEY" || die "could not install --wildcard-key"
    write_file "$TLS_CERT" 0644 root:root <"$OPT_WILDCARD_CERT" || die "could not install --wildcard-cert"
    log "Installed the wildcard certificate for *.$WILDCARD_DOMAIN; rerun the installer with new files before it expires"
}

# setup_dns_token installs the --dns-token-file token for the relay's DNS-01
# (systemd credential dns-token), and deletes it when DNS-01 is off.
setup_dns_token() {
    if [[ $WILDCARD_MODE != dns ]]; then
        if [[ -e $DNS_TOKEN ]]; then
            remove_secret_file "$DNS_TOKEN"
            log "Deleted the DNS provider token $DNS_TOKEN"
        fi
        return 0
    fi
    if [[ -n $OPT_DNS_TOKEN_FILE ]]; then
        tr -d '\r\n' <"$OPT_DNS_TOKEN_FILE" | write_file "$DNS_TOKEN" 0600 root:root ||
            die "could not write $DNS_TOKEN"
    fi
    [[ -s $DNS_TOKEN ]] || die "$DNS_TOKEN is missing; pass --dns-token-file"
}

# check_relay_features fails, with a message, when the relay binary given
# cannot run an opt-in that is on (rather than dropping it silently).
check_relay_features() {
    if ((TCP_TERM && TCP_TERM_DEFAULTED)) && ! relay_has_flag tcp-termination "$1"; then
        warn "this relay build has no -tcp-termination; TCP termination stays off (update the relay to turn it on)"
        TCP_TERM=0 TCP_TERM_DEFAULTED=0
        ((UDP_TERM_DEFAULTED == 0)) || UDP_TERM=0 UDP_TERM_DEFAULTED=0
    fi
    if ((UDP_TERM && UDP_TERM_DEFAULTED)) && ! relay_has_flag udp-termination "$1"; then
        warn "this relay build has no -udp-termination; UDP termination stays off (update the relay to turn it on)"
        UDP_TERM=0 UDP_TERM_DEFAULTED=0
    fi
    if ((TCP_TERM)) && ! relay_has_flag tcp-termination "$1"; then
        log "error: this relay build has no -tcp-termination; update it or pass --no-tcp-termination"
        return 1
    fi
    if ((UDP_TERM)) && ! relay_has_flag udp-termination "$1"; then
        log "error: this relay build has no -udp-termination; update it or pass --no-udp-termination"
        return 1
    fi
    if ((EARLY_DATA && EARLY_DATA_DEFAULTED)) && ! relay_has_flag early-data "$1"; then
        warn "this relay build has no -early-data; 0-RTT stays off"
        EARLY_DATA=0
    fi
    if ((EARLY_DATA)) && ! relay_has_flag early-data "$1"; then
        log "error: this relay build has no -early-data; update it or pass --no-early-data"
        return 1
    fi
    # Cuven Rome: asked for now, a build without it is refused; stored from an
    # earlier run, Rome is turned off until an update brings it back.
    if ((ROME)) && ! relay_has_flag rome-users "$1"; then
        if ((OPT_ROME)); then
            log "error: this relay build has no Cuven Rome (-rome-users); install a release that has it"
            return 1
        fi
        warn "this relay build has no Cuven Rome, so Rome is turned off; run cuven-install.sh --rome after an update"
        ROME=0
    fi
    # With an exit address, Rome's flows must leave from it too: refused rather
    # than leaving from the entry address.
    if ((ROME)) && [[ -n $EXIT_ADDRESS ]] && ! relay_has_flag rome-exit4 "$1"; then
        log "error: this relay build cannot send Cuven Rome's flows from the exit address (-rome-exit4); update it, or pass --no-rome or --no-exit-address"
        return 1
    fi
}

# relay_has_flag reports whether the relay binary (the installed one, or the
# second argument) knows -NAME. The
# help text is captured first: grep -q closing the pipe early would make the
# relay die of SIGPIPE, which pipefail reports as a failure.
relay_has_flag() {
    local help
    help=$("${2:-$RELAY_BIN}" -h 2>&1 || true)
    grep -qE -- "^  -$1( |$)" <<<"$help"
}

# setup_decoy copies --decoy-dir to $DECOY_DEST, readable by the relay, or
# removes the copy when the relay no longer serves it.
# PROBE-1, Mirage 直通 (DESIGN19): the website origin that connections without a
# device token reach through the relay. It is Caddy, the server the relay's
# persona copies, run as cuven-origin.service: the site on 127.0.0.1:8443 (TCP
# and UDP; its alt-svc names the public :443), plain HTTP on the public port 80
# for Let's Encrypt's HTTP-01 and the usual redirect. It has its own
# certificate for the domain (the relay passes -mirage-origin-cert any) and
# serves the decoy: the static site, a proxy to the decoy URL, or an empty site.
ORIGIN_UNIT=cuven-origin.service
ORIGIN_PORT=8443

# setup_origin sets MIRAGE_ON when the origin runs: --mirage with a relay build
# that has the pass-through with its own origin certificate and a Caddy that
# installs. A stored --mirage the build or the host cannot run yet is kept and
# reported; asked for now on such a host, it is refused instead.
setup_origin() {
    MIRAGE_ON=0 MIRAGE_NOTE=''
    if ((MIRAGE)) && ! relay_has_flag mirage-origin-cert; then
        MIRAGE_NOTE="Mirage pass-through (--mirage) is kept and takes effect with a relay build that has -mirage-origin-cert."
    elif ((MIRAGE)); then
        local caddy_before=0
        command -v caddy >/dev/null && caddy_before=1
        if ((caddy_before)) && systemctl is-active --quiet caddy.service; then
            # The operator's own Caddy holds port 80 and their sites: not ours to reconfigure.
            ((OPT_MIRAGE == 0)) || die "--mirage: caddy.service already runs here; Cuven runs its own origin on port 80 (cuven-origin.service). Stop yours or pass --no-mirage"
            MIRAGE_NOTE="Mirage pass-through is off: caddy.service already runs on this host (--mirage after stopping it turns it on)."
        else
            if ((caddy_before == 0)); then
                log "Installing Caddy, the website origin for Mirage pass-through"
                case $PACKAGE_MANAGER in
                apt) DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends caddy || true ;;
                dnf) dnf install -y -q caddy || true ;;
                esac
                # The distribution's own service would hold port 80 with its default site.
                systemctl disable --now caddy.service >/dev/null 2>&1 || true
            fi
            if command -v caddy >/dev/null; then
                MIRAGE_ON=1
            else
                ((OPT_MIRAGE == 0)) || die "--mirage: Caddy could not be installed (no caddy package for this system); install it or pass --no-mirage"
                MIRAGE_NOTE="Mirage pass-through is off: Caddy could not be installed (install the caddy package, then run the installer again)."
            fi
        fi
    fi
    if ((MIRAGE_ON == 0)); then
        if [[ -e $ORIGIN_UNIT_FILE ]]; then
            systemctl disable --now "$ORIGIN_UNIT" >/dev/null 2>&1 || true
            rm -f -- "$ORIGIN_UNIT_FILE"
            rm -rf -- "$ORIGIN_DIR"
            systemctl daemon-reload || warn "systemctl daemon-reload failed"
        fi
        return 0
    fi
    local content=$'\troot * /srv/cuven-decoy\n\tfile_server' # the static site, or an empty one: Caddy's own 404s
    if ((DECOY_DIR == 0)) && [[ -n $DECOY_URL ]]; then
        content=$'\treverse_proxy '"$DECOY_URL"$' {\n\t\theader_up Host {upstream_hostport}\n\t}'
    fi
    mkdir -p "$ORIGIN_DIR/empty" || die "could not create $ORIGIN_DIR"
    chmod 0755 "$ORIGIN_DIR" "$ORIGIN_DIR/empty"
    write_file "$ORIGIN_DIR/Caddyfile" 0644 root:root <<CADDYFILE || die "could not write $ORIGIN_DIR/Caddyfile"
# Written by cuven-install.sh: the website origin of Mirage pass-through (--mirage).
{
	admin off
	http_port 80
	https_port $ORIGIN_PORT
	auto_https disable_redirects
	storage file_system /var/lib/cuven-origin
}

http://$DOMAIN {
	redir https://{host}{uri} 308
}

https://$DOMAIN:$ORIGIN_PORT {
	bind 127.0.0.1
	# Visitors reach this site through the relay on the public :443.
	header >Alt-Svc "h3=\":443\"; ma=2592000"
$content
}
CADDYFILE
    local decoy_mount=/etc/cuven-origin/empty
    ((DECOY_DIR == 0)) || decoy_mount=/etc/cuven/decoy
    write_file "$ORIGIN_UNIT_FILE" 0644 root:root <<UNIT || die "could not write $ORIGIN_UNIT_FILE"
# Written by cuven-install.sh.
[Unit]
Description=Cuven Solomon website origin (Caddy; Mirage pass-through)
After=network-online.target
Wants=network-online.target

[Service]
DynamicUser=yes
StateDirectory=cuven-origin
Environment=HOME=/var/lib/cuven-origin XDG_DATA_HOME=/var/lib/cuven-origin XDG_CONFIG_HOME=/var/lib/cuven-origin
ExecStart=$(command -v caddy) run --config /etc/cuven-origin/Caddyfile --adapter caddyfile
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
BindReadOnlyPaths=$decoy_mount:/srv/cuven-decoy
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
}

# start_origin starts or restarts the origin after the relay; a failure is
# reported and the relay keeps running (untokened connections then get the
# relay's own answers, as the relay falls back while its origin is down).
start_origin() {
    ((MIRAGE_ON)) || return 0
    systemctl daemon-reload || warn "systemctl daemon-reload failed"
    if ! systemctl enable "$ORIGIN_UNIT" >/dev/null 2>&1 || ! systemctl restart "$ORIGIN_UNIT"; then
        warn "$ORIGIN_UNIT failed to start; connections without a device token get the relay's own answers until it runs (journalctl -u $ORIGIN_UNIT)"
    fi
}

setup_decoy() {
    if [[ -n $OPT_DECOY_DIR ]]; then
        log "Copying the decoy site from $OPT_DECOY_DIR to /etc/cuven/decoy"
        rm -rf -- "$DECOY_DEST.new"
        cp -R -- "$OPT_DECOY_DIR" "$DECOY_DEST.new" || die "could not copy $OPT_DECOY_DIR"
        find "$DECOY_DEST.new" -type l -delete
        if ! find "$DECOY_DEST.new" -type d -exec chmod 0755 {} + ||
            ! find "$DECOY_DEST.new" -type f -exec chmod 0644 {} +; then
            die "could not set the decoy's permissions"
        fi
        chown -R root:root "$DECOY_DEST.new"
        rm -rf -- "$DECOY_DEST"
        mv -- "$DECOY_DEST.new" "$DECOY_DEST" || die "could not install the decoy site"
        [[ -n $(find "$DECOY_DEST" -maxdepth 1 -name 'index.html' -print -quit) ]] ||
            warn "the decoy site has no index.html; its front page will be a 404"
    elif ((DECOY_DIR == 0)); then
        rm -rf -- "$DECOY_DEST"
    fi
}

# restore_psks puts every peer's configured pre-shared key back in the kernel
# when post-quantum rotation goes off: rotated keys live only in the kernel,
# and with the rotation route gone nothing else would ever replace them, so
# devices that turned 后量子前向安全 off could not connect until a reboot.
restore_psks() {
    ((S_PQ_PSK == 1 && PQ_PSK == 0)) || return 0
    systemctl is-active --quiet "$WG_UNIT" || return 0
    log "Restoring the configured WireGuard pre-shared keys (post-quantum rotation is off)"
    # An empty configuration would make syncconf remove every peer, so a failed
    # strip goes straight to the restart.
    local stripped
    if stripped=$(wg-quick strip "$WG_IF") && [[ $stripped == *"[Peer]"* ]] &&
        wg syncconf "$WG_IF" /proc/self/fd/3 3<<<"$stripped"; then
        return 0
    fi
    warn "could not restore the pre-shared keys with wg syncconf; restarting $WG_UNIT"
    systemctl restart "$WG_UNIT" || warn "could not restart $WG_UNIT"
}

# apply_hop applies the hop prefix and port range now; wg-quick applies them
# after every start through cuvenctl firewall-up.
apply_hop() {
    [[ -n $HOP_PREFIX$HOP_PORTS$S_HOP_PREFIX$S_HOP_PORTS ]] || return 0
    if systemctl is-active --quiet "$WG_UNIT"; then
        "$CTL_BIN" firewall-up || warn "could not apply the hop prefix and port range; see cuvenctl firewall-up"
    fi
    if [[ -n $HOP_PREFIX ]]; then
        warn "endpoint hopping on $HOP_PREFIX needs the whole /64 routed to this server; an on-link /64 without NDP proxying silently breaks it, and clients then disable those addresses"
    fi
    if [[ -n $HOP_PORTS ]]; then
        warn "open UDP $HOP_PORTS in your provider's firewall or security group as well"
    fi
}

write_unit() {
    local arguments="-https3 -listen :$PORT -upstream 127.0.0.1:$WG_PORT -tcp-decoy=true -key-file /etc/cuven/relay-keys"
    arguments+=" -enroll-key-file /etc/cuven/enroll-keys -enroll-socket /run/cuven-enroll.sock"
    arguments+=" -max-peers 512 -max-peers-per-ip 16 -max-sessions-per-key 4"
    local credential=''
    if [[ -n $DOMAIN ]]; then
        # The ACME account and certificates go to $STATE_DIRECTORY/acme.
        arguments+=" -acme-domain $DOMAIN"
    elif [[ $WILDCARD_MODE == dns ]]; then
        relay_has_flag acme-wildcard || die "this relay build has no -acme-wildcard; update it or use --wildcard-cert"
        # The token reaches the relay only as the systemd credential dns-token.
        arguments+=" -acme-wildcard $WILDCARD_DOMAIN -dns-provider cloudflare"
        credential="LoadCredential=dns-token:/etc/cuven/dns-token"
    else
        arguments+=" -tls-cert /etc/cuven/tls/cert.pem -tls-key /etc/cuven/tls/key.pem"
    fi
    # --quic-cc (experimental, D17-E4): the relay-wide HTTP/3 controller. A build
    # without -quic-cc still has -bbr for bbr1.
    if [[ $QUIC_CC != newreno ]]; then
        if relay_has_flag quic-cc; then
            arguments+=" -quic-cc $QUIC_CC"
            CC_IN_EFFECT=$QUIC_CC
        elif [[ $QUIC_CC == bbr1 ]]; then
            arguments+=" -bbr"
            CC_IN_EFFECT=bbr1
        else
            warn "this relay build has no -quic-cc; --quic-cc $QUIC_CC takes effect after an update (NewReno until then)"
        fi
    fi
    # --tunnel-cc-allow (experimental, D17-E4): the downlink controllers sessions may ask for.
    if [[ -n $TUNNEL_CC_ALLOW ]]; then
        if relay_has_flag tunnel-cc-allow; then
            arguments+=" -tunnel-cc-allow $TUNNEL_CC_ALLOW"
            ALLOW_IN_EFFECT=$TUNNEL_CC_ALLOW
        else
            warn "this relay build has no -tunnel-cc-allow; --tunnel-cc-allow takes effect after an update"
        fi
    fi
    # The decoy (R-06): a static site copied to $DECOY_DEST, or an origin.
    if ((DECOY_DIR)); then
        arguments+=" -decoy-dir /etc/cuven/decoy"
    elif [[ -n $DECOY_URL ]]; then
        arguments+=" -decoy-url $DECOY_URL"
    elif ((DEFAULT_SITE)); then
        # DESIGN19 PROBE-2: a small site generated from this install's own seed (no two installs alike), with its
        # own 404 page, instead of an empty site. The seed is made once and kept.
        if relay_has_flag decoy-site-seed; then
            if [[ ! -s $SITE_SEED ]]; then
                # A 33-byte generator-v2 seed: the version byte 02 then 32 random bytes (66 hex). The relay reads
                # exactly this form as v2; a pre-existing 32-byte seed stays as it is (read as legacy v1), so a
                # deployed site is unchanged.
                { printf '02'; od -An -tx1 -N32 /dev/urandom | tr -d ' \n'; } |
                    write_file "$SITE_SEED" 0640 "root:$RELAY_USER" ||
                    die "could not create $SITE_SEED"
            fi
            arguments+=" -decoy-site-seed /etc/cuven/site-seed"
            DEFAULT_SITE_IN_EFFECT=1
        else
            warn "this relay build has no -decoy-site-seed; the generated default site takes effect after an update"
        fi
    fi
    # PROBE-1, Mirage 直通: connections without a device token go to the local origin (setup_origin).
    if ((MIRAGE_ON)); then
        # Compat (the relay's default with an origin) counts device tokens and splices nothing: today's apps send
        # none. --mirage-strict splices the TCP port's untokened connections, for apps that send the token.
        arguments+=" -mirage-origin 127.0.0.1:$ORIGIN_PORT -twin-origin-private"
        ((MIRAGE_STRICT == 0)) || arguments+=" -mirage strict"
    fi
    # The escape hatch from the relay's server persona (X5 P4b), when the build has it.
    if ((NO_PERSONA)); then
        if relay_has_flag server-persona; then
            arguments+=" -server-persona=false"
        else
            warn "this relay build has no server persona; --no-server-persona changes nothing"
        fi
    fi
    # Relay amnesia (DESIGN19 PRIV-2, operator option): the helper clears idle peers' handshake times and counters.
    # With it, a drop-in caps the helper's journal at notice: systemd's per-request lines and the helper's info lines
    # (enrollments included) would otherwise date every rotation and scrub. Its failures (refusals, a failed scrub,
    # errors) are logged at warning or err and stay.
    PEER_SCRUB_IN_EFFECT=0
    if ((PEER_SCRUB)); then
        if relay_has_flag peer-scrub; then
            arguments+=" -peer-scrub"
            PEER_SCRUB_IN_EFFECT=1
        else
            warn "this relay build has no -peer-scrub; --peer-scrub takes effect after an update"
        fi
    fi
    # Selective duplication (DESIGN19 LOSSY-E, experimental): offered to clients that ask for it.
    # TCP-TERM and 0-RTT (实验性, opt-in; check_relay_features refused a build
    # without them). The unit always runs -https3 with the loopback
    # upstream 127.0.0.1:$WG_PORT that -tcp-termination needs.
    if ((TCP_TERM && TCP_TERM_DEFAULTED)) &&
        ! [[ " $arguments " == *" -https3 "* && " $arguments " == *" -upstream 127.0.0.1:"* ]]; then
        warn "TCP termination needs -https3 and a loopback upstream; it stays off"
        TCP_TERM=0 TCP_TERM_DEFAULTED=0
        ((UDP_TERM_DEFAULTED == 0)) || UDP_TERM=0 UDP_TERM_DEFAULTED=0
    fi
    if ((TCP_TERM)); then
        [[ " $arguments " == *" -https3 "* && " $arguments " == *" -upstream 127.0.0.1:"* ]] ||
            die "--tcp-termination needs -https3 and a loopback upstream"
        arguments+=" -tcp-termination"
    fi
    # UDP-TERM is offered only together with TCP-TERM (the relay withdraws it otherwise).
    if ((UDP_TERM)); then
        ((TCP_TERM)) || die "--udp-termination needs --tcp-termination (or pass --no-udp-termination)"
        arguments+=" -udp-termination"
        # Its loss repair (NEG ufec) goes with it, on builds that have it.
        if relay_has_flag udp-termination-fec; then
            arguments+=" -udp-termination-fec"
        fi
    fi
    # Lost stream data is resent lowest offset first (built in since R21: a
    # download resumes with its first missing bytes after the client changes
    # network). The relay's default is on; the unit says so on builds that
    # have the flag, beside the TCP termination whose downloads it serves.
    if ((TCP_TERM)) && relay_has_flag ordered-retransmit; then
        arguments+=" -ordered-retransmit"
    fi
    # The relay's -early-data defaults on in newer builds, so "off" is passed
    # explicitly to any build that has the flag.
    if ((EARLY_DATA)); then
        arguments+=" -early-data"
    elif relay_has_flag early-data; then
        arguments+=" -early-data=false"
    fi
    # The relay's -flow-duplication defaults on in newer builds, so "off"
    # (--no-flow-duplication, or an existing install's saved off) is passed
    # explicitly to any build that has the flag.
    if ((FLOW_DUP)); then
        if relay_has_flag flow-duplication; then
            arguments+=" -flow-duplication"
        else
            warn "this relay build has no -flow-duplication; --flow-duplication takes effect after an update"
        fi
    elif relay_has_flag flow-duplication; then
        arguments+=" -flow-duplication=false"
    fi
    if ((PEER_SCRUB_IN_EFFECT)); then
        mkdir -p "$ENROLL_DROPIN_DIR"
        write_file "$ENROLL_DROPIN_DIR/cuven-quiet.conf" 0644 root:root <<'EOF' || die "could not write the helper's drop-in"
# Written by cuven-install.sh (--peer-scrub).
[Service]
LogLevelMax=notice
EOF
    else
        rm -f -- "$ENROLL_DROPIN_DIR/cuven-quiet.conf"
        rmdir -- "$ENROLL_DROPIN_DIR" 2>/dev/null || true
    fi
    # Post-quantum pre-shared key rotation (D-25, experimental), through the enrollment helper.
    if ((PQ_PSK)); then
        if relay_has_flag pq-psk-rotation; then
            arguments+=" -pq-psk-rotation -pq-psk-socket /run/cuven-enroll.sock"
        else
            warn "this relay build has no post-quantum key rotation; --pq-psk takes effect after an update"
        fi
    fi
    # 备用服务器地址: the alternates go to connected devices inside the tunnel, on this relay's port.
    if [[ -n $EXTRA_ADDRESS ]]; then
        if relay_has_flag alternate-endpoint; then
            local extra extras
            IFS=, read -ra extras <<<"$EXTRA_ADDRESS"
            for extra in "${extras[@]}"; do
                if [[ $extra == *:* ]]; then
                    arguments+=" -alternate-endpoint [$extra]:$PORT"
                else
                    arguments+=" -alternate-endpoint $extra:$PORT"
                fi
            done
        else
            warn "this relay build has no -alternate-endpoint; --extra-address takes effect after an update"
        fi
    fi
    # Entry/exit split: the WireGuard path's SNAT is cuvenctl firewall-up's; the
    # relay's own dials toward destinations (TCP termination) leave from it too.
    if [[ -n $EXIT_ADDRESS ]]; then
        if relay_has_flag exit-address; then
            arguments+=" -exit-address $EXIT_ADDRESS"
        else
            warn "this relay build has no -exit-address; the tunnel's forwarded traffic leaves from $EXIT_ADDRESS, the relay's own connections after an update"
        fi
    fi
    # Endpoint hopping (R-07, experimental): the system part is cuvenctl
    # firewall-up's; the relay offers it only when its build has the flags.
    if [[ -n $HOP_PREFIX$HOP_PORTS ]]; then
        if relay_has_flag hop-prefix && relay_has_flag hop-ports; then
            [[ -z $HOP_PREFIX ]] || arguments+=" -hop-prefix $HOP_PREFIX"
            [[ -z $HOP_PORTS ]] || arguments+=" -hop-ports $HOP_PORTS"
        else
            warn "this relay build does not offer endpoint hopping yet; the addresses and ports are set up, and clients will hop once a relay update offers it"
        fi
    fi
    # Cuven Rome (DESIGN20) on the same ports; check_relay_features made sure the build has it.
    if ((ROME)); then
        arguments+=" -rome-users /etc/cuven/rome-users"
        ((ROME_0RTT == 0)) || arguments+=" -rome-0rtt"
        ((ROME_TURBO == 0)) || arguments+=" -rome-turbo-max-mbps $ROME_TURBO"
        # Entry/exit split: Rome's flows leave from the exit address as the
        # tunnel's traffic does (check_relay_features made sure the build can).
        if [[ -n $EXIT_ADDRESS ]]; then
            local rome_exit
            rome_exit=$(exit_address_for "$EXIT_ADDRESS" 4)
            [[ -z $rome_exit ]] || arguments+=" -rome-exit4 $rome_exit"
            rome_exit=$(exit_address_for "$EXIT_ADDRESS" 6)
            [[ -z $rome_exit ]] || arguments+=" -rome-exit6 $rome_exit"
        fi
    fi
    # TCP-TERM's and Rome's own-address egress blocks and -exit-address read
    # the host's addresses over netlink; without it the relay cannot see them.
    local netlink=''
    if ((TCP_TERM || ROME)) || [[ -n $EXIT_ADDRESS ]]; then
        netlink=' AF_NETLINK'
    fi
    write_file "$UNIT_FILE" 0644 root:root <<EOF || die "could not write $UNIT_FILE"
# Written by cuven-install.sh.
[Unit]
Description=Cuven Solomon WireGuard relay (HTTPS/3)
After=network-online.target $WG_UNIT $ENROLL_UNIT
Wants=network-online.target $WG_UNIT $ENROLL_UNIT
StartLimitIntervalSec=60
StartLimitBurst=10

[Service]
Type=notify
User=$RELAY_USER
Group=$RELAY_USER
ExecStart=/usr/local/bin/cuven-wg-relay $arguments
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=5s
UMask=0077
StateDirectory=cuven-relay
StateDirectoryMode=0700
$credential
LimitNOFILE=65536
LimitCORE=0
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX$netlink
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
EOF
    write_enroll_units
    systemctl daemon-reload || die "systemctl daemon-reload failed"
    systemctl enable --now "$ENROLL_UNIT" || die "could not start $ENROLL_UNIT"
}

# write_enroll_units writes the socket-activated root helper that registers
# devices for the relay, and the boot recovery of interrupted changes.
write_enroll_units() {
    write_file "$ENROLL_SOCKET_FILE" 0644 root:root <<EOF || die "could not write $ENROLL_SOCKET_FILE"
# Written by cuven-install.sh.
[Unit]
Description=Cuven Solomon device enrollment helper socket

[Socket]
ListenStream=/run/cuven-enroll.sock
SocketUser=root
SocketGroup=$RELAY_USER
SocketMode=0660
Accept=yes
MaxConnections=4
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
EOF
    # The helper runs as root with two capabilities and no IP sockets:
    # CAP_NET_ADMIN for wg syncconf and CAP_CHOWN to give the key files to
    # the relay's group.
    write_file "$ENROLL_SERVICE_FILE" 0644 root:root <<'EOF' || die "could not write $ENROLL_SERVICE_FILE"
# Written by cuven-install.sh.
[Unit]
Description=Cuven Solomon device enrollment helper
CollectMode=inactive-or-failed

[Service]
ExecStart=/usr/local/bin/cuven-wg-relay -enroll-helper
StandardInput=socket
StandardOutput=socket
StandardError=journal
User=root
RuntimeMaxSec=20
UMask=0077
LimitNOFILE=64
LimitCORE=0
TasksMax=32
MemoryMax=64M
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_CHOWN
ProtectSystem=strict
ReadWritePaths=-/etc/cuven -/etc/wireguard
# The post-quantum key rotation's rate limit (tmpfs: kept between instances, gone at reboot).
RuntimeDirectory=cuven-pq
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_UNIX AF_NETLINK
IPAddressDeny=any
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
EOF
    # Boot recovery of an interrupted change; the leading "-" means that a
    # failed recovery never keeps WireGuard down.
    mkdir -p "$WG_DROPIN_DIR"
    write_file "$WG_DROPIN_DIR/cuven-recover.conf" 0644 root:root <<'EOF' || die "could not write the wg-quick drop-in"
# Written by cuven-install.sh.
[Service]
ExecStartPre=-/usr/local/bin/cuven-wg-relay -enroll-admin recover
EOF
}

# check_port_free makes sure, before anything is installed, that the relay
# port and WireGuard's UDP port are free or already Cuven's.
check_port_free() {
    local listeners interfaces
    listeners=$(ss -Hlnptu "sport = :$PORT" 2>/dev/null | grep -v '"cuven-wg-relay"' || true)
    if [[ -n $listeners ]]; then
        die "port $PORT is already in use by another program:"$'\n'"$listeners"
    fi
    if [[ -z $(ss -Hlnu "sport = :$WG_PORT" 2>/dev/null) ]] ||
        [[ $(wg show "$WG_IF" listen-port 2>/dev/null) == "$WG_PORT" ]]; then
        return 0
    fi
    # Kernel WireGuard sockets have no process in ss, so they are found by
    # their interfaces' listen ports.
    interfaces=$(wg show all listen-port 2>/dev/null |
        awk -v port="$WG_PORT" '$2 == port { printf "%s%s", sep, $1; sep = ", " }' || true)
    if [[ -n $interfaces ]]; then
        die "UDP $WG_PORT, which the WireGuard interface $WG_IF needs, is used by the WireGuard interface $interfaces." \
            "Move that interface to another ListenPort or stop it, then run the installer again."
    fi
    die "UDP $WG_PORT, which the WireGuard interface $WG_IF needs, is already in use by another program:"$'\n'"$(
        ss -Hlnpu "sport = :$WG_PORT" 2>/dev/null || true)"
}

open_firewall() {
    MASQUERADE=$S_MASQUERADE
    case $FIREWALL in
    ufw)
        log "Opening UDP and TCP $PORT in ufw"
        if ! ufw allow "$PORT/udp" comment 'Cuven relay' >/dev/null || ! ufw allow "$PORT/tcp" comment 'Cuven relay' >/dev/null; then
            warn "could not open port $PORT in ufw"
        fi
        if [[ -n $PREV_PORT && $PREV_PORT != "$PORT" ]]; then
            ufw delete allow "$PREV_PORT/udp" >/dev/null 2>&1 || true
            ufw delete allow "$PREV_PORT/tcp" >/dev/null 2>&1 || true
        fi
        # The website origin's HTTP-01 and redirect (setup_origin), only while it runs.
        if ((MIRAGE_ON)); then
            ufw allow 80/tcp comment 'Cuven website origin' >/dev/null || warn "could not open TCP 80 in ufw"
        elif ((S_MIRAGE)); then
            ufw delete allow 80/tcp >/dev/null 2>&1 || true
        fi
        ;;
    firewalld)
        log "Opening UDP and TCP $PORT in firewalld"
        # MASQUERADE records whether Cuven turned masquerading on, so that
        # uninstalling turns it off only then.
        if [[ $MASQUERADE == 0 ]] && ! firewall-cmd --permanent --query-masquerade >/dev/null 2>&1 &&
            firewall-cmd --permanent --add-masquerade >/dev/null; then
            MASQUERADE=1
        fi
        if ! firewall-cmd --permanent --add-port="$PORT/udp" --add-port="$PORT/tcp" >/dev/null ||
            ! firewall-cmd --permanent --zone=trusted --add-interface="$WG_IF" >/dev/null; then
            warn "could not configure firewalld"
        fi
        # Uninstalling closes only the current port, so close the previous one now.
        if [[ -n $PREV_PORT && $PREV_PORT != "$PORT" ]]; then
            firewall-cmd --permanent --remove-port="$PREV_PORT/udp" --remove-port="$PREV_PORT/tcp" >/dev/null 2>&1 || true
        fi
        if ((MIRAGE_ON)); then
            firewall-cmd --permanent --add-port=80/tcp >/dev/null || warn "could not open TCP 80 in firewalld"
        elif ((S_MIRAGE)); then
            firewall-cmd --permanent --remove-port=80/tcp >/dev/null 2>&1 || true
        fi
        firewall-cmd --reload >/dev/null || warn "could not reload firewalld"
        ;;
    esac
}

start_relay() {
    local rome_users=0
    ((ROME == 0)) || rome_users=$(count_rome_users)
    if (($(count_relay_keys) + $(count_codes) + rome_users == 0)); then
        # Nothing to serve (a Rome-only server after --no-rome, say): a relay
        # still running from before would keep its old flags, so it stops.
        systemctl disable --now "$RELAY_UNIT" >/dev/null 2>&1 || true
        return 0
    fi
    systemctl enable "$RELAY_UNIT" >/dev/null 2>&1 || die "could not enable $RELAY_UNIT"
    systemctl restart "$RELAY_UNIT" || die "$RELAY_UNIT failed to start; see: journalctl -u $RELAY_UNIT"
    wait_for_relay "$PORT" || die "$RELAY_UNIT is not listening on UDP $PORT; see: journalctl -u $RELAY_UNIT"
}

# offer_rome asks, once, whether an existing installation without Rome should
# serve it too. With --yes (cuvenctl upgrade passes it) or without a terminal
# nothing is asked or stored: Rome needs --rome or an interactive yes, since
# its 2-in-1 codes are rejected by older apps.
offer_rome() {
    local question="Also serve Cuven Rome on the same ports, so that each code's QR code sets up both Solomon and Rome (2-in-1)?" answer
    if ((ASSUME_YES)) || ! { printf '%s [y/N] ' "$question" >/dev/tty; } 2>/dev/null; then
        log "Cuven Rome is available: re-run with --rome (or cuvenctl upgrade DIR VERSION --rome) to serve it."
        return 0
    fi
    read -r answer </dev/tty || answer=''
    ROME_OFFERED=1
    if [[ $answer == [yY] || $answer == [yY][eE][sS] ]]; then
        ROME=1
    else
        log "Cuven Rome stays off; cuven-install.sh --rome turns it on later. You will not be asked again."
    fi
}

# setup_rome_sweep writes cuven-rome-sweep.timer, which runs cuvenctl rome
# sweep every 5 minutes (the Rome users of revoked or expired codes), with Rome on, and
# removes it with Rome off.
setup_rome_sweep() {
    if ((ROME == 0)); then
        if [[ -e $ROME_SWEEP_TIMER_FILE ]]; then
            systemctl disable --now "$ROME_SWEEP_TIMER" >/dev/null 2>&1 || true
            rm -f -- "$ROME_SWEEP_TIMER_FILE" "$ROME_SWEEP_SERVICE_FILE"
            systemctl daemon-reload >/dev/null 2>&1 || true
        fi
        return 0
    fi
    write_file "$ROME_SWEEP_SERVICE_FILE" 0644 root:root <<'EOF_UNIT' || die "could not write $ROME_SWEEP_SERVICE_FILE"
[Unit]
Description=Cuven Rome: suspend the Rome users of expired codes, remove those of revoked ones
After=cuven-relay.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/cuvenctl rome sweep
EOF_UNIT
    write_file "$ROME_SWEEP_TIMER_FILE" 0644 root:root <<'EOF_UNIT' || die "could not write $ROME_SWEEP_TIMER_FILE"
[Unit]
Description=Cuven Rome: sweep the Rome users of codes every 5 minutes

[Timer]
OnCalendar=*:0/5
RandomizedDelaySec=30
Persistent=true

[Install]
WantedBy=timers.target
EOF_UNIT
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now "$ROME_SWEEP_TIMER" >/dev/null 2>&1 || warn "could not start $ROME_SWEEP_TIMER"
}

# add_first_rome_user adds a Rome user named home and prints its link when
# Rome is on and has no user yet, unless codes exist that get their own.
add_first_rome_user() {
    ((ROME)) || return 0
    (($(count_rome_users) == 0)) || return 0
    # 2-in-1: with codes, each code gets its own Rome user instead (cuvenctl code show adds it).
    if ((ROME_NEW_DEFAULT && $(count_codes) > 0)); then
        log "Each code gets its own Rome user: cuvenctl code show NAME prints its 2-in-1 QR code, which sets up both Solomon and Rome."
        return 0
    fi
    "$CTL_BIN" rome add home || die "could not add the Rome user home"
}

# add_first_code adds the first multi-device code, or with --single-device
# the first client: on a fresh installation, or when --name names a new one.
# An upgrade adds nothing.
add_first_code() {
    if ((CLIENTS_BEFORE + CODES_BEFORE > 0)) && [[ -z $OPT_NAME ]]; then
        log "The existing codes and clients are kept; nothing new was added (cuvenctl code add NAME adds a code)"
        return 0
    fi
    if name_taken "$NAME"; then
        log "$NAME already exists. Show a code again with: cuvenctl code show $NAME; add another with: cuvenctl code add NAME"
        return 0
    fi
    if ((OPT_SINGLE)); then
        "$CTL_BIN" add-client "$NAME" || die "could not add the client $NAME"
    else
        "$CTL_BIN" code add "$NAME" --max "${OPT_DEVICES:-5}" --expires "${OPT_EXPIRES:-7d}" ||
            die "could not add the code $NAME"
    fi
}

cleanup() {
    if [[ -n ${WORK:-} ]]; then
        rm -rf -- "$WORK"
    fi
}

main() {
    parse_args "$@"
    if [[ -z $ROOT && $EUID -ne 0 ]]; then
        die "run the installer as root, for example: curl -fsSL ... | sudo bash -s -- [options]"
    fi
    umask 022
    detect_platform
    resolve_options
    WORK=$(mktemp -d)
    trap cleanup EXIT
    fetch_artifacts
    install_packages
    check_wireguard
    detect_addresses
    resolve_auto_domain
    detect_firewall
    check_port_free
    warn_other_tunnels

    fingerprint_advice
    install_relay_binary
    install_file "$WORK/cuvenctl" "$CTL_BIN" 0755
    record_release_seq
    create_user
    setup_directories
    MASQUERADE=$S_MASQUERADE
    write_settings
    setup_sysctl
    setup_time_sync
    setup_wireguard
    setup_tls
    setup_dns_token
    setup_decoy
    setup_origin
    write_unit
    open_firewall
    write_settings
    apply_hop
    restore_psks
    start_relay
    start_origin
    setup_rome_sweep
    add_first_code
    add_first_rome_user

    local certificate="a self-signed certificate"
    [[ -z $DOMAIN ]] || certificate="a Let's Encrypt certificate for $DOMAIN"
    if [[ $WILDCARD_MODE == dns ]]; then
        certificate="a wildcard certificate for *.$WILDCARD_DOMAIN (DNS-01 through Cloudflare); clients send $WILDCARD_LABEL.$WILDCARD_DOMAIN"
    elif [[ $WILDCARD_MODE == cert ]]; then
        certificate="your wildcard certificate for *.$WILDCARD_DOMAIN; clients send $WILDCARD_LABEL.$WILDCARD_DOMAIN"
    fi
    log ""
    log "Cuven Solomon is installed: relay on UDP and TCP $PORT of $HOST with $certificate."
    log "Network tuning ($SYSCTL_FILE): $TUNING."
    if [[ $CC_IN_EFFECT != newreno ]]; then
        log "QUIC congestion control: $CC_IN_EFFECT (experimental; --quic-cc newreno returns to NewReno)."
    fi
    [[ -z $ALLOW_IN_EFFECT ]] || log "Per-session downlink controllers clients may ask for: $ALLOW_IN_EFFECT (experimental; --tunnel-cc-allow default returns to the relay's own)."
    if ((DECOY_DIR)); then
        log "Decoy: the static site in /etc/cuven/decoy."
    elif ((DEFAULT_SITE_IN_EFFECT)); then
        log "Decoy: a small website generated for this server (no two servers alike); --no-default-site returns to the plain 404, --decoy-dir or --decoy-url serve your own."
    elif [[ -n $DECOY_URL ]]; then
        log "Decoy: requests that are not from Cuven clients go to $DECOY_URL."
    fi
    if [[ -n $HOP_PREFIX$HOP_PORTS ]]; then
        log "Endpoint hopping (experimental): ${HOP_PREFIX:-no IPv6 prefix}, ${HOP_PORTS:-no port range}; --no-hop removes it."
    fi
    if ((PEER_SCRUB_IN_EFFECT)); then
        log "Peer scrub: idle peers' handshake times and transfer counters are cleared, and the helper's journal is kept to notice and above; --no-peer-scrub keeps them."
    fi
    if ((CONNTRACK_IN_EFFECT)); then
        log "Conntrack timeout: HOST-WIDE net.netfilter.nf_conntrack_tcp_timeout_established = 7440 in $SYSCTL_FILE — every program on this server drops an idle established TCP connection's tracking entry after ~2 h of no traffic, not the ~5-day default, and not only the relay; --no-conntrack-timeout removes it."
    elif ((CONNTRACK_TIMEOUT)); then
        log "Conntrack timeout: left your shorter nf_conntrack_tcp_timeout_established in place (it is already at or below 7440); --conntrack-timeout only lowers it."
    fi
    if ((TCP_TERM)); then
        log "TCP termination: on for clients that ask for it (标准模式 only); --no-tcp-termination turns it off."
        warn "中继会看到经它终结的 TCP 连接的目的地址、端口和字节流（在进程内存中），目的网站看到服务器的 TCP。"
        warn "the relay sees the destination address, port and bytes of each TCP connection it terminates (in its process memory), and websites see the server's TCP."
    fi
    if ((UDP_TERM)); then
        log "UDP termination (experimental): on for clients that ask for it (标准模式 only); --no-udp-termination turns it off."
        warn "中继会看到经它终结的 UDP 流的目的地址、端口和数据报（在进程内存中），目的地看到服务器的 UDP。"
        warn "the relay sees the destination address, port and datagrams of each UDP flow it terminates (in its process memory), and destinations see the server's UDP."
    fi
    if ((EARLY_DATA)); then
        log "0-RTT for 快速恢复连接 (experimental): on; --no-early-data turns it off."
        warn "0-RTT 的连接请求没有前向保密。"
        warn "the connect request sent in 0-RTT has no forward secrecy."
    fi
    if ((PQ_PSK)); then
        log "Post-quantum pre-shared key rotation (experimental): on; --no-pq-psk turns it off."
    fi
    if ((ROME)); then
        local turbo="no turbo" early="0-RTT logins accepted"
        ((ROME_TURBO == 0)) || turbo="turbo up to $ROME_TURBO Mbit/s per user"
        ((ROME_0RTT)) || early="no 0-RTT"
        log "Cuven Rome: on the same ports, $(count_rome_users) user(s), $turbo, $early. Users: cuvenctl rome add NAME | rome list | rome remove NAME; --no-rome turns it off."
        log "2-in-1 codes: each code (cuvenctl code add NAME) gets its own Rome user, and its QR code sets up both Solomon and Rome; code revoke removes the user, and once the code's window ends the user is suspended (code open resumes it). --solomon-only and --rome-only show one of them."
        warn "Cuven 应用的旧版本会拒绝 2-in-1 二维码（未知字段 \"r\"）：请先更新应用，或用 cuvenctl code show NAME --solomon-only 显示只含 Solomon 的二维码。"
        warn "Cuven apps older than the 2-in-1 code reject its QR code (unknown key \"r\"): update the app first, or show a Solomon-only code with: cuvenctl code show NAME --solomon-only"
    fi
    if [[ -n $R2_HOST ]]; then
        log "R2 host for endpoint bulletins (experimental): $R2_HOST. The app keeps loading modules from GitHub."
    fi
    if ((MIRAGE_ON)); then
        if ((MIRAGE_STRICT)); then
            log "Mirage pass-through (experimental, strict): TCP connections without a device token reach the website origin $ORIGIN_UNIT (Caddy, its own Let's Encrypt certificate through port 80); --no-mirage-strict goes back to counting, --no-mirage removes it."
        else
            log "Mirage pass-through (experimental): the website origin $ORIGIN_UNIT (Caddy) runs and the relay counts device tokens; --mirage-strict splices connections without a token to it once your apps send tokens; --no-mirage removes it."
        fi
    fi
    [[ -z $MIRAGE_NOTE ]] || log "$MIRAGE_NOTE"
    [[ -z $FINGERPRINT_NOTE ]] || log "$FINGERPRINT_NOTE"
    # The relay logs the same at startup (noDecoyWarning); the summary is where an operator reads it.
    if ((!DECOY_DIR && !DEFAULT_SITE_IN_EFFECT)) && [[ -z $DECOY_URL ]]; then
        warn "没有伪装站点：所有不是 Cuven 授权连接的请求都得到一个普通的 404，服务器还声明 HTTP/3（alt-svc）且不发送 Server 头，主动探测可以把它与普通网站区分开。推荐：--decoy-url（你控制的网站）或 --decoy-dir。"
        warn "no decoy site: every request that is not an authorized Cuven carrier gets a plain 404 from a server that announces HTTP/3 (alt-svc) and sends no Server header, which an active prober can tell apart from an ordinary website. Recommended: --decoy-url URL (a site you control) or --decoy-dir PATH."
    fi
    if [[ $WILDCARD_MODE == dns ]]; then
        warn "the Cloudflare token in $DNS_TOKEN lets whoever controls this server edit the DNS of every zone it covers: give it DNS:Edit on $WILDCARD_DOMAIN only. --no-wildcard deletes it."
    fi
    log "Manage it with: cuvenctl code add NAME | code close NAME | device revoke NAME | add-client NAME | list | status | uninstall"
}

# fingerprint_advice warns, in plain words, when the relay is easier to identify
# than it needs to be (DESIGN19 FP-3): a bare IP (no server name, a pinned
# self-signed certificate, the built-in probe answer) or a domain without a
# decoy. It changes nothing: a bare IP stays fully supported. The summary
# repeats a one-line FINGERPRINT_NOTE.
fingerprint_advice() {
    FINGERPRINT_NOTE=''
    local decoy=0
    if ((DECOY_DIR)) || [[ -n $DECOY_URL ]]; then
        decoy=1
    fi
    if [[ -z $DOMAIN$WILDCARD_DOMAIN ]]; then
        warn "没有域名：客户端连接时不发送服务器名称（SNI），证书是自签名并由二维码固定，未设置伪装站点时探测只得到中继的默认回应，因此这台服务器更容易被识别。这是裸 IP 备用方案，默认方式是使用你自己的域名：--domain 加 --decoy-dir 或 --decoy-url；没有域名时可用 --auto-domain（免费的 A-B-C-D.sslip.io 名称）。裸 IP 仍可完全正常使用。"
        warn "no domain: clients send no server name (SNI), the certificate is self-signed and pinned by the QR code, and without a decoy probes get the relay's default answer, so this server is easier to identify. This is the bare-IP fallback; the default is your own domain: --domain NAME with --decoy-dir or --decoy-url; without one, --auto-domain gives a free A-B-C-D.sslip.io name. A bare IP still works fully."
        FINGERPRINT_NOTE="Easier to identify: bare IP without a server name (the fallback; self-signed certificate). Recommended: --domain NAME (or --auto-domain) with --decoy-dir PATH or --decoy-url URL."
    elif ((!decoy)); then
        warn "没有伪装站点：探测只得到中继的默认回应。推荐使用 --decoy-dir 或 --decoy-url。"
        warn "no decoy: probes get the relay's built-in default answer (a plain 404). Recommended: --decoy-dir PATH or --decoy-url URL."
        FINGERPRINT_NOTE="Easier to identify: no decoy site. Recommended: --decoy-dir PATH or --decoy-url URL."
    fi
}

# host_has_address succeeds when $1 is a global address of an interface of
# this host.
host_has_address() {
    local line fields
    while IFS= read -r line; do
        read -r -a fields <<<"$line"
        [[ ${#fields[@]} -ge 4 && ${fields[3]%/*} == "$1" ]] && return 0
    done < <(ip -o -4 addr show scope global 2>/dev/null || true; ip -o -6 addr show scope global 2>/dev/null || true)
    return 1
}

# warn_other_tunnels warns when other tunnel or proxy software listens on
# this host (S32): a censor that recognizes it on this address may block the
# address, and the Cuven relay on it with it. It only warns: the operator may
# know better (a protocol kept for another purpose, on another address).
warn_other_tunnels() {
    local found
    found=$(ss -Hlnptu 2>/dev/null |
        grep -oE 'users:\(\("(openvpn|xray|v2ray|sing-box|hysteria|hysteria2|tuic-server|ss-server|ssserver|ss-local|trojan|trojan-go|naive|charon|pluto|xl2tpd|pptpd|ocserv|brook|gost|frps)"' |
        sed -E 's/.*"(.*)"/\1/' | sort -u | paste -sd, - || true)
    [[ -n $found ]] || return 0
    warn "这台服务器上还有其他隧道或代理软件在监听（$found）。审查方识别出其中任何一个都可能封锁这个地址，中继也随之不可用。推荐为 Cuven 使用一台单独的服务器。"
    warn "other tunnel or proxy software listens on this server ($found). A censor that recognizes any of it may block this address, and the relay with it. Recommended: a server of its own for Cuven."
}

# Everything runs from main, so a partially downloaded script does nothing
# and no command can read the rest of a piped script from standard input.
main "$@" </dev/null
