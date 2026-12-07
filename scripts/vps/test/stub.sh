#!/usr/bin/env bash
# Stand-in for the system commands that cuven-install.sh and cuvenctl run,
# used by run.sh. It is linked under each command's name; it logs every call
# to $STUB_LOG and keeps its state in $STUB_STATE. Nothing outside those and
# $CUVEN_TEST_ROOT changes.
set -euo pipefail

name=${0##*/}
state=${STUB_STATE:?}
printf '%s %s\n' "$name" "$*" >>"${STUB_LOG:?}"

# wg_key implements wg genkey, genpsk and pubkey with the real wg when there
# is one, else with openssl.
wg_key() {
    if [[ -n ${STUB_REAL_WG:-} ]]; then
        "$STUB_REAL_WG" "$1"
        return
    fi
    case $1 in
    genkey) openssl genpkey -algorithm X25519 -outform DER | tail -c 32 | base64 ;;
    genpsk) head -c 32 /dev/urandom | base64 ;;
    pubkey)
        local key
        key=$(cat)
        {
            printf '\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x6e\x04\x22\x04\x20'
            printf '%s' "$key" | base64 -d
        } | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | base64
        ;;
    esac
}

# reload_status writes the line the relay writes after it read its key
# files. STUB_RELOAD=fail reports a failed reload, STUB_RELOAD=none writes
# nothing. STUB_RELOAD=fifo and STUB_RELOAD=link act like a compromised
# relay: the status file becomes a FIFO, or a link to a file with the line.
# A relay unit with -rome-users also reports the Rome users file, as the relay
# does.
reload_status() {
    local dir=$CUVEN_TEST_ROOT/var/lib/cuven-relay etc=$CUVEN_TEST_ROOT/etc/cuven relay enroll generation=1 rome='' users=''
    [[ ${STUB_RELOAD:-ok} != none ]] || return 0
    mkdir -p "$dir"
    if [[ ${STUB_RELOAD:-ok} == fifo ]]; then
        rm -f "$dir/reload-status"
        mkfifo "$dir/reload-status"
        printf 'reload-status fifo\n' >>"$STUB_LOG"
        return 0
    fi
    if [[ ${STUB_RELOAD:-ok} == link ]]; then
        rm -f "$dir/reload-status"
        ln -s "$state/reload-status" "$dir/reload-status"
        dir=$state
    fi
    relay=$(sha256sum <"$etc/relay-keys" | cut -d ' ' -f 1)
    enroll=-
    [[ ! -f $etc/enroll-keys ]] || enroll=$(sha256sum <"$etc/enroll-keys" | cut -d ' ' -f 1)
    if grep -q -- ' -rome-users ' "$CUVEN_TEST_ROOT/etc/systemd/system/cuven-relay.service" 2>/dev/null; then
        rome=' rome-users=-' users=' users=0'
        if [[ -f $etc/rome-users ]]; then
            rome=" rome-users=$(sha256sum <"$etc/rome-users" | cut -d ' ' -f 1)"
            users=" users=$(grep -cv '^#' "$etc/rome-users" || true)"
        fi
    fi
    if [[ -f $state/reload-generation ]]; then
        generation=$(($(<"$state/reload-generation") + 1))
    fi
    printf '%s\n' "$generation" >"$state/reload-generation"
    if [[ ${STUB_RELOAD:-ok} == fail ]]; then
        printf 'v=1 gen=%s result=failed relay-keys=%s enroll-keys=%s%s stage=parse\n' "$generation" "$relay" "$enroll" "$rome" >"$dir/reload-status"
    else
        printf 'v=1 gen=%s result=ok relay-keys=%s enroll-keys=%s%s keys=%s codes=%s%s\n' "$generation" "$relay" "$enroll" "$rome" \
            "$(grep -cv '^#' "$etc/relay-keys" || true)" "$(grep -cv '^#' "$etc/enroll-keys" 2>/dev/null || true)" "$users" >"$dir/reload-status"
    fi
    printf 'reload-status %s\n' "${STUB_RELOAD:-ok}" >>"$STUB_LOG"
}

server_private_key() {
    awk '/^PrivateKey *=/ { sub(/^[^=]*= */, ""); print; exit }' "$CUVEN_TEST_ROOT/etc/wireguard/wg-cuven.conf"
}

case $name in
systemctl)
    mkdir -p "$state/active" "$state/enabled"
    quiet=0 now=0 args=()
    for arg in "$@"; do
        case $arg in
        --quiet) quiet=1 ;;
        --now) now=1 ;;
        *) args+=("$arg") ;;
        esac
    done
    verb=${args[0]:-}
    units=("${args[@]:1}")
    case $verb in
    show)
        # show -p ControlGroup --value UNIT: the unit's cgroup while it runs.
        if [[ ${args[1]:-} == -p && ${args[2]:-} == ControlGroup && ${args[3]:-} == --value ]]; then
            [[ ! -e $state/active/${args[4]:-} ]] || printf '/system.slice/%s\n' "${args[4]}"
        fi
        ;;
    is-active)
        if [[ -e $state/active/${units[0]} ]]; then
            ((quiet)) || echo active
            exit 0
        fi
        ((quiet)) || echo inactive
        exit 3
        ;;
    enable)
        for unit in "${units[@]}"; do
            touch "$state/enabled/$unit"
            ((now == 0)) || touch "$state/active/$unit"
        done
        ;;
    disable)
        for unit in "${units[@]}"; do
            rm -f "$state/enabled/$unit"
            ((now == 0)) || rm -f "$state/active/$unit"
        done
        ;;
    start | restart)
        for unit in "${units[@]}"; do
            if [[ ${STUB_FAIL_RESTART:-} == "$unit" ]]; then
                rm -f "$state/active/$unit"
                exit 1
            fi
            touch "$state/active/$unit"
            # The relay writes its reload status when it starts.
            [[ $unit != cuven-relay.service ]] || reload_status
        done
        ;;
    reload)
        for unit in "${units[@]}"; do
            [[ -e $state/active/$unit ]] || exit 1
            [[ $unit != cuven-relay.service ]] || reload_status
        done
        ;;
    stop)
        for unit in "${units[@]}"; do rm -f "$state/active/$unit"; done
        ;;
    daemon-reload | reset-failed) ;;
    *)
        echo "stub systemctl: unsupported $verb" >&2
        exit 1
        ;;
    esac
    ;;
ss)
    # UDP 51820 belongs to wg-cuven when it is up, else to $STUB_WG_PORT_OWNER:
    # "wg0" (a kernel WireGuard interface, shown without a process) or
    # "program" (a userspace program). Every other port is the relay's.
    if [[ ${2:-} == 'sport = :51820' ]]; then
        if [[ -e $state/active/wg-quick@wg-cuven.service || ${STUB_WG_PORT_OWNER:-} == wg0 ]]; then
            echo 'UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*'
        elif [[ ${STUB_WG_PORT_OWNER:-} == program ]]; then
            echo 'UNCONN 0 0 0.0.0.0:51820 0.0.0.0:* users:(("openvpn",pid=200,fd=5))'
        fi
    elif [[ ${1:-} == -Hlnptu && $# == 1 && ${STUB_OTHER_TUNNEL:-0} == 1 ]]; then
        echo 'udp UNCONN 0 0 *:8443 *:* users:(("hysteria",pid=300,fd=7))'
        echo 'tcp LISTEN 0 511 *:1194 *:* users:(("openvpn",pid=301,fd=6))'
    elif [[ ${1:-} == -Hlnptu && ${STUB_PORT_BUSY:-0} == 1 ]]; then
        echo 'tcp LISTEN 0 511 *:443 *:* users:(("nginx",pid=100,fd=6))'
    elif [[ ${1:-} == -Hlnu && -e $state/active/cuven-relay.service ]]; then
        echo 'UNCONN 0 0 *:443 *:*'
    fi
    ;;
wg)
    mkdir -p "$state"
    touch "$state/peers"
    case ${1:-} in
    genkey | genpsk | pubkey) wg_key "$1" ;;
    show)
        if [[ ${2:-} == all && ${3:-} == listen-port ]]; then
            [[ ! -e $state/active/wg-quick@wg-cuven.service ]] || printf 'wg-cuven\t51820\n'
            [[ ${STUB_WG_PORT_OWNER:-} != wg0 ]] || printf 'wg0\t51820\n'
            exit 0
        fi
        if [[ ${2:-} != wg-cuven || ! -e $state/active/wg-quick@wg-cuven.service ]]; then
            echo 'Unable to access interface: No such device' >&2
            exit 1
        fi
        case ${3:-} in
        listen-port) echo 51820 ;;
        public-key) server_private_key | wg_key pubkey ;;
        allowed-ips) awk -F '\t' '{ print $1 "\t" $2 }' "$state/peers" ;;
        latest-handshakes) awk -F '\t' '{ print $1 "\t0" }' "$state/peers" ;;
        peers) awk -F '\t' '{ print $1 }' "$state/peers" ;;
        '')
            echo "interface: wg-cuven"
            echo "  listening port: 51820"
            awk -F '\t' '{ print ""; print "peer: " $1; print "  latest handshake: 1 minute ago"; print "  transfer: 1.20 MiB received, 3.40 MiB sent" }' "$state/peers"
            ;;
        *) exit 1 ;;
        esac
        ;;
    syncconf)
        # The configuration arrives on an inherited descriptor
        # (/proc/self/fd/3), never as a file on disk.
        [[ ${2:-} == wg-cuven && ${3:-} == /proc/self/fd/3 && -e $state/active/wg-quick@wg-cuven.service ]] || exit 1
        [[ ${STUB_FAIL_WG_SYNC:-0} == 0 ]] || exit 1
        awk '
            function flush() { if (key != "") print key "\t" allowed; key = ""; allowed = "" }
            /^\[/ { flush() }
            /^PublicKey = / { key = $3 }
            /^AllowedIPs = / { sub(/^AllowedIPs = /, ""); gsub(/ /, ""); allowed = $0 }
            END { flush() }' "$3" >"$state/peers.new"
        mv "$state/peers.new" "$state/peers"
        ;;
    set)
        [[ ${2:-} == wg-cuven && ${3:-} == peer && -e $state/active/wg-quick@wg-cuven.service ]] || exit 1
        peer=$4
        if [[ ${5:-} == remove ]]; then
            awk -F '\t' -v peer="$peer" '$1 != peer' "$state/peers" >"$state/peers.new"
            mv "$state/peers.new" "$state/peers"
            exit 0
        fi
        [[ ${STUB_FAIL_WG_SET:-0} == 0 ]] || exit 1
        [[ ${5:-} == preshared-key && -f ${6:-} && ${7:-} == allowed-ips ]] || exit 1
        # The preshared key must come from a private file.
        [[ $(stat -c %a "$6") == 600 ]] || exit 1
        printf '%s\t%s\n' "$peer" "$8" >>"$state/peers"
        ;;
    *) exit 1 ;;
    esac
    ;;
ip)
    case $* in
    "-4 route show default" | "-o route show default") echo "default via 192.0.2.1 dev eth0 proto static" ;;
    "-6 route show default")
        [[ ${STUB_IPV6:-0} == 0 ]] || echo "default via fe80::1 dev eth0 proto ra metric 100"
        ;;
    "-o -4 addr show dev eth0 scope global")
        echo "2: eth0    inet ${STUB_ADDRESS4:-45.76.10.20}/24 brd 45.76.10.255 scope global eth0\\       valid_lft forever preferred_lft forever"
        ;;
    "-o -6 addr show dev eth0 scope global")
        if [[ ${STUB_IPV6:-0} == 1 ]]; then
            echo "2: eth0    inet6 2001:db8:1::99/64 scope global temporary dynamic \\       valid_lft 86000sec preferred_lft 14000sec"
            echo "2: eth0    inet6 2001:db8:1::10/64 scope global dynamic mngtmpaddr \\       valid_lft 86000sec preferred_lft 14000sec"
        fi
        ;;
    "-o -4 addr show scope global")
        echo "2: eth0    inet ${STUB_ADDRESS4:-45.76.10.20}/24 brd 45.76.10.255 scope global eth0\\       valid_lft forever preferred_lft forever"
        for address in ${STUB_EXTRA_ADDRESS4:-}; do
            echo "2: eth0    inet $address/32 scope global eth0\\       valid_lft forever preferred_lft forever"
        done
        ;;
    "-o -6 addr show scope global")
        for address in ${STUB_IPV6_GLOBAL:-}; do
            echo "2: eth0    inet6 $address/64 scope global dynamic \\       valid_lft 86000sec preferred_lft 14000sec"
        done
        ;;
    "-6 route replace local "* | "-6 route del local "*) ;;
    link*) ;;
    *) exit 1 ;;
    esac
    ;;
iptables | ip6tables)
    if [[ $name == ip6tables && ${STUB_NO_IP6TABLES:-0} == 1 ]]; then
        exit 1
    fi
    for arg in "$@"; do
        # -D only succeeds for rules that exist; the stub keeps none.
        [[ $arg != -D ]] || exit 1
    done
    ;;
getent)
    case ${1:-} in
    passwd | group)
        [[ ${2:-} == cuven-relay && -e $state/user ]] || exit 2
        echo "cuven-relay:x:999:999::/nonexistent:/usr/sbin/nologin"
        ;;
    ahosts) awk -v name="${2:-}" '$1 == name { print $2 "  STREAM " $1; found = 1 } END { exit !found }' "$state/hosts" 2>/dev/null || exit 2 ;;
    *) exit 2 ;;
    esac
    ;;
useradd) touch "$state/user" ;;
userdel) rm -f "$state/user" ;;
ufw)
    if [[ ${1:-} == status ]]; then
        if [[ ${STUB_UFW:-0} == 1 ]]; then echo "Status: active"; else echo "Status: inactive"; fi
    fi
    ;;
firewall-cmd)
    if [[ ${1:-} == --state ]]; then
        [[ ${STUB_FIREWALLD:-0} == 1 ]] || exit 252
        echo running
    elif [[ $* == *--query-masquerade* ]]; then
        exit 1
    fi
    ;;
curl)
    output='' url=''
    while (($# > 0)); do
        case $1 in
        -o)
            output=$2
            shift
            ;;
        https://*) url=$1 ;;
        esac
        shift
    done
    case $url in
    https://github.com/*/releases/download/*/*)
        file=${STUB_RELEASE_DIR:?}/${url##*/}
        [[ -f $file ]] || exit 22
        cp "$file" "$output"
        ;;
    https://api.ipify.org) printf '%s' "${STUB_PUBLIC_IP4:?}" ;;
    https://api64.ipify.org) printf '%s' "${STUB_PUBLIC_IP:?}" ;;
    *) exit 6 ;;
    esac
    ;;
qrencode)
    # Keep what would be encoded so the tests can decode it.
    cat >"$state/qr-input"
    echo "[QR code]"
    ;;
chown)
    # STUB_HELPER_COMMIT=NAME: while the installer writes a new
    # wg-cuven.conf, the enrollment helper adds the peer of device NAME under
    # /etc/cuven/lock, as the real helper does. The stub waits at most 1 s
    # for it: it cannot finish while the installer holds the lock.
    if [[ -n ${STUB_HELPER_COMMIT:-} && ${2:-} == */.wg-cuven.conf.new.* ]]; then
        # shellcheck disable=SC2016 # Expanded by the helper's shell.
        flock -w 20 "$CUVEN_TEST_ROOT/etc/cuven/lock" bash -c '
            conf=$CUVEN_TEST_ROOT/etc/wireguard/wg-cuven.conf
            { cat "$conf"; printf "\n[Peer]\n# Client = %s\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.66.66.200/32\n" \
                "$STUB_HELPER_COMMIT" "$(head -c 32 /dev/urandom | base64)" "$(head -c 32 /dev/urandom | base64)"; } >"$conf.helper"
            mv -f "$conf.helper" "$conf"
            : >"$STUB_STATE/helper-committed"' 9>&- >/dev/null &
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            [[ ! -e $state/helper-committed ]] || break
            sleep 0.1
        done
    fi
    ;;
modprobe)
    # STUB_BBR=module: tcp_bbr is a module that modprobe loads into the fake
    # kernel under $CUVEN_TEST_ROOT. Otherwise there is no such module.
    if [[ ${1:-} == tcp_bbr ]]; then
        [[ ${STUB_BBR:-} == module ]] || exit 1
        available=$CUVEN_TEST_ROOT/proc/sys/net/ipv4/tcp_available_congestion_control
        mkdir -p "${available%/*}" "$CUVEN_TEST_ROOT/sys/module/tcp_bbr"
        list=$(cat "$available" 2>/dev/null || echo reno cubic)
        [[ " $list " == *" bbr "* ]] || list+=' bbr'
        printf '%s
' "$list" >"$available"
        echo live >"$CUVEN_TEST_ROOT/sys/module/tcp_bbr/initstate"
    fi
    ;;
sysctl)
    # sysctl -q -p FILE writes FILE's values to the fake /proc/sys under
    # $CUVEN_TEST_ROOT, as the kernel would; an allowed congestion control
    # that is not available fails, as it does in Linux. STUB_SYSCTL=readonly
    # fails like a container's read-only /proc/sys.
    if [[ ${STUB_SYSCTL:-} == readonly ]]; then
        echo 'sysctl: permission denied on key "net.ipv4.ip_forward"' >&2
        exit 255
    fi
    [[ ${1:-} == -q && ${2:-} == -p && -f ${3:-} ]] || exit 1
    status=0
    while IFS= read -r line; do
        [[ -n $line && $line != '#'* ]] || continue
        key=${line%% = *} value=${line#* = }
        path=$CUVEN_TEST_ROOT/proc/sys/${key//.//}
        if [[ $key == net.ipv4.tcp_allowed_congestion_control ]]; then
            available=$(cat "$CUVEN_TEST_ROOT/proc/sys/net/ipv4/tcp_available_congestion_control" 2>/dev/null || true)
            for name in $value; do
                if [[ " $available " != *" $name "* ]]; then
                    echo "sysctl: setting key \"$key\": No such file or directory" >&2
                    status=255
                    continue 2
                fi
            done
        fi
        mkdir -p "${path%/*}"
        printf '%s\n' "$value" >"$path"
    done <"$3"
    exit "$status"
    ;;
wg-quick)
    # strip prints the configuration wg syncconf takes (the stub's wg reads PublicKey and AllowedIPs only).
    if [[ ${1:-} == strip ]]; then
        [[ ! -e $state/strip-fails ]] || exit 1
        cat "$CUVEN_TEST_ROOT/etc/wireguard/${2:?}.conf"
    fi
    ;;
sleep)
    # cuvenctl perf's window: the counters move on to the values in $state/perf-after.
    [[ ! -d $state/perf-after ]] || cp -R "$state/perf-after/." "$CUVEN_TEST_ROOT/"
    ;;
timedatectl | apt-get | dnf | groupdel) ;;
*)
    echo "stub: unknown command $name" >&2
    exit 1
    ;;
esac
