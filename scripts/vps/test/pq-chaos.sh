#!/usr/bin/env bash
# Fault injection for the post-quantum pre-shared key rotation (DESIGN15 I12b, D-25's second gate), on a server
# that scripts/vps/cuven-install.sh set up, with real systemd (the vps-e2e runner). Usage:
#
#   scripts/vps/test/pq-chaos.sh WG_TEST
#
# where WG_TEST is "go test -c ./wg" of core. The installer still refuses --pq-psk, so the script turns rotation
# on with a drop-in for the relay unit and removes it again on exit, together with its client.
#
# Each step injects one fault while a client with rotation on connects, then checks the oracle:
#
#   - the client that connected through the fault holds the key the kernel ended with: its held tunnel still works
#     after the step (rotation fails closed, so a tunnel that works runs on a key the client set);
#   - a fresh client with rotation on connects, and the kernel then holds a key other than the static one;
#   - a fresh client without rotation connects (it asks the relay to restore its static key after 5 s without a
#     handshake), and the kernel then holds the static key again.
#
# The faults: the helper killed mid-rotation, the relay killed mid-rotation, and wg-quick restarted. A drop-in delays
# every helper instance by a second (ExecStartPre=/bin/sleep 1), so "mid-rotation" is deterministic: the fault lands
# while the request waits at the helper, before any answer reaches the client. A helper started for a relay that
# was killed may still set a key no client received; the client's retry rotates again over it. TestStorePQChaos
# covers each exact point inside the helper in process; this script covers the real units. No key is printed: the
# script only compares them.
set -euo pipefail

WG_TEST=${1:?usage: pq-chaos.sh WG_TEST}
[[ -x $WG_TEST ]] || { echo "pq-chaos: $WG_TEST is not executable" >&2; exit 2; }
WG_TEST=$(realpath "$WG_TEST")

IF=wg-cuven
CONF=/etc/wireguard/$IF.conf
RELAY_UNIT=cuven-relay.service
WG_UNIT=wg-quick@$IF.service
RELAY_FILE=/etc/systemd/system/$RELAY_UNIT
DROPIN_DIR=/etc/systemd/system/$RELAY_UNIT.d
DROPIN=$DROPIN_DIR/pq-chaos.conf
# Every helper instance waits a second before it starts, so the fault always lands while a request waits at the
# helper: the relay holds the client's rotation and no answer has gone out yet.
HELPER_DROPIN_DIR=/etc/systemd/system/cuven-enroll@.service.d
HELPER_DROPIN=$HELPER_DROPIN_DIR/pq-chaos.conf
CLIENT=pqchaos

WORK=$(mktemp -d)
chmod 700 "$WORK"
PAYLOAD=$WORK/payload
BG_PID=

log() { printf 'pq-chaos: %s\n' "$*"; }
fail() {
    printf 'pq-chaos: FAIL: %s\n' "$*" >&2
    for f in "$WORK"/*.log; do
        [[ -e $f ]] || continue
        printf '%s\n--- %s\n' '' "$(basename "$f")" >&2
        tail -n 40 "$f" >&2
    done
    exit 1
}

cleanup() {
    local status=$?
    # Every step of the cleanup runs, whatever fails before it.
    set +e
    if [[ -n $BG_PID ]]; then
        kill "$BG_PID" 2>/dev/null || true
        wait "$BG_PID" 2>/dev/null || true
    fi
    sudo /usr/local/sbin/cuvenctl remove "$CLIENT" >/dev/null 2>&1 || true
    if [[ -e $HELPER_DROPIN ]]; then
        sudo rm -f "$HELPER_DROPIN" || status=1
        sudo rmdir "$HELPER_DROPIN_DIR" 2>/dev/null
        sudo systemctl daemon-reload || status=1
    fi
    if [[ -e $DROPIN ]]; then
        sudo rm -f "$DROPIN" || status=1
        sudo rmdir "$DROPIN_DIR" 2>/dev/null
        sudo systemctl daemon-reload || status=1
        sudo systemctl restart "$RELAY_UNIT" || status=1
    fi
    rm -rf "$WORK"
    exit "$status"
}
trap cleanup EXIT

# enable_rotation adds -pq-psk-rotation to the relay's command line through a drop-in.
enable_rotation() {
    local help
    help=$(/usr/local/bin/cuven-wg-relay -h 2>&1 || true)
    [[ $help == *-pq-psk-rotation* ]] || fail "this relay build has no -pq-psk-rotation"
    local exec
    exec=$(sudo grep -m1 '^ExecStart=' "$RELAY_FILE") || fail "no ExecStart in $RELAY_FILE"
    sudo mkdir -p "$DROPIN_DIR"
    printf '[Service]\nExecStart=\n%s -pq-psk-rotation -pq-psk-socket /run/cuven-enroll.sock\n' "$exec" |
        sudo tee "$DROPIN" >/dev/null
    sudo mkdir -p "$HELPER_DROPIN_DIR"
    printf '[Service]\nExecStartPre=/bin/sleep 1\n' | sudo tee "$HELPER_DROPIN" >/dev/null
    sudo systemctl daemon-reload
    sudo systemctl restart "$RELAY_UNIT"
    systemctl is-active --quiet "$RELAY_UNIT" || fail "the relay did not start with rotation on"
}

# conf_value prints KEY of the client's [Peer] in the configuration (PublicKey or PresharedKey).
conf_value() {
    sudo awk -v name="# Client = $CLIENT" -v key="$1" '
        /^\[/ { inpeer = 0 }
        $0 == name { inpeer = 1 }
        inpeer && $1 == key { print $3; exit }' "$CONF"
}

# kernel_matches_static succeeds when the kernel holds the client's static pre-shared key.
kernel_matches_static() {
    local pub static kernel
    pub=$(conf_value PublicKey)
    static=$(conf_value PresharedKey)
    [[ -n $pub && -n $static ]] || fail "no peer $CLIENT in $CONF"
    kernel=$(sudo wg show "$IF" preshared-keys | awk -v k="$pub" '$1 == k { print $2 }')
    [[ -n $kernel ]] || fail "the kernel has no peer $CLIENT"
    [[ $kernel == "$static" ]]
}

expect_static() { kernel_matches_static || fail "$1: the kernel does not hold the static key"; }
expect_rotated() { ! kernel_matches_static || fail "$1: the kernel still holds the static key"; }

# connect MODE NAME runs one client to completion (MODE pq or static) and fails the script if it does not pass.
connect() {
    local mode=$1 name=$2 pq=0
    [[ $mode == pq ]] && pq=1
    if ! (cd "$WORK" && CUVEN_E2E_PAYLOAD="$(cat "$PAYLOAD")" CUVEN_E2E_PQ_PSK=$pq \
        "$WG_TEST" -test.run '^TestVPSEndToEnd$' -test.count=1 -test.v >"$WORK/$name.log" 2>&1); then
        fail "$name: the $mode client did not connect"
    fi
    grep -q -- '--- PASS: TestVPSEndToEnd' "$WORK/$name.log" || fail "$name: the test did not run"
}

# start_held NAME starts a client with rotation on that holds its tunnel until $WORK/NAME.hold exists.
start_held() {
    local name=$1
    rm -f "$WORK/$name.hold"
    (cd "$WORK" && CUVEN_E2E_PAYLOAD="$(cat "$PAYLOAD")" CUVEN_E2E_PQ_PSK=1 CUVEN_E2E_HOLD_FILE="$WORK/$name.hold" \
        exec "$WG_TEST" -test.run '^TestVPSEndToEnd$' -test.count=1 -test.v >"$WORK/$name.log" 2>&1) &
    BG_PID=$!
}

# wait_connected NAME waits until the held client reports its tunnel, or fails.
wait_connected() {
    local name=$1
    for _ in $(seq 1 150); do
        grep -q 'connected over the' "$WORK/$name.log" 2>/dev/null && return 0
        kill -0 "$BG_PID" 2>/dev/null || fail "$name: the client ended before it connected"
        sleep 1
    done
    fail "$name: the client did not connect within 150 s"
}

# finish_held NAME releases the held client and requires that its same tunnel still works.
finish_held() {
    local name=$1 status=0
    touch "$WORK/$name.hold"
    wait "$BG_PID" || status=$?
    BG_PID=
    ((status == 0)) || fail "$name: the held tunnel failed after the step"
    grep -q -- '--- PASS: TestVPSEndToEnd' "$WORK/$name.log" || fail "$name: the test did not run"
}

# kill_at_first_helper ACTION waits up to 60 s for the first enrollment helper instance, then runs ACTION once.
kill_at_first_helper() {
    local action=$1 unit
    for _ in $(seq 1 1200); do
        # awk reads all of its input, so systemctl never meets a closed pipe.
        unit=$(systemctl list-units --plain --no-legend --all 'cuven-enroll@*.service' 2>/dev/null |
            awk '!found && ($3 == "activating" || $3 == "active") { print $1; found = 1 }' || true)
        if [[ -n $unit ]]; then
            case $action in
            helper) sudo systemctl kill --signal=KILL "$unit" || true ;;
            relay) sudo systemctl kill --signal=KILL "$RELAY_UNIT" || true ;;
            esac
            log "killed the $action while $unit ran"
            return 0
        fi
        sleep 0.05
    done
    fail "no helper instance appeared within 60 s"
}

# rate_pause waits out the helper's rotation limit (3 per peer per minute, pqRotateBurst), since every step
# rotates the same device.
rate_pause() {
    log "waiting 61 s for the helper's rotation limit"
    sleep 61
}

# recover NAME checks that fresh clients with and without rotation connect after a step.
recover() {
    local name=$1
    connect pq "$name-fresh-pq"
    expect_rotated "$name, fresh client with rotation"
    connect static "$name-fresh-static"
    expect_static "$name, fresh client without rotation"
}

main() {
    systemctl is-active --quiet "$RELAY_UNIT" || fail "the relay is not running; install the server first"
    enable_rotation
    # The payload file belongs to the user running the script, so the shell redirects.
    # shellcheck disable=SC2024
    (umask 077 && sudo /usr/local/sbin/cuvenctl add-client "$CLIENT" --payload-only >"$PAYLOAD")
    [[ -n ${GITHUB_ACTIONS:-} ]] && echo "::add-mask::$(cat "$PAYLOAD")"
    grep -q '^CUVEN1:' "$PAYLOAD" || fail "cuvenctl printed no payload"

    log "baseline"
    connect pq baseline-pq
    expect_rotated "baseline with rotation"
    connect static baseline-static
    expect_static "baseline without rotation"

    rate_pause
    log "step 1: the helper killed mid-rotation"
    start_held helper
    kill_at_first_helper helper
    wait_connected helper
    expect_rotated "helper kill"
    finish_held helper
    recover helper

    rate_pause
    log "step 2: the relay killed mid-rotation"
    start_held relay
    kill_at_first_helper relay
    wait_connected relay
    expect_rotated "relay kill"
    finish_held relay
    # The relay's death failed the client's first Open, so the client must have retried.
    grep -q 'attempt [0-9]*: .*retrying' "$WORK/relay.log" || fail "relay kill: the client never retried"
    systemctl is-active --quiet "$RELAY_UNIT" || fail "the relay did not come back"
    recover relay

    rate_pause
    log "step 3: wg-quick restarted"
    connect pq wgquick-before
    expect_rotated "before the wg-quick restart"
    sudo systemctl restart "$WG_UNIT"
    expect_static "after the wg-quick restart"
    recover wgquick

    log "all steps passed"
}

main "$@"
