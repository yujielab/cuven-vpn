#!/usr/bin/env bash
# Relay residue check for DESIGN19 PRIV-2 on a server that scripts/vps/cuven-install.sh set up, with real systemd
# and kernel WireGuard (the vps-e2e runner). Usage:
#
#   scripts/vps/test/residue.sh WG_TEST
#
# where WG_TEST is "go test -c ./wg" of core. It turns on --peer-scrub, connects a client once, checks that the
# kernel recorded its handshake and traffic (the positive control), waits until the session has been over for the
# scrub window plus one scrub period, and then requires the peer's latest handshake and transfer counters to be
# zero. It restores the server's previous setting on exit. It judges the kernel's WireGuard state only; it measures
# (and prints) the journal lines about the helper's instances; conntrack and the resolver are not judged here (on the runner the client is 127.0.0.1, which they hold anyway).
# The host-wide conntrack timeout is a separate operator opt-in (cuven-install.sh --conntrack-timeout,
# net.netfilter.nf_conntrack_tcp_timeout_established = 7440); it is off here and not exercised by this check.
set -euo pipefail

WG_TEST=${1:?usage: residue.sh WG_TEST}
[[ -x $WG_TEST ]] || { echo "residue: $WG_TEST is not executable" >&2; exit 2; }
WG_TEST=$(realpath "$WG_TEST")
IF=wg-cuven
CLIENT=residue
INSTALLER=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/cuven-install.sh
WORK=$(mktemp -d)
chmod 700 "$WORK"

log() { printf 'residue: %s\n' "$*"; }
fail() {
    printf 'residue: FAIL: %s\n' "$*" >&2
    [[ ! -e $WORK/connect.log ]] || tail -n 30 "$WORK/connect.log" >&2
    exit 1
}
cleanup() {
    local status=$?
    set +e
    sudo /usr/local/sbin/cuvenctl remove "$CLIENT" >/dev/null 2>&1
    sudo bash "$INSTALLER" --binary /usr/local/bin/cuven-wg-relay --cuvenctl /usr/local/sbin/cuvenctl --yes \
        --no-peer-scrub >/dev/null 2>&1 || status=1
    rm -rf "$WORK"
    exit "$status"
}
trap cleanup EXIT

peer_value() { # peer_value FIELD prints the client's latest-handshakes or transfer fields
    local pub
    pub=$(sudo awk -v name="# Client = $CLIENT" '/^\[/ { p = 0 } $0 == name { p = 1 } p && $1 == "PublicKey" { print $3; exit }' \
        "/etc/wireguard/$IF.conf")
    [[ -n $pub ]] || fail "no peer $CLIENT"
    sudo wg show "$IF" "$1" | awk -v k="$pub" '$1 == k { $1 = ""; print substr($0, 2) }'
}

start=$(date +%s)
sudo bash "$INSTALLER" --binary /usr/local/bin/cuven-wg-relay --cuvenctl /usr/local/sbin/cuvenctl --yes --peer-scrub \
    >/dev/null 2>"$WORK/install.err" || { cat "$WORK/install.err" >&2; fail "could not turn on --peer-scrub"; }
grep -q -- ' -peer-scrub' /etc/systemd/system/cuven-relay.service || fail "the relay unit has no -peer-scrub"
grep -qx 'LogLevelMax=notice' /etc/systemd/system/cuven-enroll@.service.d/cuven-quiet.conf ||
    fail "the helper has no journal drop-in"
# The payload file belongs to the user running the script, so the shell redirects.
# shellcheck disable=SC2024
(umask 077 && sudo /usr/local/sbin/cuvenctl add-client "$CLIENT" --payload-only >"$WORK/payload")
[[ -n ${GITHUB_ACTIONS:-} ]] && echo "::add-mask::$(cat "$WORK/payload")"
(cd "$WORK" && CUVEN_E2E_PAYLOAD="$(cat "$WORK/payload")" "$WG_TEST" -test.run '^TestVPSEndToEnd$' -test.count=1 \
    -test.v >"$WORK/connect.log" 2>&1) || fail "the client did not connect"
handshake=$(peer_value latest-handshakes)
transfer=$(peer_value transfer)
log "after the session: handshake $handshake, transfer $transfer"
[[ $handshake =~ ^[1-9][0-9]*$ ]] || fail "positive control: the kernel recorded no handshake"
[[ $transfer != "0 0" ]] || fail "positive control: the kernel recorded no transfer"
# The scrub clears a peer five minutes after its last handshake, on the relay's next one-minute request.
wait=$((handshake + 5 * 60 + 90 - $(date +%s)))
((wait < 0)) || { log "waiting ${wait} s for the scrub"; sleep "$wait"; }
handshake=$(peer_value latest-handshakes)
transfer=$(peer_value transfer)
log "at T+5 min: handshake $handshake, transfer $transfer"
[[ $handshake == 0 ]] || fail "the kernel still holds the peer's handshake time"
[[ $transfer == "0 0" ]] || fail "the kernel still holds the peer's transfer counters"
log "no WireGuard residue for the peer"
# Measured, not judged: what the journal holds about the helper (systemd's lines about each socket-activated
# instance and the helper's own) since --peer-scrub was turned on, with LogLevelMax=notice on the helper.
# A failing journalctl (no entries is a non-zero exit in newer systemd) must not fail the check: record its status.
journal_status=0
journal=$(sudo journalctl --no-pager -q --since "@$start" -u 'cuven-enroll@*' -o cat 2>/dev/null) || journal_status=$?
helper_lines=$(printf '%s' "$journal" | grep -c '' || true)
systemd_version=$(systemctl --version 2>/dev/null | sed -n 1p || true)
log "measured: $helper_lines journal lines about the helper's instances since --peer-scrub was turned on ($systemd_version; journalctl status ${journal_status})"
