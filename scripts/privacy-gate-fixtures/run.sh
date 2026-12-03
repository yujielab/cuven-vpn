#!/usr/bin/env bash
# The privacy gate's own oracle: scripts/privacy-gate.sh must pass the compliant fixture (good.json, src/, with
# the repository's committed PrivacyInfo.xcprivacy files) and fail every case of cases.json with the expected
# message. Needs only bash and python3; runs on Linux and macOS.
#
# Usage: scripts/privacy-gate-fixtures/run.sh
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

python3 -I "$here/make-fixture.py" "$repo" "$here" "$work"

passed=0
failed=0
while IFS=$'\t' read -r name expect; do
    log="$work/$name.log"
    status=0
    bash "$repo/scripts/privacy-gate.sh" --source "$work/$name/src" "$work/$name/Cuven.ipa" >"$log" 2>&1 || status=$?
    if [ "$name" = good ]; then
        if [ "$status" -eq 0 ]; then
            passed=$((passed + 1))
        else
            echo "FAIL good: the compliant fixture did not pass (exit $status):"
            cat "$log"
            failed=$((failed + 1))
        fi
    elif [ "$status" -ne 1 ]; then
        echo "FAIL $name: the gate exited $status, want 1 (a must-fail fixture passed or the gate broke):"
        cat "$log"
        failed=$((failed + 1))
    elif ! grep -qF -- "$expect" "$log"; then
        echo "FAIL $name: the gate failed, but without \"$expect\":"
        cat "$log"
        failed=$((failed + 1))
    else
        passed=$((passed + 1))
    fi
done <"$work/cases.tsv"

echo "privacy-gate fixtures: $passed passed, $failed failed"
[ "$failed" -eq 0 ]
