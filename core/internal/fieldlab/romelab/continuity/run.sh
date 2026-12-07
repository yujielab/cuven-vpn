#!/usr/bin/env bash
# Runs the continuity test binary in private network and mount namespaces (as ../run.sh does), so several runs can
# share a machine.
#
#   go test -c -tags 'fieldlab advlab' -o /tmp/romelab-bin/continuity.test ./internal/fieldlab/romelab/continuity
#   CONT_CELLS=1 CONT_ROWS=rome-bbr CONT_RUNS=10 CONT_OUT=/tmp/cont/1-rome-bbr.jsonl ./run.sh /tmp/romelab-bin
#   CONT_IN='/tmp/cont/*.jsonl' CONT_REPORT=/tmp/cont/report.md ./run.sh /tmp/romelab-bin -test.run '^TestReport$'
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
bin=${1:-/tmp/romelab-bin}
shift || true
test=${CONT_TEST:-continuity.test}
[[ -x $bin/$test ]] || { echo "build continuity.test first (see the header)" >&2; exit 1; }
args=("$@")
[[ ${#args[@]} -gt 0 ]] || args=(-test.run '^TestMeasure$')
cd "$here" # git rev-parse for the commit
export CUVEN_FIELDLAB=1 FIELDLAB_BIN=$bin
exec unshare --net --mount --propagation private bash -c '
    mkdir -p /run/netns && mount -t tmpfs tmpfs /run/netns && ip link set lo up
    exec "$0" -test.v -test.timeout 0 "$@"' "$bin/$test" "${args[@]}"
