#!/usr/bin/env bash
# Builds and runs package D's probes (docs/roadmap/handoff/rome-fieldlab.md §4.D) in private network and mount
# namespaces. Run romelab/setup.sh first. Results: ../results/2026-12-06-probes*.json (ROMELAB_OUT_DIR overrides).
#
#   core/internal/fieldlab/romelab/probes/run.sh [BIN_DIR] [-test.run REGEXP]
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
core=$(cd "$here/../../../.." && pwd)
bin=${1:-/tmp/romelab-bin}
shift || true
export GOTOOLCHAIN=${GOTOOLCHAIN:-go1.26.11}
[[ -x $bin/hysteria && -x $bin/cuven-rome-relay ]] || { echo "run romelab/setup.sh first" >&2; exit 1; }
(cd "$core" && go build -tags fieldlab -o "$bin/fieldlab-site" ./internal/fieldlab/configs/site &&
    go test -c -tags 'fieldlab advlab' -o "$bin/probes.test" ./internal/fieldlab/romelab/probes)
args=("$@")
[[ ${#args[@]} -gt 0 ]] || args=(-test.run '^Test(Probes|FirstFlight)$')
cd "$here"
export CUVEN_FIELDLAB=1 FIELDLAB_BIN=$bin
exec unshare --net --mount --propagation private bash -c '
    mkdir -p /run/netns && mount -t tmpfs tmpfs /run/netns && ip link set lo up
    exec "$0" -test.v -test.timeout 0 "$@"' "$bin/probes.test" "${args[@]}"
