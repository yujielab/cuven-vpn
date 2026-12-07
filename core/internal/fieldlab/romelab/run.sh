#!/usr/bin/env bash
# Runs the romelab test binary in private network and mount namespaces, so several runs can share a machine: each has
# its own "ip netns" names and TUN device names. Environment variables select the cells (see README.md).
#
#   ROMELAB_CELLS=bulk-down CUVEN_FIELDLAB_PATHS='3 % loss' ROMELAB_OUT=/tmp/out.md \
#       core/internal/fieldlab/romelab/run.sh [BIN_DIR] [-test.run REGEXP] [more test flags]
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
bin=${1:-/tmp/romelab-bin}
shift || true
[[ -x $bin/romelab.test ]] || { echo "run setup.sh first" >&2; exit 1; }
args=("$@")
[[ ${#args[@]} -gt 0 ]] || args=(-test.run '^TestTables$')
cd "$here" # git rev-parse for the header
export CUVEN_FIELDLAB=1 FIELDLAB_BIN=$bin
exec unshare --net --mount --propagation private bash -c '
    mkdir -p /run/netns && mount -t tmpfs tmpfs /run/netns && ip link set lo up
    exec "$0" -test.v -test.timeout 0 "$@"' "$bin/romelab.test" "${args[@]}"
