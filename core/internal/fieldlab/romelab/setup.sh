#!/usr/bin/env bash
# Prepares a session container for the romelab cells: installs iproute2, downloads the pinned Hysteria 2 release and
# checks its SHA-256, and builds the Rome relay (fieldlab tag), the lab client and the romelab test binary.
#
#   core/internal/fieldlab/romelab/setup.sh [BIN_DIR]      (default /tmp/romelab-bin)
#
# Run as root, from anywhere inside the repository.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
core=$(cd "$here/../../.." && pwd)
bin=${1:-/tmp/romelab-bin}
mkdir -p "$bin"
export GOTOOLCHAIN=${GOTOOLCHAIN:-go1.26.11}

command -v ip >/dev/null && command -v ss >/dev/null || {
    apt-get install -y iproute2 >/dev/null 2>&1 || { apt-get update >/dev/null 2>&1 && apt-get install -y iproute2 >/dev/null; }
}
[[ -c /dev/net/tun ]] || { echo "no /dev/net/tun: the bridge needs TUN devices" >&2; exit 1; }

# Hysteria 2 app/v2.14.0, the official linux-amd64 release asset (hashes.txt of the release).
hy_url='https://github.com/apernet/hysteria/releases/download/app%2Fv2.14.0/hysteria-linux-amd64'
hy_sha=fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
if [[ ! -x $bin/hysteria ]] || [[ $(sha256sum "$bin/hysteria" | cut -d ' ' -f 1) != "$hy_sha" ]]; then
    curl -fsSL --retry 3 -o "$bin/hysteria.download" "$hy_url"
    [[ $(sha256sum "$bin/hysteria.download" | cut -d ' ' -f 1) == "$hy_sha" ]] || { echo "hysteria: SHA-256 mismatch" >&2; exit 1; }
    chmod 755 "$bin/hysteria.download" && mv "$bin/hysteria.download" "$bin/hysteria"
fi

cd "$core"
go build -tags fieldlab -o "$bin/cuven-rome-relay" ./cmd/cuven-wg-relay
go build -o "$bin/cuven-rome-labclient" ./cmd/cuven-rome-labclient
go test -c -tags 'fieldlab advlab' -o "$bin/romelab.test" ./internal/fieldlab/romelab
echo "romelab: binaries in $bin"
sha256sum "$bin"/hysteria "$bin"/cuven-rome-relay "$bin"/cuven-rome-labclient
