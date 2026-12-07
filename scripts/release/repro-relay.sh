#!/usr/bin/env bash
# Builds cuven-wg-relay twice the way the release workflow does (CGO off, -trimpath, vendored modules, -s -w),
# from two copies of the source at different paths with empty build caches, and requires identical binaries
# (DESIGN19 PRIV-4). It prints "GOARCH sha256" per architecture, so two runners can compare their output; a
# mismatch between the two local builds exits 1. Usage: repro-relay.sh [GOARCH ...] (default: amd64 arm64). REPRO_REF
# selects the commit or tag to build (default HEAD).
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
arches=("$@")
((${#arches[@]} > 0)) || arches=(amd64 arm64)
work=$(mktemp -d)
trap 'chmod -R u+w "$work" 2>/dev/null; rm -rf "$work"' EXIT

for copy in a b; do
    mkdir -p "$work/$copy/src-$copy"
    # The tracked tree only: what a tag checkout holds.
    git -C "$root" archive --format=tar "${REPRO_REF:-HEAD}" core | tar -x -C "$work/$copy/src-$copy"
done
# The build uses the installed Go release only (GOTOOLCHAIN=local), so it never downloads a toolchain and the
# owner's signing computer can stay offline; that release must be the one go.mod's "go" line names.
want=go$(sed -n 's/^go \([0-9][0-9.]*\)$/\1/p' "$work/a/src-a/core/go.mod")
have=$(cd "$work/a/src-a/core" && GOTOOLCHAIN=local go env GOVERSION 2>/dev/null) || have=''
if [[ $have != "$want" ]]; then
    printf 'repro-relay: the source needs %s, this computer has %s; install %s (the build never downloads one)\n' \
        "$want" "${have:-no Go}" "$want" >&2
    exit 1
fi
status=0
for arch in "${arches[@]}"; do
    sums=()
    for copy in a b; do
        out=$work/$copy/cuven-wg-relay-linux-$arch
        (cd "$work/$copy/src-$copy/core" &&
            GOTOOLCHAIN=local GOCACHE=$work/$copy/cache GOMODCACHE=$work/$copy/mod GOFLAGS=-buildvcs=false CGO_ENABLED=0 GOOS=linux \
                GOARCH=$arch go build -trimpath -mod=vendor -ldflags='-s -w' -o "$out" ./cmd/cuven-wg-relay)
        sums+=("$(sha256sum <"$out" | cut -d ' ' -f 1)")
    done
    if [[ ${sums[0]} != "${sums[1]}" ]]; then
        printf 'cuven-wg-relay-linux-%s differs between two builds: %s %s\n' "$arch" "${sums[0]}" "${sums[1]}" >&2
        status=1
    fi
    printf '%s %s\n' "$arch" "${sums[0]}"
done
exit "$status"
