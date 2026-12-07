#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "$(uname -s)" != Darwin ]]; then
    echo "Building CuvenCore.xcframework and CuvenEnroll.xcframework requires macOS with Xcode." >&2
    exit 1
fi

if ! command -v go >/dev/null || ! go env GOVERSION >/dev/null; then
    echo "Install the Go toolchain declared in core/go.mod." >&2
    exit 1
fi

if ! xcrun --sdk iphoneos --show-sdk-path >/dev/null ||
   ! xcrun --sdk iphonesimulator --show-sdk-path >/dev/null; then
    echo "Select an Xcode installation that includes the iOS and simulator SDKs." >&2
    exit 1
fi

vendor_dir="$repo_dir/Vendor"
mkdir -p "$vendor_dir"
build_dir="$(mktemp -d "$vendor_dir/.cuven-build.XXXXXX")"
trap 'rm -rf "$build_dir"' EXIT

export GOBIN="$build_dir/bin"
export PATH="$GOBIN:$PATH"

cd "$repo_dir/core"

# gomobile and gobind are pinned by the tool directive in go.mod and built from
# the vendored source in core/vendor.
go install -mod=vendor golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind

# gomobile bind cannot run in vendor mode. It builds the bindings in a temporary
# module whose go.mod it generates from `go list -m -json all` in this
# directory, and that command fails with vendor/ present ("can't compute 'all'
# using the vendor directory"). gomobile ignores the error and writes an empty
# go.mod. So the bind reads the same module versions from the module cache:
# `go mod download` fetches them and checks each against go.sum, and
# `go mod verify` re-hashes everything already cached against go.sum.
# GOFLAGS=-mod=readonly bypasses vendor/ for gomobile's own go commands here.
# Unlike -mod=mod, it fails on any mismatch instead of rewriting go.mod or
# go.sum (-mod=mod adds about 100 lines to go.sum on `go list -m all`).
go mod download
go mod verify
# CuvenCore (./mobile) goes into the tunnel extension. CuvenEnroll goes into the app only: the
# device registration client of multi-device codes (./mobileenroll), the 例外网络 rule validator
# (./mobileexempt), the relay speed test client (./mobilespeed) and the module registry
# (./mobilemodules, which shares one Go runtime with ./mobileexempt so that an activated module
# changes its checks at once), and the app's Cuven Rome link summary (./mobilerome: only the extension
# links CuvenCore). Both are bound with the same flags, and both are built before
# either replaces its copy in Vendor/.
GOFLAGS=-mod=readonly gomobile bind -target=ios,iossimulator -iosversion=17.0 -trimpath \
    -o "$build_dir/CuvenCore.xcframework" ./mobile
GOFLAGS=-mod=readonly gomobile bind -target=ios,iossimulator -iosversion=17.0 -trimpath \
    -o "$build_dir/CuvenEnroll.xcframework" ./mobileenroll ./mobileexempt ./mobilespeed ./mobilemodules ./mobilerome

for name in CuvenCore CuvenEnroll; do
    framework="$vendor_dir/$name.xcframework"
    rm -rf "$framework"
    mv "$build_dir/$name.xcframework" "$framework"
    echo "Built $framework"
done
