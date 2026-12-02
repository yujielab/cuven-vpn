#!/bin/bash
# Installs the Linux Swift 6.2.3 toolchain (once) and builds the Apple-framework stub modules, so that
# harness/check_main.sh can typecheck ios/ and xct/build.sh can run the pure-logic XCTests on Linux.
# These checks stand in for Xcode during development; CI on macOS remains the real build.
set -euo pipefail
D=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CACHE=${CUVEN_SWIFT_CACHE:-$HOME/.cache/cuven-swift}
NAME=swift-6.2.3-RELEASE-ubuntu24.04
if [ ! -x "$CACHE/$NAME/usr/bin/swiftc" ]; then
  mkdir -p "$CACHE"
  curl -fsSL --retry 3 "https://download.swift.org/swift-6.2.3-release/ubuntu2404/swift-6.2.3-RELEASE/$NAME.tar.gz" | tar -xz -C "$CACHE"
fi
export CUVEN_SWIFT_TC="$CACHE/$NAME/usr/bin"
mkdir -p "$D/harness/mods" "$D/harness/appmod"
# Stub modules, in dependency order.
bash "$D/harness/build_mods.sh" Combine UIKit SwiftUI Charts Security CryptoKit Network NetworkExtension UserNotifications UniformTypeIdentifiers CuvenCore CuvenEnroll
echo "ready: CUVEN_SWIFT_TC=$CUVEN_SWIFT_TC bash $D/harness/check_main.sh ; bash $D/xct/build.sh && $D/xct/xct"
