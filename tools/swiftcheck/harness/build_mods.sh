#!/bin/bash
TC=${CUVEN_SWIFT_TC:-$HOME/.cache/cuven-swift/swift-6.2.3-RELEASE-ubuntu24.04/usr/bin}
D=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
cd $D/mods
for m in "$@"; do $TC/swiftc -swift-version 5 -parse-as-library -emit-module -module-name $m -I . ../stubs/$m.swift -o $m.swiftmodule 2>&1 | grep -E 'error' -A3 | head -60; done
