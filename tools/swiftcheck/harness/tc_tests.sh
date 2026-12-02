#!/bin/bash
TC=${CUVEN_SWIFT_TC:-$HOME/.cache/cuven-swift/swift-6.2.3-RELEASE-ubuntu24.04/usr/bin}
D=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
R=${CUVEN_IOS:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../ios" && pwd)}
FILES=$(find $R/App $R/Shared -name '*.swift' | grep -v -e QRScannerView.swift -e KeychainCredential.swift | sort)
mkdir -p $D/appmod
$TC/swiftc -swift-version 5 -emit-module -wmo -enable-testing -module-name Cuven -I $D/mods $FILES $D/extra/*.swift -emit-module-path $D/appmod/Cuven.swiftmodule 2>&1 | grep error | head
$TC/swiftc -swift-version 5 -typecheck -wmo -parse-as-library -module-name CuvenTests -I $D/mods -I $D/appmod $R/Tests/*.swift "$@" 2>&1
