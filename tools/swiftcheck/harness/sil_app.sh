#!/bin/bash
TC=${CUVEN_SWIFT_TC:-$HOME/.cache/cuven-swift/swift-6.2.3-RELEASE-ubuntu24.04/usr/bin}
D=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
R=${CUVEN_IOS:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../ios" && pwd)}
FILES=$(find $R/App $R/Shared -name '*.swift' | grep -v -e QRScannerView.swift -e KeychainCredential.swift | sort)
$TC/swiftc -swift-version 5 -emit-sil -wmo -o /dev/null -module-name Cuven -I $D/mods $FILES $D/extra/*.swift "$@" 2>&1
