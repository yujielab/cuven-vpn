#!/bin/bash
TC=${CUVEN_SWIFT_TC:-$HOME/.cache/cuven-swift/swift-6.2.3-RELEASE-ubuntu24.04/usr/bin}
D=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
R=${CUVEN_IOS:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../ios" && pwd)}
FILES=$(find $R/Tunnel $R/Shared -name '*.swift' | grep -v -e KeychainCredential.swift -e TunnelEndpoint.swift -e PacketBatch.swift | sort)
$TC/swiftc -swift-version 5 -emit-sil -wmo -o /dev/null -parse-as-library -module-name CuvenTunnel -I $D/mods $FILES $D/extra_tunnel/*.swift "$@" 2>&1
