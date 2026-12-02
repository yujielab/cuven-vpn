#!/bin/bash
# Re-extracts the scanner view and runs every typecheck (app incl. scanner view, tunnel, tests).
D=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
TC=${CUVEN_SWIFT_TC:-$HOME/.cache/cuven-swift/swift-6.2.3-RELEASE-ubuntu24.04/usr/bin}
R=${CUVEN_IOS:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../ios" && pwd)}
END=$(($(grep -n "^/// Finds QR codes in an image file" $R/App/QRScannerView.swift | cut -d: -f1) - 1)); sed -n 1,${END}p $R/App/QRScannerView.swift | grep -v '^import AVFoundation\|^import PhotosUI\|^import Vision' > $D/extra_qr/QRScannerViewPart.swift
FILES=$(find $R/App $R/Shared -name '*.swift' | grep -v -e QRScannerView.swift -e KeychainCredential.swift | sort)
echo "== app (SIL diagnostics)"
$TC/swiftc -swift-version 5 -emit-sil -o /dev/null -wmo -module-name Cuven -I $D/mods $FILES $D/extra/KeychainStub.swift $D/extra/DarwinNotifyStub.swift $D/extra_qr/*.swift 2>&1 | grep -E 'error:|warning:' | grep -v '^ '
echo "== tunnel (SIL diagnostics)"
$D/sil_tunnel.sh | grep -E 'error:|warning:' | grep -v '^ '
echo "== tests"
$D/tc_tests.sh | grep -E 'error:|warning:' | grep -v '^ '
echo "== done"
