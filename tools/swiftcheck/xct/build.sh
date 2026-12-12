#!/bin/bash
# Linux XCTest runner for the SPEC7-diag pure-logic tests: the test files (without
# `@testable import Cuven`) compiled together with the sources under test and a generated XCTMain.
set -e
D=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
TC=${CUVEN_SWIFT_TC:-$HOME/.cache/cuven-swift/swift-6.2.3-RELEASE-ubuntu24.04/usr/bin}
R=${CUVEN_IOS:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../ios" && pwd)}
TESTS="CodeSignatureTests DiagnosticsTests AppMessageRouteTests ProviderRequestTests StatsReadOutcomeTests ExemptionDeliveryTests MailboxTests SpeedTestLogicTests SpeedTestStateTests SpeedTestModelTests SpeedTestUIGeometryTests ModuleUpdaterTests ShellNavigationTests PanelLogicTests SettingsChangesTests SecurityMatrixTests RelaySegmentTests ExperimentalTests ModuleTransferTests ComparisonRecorderTests ComparisonRecordTests ComparisonFileStoreTests LengthMeterTests PrivacyReportTests TunnelStatsTests ProtectionStatusTests LocalHardeningTests StorageAuditTests ExtensionResourcesTests TunnelCCTests TrackerShieldTests KeyExchangeRowsTests StartPipelineTests HysteriaRemovalTests RomeLinkTests RomeSessionRowsTests ConfigurationMirrorBindingTests LocalNetworkGuardTests LoopbackReflectorTests DualProtocolTests"
mkdir -p $D/tests $D/stubs
rm -f $D/tests/*.swift
for t in $TESTS; do grep -v '^@testable import Cuven' $R/Tests/$t.swift > $D/tests/$t.swift; done
# VPNProfileTests needs NetworkExtension and the keychain; its obfuscation and transport preference sections and
# the two helpers it uses compile on Linux, so they run as VPNProfileTransportTests.
{
  echo "import Foundation"
  echo "import XCTest"
  echo "final class VPNProfileTransportTests: XCTestCase {"
  sed -n '/^    \/\/ MARK: Obfuscation level/,/^    func testSmartModeForcesTheStrictestSettings/p' $R/Tests/VPNProfileTests.swift | sed '$d'
  sed -n '/^    private static func cuvenHTTPS3(/,/^    }$/p' $R/Tests/VPNProfileTests.swift
  sed -n '/^    private static func peer() throws -> WireGuardProfile {/,/^    }$/p' $R/Tests/VPNProfileTests.swift
  echo "}"
} > $D/tests/VPNProfileTransportTests.swift
TESTS="$TESTS VPNProfileTransportTests"
# XCTMain from the test method names.
{
  echo "import XCTest"
  echo "XCTMain(["
  for t in $TESTS; do
    echo "    testCase(["
    # Async tests (SPEC10) go through asyncTest.
    grep -E '^    (@MainActor )?func (test[A-Za-z0-9_]+)\(\)' $D/tests/$t.swift | grep -v ' async' | sed -E "s/^    (@MainActor )?func (test[A-Za-z0-9_]+)\(\).*/        (\"\2\", $t.\2),/"
    grep -E '^    (@MainActor )?func (test[A-Za-z0-9_]+)\(\) async' $D/tests/$t.swift | sed -E "s/^    (@MainActor )?func (test[A-Za-z0-9_]+)\(\).*/        (\"\2\", asyncTest($t.\2)),/"
    echo "    ]),"
  done
  echo "])"
} > $D/main.swift
SOURCES="$R/App/Diagnostics/MessageLedger.swift $R/App/Diagnostics/CodeSignature.swift $R/App/Diagnostics/SigningCheck.swift
$R/App/Diagnostics/DiagnosticsVerdict.swift $R/App/Diagnostics/DiagnosticsDocument.swift $R/App/Diagnostics/DiagnosticsChecks.swift $R/App/ProviderRequest.swift
$R/App/ConfigurationChoice.swift $R/App/Screens/Monitor/StatsReadOutcome.swift $R/App/Screens/Monitor/StatsDerivation.swift
$R/Shared/AppMessageRoute.swift $R/Shared/ExemptionSettings.swift $R/Shared/NotificationPreferences.swift
$R/Shared/TunnelStats.swift $R/Shared/VPNProfile.swift $R/Shared/LastStopRecord.swift $R/Shared/ConfigurationMirror.swift $R/Shared/HysteriaMigration.swift
$R/Shared/Mailbox.swift $R/Shared/MailboxCipher.swift $R/App/Screens/Monitor/StatsMailbox.swift
$R/App/ServerConfiguration.swift $R/App/RomeLink.swift $R/Shared/ProtocolSwitch.swift $R/App/ProtocolChoice.swift $R/App/State/CoreFeatures.swift $R/App/CuvenPayload.swift
$R/App/Screens/Monitor/TrafficFormat.swift
$R/App/SpeedTest/SpeedTestTypes.swift $R/App/SpeedTest/SpeedStats.swift $R/App/SpeedTest/ThroughputWindow.swift
$R/App/SpeedTest/SizeLadder.swift $R/App/SpeedTest/ServerTiming.swift $R/App/SpeedTest/DNSProbePacket.swift
$R/App/SpeedTest/PacketLossTracker.swift $R/App/SpeedTest/SpeedTestPlan.swift $R/App/SpeedTest/SpeedFormat.swift
$R/App/SpeedTest/SpeedTestState.swift $R/App/SpeedTest/SpeedTestNetwork.swift $R/App/SpeedTest/SpeedTestRunner.swift
$R/App/SpeedTest/SpeedTestModel.swift $R/App/SpeedTest/UI/SpeedTestUIGeometry.swift
$R/App/Modules/ModuleModels.swift $R/App/Modules/ModuleSource.swift $R/App/Modules/ModuleCore.swift
$R/App/Modules/ModuleUpdater.swift $R/App/Modules/ModulePresentation.swift $R/App/Shell/Destination.swift
$R/App/DesignSystem/Panels/PanelLogic.swift $R/App/Screens/Settings/SettingsChanges.swift
$R/App/Screens/Security/SecurityMatrix.swift $R/App/SpeedTest/RelaySegment.swift
$R/App/Experimental/ExperimentalCatalog.swift $R/App/Experimental/ComparisonRun.swift $R/Shared/ExperimentalStart.swift $R/Shared/ModuleTransfer.swift $R/App/Experimental/ComparisonRecorder.swift $R/App/Experimental/ComparisonFileStore.swift $R/App/Screens/Monitor/LengthMeter.swift $R/App/Screens/Monitor/TunnelCCLine.swift $R/App/Screens/Monitor/KeyExchangeRows.swift $R/App/Screens/Monitor/RomeSessionRows.swift $R/Shared/ModuleSeqFloor.swift $R/Shared/TrackerShield.swift $R/App/State/PrivacyReportModel.swift $R/App/State/TrackerShieldDelivery.swift $R/Shared/PacketBatch.swift $R/Shared/ShieldReading.swift $R/Shared/StartPipeline.swift
$R/App/Screens/Monitor/ProtectionStatus.swift $R/Shared/TunnelNetworkPlan.swift $R/Shared/LocalNetworkGuard.swift $R/Shared/LoopbackReflector.swift
$R/App/State/LocalHardening.swift $R/App/State/StorageAudit.swift $R/Shared/StorageManifest.swift
$R/Shared/LegacyTransportOutcomes.swift $R/App/Diagnostics/ExtensionResources.swift
$R/App/DeviceRegistrationPhase.swift $R/App/Screens/Settings/SettingsCopy.swift"
STUBS=$(ls $D/stubs/*.swift 2>/dev/null || true)
# The mailbox's cipher imports CryptoKit: a functional test double (real SHA256 and HMAC, an
# authenticated stand-in for ChaChaPoly), built once into ck/ from ck/CryptoKit.swift.
if [ ! -f $D/ck/libCryptoKit.a ] || [ $D/ck/CryptoKit.swift -nt $D/ck/libCryptoKit.a ]; then
  (cd $D/ck && $TC/swiftc -swift-version 5 -parse-as-library -emit-library -static -emit-module -module-name CryptoKit CryptoKit.swift -o libCryptoKit.a)
fi
$TC/swiftc -swift-version 5 -Onone -g -module-name DiagXCT -o $D/xct -I $D/ck -L $D/ck -lCryptoKit $D/main.swift $D/tests/*.swift $SOURCES $STUBS "$@"
