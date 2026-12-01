import Foundation
import XCTest
@testable import Cuven

/// The 流量混淆 rows of the protection checklist (SPEC4 §8.2). Logic only; no UI.
final class ProtectionStatusTests: XCTestCase {
    private func protection(obfuscation: String?, relayCover: Int64?) -> TunnelStatsSnapshot.Protection {
        TunnelStatsSnapshot.Protection(
            alwaysOn: true, includeAllNetworks: true, systemServices: true, blockLAN: true, strictInbound: true,
            dns: "https", postQuantum: "negotiated", obfuscation: obfuscation, relayCover: relayCover,
            ipv4: "tunneled", ipv6: "tunneled"
        )
    }

    private func row(_ transport: VPNTransport, _ obfuscation: String?, relayCover: Int64?,
                     carrier: String = "https3") -> ProtectionRow? {
        ProtectionStatus.live(protection(obfuscation: obfuscation, relayCover: relayCover),
                              transport: transport.rawValue, carrier: carrier, keyExchange: "X25519MLKEM768",
                              phase: "connected").rows.first { $0.kind == .obfuscation }
    }

    func testCuvenSolomonWithCoverFromTheServer() throws {
        for (level, title) in [("balanced", "平衡"), ("strong", "强")] {
            for granted: Int64 in [1, 2] {
                let row = try XCTUnwrap(row(.cuvenWG, level, relayCover: granted))
                XCTAssertEqual(row.detail, "掩护流量和随机时序，上下行")
                XCTAssertEqual(row.pill, title)
                XCTAssertEqual(row.level, .on)
            }
        }
        let summary = ProtectionStatus.live(protection(obfuscation: "balanced", relayCover: 1),
                                            transport: "cuvenWG", carrier: "tcp", keyExchange: nil, phase: "connected")
        XCTAssertEqual(summary.rows.map(\.kind), [.killSwitch, .bypass, .dns, .postQuantum, .obfuscation, .ipv6])
    }

    func testCuvenSolomonWithAnOlderServerWarns() throws {
        for level in ["balanced", "strong"] {
            let row = try XCTUnwrap(row(.cuvenWG, level, relayCover: 0))
            XCTAssertEqual(row.detail, "服务器未升级：仅上行混淆")
            XCTAssertEqual(row.pill, "仅上行")
            XCTAssertEqual(row.level, .partial)
        }
    }

    func testHysteria2OnlyRandomizesKeepalives() throws {
        for level in ["balanced", "strong"] {
            let row = try XCTUnwrap(row(.hy2, level, relayCover: 0, carrier: "hy2"))
            XCTAssertEqual(row.detail, "Hysteria 2：仅随机保活")
            XCTAssertNotEqual(row.level, .on)
            XCTAssertNotEqual(row.detail, "服务器未升级：仅上行混淆")
        }
    }

    func testOffAndUnknownLevels() throws {
        for transport in VPNTransport.allCases {
            let off = try XCTUnwrap(row(transport, "off", relayCover: 0))
            XCTAssertEqual(off.pill, "关闭")
            XCTAssertEqual(off.level, .off)
        }
        XCTAssertEqual(row(.cuvenWG, "extreme", relayCover: 2)?.level, .unavailable)
        // No engine runs: nothing is known about the server yet, so no warning.
        let unknown = try XCTUnwrap(row(.cuvenWG, "balanced", relayCover: nil))
        XCTAssertEqual(unknown.level, .unavailable)
        XCTAssertEqual(unknown.pill, "平衡")
        // A core that reports no level hides the row.
        XCTAssertNil(row(.cuvenWG, nil, relayCover: 1))
    }

    func testConfiguredRowShowsTheSavedLevel() throws {
        let profile = try VPNProfile(host: "203.0.113.2", obfuscationLevel: .strong)
        let summary = ProtectionStatus.configured(profile, obfuscationTitle: profile.obfuscationLevel.title)
        let row = try XCTUnwrap(summary.rows.first { $0.kind == .obfuscation })
        XCTAssertEqual(row.pill, "强")
        XCTAssertEqual(row.level, .unavailable)
    }
}
