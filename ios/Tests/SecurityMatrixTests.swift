import Foundation
import XCTest
@testable import Cuven

/// 诊断与安全 › 安全组件 (SPEC11 §3.5): the matrix never claims more than the profile's own rules
/// (VPNProfile.strict, blocksLAN, preventsBypass, ExemptionGate).
final class SecurityMatrixTests: XCTestCase {
    private static let pin = String(repeating: "ab", count: 32)
    private static let peer = Data(repeating: 7, count: 32).base64EncodedString()

    private static func cuven(smart: Bool = false, high: Bool = false, https3: Bool = true, blockLAN: Bool = false,
                              preventBypass: Bool = true, alwaysOn: Bool = false,
                              obfuscation: ObfuscationLevel = .balanced) throws -> VPNProfile {
        try VPNProfile(
            host: "203.0.113.7", transport: .cuvenWG,
            wireGuard: WireGuardProfile(tunnelAddresses: ["10.7.0.2/32"], peerPublicKey: peer),
            blockLAN: blockLAN, preventBypass: preventBypass, highSecurity: high, https3Camouflage: https3,
            smartMode: smart, certificatePin: pin, alwaysOn: alwaysOn,
            obfuscationLevel: obfuscation
        )
    }

    private static func hysteria(postQuantum: Bool = false, high: Bool = false, pin: String? = nil) throws -> VPNProfile {
        try VPNProfile(host: "203.0.113.8", transport: .hy2, requirePostQuantum: postQuantum, highSecurity: high, certificatePin: pin)
    }

    /// The core's list: four modules, then the eight fixed components (core/modules definitions.go).
    private static let entries: [ModuleEntry] = [
        ModuleEntry(id: "domain-risk", title: "域名风险模型", kind: .model, group: "智能模块"),
        ModuleEntry(id: "exemption-guard", title: "例外网络防护名单", kind: .ruleset, group: "智能模块"),
        ModuleEntry(id: "throttle", title: "限速检测参数", kind: .params, group: "智能模块"),
        ModuleEntry(id: "certificate-pinning", title: "证书固定", kind: .fixed, group: "传输加密", builtinVersion: 0, activeVersion: 0),
        ModuleEntry(id: "envelope-v3", title: "v3 信封加密", kind: .fixed, group: "传输加密", builtinVersion: 0, activeVersion: 0),
        ModuleEntry(id: "post-quantum", title: "后量子加密", kind: .fixed, group: "传输加密", builtinVersion: 0, activeVersion: 0),
        ModuleEntry(id: "fail-closed", title: "断开时阻止流量", kind: .fixed, group: "防泄漏", builtinVersion: 0, activeVersion: 0),
        ModuleEntry(id: "always-blocked", title: "始终阻止的地址", kind: .fixed, group: "防泄漏", builtinVersion: 0, activeVersion: 0),
        ModuleEntry(id: "prevent-bypass", title: "防止应用绕过 VPN", kind: .fixed, group: "防泄漏", builtinVersion: 0, activeVersion: 0),
        ModuleEntry(id: "lan-blocking", title: "阻止局域网访问", kind: .fixed, group: "防泄漏", builtinVersion: 0, activeVersion: 0),
        ModuleEntry(id: "cover-traffic", title: "掩护流量", kind: .fixed, group: "隐私", builtinVersion: 0, activeVersion: 0),
    ]

    private func cells(_ id: String, _ profile: VPNProfile) throws -> [SecurityMode: MatrixCellState] {
        let entry = try XCTUnwrap(Self.entries.first { $0.id == id })
        return Dictionary(uniqueKeysWithValues: SecurityMode.allCases.map {
            ($0, SecurityMatrix.cell(entry, mode: $0, profile: profile))
        })
    }

    func testModeOfAProfile() throws {
        XCTAssertEqual(SecurityMode(profile: try Self.cuven()), .standard)
        XCTAssertEqual(SecurityMode(profile: try Self.cuven(high: true)), .high)
        XCTAssertEqual(SecurityMode(profile: try Self.cuven(smart: true, high: true)), .smart, "smart mode wins")
        XCTAssertEqual(SecurityMode.allCases.map(\.shortTitle), ["标准", "智能", "高安全"])
        XCTAssertEqual(SecurityMode.allCases.map(\.title), ["标准模式", "智能模式", "高安全模式"])
    }

    func testStrictModesEnforceLANBlockingAndBypassPrevention() throws {
        let relaxed = try Self.cuven(blockLAN: false, preventBypass: false)
        XCTAssertEqual(try cells("lan-blocking", relaxed), [.standard: .off, .smart: .locked, .high: .locked])
        XCTAssertEqual(try cells("prevent-bypass", relaxed), [.standard: .off, .smart: .locked, .high: .locked])
        let chosen = try Self.cuven(blockLAN: true, preventBypass: true)
        XCTAssertEqual(try cells("lan-blocking", chosen)[.standard], .on)
        XCTAssertEqual(try cells("prevent-bypass", chosen)[.standard], .on)
        // 始终开启 forces all-network routing, so bypass is prevented in every mode.
        let alwaysOn = try Self.cuven(preventBypass: false, alwaysOn: true)
        XCTAssertEqual(try cells("prevent-bypass", alwaysOn)[.standard], .on)
    }

    func testAlwaysOnComponentsAreLockedEverywhere() throws {
        for profile in [try Self.cuven(), try Self.hysteria()] {
            XCTAssertEqual(try cells("fail-closed", profile), [.standard: .locked, .smart: .locked, .high: .locked])
            XCTAssertEqual(try cells("always-blocked", profile), [.standard: .locked, .smart: .locked, .high: .locked])
        }
        // A future fixed component is shown as enforced, a future module as not applicable.
        let profile = try Self.cuven()
        XCTAssertEqual(SecurityMatrix.cell(ModuleEntry(id: "new-fixed", title: "", kind: .fixed), mode: .standard, profile: profile), .locked)
        XCTAssertEqual(SecurityMatrix.cell(ModuleEntry(id: "new-model", title: "", kind: .model), mode: .smart, profile: profile), .unavailable)
    }

    func testProtocolSpecificComponents() throws {
        let cuven = try Self.cuven()
        let hy2 = try Self.hysteria(postQuantum: true)
        XCTAssertEqual(try cells("envelope-v3", cuven)[.standard], .locked)
        XCTAssertEqual(try cells("envelope-v3", hy2)[.standard], .unavailable)
        // Post-quantum key exchange is a Hysteria 2 switch that smart mode enforces.
        XCTAssertEqual(try cells("post-quantum", hy2), [.standard: .on, .smart: .locked, .high: .on])
        XCTAssertEqual(try cells("post-quantum", try Self.hysteria())[.high], .off, "high security does not force it")
        XCTAssertEqual(try cells("post-quantum", cuven), [.standard: .unavailable, .smart: .unavailable, .high: .unavailable])
        // Certificate pinning applies whenever the code carries a pin.
        XCTAssertEqual(try cells("certificate-pinning", cuven)[.high], .locked)
        XCTAssertEqual(try cells("certificate-pinning", try Self.hysteria())[.standard], .unavailable)
        XCTAssertEqual(try cells("certificate-pinning", try Self.hysteria(pin: Self.pin))[.standard], .locked)
    }

    func testModulesFollowWhereTheyRun() throws {
        // 例外网络 never applies in high security mode (ExemptionGate).
        for id in ["domain-risk", "exemption-guard"] {
            XCTAssertEqual(try cells(id, try Self.cuven()), [.standard: .locked, .smart: .locked, .high: .unavailable])
        }
        // The throttle controller watches the HTTPS/3 carrier, which smart mode always uses.
        XCTAssertEqual(try cells("throttle", try Self.cuven(https3: true)), [.standard: .locked, .smart: .locked, .high: .locked])
        XCTAssertEqual(try cells("throttle", try Self.cuven(https3: false)), [.standard: .unavailable, .smart: .locked, .high: .unavailable])
        XCTAssertEqual(try cells("throttle", try Self.hysteria())[.smart], .unavailable)
        // Cover traffic follows 混淆强度, which no mode forces.
        XCTAssertEqual(try cells("cover-traffic", try Self.cuven(obfuscation: .off)), [.standard: .off, .smart: .off, .high: .off])
        XCTAssertEqual(try cells("cover-traffic", try Self.cuven(obfuscation: .strong))[.high], .on)
    }

    /// With Cuven Sulfur enabled it replaces the modules it supersedes; shaper is never listed.
    func testSulfurStandsInForTheRowsItSupersedes() throws {
        let sulfur = ModuleEntry(id: "sulfur", title: "Cuven Sulfur", kind: .model, group: "智能模块",
                                 supersedes: ["domain-risk", "throttle"])
        let entries = [
            ModuleEntry(id: "shaper", title: "整形", kind: .model, group: "智能模块"),
            ModuleEntry(id: "domain-risk", title: "域名风险模型", kind: .model, group: "智能模块", supersededBy: "sulfur"),
            ModuleEntry(id: "throttle", title: "限速检测参数", kind: .params, group: "智能模块", supersededBy: "sulfur"),
            ModuleEntry(id: "exemption-guard", title: "例外网络防护名单", kind: .ruleset, group: "智能模块"),
            sulfur,
        ]
        XCTAssertEqual(SecurityMatrix.shown(entries).map(\.id), ["exemption-guard", "sulfur"])
        // Without Sulfur the older rows stay (except shaper).
        let older = [
            ModuleEntry(id: "shaper", title: "整形", kind: .model, group: "智能模块"),
            ModuleEntry(id: "domain-risk", title: "域名风险模型", kind: .model, group: "智能模块"),
            ModuleEntry(id: "throttle", title: "限速检测参数", kind: .params, group: "智能模块"),
        ]
        XCTAssertEqual(SecurityMatrix.shown(older).map(\.id), ["domain-risk", "throttle"])
        let profile = try Self.cuven(smart: false)
        XCTAssertEqual(SecurityMatrix.cell(sulfur, mode: .standard, profile: profile), .locked)
        XCTAssertEqual(SecurityMatrix.cell(sulfur, mode: .high, profile: try Self.cuven(https3: false)), .unavailable,
                       "no 例外网络 in 高安全 and no HTTPS/3 carrier: neither head applies")
        XCTAssertEqual(SecurityMatrix.cell(sulfur, mode: .smart, profile: try Self.cuven(https3: false)), .locked)
    }

    func testGroupsAndSummary() throws {
        let profile = try Self.cuven(smart: true)
        let groups = SecurityMatrix.groups(entries: Self.entries, profile: profile)
        XCTAssertEqual(groups.map(\.title), ["传输加密", "防泄漏", "隐私", "智能模块"], "SPEC11's order, not the core's")
        XCTAssertEqual(groups.map { $0.rows.count }, [3, 4, 1, 3])
        // Smart mode over Cuven: everything applies except post-quantum (TLS 1.3 negotiates it).
        let smart = SecurityMatrix.summary(groups, mode: .smart)
        XCTAssertEqual(smart.total, 10)
        XCTAssertEqual(smart.on, 10)
        // Standard: no LAN blocking by default.
        let standard = SecurityMatrix.summary(groups, mode: .standard)
        XCTAssertEqual(standard.total, 10)
        XCTAssertEqual(standard.on, 9)
        let model = SecurityMatrix.model(groups)
        XCTAssertEqual(model.columns.map(\.id), ["standard", "smart", "high"])
        XCTAssertEqual(model.columns.map(\.spokenTitle), ["标准模式", "智能模式", "高安全模式"])
        XCTAssertEqual(MatrixMath.count(model.cells(column: "smart")).on, 10)
    }

    func testFallbacksAreTheModulesThatFellBack() {
        let entries = [
            ModuleEntry(id: "shaper", title: "神经网络流量整形模型", kind: .model, status: .fallback, notice: "签名不符"),
            ModuleEntry(id: "throttle", title: "限速检测参数", kind: .params, activeVersion: 2, status: .active),
            ModuleEntry(id: "fail-closed", title: "断开时阻止流量", kind: .fixed, status: .fallback),
        ]
        XCTAssertEqual(SecurityMatrix.fallbacks(entries).map(\.id), ["shaper"])
        XCTAssertEqual(SecurityMatrix.subtitle(entries[0]), "已回落到内置 v1")
        XCTAssertEqual(SecurityMatrix.subtitle(entries[1]), "已启用 v2")
        XCTAssertNil(SecurityMatrix.subtitle(entries[2]), "fixed components show no version line")
        XCTAssertNil(SecurityMatrix.subtitle(ModuleEntry(id: "throttle", title: "", kind: .params)), "built-in: no line")
    }
}
