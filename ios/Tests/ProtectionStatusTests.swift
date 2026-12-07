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
        let summary = ProtectionStatus.configured(profile, exemptionsEnabled: false,
                                                  obfuscationTitle: profile.obfuscationLevel.title)
        let row = try XCTUnwrap(summary.rows.first { $0.kind == .obfuscation })
        XCTAssertEqual(row.pill, "强")
        XCTAssertEqual(row.level, .unavailable)
    }

    // MARK: DNS as installed (D13-TRUTH)

    private static let peer = Data(repeating: 7, count: 32).base64EncodedString()

    private func dnsRow(_ summary: ProtectionSummary) throws -> ProtectionRow {
        try XCTUnwrap(summary.rows.first { $0.kind == .dns })
    }

    /// The live row follows the path the extension installed; the legacy field only decides for an
    /// extension that predates it or a path this version does not know.
    func testLiveDNSRowFollowsTheInstalledPath() throws {
        var p = protection(obfuscation: "balanced", relayCover: 1)
        func live() throws -> ProtectionRow {
            try dnsRow(ProtectionStatus.live(p, transport: "cuvenWG", carrier: "https3", keyExchange: nil,
                                             phase: "connected"))
        }
        p.dns = "tunnel"
        p.dnsPath = TunnelDNSPath.corePlain.rawValue
        let exempted = try live()
        XCTAssertEqual(exempted.pill, "经隧道")
        XCTAssertEqual(exempted.level, .off)
        XCTAssertTrue(exempted.detail.hasPrefix("例外网络开启"))
        p.dnsPath = TunnelDNSPath.plain.rawValue
        XCTAssertEqual(try live().detail, "明文 DNS 经隧道发往所选服务，由服务器转发")
        p.dns = "https"
        p.dnsPath = TunnelDNSPath.osDoH.rawValue
        XCTAssertEqual(try live().pill, "HTTPS")
        XCTAssertEqual(try live().level, .on)
        // Older extension: no path, the legacy field decides.
        p.dnsPath = nil
        XCTAssertEqual(try live().pill, "HTTPS")
        p.dns = "tunnel"
        XCTAssertEqual(try live().pill, "经隧道")
        // A newer path this version does not know: the legacy field still decides.
        p.dns = "https"
        p.dnsPath = "core-doh"
        XCTAssertEqual(try live().pill, "HTTPS")
    }

    /// Before connecting, a strict profile with 例外网络 on shows the plain resolver the start will
    /// install, never HTTPS (the not-connected twin of the D13-TRUTH bug).
    func testConfiguredDNSRowNamesTheExemptionResolver() throws {
        let smart = try VPNProfile(host: "203.0.113.2", smartMode: true)
        XCTAssertEqual(try dnsRow(ProtectionStatus.configured(smart, exemptionsEnabled: false, obfuscationTitle: nil)).pill,
                       "HTTPS")
        let exempted = try dnsRow(ProtectionStatus.configured(smart, exemptionsEnabled: true, obfuscationTitle: nil))
        XCTAssertEqual(exempted.pill, "经隧道")
        XCTAssertEqual(exempted.level, .off)
        XCTAssertTrue(exempted.detail.hasPrefix("例外网络开启"))
        // 高安全模式 never installs the layer, so its DoH stays.
        let high = try VPNProfile(host: "203.0.113.2", highSecurity: true)
        XCTAssertEqual(try dnsRow(ProtectionStatus.configured(high, exemptionsEnabled: true, obfuscationTitle: nil)).pill,
                       "HTTPS")
        // 标准 with the layer: plain either way, the detail names 例外网络.
        let standard = try VPNProfile(host: "203.0.113.2")
        XCTAssertTrue(try dnsRow(ProtectionStatus.configured(standard, exemptionsEnabled: true, obfuscationTitle: nil))
            .detail.hasPrefix("例外网络开启"))
        XCTAssertEqual(try dnsRow(ProtectionStatus.configured(standard, exemptionsEnabled: false, obfuscationTitle: nil))
            .detail, "明文 DNS 经隧道发往所选服务，由服务器转发")
    }

    /// 设置's DNS row says what 监控 says: with the 例外网络 resolver installed DNS is plain, in 智能模式
    /// too, so the row never claims HTTPS then (D13-TRUTH).
    func testSettingsDNSRowFollowsTheInstalledResolver() throws {
        let smart = try VPNProfile(host: "203.0.113.2", smartMode: true)
        let exempted = DNSCopy.rowDescription(
            strict: true, exemptionResolver: ExemptionGate.installsResolver(enabled: true, profile: smart))
        XCTAssertFalse(exempted.contains("HTTPS"), exempted)
        XCTAssertTrue(exempted.contains("明文"), exempted)
        XCTAssertEqual(ConfiguredProtection(smart, exemptionsEnabled: true).dnsPath, .corePlain)
        // Without the layer the strict modes do use HTTPS, and the row says so.
        XCTAssertTrue(DNSCopy.rowDescription(
            strict: true, exemptionResolver: ExemptionGate.installsResolver(enabled: false, profile: smart)).contains("HTTPS"))
        let high = try VPNProfile(host: "203.0.113.2", highSecurity: true)
        XCTAssertTrue(DNSCopy.rowDescription(
            strict: true, exemptionResolver: ExemptionGate.installsResolver(enabled: true, profile: high)).contains("HTTPS"))
        let standard = try VPNProfile(host: "203.0.113.2")
        XCTAssertFalse(DNSCopy.rowDescription(
            strict: false, exemptionResolver: ExemptionGate.installsResolver(enabled: true, profile: standard))
            .contains("HTTPS"))
    }

    /// `ExemptionGate.installsResolver` has makeBypass's conditions, and the preview's DNS path is
    /// the one `TunnelDNSChoice` reports for the same start.
    func testInstallsResolverMirrorsTheExtension() throws {
        let smart = try VPNProfile(host: "203.0.113.2", smartMode: true)
        XCTAssertTrue(ExemptionGate.installsResolver(enabled: true, profile: smart))
        XCTAssertFalse(ExemptionGate.installsResolver(enabled: false, profile: smart))
        XCTAssertFalse(ExemptionGate.installsResolver(enabled: true,
                                                      profile: try VPNProfile(host: "203.0.113.2", highSecurity: true)))
        // A Cuven Solomon tunnel without IPv4 gets no layer (the resolver is an IPv4 address).
        let ipv6Only = try VPNProfile(
            host: "203.0.113.2", transport: .cuvenWG,
            wireGuard: WireGuardProfile(tunnelAddresses: ["fd66:66::2/128"], peerPublicKey: Self.peer),
            smartMode: true
        )
        XCTAssertFalse(ExemptionGate.installsResolver(enabled: true, profile: ipv6Only))
        let ipv4 = try VPNProfile(
            host: "203.0.113.2", transport: .cuvenWG,
            wireGuard: WireGuardProfile(tunnelAddresses: ["10.7.0.2/32"], peerPublicKey: Self.peer),
            smartMode: true
        )
        XCTAssertTrue(ExemptionGate.installsResolver(enabled: true, profile: ipv4))
        for profile in [smart, ipv4, try VPNProfile(host: "203.0.113.2")] {
            for enabled in [false, true] {
                let plan = try TunnelNetworkPlan(profile: profile)
                let installs = ExemptionGate.installsResolver(enabled: enabled, profile: profile)
                let choice = TunnelDNSChoice(plan: plan, resolver: installs ? "198.19.255.9" : nil)
                XCTAssertEqual(ConfiguredProtection(profile, exemptionsEnabled: enabled).dnsPath, choice.path)
            }
        }
    }

    /// F7: 高安全模式 and 智能模式 route device communication (AirPlay, CarPlay) through the tunnel
    /// with the system services; a configuration saved before says so instead of claiming it.
    func testDeviceCommunicationFollowsTheSystemServices() {
        XCTAssertEqual(ProtectionStatus.bypass(on: true, systemServices: true, deviceCommunication: true).detail,
                       "系统服务和 AirPlay、CarPlay 等设备通信也经隧道")
        XCTAssertEqual(ProtectionStatus.bypass(on: true, systemServices: true, deviceCommunication: false).detail,
                       "系统服务也经隧道；AirPlay、CarPlay 等设备通信仍绕过，下次在 Cuven Solomon 中连接后也经隧道")
        XCTAssertEqual(ProtectionStatus.bypass(on: true, systemServices: true, deviceCommunication: nil).detail,
                       "系统服务也经隧道", "an extension that does not report it: nothing claimed")
        XCTAssertEqual(ProtectionStatus.bypass(on: true, systemServices: false, deviceCommunication: false).detail,
                       "APNs、Wi-Fi 通话、AirPlay 等系统例外仍绕过")
    }
}
