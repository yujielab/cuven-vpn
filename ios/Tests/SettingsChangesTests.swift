import XCTest
@testable import Cuven

/// Changed-dot tracking on 设置 (SPEC11 §2.2): which rows the unsaved draft changes, compared the
/// way `VPNProfile` stores the values, and the floating bar's count.
final class SettingsChangesTests: XCTestCase {
    private static func cuven(smartMode: Bool = true, alwaysOn: Bool = true,
                              obfuscation: ObfuscationLevel = .balanced) throws -> VPNProfile {
        let key = Data(repeating: 1, count: 32).base64EncodedString()
        let peer = try WireGuardProfile(tunnelAddresses: ["10.66.0.2/32"], peerPublicKey: key).validated()
        return try VPNProfile(
            host: "203.0.113.3", transport: .cuvenWG, wireGuard: peer, port: 443, https3Camouflage: true,
            smartMode: smartMode, alwaysOn: alwaysOn, obfuscationLevel: obfuscation
        )
    }

    private static func hysteria(requirePostQuantum: Bool = false, smartMode: Bool = false) throws -> VPNProfile {
        try VPNProfile(host: "203.0.113.4", transport: .hy2, requirePostQuantum: requirePostQuantum, smartMode: smartMode)
    }

    /// The draft as the controller would hold it right after loading `profile`.
    private static func draft(_ profile: VPNProfile, _ edit: (inout SettingsValues) -> Void = { _ in }) -> SettingsValues {
        var values = SettingsValues(profile: profile)
        edit(&values)
        return SettingsValues(
            transport: values.transport, alwaysOn: values.alwaysOn, autoConnect: values.autoConnect, dns: values.dns,
            smartMode: values.smartMode, highSecurity: values.highSecurity,
            requirePostQuantum: values.requirePostQuantum, blockLAN: values.blockLAN,
            preventBypass: values.preventBypass, obfuscation: values.obfuscation,
            transportPreference: values.transportPreference
        )
    }

    func testNoDotsWhileNothingDiffers() throws {
        let saved = try Self.cuven()
        let fields = SettingsChanges.fields(draft: Self.draft(saved), saved: SettingsValues(profile: saved),
                                            draftDiffers: false)
        XCTAssertEqual(fields, [])
    }

    func testEachEditedRowGetsItsDot() throws {
        let saved = try Self.cuven(smartMode: false, alwaysOn: false)
        let draft = Self.draft(saved) { values in
            values.alwaysOn = true
            values.obfuscation = .strong
            values.transportPreference = .preferTCP
            // 阻止局域网访问 is on by default (TunnelCrack LocalNet): the edit turns it off.
            values.blockLAN = false
            values.dns = .quad9
        }
        let fields = SettingsChanges.fields(draft: draft, saved: SettingsValues(profile: saved), draftDiffers: true)
        XCTAssertEqual(fields, [.alwaysOn, .obfuscation, .transportPreference, .blockLAN, .dns])
        XCTAssertEqual(SettingsChanges.message(count: fields.count), "5 项未保存")
    }

    func testRawDraftSwitchesCompareAsTheProfileStoresThem() throws {
        // Smart mode on Hysteria 2 stores post-quantum on, though the draft's own switch is off:
        // no dot on 后量子加密.
        let saved = try Self.hysteria(smartMode: true)
        XCTAssertTrue(saved.requirePostQuantum)
        let draft = SettingsValues(
            transport: .hy2, alwaysOn: saved.alwaysOn, autoConnect: saved.autoConnect, dns: DNSPreset(profile: saved),
            smartMode: true, highSecurity: false, requirePostQuantum: false, blockLAN: saved.blockLAN,
            preventBypass: saved.preventBypass, obfuscation: saved.obfuscationLevel,
            transportPreference: saved.transportPreference
        )
        XCTAssertEqual(SettingsChanges.fields(draft: draft, saved: SettingsValues(profile: saved), draftDiffers: true),
                       [.protocolChoice], "nothing a row shows differs, so the change belongs to 协议")
    }

    func testTurningSmartModeOffMarksTheIncludedSettingsItChanges() throws {
        let saved = try Self.hysteria(smartMode: true)
        let draft = Self.draft(saved) { values in
            values.smartMode = false
            values.requirePostQuantum = false
        }
        let fields = SettingsChanges.fields(draft: draft, saved: SettingsValues(profile: saved), draftDiffers: true)
        XCTAssertEqual(fields, [.smartMode, .postQuantum])
    }

    func testAnotherServerMarksTheProtocol() throws {
        let saved = try Self.cuven()
        let other = try Self.hysteria()
        let fields = SettingsChanges.fields(draft: Self.draft(other), saved: SettingsValues(profile: saved),
                                            draftDiffers: true)
        XCTAssertTrue(fields.contains(.protocolChoice))
    }

    func testAFirstConfigurationHasNoDots() throws {
        let draft = Self.draft(try Self.cuven())
        XCTAssertEqual(SettingsChanges.fields(draft: draft, saved: nil, draftDiffers: true), [])
        XCTAssertEqual(SettingsChanges.message(count: 0), "有未保存的更改")
        XCTAssertEqual(SettingsChanges.message(count: 1), "1 项未保存")
    }

    func testIncludedLine() {
        XCTAssertEqual(SettingsChanges.includedLine(["后量子加密", "阻止局域网访问", "防止应用绕过 VPN"]),
                       "已包含：后量子加密、阻止局域网访问、防止应用绕过 VPN")
    }

    func testEveryFieldIsComparable() throws {
        // Each field has its own comparison: flipping one value yields exactly that field.
        let saved = try Self.cuven(smartMode: false, alwaysOn: false)
        let base = SettingsValues(profile: saved)
        let edits: [(SettingsField, (inout SettingsValues) -> Void)] = [
            (.alwaysOn, { $0.alwaysOn.toggle() }),
            (.autoConnect, { $0.autoConnect = .wifi }),
            (.dns, { $0.dns = .google }),
            (.smartMode, { $0.smartMode.toggle() }),
            (.highSecurity, { $0.highSecurity.toggle() }),
            (.blockLAN, { $0.blockLAN.toggle() }),
            (.preventBypass, { $0.preventBypass.toggle() }),
            (.obfuscation, { $0.obfuscation = .off }),
            (.transportPreference, { $0.transportPreference = .https3Only }),
        ]
        for (field, edit) in edits {
            var draft = base
            edit(&draft)
            XCTAssertEqual(SettingsChanges.fields(draft: draft, saved: base, draftDiffers: true), [field], "\(field)")
        }
    }

    /// 自动连接 has no row of its own any more; it shows in 高级 only while a profile from before still
    /// uses it, so a setting that is on is never hidden.
    func testAutoConnectShowsOnlyWhileItIsUsed() {
        XCTAssertFalse(SettingsChanges.showsAutoConnect(alwaysOn: false, draft: .off, saved: .off))
        XCTAssertFalse(SettingsChanges.showsAutoConnect(alwaysOn: false, draft: .off, saved: nil))
        XCTAssertTrue(SettingsChanges.showsAutoConnect(alwaysOn: false, draft: .wifi, saved: .wifi))
        // Switched to 关闭 but not saved yet: the row stays, with its dot.
        XCTAssertTrue(SettingsChanges.showsAutoConnect(alwaysOn: false, draft: .off, saved: .cellular))
        // 始终开启 decides while it is on.
        XCTAssertFalse(SettingsChanges.showsAutoConnect(alwaysOn: true, draft: .wifi, saved: .wifi))
    }

    func testAnOldProfileLoadsWithoutTheRetiredFieldsAndSavesWithoutThem() throws {
        let profile = try VPNProfile(host: "203.0.113.2", transport: .hy2)
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(profile)) as? [String: Any])
        fields["experiments"] = ["early-settings"]
        fields["experimentalShaping"] = true
        let decoded = try VPNProfile.decode(JSONSerialization.data(withJSONObject: fields))
        XCTAssertEqual(decoded, profile)
        let saved = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(decoded)) as? [String: Any])
        for name in StorageManifest.Retired.profileFields {
            XCTAssertNil(saved[name], name)
        }
    }
}
