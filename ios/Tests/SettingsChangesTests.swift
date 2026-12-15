import XCTest
@testable import Cuven

/// Changed-dot tracking on 设置 and the protocol pages (SPEC11 §2.2): which rows the unsaved draft
/// changes, compared the way `VPNProfile` stores the values, and the floating bar's count. Also the
/// per-protocol settings blocks, 模式 and the rows that appear only while not at their default.
final class SettingsChangesTests: XCTestCase {
    private static let peer = Data(repeating: 1, count: 32).base64EncodedString()

    private static func cuven(solomon: ProtocolSettings = ProtocolSettings(), rome: ProtocolSettings? = nil,
                              alwaysOn: Bool = true, host: String = "203.0.113.3") throws -> VPNProfile {
        let wireGuard = try WireGuardProfile(tunnelAddresses: ["10.66.0.2/32"], peerPublicKey: peer).validated()
        return try VPNProfile(
            host: host, transport: .cuvenWG, wireGuard: wireGuard, port: 443, https3Camouflage: true,
            alwaysOn: alwaysOn, solomonSettings: solomon, romeSettings: rome
        )
    }

    /// A 2-in-1 profile: Cuven Solomon and a Cuven Rome link.
    private static func twoInOne(solomon: ProtocolSettings = ProtocolSettings(), rome: ProtocolSettings = ProtocolSettings(),
                                 transport: VPNTransport = .cuvenWG, blockLAN: Bool = true,
                                 alwaysOn: Bool = false) throws -> VPNProfile {
        let wireGuard = try WireGuardProfile(tunnelAddresses: ["10.66.0.2/32"], peerPublicKey: peer).validated()
        let link = RomeSummary(entrances: 2, sni: "rome.example.com", pinned: false, carriers: "qt")
        return try VPNProfile(
            host: "203.0.113.3", transport: transport, wireGuard: wireGuard, rome: link, port: 443,
            blockLAN: blockLAN, https3Camouflage: true, alwaysOn: alwaysOn, solomonSettings: solomon, romeSettings: rome
        )
    }

    private static func smart() -> ProtocolSettings { ModeChoice.smart.applying(to: ProtocolSettings()) }
    private static func high() -> ProtocolSettings { ModeChoice.high.applying(to: ProtocolSettings()) }

    /// The draft as the controller would hold it right after loading `profile`.
    private static func draft(_ profile: VPNProfile, _ edit: (inout SettingsValues) -> Void = { _ in }) -> SettingsValues {
        var values = SettingsValues(profile: profile)
        edit(&values)
        return values
    }

    // MARK: Changed dots

    func testNoDotsWhileNothingDiffers() throws {
        let saved = try Self.cuven()
        let fields = SettingsChanges.fields(draft: Self.draft(saved), saved: SettingsValues(profile: saved),
                                            draftDiffers: false)
        XCTAssertEqual(fields, [])
    }

    func testEachEditedRowGetsItsDot() throws {
        let saved = try Self.cuven(alwaysOn: false)
        let draft = Self.draft(saved) { values in
            values.alwaysOn = true
            values.solomon.obfuscationLevel = .strong
            values.solomon.transportPreference = .preferTCP
            // 阻止局域网访问 is on by default (TunnelCrack LocalNet): the edit turns it off.
            values.blockLAN = false
            values.dns = .quad9
        }
        let fields = SettingsChanges.fields(draft: draft, saved: SettingsValues(profile: saved), draftDiffers: true)
        XCTAssertEqual(fields, [.alwaysOn, .solomonObfuscation, .solomonTransport, .blockLAN, .dns])
        XCTAssertEqual(SettingsChanges.message(count: fields.count), "5 项未保存")
    }

    func testEveryFieldIsComparable() throws {
        // Each field has its own comparison: flipping one value yields exactly that field.
        let saved = try Self.twoInOne(alwaysOn: false)
        let base = SettingsValues(profile: saved)
        let edits: [(SettingsField, (inout SettingsValues) -> Void)] = [
            (.protocolChoice, { $0.transport = .rome }),
            (.alwaysOn, { $0.alwaysOn.toggle() }),
            (.autoConnect, { $0.autoConnect = .wifi }),
            (.dns, { $0.dns = .google }),
            (.blockLAN, { $0.blockLAN.toggle() }),
            (.preventBypass, { $0.preventBypass.toggle() }),
            (.trackerBlocking, { $0.trackerBlocking.toggle() }),
            (.solomonMode, { $0.solomon = ModeChoice.smart.applying(to: $0.solomon) }),
            (.solomonTransport, { $0.solomon.transportPreference = .https3Only }),
            (.solomonObfuscation, { $0.solomon.obfuscationLevel = .off }),
            (.romeMode, { $0.rome = ModeChoice.high.applying(to: $0.rome) }),
        ]
        for (field, edit) in edits {
            var draft = base
            edit(&draft)
            XCTAssertEqual(SettingsChanges.fields(draft: draft, saved: base, draftDiffers: true), [field], "\(field)")
        }
    }

    func testAnotherServerMarksTheProtocol() throws {
        let saved = try Self.cuven()
        let fields = SettingsChanges.fields(draft: Self.draft(saved), saved: SettingsValues(profile: saved),
                                            draftDiffers: true)
        XCTAssertEqual(fields, [.protocolChoice], "nothing a row shows differs, so the change belongs to 协议")
    }

    func testAProtocolPageOwnsItsDots() {
        XCTAssertEqual(SettingsField.page(solomon: true), [.solomonMode, .solomonTransport, .solomonObfuscation])
        XCTAssertEqual(SettingsField.page(solomon: false), [.romeMode])
    }

    // MARK: Rows that show only while not at their default

    func testARowAtItsDefaultHasNoPlace() {
        XCTAssertFalse(SettingsChanges.showsUnlessDefault(draft: AutoConnect.off, saved: .off, default: .off))
        XCTAssertFalse(SettingsChanges.showsUnlessDefault(draft: AutoConnect.off, saved: nil, default: .off))
        XCTAssertFalse(SettingsChanges.showsUnlessDefault(draft: true, saved: true, default: true))
    }

    func testARowReappearsWhileSavedOrDraftDiffers() {
        XCTAssertTrue(SettingsChanges.showsUnlessDefault(draft: AutoConnect.wifi, saved: .wifi, default: .off))
        // Switched back to the default but not saved yet: the row stays, with its dot.
        XCTAssertTrue(SettingsChanges.showsUnlessDefault(draft: AutoConnect.off, saved: .cellular, default: .off))
        // Changed in the draft only.
        XCTAssertTrue(SettingsChanges.showsUnlessDefault(draft: false, saved: true, default: true))
        XCTAssertTrue(SettingsChanges.showsUnlessDefault(draft: DNSPreset?.none, saved: .cloudflare, default: .cloudflare),
                      "a custom DNS is not the default")
        XCTAssertTrue(SettingsChanges.showsUnlessDefault(draft: TransportPreference.preferTCP, saved: nil, default: .auto))
    }

    // MARK: 模式

    func testTheRecommendedModeIsOneConstantAndFallsBackToStandard() {
        XCTAssertEqual(ModeChoice.recommended, .smart)
        XCTAssertEqual(ModeChoice.recommended(allowing: [.standard, .high, .smart]), .smart)
        XCTAssertEqual(ModeChoice.recommended(allowing: [.standard, .high]), .standard)
        XCTAssertEqual(ModeChoice.recommended(allowing: [.standard]), .standard)
        XCTAssertEqual(ModeChoice.defaultSettings(allowing: [.standard, .high, .smart]), Self.smart())
        XCTAssertEqual(ModeChoice.defaultSettings(allowing: [.standard]), ProtocolSettings())
    }

    func testModesAreAllowedPerCode() {
        XCTAssertEqual(ModeChoice.allowed(solomon: true, hostIsIP: true, https3: true), [.standard, .high, .smart])
        XCTAssertEqual(ModeChoice.allowed(solomon: true, hostIsIP: true, https3: false), [.standard, .high])
        XCTAssertEqual(ModeChoice.allowed(solomon: true, hostIsIP: false, https3: true), [.standard],
                       "a domain host turns 智能 and 高安全 off")
        XCTAssertEqual(ModeChoice.allowed(solomon: false, hostIsIP: false, https3: true), [.standard, .high],
                       "Cuven Rome's entrances are always IP addresses, and it has no 智能")
        XCTAssertEqual(ModeChoice.reason(for: .smart, solomon: true, hostIsIP: false, https3: true), "需要服务器地址为 IP 的二维码。")
        XCTAssertEqual(ModeChoice.reason(for: .high, solomon: true, hostIsIP: false, https3: true), "需要服务器地址为 IP 的二维码。")
        XCTAssertNil(ModeChoice.reason(for: .standard, solomon: true, hostIsIP: false, https3: true))
        XCTAssertEqual(ModeChoice.reason(for: .smart, solomon: false, hostIsIP: true, https3: true), ProfileError.romeSmart.localizedDescription)
    }

    func testPickingAModeWritesBothFlags() {
        let both = ProtocolSettings(smartMode: true, highSecurity: true, obfuscationLevel: .strong)
        XCTAssertEqual(ModeChoice(both), .smart, "a saved smart+high profile shows as 智能")
        XCTAssertTrue(both.highSecurity, "and keeps 高安全 until a mode is picked")
        let picked = ModeChoice.smart.applying(to: both)
        XCTAssertEqual([picked.smartMode, picked.highSecurity], [true, false], "智能 writes smart=1 and high=0")
        XCTAssertEqual(ModeChoice.high.applying(to: picked).smartMode, false)
        XCTAssertEqual(ModeChoice.high.applying(to: picked).highSecurity, true)
        XCTAssertEqual(ModeChoice.standard.applying(to: both), ProtocolSettings(obfuscationLevel: .strong),
                       "a mode leaves 混淆强度 and 传输方式 alone")
        XCTAssertEqual(ModeChoice.allCases.map(\.title), ["智能", "标准", "高安全"])
    }

    // MARK: Per-protocol settings

    func testAnOldProfileCopiesItsSingleValuesIntoBothProtocols() throws {
        let profile = try Self.twoInOne()
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(profile)) as? [String: Any])
        fields.removeValue(forKey: "solomonSettings")
        fields.removeValue(forKey: "romeSettings")
        fields["smartMode"] = false
        fields["highSecurity"] = true
        fields["obfuscationLevel"] = "strong"
        fields["transportPreference"] = "preferTCP"
        let decoded = try VPNProfile.decode(JSONSerialization.data(withJSONObject: fields))
        let expected = ProtocolSettings(highSecurity: true, obfuscationLevel: .strong, transportPreference: .preferTCP)
        XCTAssertEqual(decoded.solomonSettings, expected)
        var romeExpected = expected
        romeExpected.transportPreference = .auto
        romeExpected.obfuscationLevel = .balanced
        XCTAssertEqual(decoded.romeSettings, romeExpected, "both protocols start from today's values; Rome has no 传输方式")
        XCTAssertTrue(decoded.highSecurity)
        // An old smart profile: Cuven Rome has no 智能, so it keeps the rest.
        fields["smartMode"] = true
        fields["highSecurity"] = false
        let smart = try VPNProfile.decode(JSONSerialization.data(withJSONObject: fields))
        XCTAssertTrue(smart.solomonSettings.smartMode)
        XCTAssertFalse(smart.romeSettings.smartMode)
        XCTAssertEqual(smart.solomonSettings.obfuscationLevel, .strong)
        XCTAssertEqual(smart.romeSettings.obfuscationLevel, .balanced, "an older Rome value goes back to 平衡")
        // The next save writes the blocks, not the single values.
        let saved = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(smart)) as? [String: Any])
        XCTAssertNotNil(saved["solomonSettings"])
        XCTAssertNotNil(saved["romeSettings"])
        XCTAssertNil(saved["smartMode"])
        XCTAssertEqual(try VPNProfile.decode(JSONEncoder().encode(smart)), smart)
    }

    func testTheProtocolInUseDecidesTheProfilesOwnAnswers() throws {
        let both = try Self.twoInOne(solomon: Self.smart(), rome: Self.high(), transport: .cuvenWG)
        XCTAssertTrue(both.smartMode)
        XCTAssertFalse(both.highSecurity)
        let rome = try both.withTransport(.rome)
        XCTAssertFalse(rome.smartMode)
        XCTAssertTrue(rome.highSecurity)
        XCTAssertEqual(rome.solomonSettings, Self.smart(), "switching protocol keeps both pages")
        XCTAssertEqual(rome.romeSettings, Self.high())
    }

    func testTheTunnelUsesTheStricterOfTheTwoPages() throws {
        let relaxed = try Self.twoInOne(blockLAN: false)
        XCTAssertFalse(relaxed.tunnelStrict)
        XCTAssertFalse(relaxed.blocksLAN)
        // 高安全 on Cuven Rome's page only: LAN blocking and all-network routing follow it even while
        // Cuven Solomon is in use.
        let romeStrict = try Self.twoInOne(rome: Self.high(), blockLAN: false)
        XCTAssertFalse(romeStrict.strict, "the protocol in use is standard")
        XCTAssertTrue(romeStrict.tunnelStrict)
        XCTAssertTrue(romeStrict.blocksLAN)
        XCTAssertTrue(romeStrict.preventsBypass)
        let solomonStrict = try Self.twoInOne(solomon: Self.smart(), blockLAN: false)
        XCTAssertTrue(solomonStrict.blocksLAN)
        // A page of a protocol the code does not carry counts for nothing.
        let solomonOnly = try Self.cuven(rome: Self.high())
        XCTAssertFalse(solomonOnly.tunnelStrict)
    }

    func testCuvenRomeNeverGetsSmartOrATransportChoice() throws {
        let profile = try Self.twoInOne(rome: ProtocolSettings(smartMode: true, transportPreference: .preferTCP))
        XCTAssertFalse(profile.romeSettings.smartMode)
        XCTAssertEqual(profile.romeSettings.transportPreference, .auto, "Rome races its carriers itself")
        XCTAssertEqual(try Self.twoInOne(rome: ProtocolSettings(obfuscationLevel: .strong)).romeSettings.obfuscationLevel,
                       .balanced, "the engine passes Rome no 混淆强度")
        let wireGuard = try WireGuardProfile(tunnelAddresses: ["10.66.0.2/32"], peerPublicKey: Self.peer).validated()
        XCTAssertThrowsError(try VPNProfile(
            host: "203.0.113.3", transport: .rome, wireGuard: wireGuard, rome: RomeSummary(entrances: 2, sni: "a.example.com", pinned: false, carriers: "qt"),
            romeSettings: ProtocolSettings(smartMode: true)))
    }

    func testOnlyTheCuvenSolomonPageNeedsAnIPHost() throws {
        XCTAssertThrowsError(try Self.cuven(solomon: Self.smart(), host: "relay.example.com"))
        XCTAssertThrowsError(try Self.cuven(solomon: Self.high(), host: "relay.example.com"))
        XCTAssertNoThrow(try Self.cuven(host: "relay.example.com"))
        let wireGuard = try WireGuardProfile(tunnelAddresses: ["10.66.0.2/32"], peerPublicKey: Self.peer).validated()
        let link = RomeSummary(entrances: 2, sni: "rome.example.com", pinned: false, carriers: "qt")
        XCTAssertNoThrow(try VPNProfile(host: "relay.example.com", transport: .rome, wireGuard: wireGuard, rome: link,
                                        solomonSettings: ProtocolSettings(), romeSettings: Self.high()),
                         "Cuven Rome's entrances are IP addresses, so its 高安全 needs no IP host")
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

    /// The 模式 row's help is one short line (APP.md); the full line, with what the server can see, stays on each
    /// choice in the menu. Cuven Rome's lines keep saying the server sees which sites you visit.
    func testModeRowLineIsShortAndTheMenuKeepsTheFullLine() {
        for mode in ModeChoice.allCases {
            for solomon in [true, false] where solomon || mode != .smart {
                let short = mode.shortLine(solomon: solomon)
                XCTAssertLessThanOrEqual(short.count, 20, short)
                XCTAssertGreaterThan(mode.line(solomon: solomon).count, short.count)
            }
            if mode != .smart {
                XCTAssertTrue(mode.shortLine(solomon: false).contains("能看到"), mode.title)
                XCTAssertTrue(mode.line(solomon: false).contains("能看到你访问哪些网站"), mode.title)
            }
        }
    }
}
