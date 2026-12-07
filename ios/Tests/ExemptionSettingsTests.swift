import XCTest
@testable import Cuven

/// 例外网络 settings and their delivery (Shared/ExemptionSettings.swift): the wire format the core reads,
/// revision ordering, the provider message, and the high-security gate (BRIEF6, CRITIQUE6 F22).
final class ExemptionSettingsTests: XCTestCase {
    private let rules = [
        ExemptionRule(domain: "bank.example.com", exact: false),
        ExemptionRule(domain: "login.example.net", exact: true),
    ]

    func testWireFormatMatchesTheCore() throws {
        let settings = ExemptionSettings(enabled: true, rules: rules, revision: 42)
        let json = settings.encodedString
        XCTAssertEqual(
            json,
            #"{"enabled":true,"revision":42,"rules":[{"domain":"bank.example.com","exact":false},{"domain":"login.example.net","exact":true}],"v":1}"#
        )
        XCTAssertEqual(ExemptionSettings.decode(Data(json.utf8)), settings)
    }

    func testDecodeRejectsOtherVersionsAndTooManyRules() {
        XCTAssertNil(ExemptionSettings.decode(Data(#"{"enabled":true,"revision":1,"rules":[],"v":2}"#.utf8)))
        XCTAssertNil(ExemptionSettings.decode(Data("not json".utf8)))
        XCTAssertNil(ExemptionSettings.decode(Data()))
        let many = (0...ExemptionSettings.maxRules).map { ExemptionRule(domain: "site\($0).example.com", exact: false) }
        // encoded() caps the rules, so build the oversized form by hand.
        struct Wire: Encodable { let v = 1; let enabled = true; let revision: UInt64 = 1; let rules: [ExemptionRule] }
        let data = (try? JSONEncoder().encode(Wire(rules: many))) ?? Data()
        XCTAssertNil(ExemptionSettings.decode(data))
        let capped = ExemptionSettings(enabled: true, rules: many, revision: 1)
        XCTAssertEqual(ExemptionSettings.decode(capped.encoded())?.rules.count, ExemptionSettings.maxRules)
    }

    func testNewestRevisionWins() {
        let old = ExemptionSettings(enabled: true, rules: rules, revision: 5)
        let new = ExemptionSettings(enabled: false, rules: [], revision: 9)
        XCTAssertEqual(ExemptionSettings.newest(old, new), new)
        XCTAssertEqual(ExemptionSettings.newest(new, old), new)
        XCTAssertEqual(ExemptionSettings.newest(nil, old), old)
        XCTAssertEqual(ExemptionSettings.newest(nil, nil), ExemptionSettings())
        // A tie keeps the first candidate.
        let tie = ExemptionSettings(enabled: false, rules: rules, revision: 5)
        XCTAssertEqual(ExemptionSettings.newest(old, tie), old)
    }

    func testNextRevisionAlwaysIncreases() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertEqual(ExemptionSettings.nextRevision(after: 0, now: now), 1_800_000_000_000)
        // A clock behind the previous revision still moves forward.
        XCTAssertEqual(ExemptionSettings.nextRevision(after: 1_900_000_000_000, now: now), 1_900_000_000_001)
    }

    func testActiveNeedsSwitchAndRules() {
        XCTAssertFalse(ExemptionSettings(enabled: false, rules: rules, revision: 1).active)
        XCTAssertFalse(ExemptionSettings(enabled: true, rules: [], revision: 1).active)
        XCTAssertTrue(ExemptionSettings(enabled: true, rules: rules, revision: 1).active)
    }

    func testMessageRoundTripAndReply() {
        let settings = ExemptionSettings(enabled: true, rules: rules, revision: 77)
        let message = ExemptionMessage.encode(settings)
        XCTAssertTrue(message.starts(with: Data("cuven.exempt.settings\n".utf8)))
        XCTAssertEqual(ExemptionMessage.decode(message), settings)
        XCTAssertNil(ExemptionMessage.decode(Data("cuven.stats.v1".utf8)))
        XCTAssertNil(ExemptionMessage.decode(Data("cuven.exempt.settings\n".utf8)))
        XCTAssertEqual(ExemptionMessage.appliedRevision(ExemptionMessage.reply(revision: 77)), 77)
        XCTAssertNil(ExemptionMessage.appliedRevision(Data("nope".utf8)))
        XCTAssertNil(ExemptionMessage.appliedRevision(nil))
    }

    func testRuleCoverage() {
        let suffix = ExemptionRule(domain: "bank.example.com", exact: false)
        XCTAssertTrue(suffix.covers("bank.example.com"))
        XCTAssertTrue(suffix.covers("api.bank.example.com"))
        XCTAssertFalse(suffix.covers("evilbank.example.com"))
        let exact = ExemptionRule(domain: "login.example.net", exact: true)
        XCTAssertTrue(exact.covers("login.example.net"))
        XCTAssertFalse(exact.covers("www.login.example.net"))
        XCTAssertNotEqual(suffix.id, ExemptionRule(domain: "bank.example.com", exact: true).id)
    }

    func testGateKeepsHighSecurityOut() throws {
        let normal = try VPNProfile(host: "203.0.113.7", transport: .hy2)
        let high = try VPNProfile(host: "203.0.113.7", transport: .hy2, highSecurity: true)
        let smart = try VPNProfile(host: "203.0.113.7", transport: .hy2, smartMode: true)
        let smartAndHigh = try VPNProfile(host: "203.0.113.7", transport: .hy2, highSecurity: true, smartMode: true)
        XCTAssertTrue(ExemptionGate.allows(normal))
        XCTAssertFalse(ExemptionGate.allows(high))
        XCTAssertTrue(ExemptionGate.allows(smart))
        XCTAssertTrue(ExemptionGate.allows(smartAndHigh))
        XCTAssertTrue(ExemptionGate.allows(primary: normal, alternate: nil))
        XCTAssertFalse(ExemptionGate.allows(primary: normal, alternate: high))
        XCTAssertFalse(ExemptionGate.allows(primary: high, alternate: nil))
    }

    func testLeavingHighSecurityIsDetected() throws {
        let normal = try VPNProfile(host: "203.0.113.7", transport: .hy2)
        let high = try VPNProfile(host: "203.0.113.7", transport: .hy2, highSecurity: true)
        XCTAssertTrue(ExemptionGate.leavesHighSecurity(old: high, new: normal))
        XCTAssertFalse(ExemptionGate.leavesHighSecurity(old: normal, new: normal))
        XCTAssertFalse(ExemptionGate.leavesHighSecurity(old: normal, new: high))
        XCTAssertFalse(ExemptionGate.leavesHighSecurity(old: nil, new: normal))
    }

    func testResolverAddressStaysInItsRange() {
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<200 {
            let address = ExemptionGate.randomResolverAddress(using: &generator)
            XCTAssertTrue(address.hasPrefix("198.19.255."))
            let last = Int(address.split(separator: ".").last ?? "") ?? 0
            XCTAssertTrue((1...254).contains(last))
        }
    }

    func testPlaceholderNeverOverlapsTheExemptionRange() {
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<500 {
            let host = TunnelNetworkPlan.randomPlaceholderIPv4(using: &generator).host
            XCTAssertTrue(host.hasPrefix("198.18."), host)
        }
    }

    func testCopyCoversEveryCode() {
        for code in ExemptionCheck.Code.allCases {
            if code == .ok {
                XCTAssertNil(ExemptionCopy.reason(code))
            } else {
                XCTAssertFalse(ExemptionCopy.reason(code)?.isEmpty ?? true, "\(code)")
            }
        }
        XCTAssertEqual(ExemptionCheck.decode(#"{"domain":"a.example.com","exact":true,"code":"ok"}"#).rule,
                       ExemptionRule(domain: "a.example.com", exact: true))
        XCTAssertEqual(ExemptionCheck.decode(#"{"domain":"","exact":false,"code":"somethingNew"}"#).code, .invalid)
        XCTAssertEqual(ExemptionCheck.decode("garbage").code, .invalid)
    }
}
