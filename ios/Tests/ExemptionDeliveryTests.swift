import Foundation
import XCTest
@testable import Cuven

/// What the app does when a 例外网络 change cannot be sent to the running extension (for example
/// because the signature refuses messages, 诊断 rule 2): a change that lets less traffic leave
/// directly restarts an always-on tunnel from the saved configuration; otherwise the pages say the
/// tunnel keeps the old rules until the next connection.
final class ExemptionDeliveryTests: XCTestCase {
    private let bank = ExemptionRule(domain: "bank.example", exact: false)
    private let bankApp = ExemptionRule(domain: "app.bank.example", exact: false)
    private let bankOnly = ExemptionRule(domain: "bank.example", exact: true)
    private let shop = ExemptionRule(domain: "shop.example", exact: false)

    private func settings(_ rules: [ExemptionRule], enabled: Bool = true) -> ExemptionSettings {
        ExemptionSettings(enabled: enabled, rules: rules, revision: 1)
    }

    func testRuleInclusion() {
        XCTAssertTrue(bank.includes(bank))
        XCTAssertTrue(bank.includes(bankApp))
        XCTAssertTrue(bank.includes(bankOnly))
        XCTAssertFalse(bankApp.includes(bank))
        // An exact rule covers only its own name.
        XCTAssertTrue(bankOnly.includes(bankOnly))
        XCTAssertFalse(bankOnly.includes(bank))
        XCTAssertFalse(bankOnly.includes(ExemptionRule(domain: "app.bank.example", exact: true)))
        XCTAssertFalse(bank.includes(ExemptionRule(domain: "notbank.example", exact: true)))
    }

    func testWhatNarrows() {
        func narrows(_ old: ExemptionSettings, _ new: ExemptionSettings) -> Bool {
            ExemptionDelivery.narrows(from: old, to: new)
        }
        // Removing a rule, or the last one.
        XCTAssertTrue(narrows(settings([bank, shop]), settings([shop])))
        XCTAssertTrue(narrows(settings([bank]), settings([])))
        // Turning the switch off while rules are in effect.
        XCTAssertTrue(narrows(settings([bank]), settings([bank], enabled: false)))
        // Editing a rule down to fewer names, or to another domain.
        XCTAssertTrue(narrows(settings([bank]), settings([bankOnly])))
        XCTAssertTrue(narrows(settings([bank]), settings([bankApp])))
        XCTAssertTrue(narrows(settings([bank]), settings([shop])))
        // Adding, widening, merging into a broader rule, or turning the switch on never narrow.
        XCTAssertFalse(narrows(settings([bank]), settings([bank, shop])))
        XCTAssertFalse(narrows(settings([bankOnly]), settings([bank])))
        XCTAssertFalse(narrows(settings([bankApp, shop]), settings([bank, shop])))
        XCTAssertFalse(narrows(settings([bank], enabled: false), settings([bank])))
        XCTAssertFalse(narrows(settings([bank], enabled: false), settings([])))
        XCTAssertFalse(narrows(settings([]), settings([bank])))
    }

    func testFallbackWhenTheMessageFails() {
        func fallback(_ narrows: Bool, _ alwaysOn: Bool, _ connected: Bool) -> ExemptionDelivery.Fallback {
            ExemptionDelivery.fallback(narrows: narrows, alwaysOn: alwaysOn, connected: connected)
        }
        // A removed rule must stop connecting directly: under 始终开启 the tunnel restarts with it,
        // also while it is still reconnecting.
        XCTAssertEqual(fallback(true, true, true), .restart)
        XCTAssertEqual(fallback(true, true, false), .restart)
        // Without 始终开启 a restart would let traffic out meanwhile, so the pages say it waits.
        XCTAssertEqual(fallback(true, false, true), .notice)
        // An added rule can wait for the next connection.
        XCTAssertEqual(fallback(false, true, true), .notice)
        XCTAssertEqual(fallback(false, false, true), .notice)
        // While connecting or reconnecting, the send that follows `.connected` tries again first.
        XCTAssertEqual(fallback(false, true, false), .retryWhenConnected)
        XCTAssertEqual(fallback(true, false, false), .retryWhenConnected)
    }

    func testWhatAffectsTheRunningTunnel() {
        func affects(_ previous: ExemptionSettings, _ next: ExemptionSettings, allowed: Bool = true) -> Bool {
            ExemptionDelivery.affectsTunnel(from: previous, to: next, allowed: allowed)
        }
        XCTAssertTrue(affects(settings([bank]), settings([])))
        XCTAssertTrue(affects(settings([]), settings([bank])))
        XCTAssertTrue(affects(settings([bank]), settings([bank], enabled: false)))
        // With the switch off before and after, rules are edited but nothing runs with them.
        XCTAssertFalse(affects(settings([bank], enabled: false), settings([shop], enabled: false)))
        XCTAssertFalse(affects(settings([]), settings([], enabled: false)))
        // In 高安全模式 rules are dormant whatever they say.
        XCTAssertFalse(affects(settings([bank]), settings([]), allowed: false))
    }

    func testRulesFooter() {
        func footer(_ unavailable: Bool, _ running: Bool, _ inEffect: Bool, _ alwaysOn: Bool) -> ExemptionDelivery.Footer {
            ExemptionDelivery.footer(liveUnavailable: unavailable, tunnelRunning: running, rulesInEffect: inEffect,
                                     alwaysOn: alwaysOn)
        }
        XCTAssertEqual(footer(false, true, true, true), .live)
        // Nothing runs, or nothing a change could alter: the ordinary text.
        XCTAssertEqual(footer(true, false, true, true), .live)
        XCTAssertEqual(footer(true, true, false, true), .live)
        XCTAssertEqual(footer(true, true, true, true), .restartOnNarrowing)
        XCTAssertEqual(footer(true, true, true, false), .nextConnection)
    }
}
