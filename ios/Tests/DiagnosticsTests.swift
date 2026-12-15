import Foundation
import XCTest
@testable import Cuven

/// 诊断 (SPEC7-diag): the gate check and the NetworkExtension check of block A, the masking of team
/// identifiers, every verdict rule, and the document the page shows and copies. Logic only; no UI.
final class DiagnosticsTests: XCTestCase {
    private static let team = "ABCDE12345"

    // MARK: Gate check (A4) and NetworkExtension values (A5)

    func testGateCheck() {
        XCTAssertTrue(SigningCheck.passesGate(applicationIdentifier: "ABCDE12345.dev.cuven.vpn", signingIdentifier: "dev.cuven.vpn"))
        // The App ID may be longer: the check is a prefix test.
        XCTAssertTrue(SigningCheck.passesGate(applicationIdentifier: "ABCDE12345.dev.cuven.vpn.x", signingIdentifier: "dev.cuven.vpn"))
        // A profile of another App ID applied without renaming the app.
        XCTAssertFalse(SigningCheck.passesGate(applicationIdentifier: "ABCDE12345.com.other.app", signingIdentifier: "dev.cuven.vpn"))
        // A tool renamed the bundle identifier, but not the App ID.
        XCTAssertFalse(SigningCheck.passesGate(applicationIdentifier: "ABCDE12345.dev.cuven.vpn",
                                               signingIdentifier: "dev.cuven.vpn.ABCDE12345"))
        // A wildcard copied into the signature is a literal.
        XCTAssertFalse(SigningCheck.passesGate(applicationIdentifier: "ABCDE12345.*", signingIdentifier: "dev.cuven.vpn"))
        // Too short, missing, or nothing to compare with.
        XCTAssertFalse(SigningCheck.passesGate(applicationIdentifier: "ABCDE12345.", signingIdentifier: ""))
        XCTAssertFalse(SigningCheck.passesGate(applicationIdentifier: "ABCDE12345.d", signingIdentifier: ""))
        XCTAssertFalse(SigningCheck.passesGate(applicationIdentifier: nil, signingIdentifier: "dev.cuven.vpn"))
        XCTAssertFalse(SigningCheck.passesGate(applicationIdentifier: "ABCDE12345.dev.cuven.vpn", signingIdentifier: nil))
    }

    func testNetworkExtensionValues() {
        XCTAssertTrue(SigningCheck.allowsProviderIPC(["packet-tunnel-provider"]))
        XCTAssertTrue(SigningCheck.allowsProviderIPC(["dns-proxy", "app-proxy-provider-systemextension"]))
        XCTAssertFalse(SigningCheck.allowsProviderIPC(["dns-proxy", "content-filter-provider"]))
        XCTAssertFalse(SigningCheck.allowsProviderIPC([]))
        XCTAssertFalse(SigningCheck.allowsProviderIPC(nil))
    }

    // MARK: Masking

    func testMasking() {
        XCTAssertEqual(IdentifierMask.team("ABCDE12345"), "AB…45")
        XCTAssertEqual(IdentifierMask.team("ABCD"), "…")
        XCTAssertEqual(IdentifierMask.prefixed("ABCDE12345.dev.cuven.vpn"), "AB…45.dev.cuven.vpn")
        XCTAssertEqual(IdentifierMask.prefixed("ABCDE12345.*"), "AB…45.*")
        XCTAssertEqual(IdentifierMask.prefixed("*"), "*")
        XCTAssertEqual(IdentifierMask.prefixed("ABCDE12345"), "AB…45")
        let mask = IdentifierMask(teams: ["ABCDE12345", "ZYXWV98765"])
        XCTAssertEqual(mask.apply("dev.cuven.vpn.ABCDE12345 和 ZYXWV98765.*"), "dev.cuven.vpn.AB…45 和 ZY…65.*")
        XCTAssertTrue(SigningCheck.isTeamIdentifier("ABCDE12345"))
        XCTAssertFalse(SigningCheck.isTeamIdentifier("dev"))
        XCTAssertFalse(SigningCheck.isTeamIdentifier("abcde12345"))
    }

    // MARK: Verdict rules (RESEARCH7-ipc-verdict §5)

    private func inputs(problem: String? = nil, gate: Bool = true, ipc: Bool = true, conflict: Bool? = false,
                        _ outcomes: [ProviderMessageOutcome] = [], late: Int = 0) -> DiagnosticsVerdict.Inputs {
        var ledger = MessageLedger()
        for outcome in outcomes {
            ledger.sent(.stats)
            ledger.record(.stats, outcome, millis: 3, sinceLaunch: 1, whileUp: true)
        }
        for _ in 0..<late { ledger.recordLate(.stats) }
        return DiagnosticsVerdict.Inputs(appSignatureProblem: problem, passesGate: gate, allowsProviderIPC: ipc,
                                         messages: ledger.evidence, configurationConflict: conflict)
    }

    private let snapshot = ProviderMessageOutcome.reply(Data("{}".utf8))

    func testRule1UnreadableSignatureWinsOverEverything() {
        let verdict = DiagnosticsVerdict.make(inputs(problem: "没有签名", gate: false, conflict: true, [.nilReply]))
        XCTAssertEqual(verdict, .signatureUnreadable("没有签名"))
        XCTAssertEqual(verdict.rule, 1)
        XCTAssertTrue(verdict.line.contains("没有签名"))
    }

    func testRule2SignatureBlocksMessages() {
        let verdict = DiagnosticsVerdict.make(inputs(gate: false, [.nilReply, .nilReply]))
        XCTAssertEqual(verdict, .signatureBlocksMessages(.applicationIdentifier))
        XCTAssertEqual(verdict.rule, 2)
        XCTAssertEqual(verdict.level, .critical)
        XCTAssertTrue(verdict.line.hasPrefix("签名不允许应用与隧道扩展通信：App ID 不以应用标识符开头。"))
        XCTAssertTrue(verdict.line.hasSuffix("隧道本身不受影响。"))
        XCTAssertEqual(DiagnosticsVerdict.make(inputs(ipc: false, [.timedOut])), .signatureBlocksMessages(.networkExtension))
        // Before rule 3: a refused gate with send errors still names the signature.
        XCTAssertEqual(DiagnosticsVerdict.make(inputs(gate: false, [.sendFailed(domain: "NEVPNErrorDomain", code: 1)])).rule, 2)
    }

    func testFailedGateWithWorkingMessagesIsNotBlamed() {
        XCTAssertEqual(DiagnosticsVerdict.make(inputs(gate: false, [.nilReply, snapshot])), .healthy)
        // An extension that answered late answered all the same.
        XCTAssertEqual(DiagnosticsVerdict.make(inputs(gate: false, [.timedOut], late: 1)), .healthy)
    }

    func testRule3EverySendRejected() {
        let failure = ProviderMessageOutcome.sendFailed(domain: "NEVPNErrorDomain", code: 2)
        let verdict = DiagnosticsVerdict.make(inputs([failure, failure]))
        XCTAssertEqual(verdict, .sendRejected(ErrorCode(domain: "NEVPNErrorDomain", code: 2)))
        XCTAssertEqual(verdict.rule, 3)
        XCTAssertEqual(verdict.line, "系统拒绝发送消息（NEVPNErrorDomain 2）。")
    }

    func testRule6FirstTimeoutThenNil() {
        XCTAssertEqual(DiagnosticsVerdict.make(inputs([.timedOut, .nilReply, .nilReply])), .channelNotEstablished)
        XCTAssertEqual(DiagnosticsVerdict.make(inputs([.timedOut, .timedOut])).rule, 6)
        // A concrete step, then where the sysdiagnose steps are.
        let line = DiagnosticsVerdict.channelNotEstablished.line
        XCTAssertTrue(line.contains("断开 VPN 后重新连接"))
        XCTAssertTrue(line.contains("README「诊断」"))
    }

    func testRule7NilWithAValidSignature() {
        let verdict = DiagnosticsVerdict.make(inputs([.nilReply, .timedOut, .reply(Data())]))
        XCTAssertEqual(verdict, .notDelivered)
        XCTAssertEqual(verdict.rule, 7)
        XCTAssertTrue(verdict.line.contains("签名正常"))
        XCTAssertTrue(verdict.line.contains("README「诊断」"))
    }

    func testRule9AndRule10() {
        XCTAssertEqual(DiagnosticsVerdict.make(inputs(conflict: true, [snapshot])), .configurationConflict)
        XCTAssertEqual(DiagnosticsVerdict.make(inputs(conflict: true, [snapshot])).rule, 9)
        // It names what clears it: a save, which connecting makes.
        XCTAssertTrue(DiagnosticsVerdict.configurationConflict.line.hasSuffix("断开 VPN 后点「连接」，应用会重新保存配置并删除多余的配置。"))
        let healthy = DiagnosticsVerdict.make(inputs(conflict: nil, [snapshot, .timedOut]))
        XCTAssertEqual(healthy, .healthy)
        XCTAssertEqual(healthy.rule, 10)
        XCTAssertEqual(healthy.level, .ok)
    }

    func testNothingTriedIsNotTested() {
        XCTAssertEqual(DiagnosticsVerdict.make(inputs([])), .notTested(nil))
        XCTAssertNil(DiagnosticsVerdict.make(inputs([])).rule)
        // A missing session is not a failure of the channel.
        XCTAssertEqual(DiagnosticsVerdict.make(inputs([.noTunnelSession])), .notTested(nil))
        XCTAssertEqual(DiagnosticsVerdict.make(inputs(gate: false, [])), .notTested(.applicationIdentifier))
        XCTAssertEqual(DiagnosticsVerdict.make(inputs(ipc: false, [])), .notTested(.networkExtension))
        // Duplicates are reported without any message.
        XCTAssertEqual(DiagnosticsVerdict.make(inputs(conflict: true, [])), .configurationConflict)
    }

    func testCalloutShortcutAgreesWithTheVerdict() {
        // 监控 and 例外网络 ask only whether rule 2 holds; the answer must match `make`.
        let outcomeSets: [[ProviderMessageOutcome]] = [[], [.nilReply], [.timedOut], [.nilReply, snapshot],
                                                        [.sendFailed(domain: "D", code: 1)], [.noTunnelSession]]
        for problem in [nil, "没有签名"] as [String?] {
            for gate in [true, false] {
                for ipc in [true, false] {
                    for outcomes in outcomeSets {
                        let inputs = inputs(problem: problem, gate: gate, ipc: ipc, conflict: nil, outcomes)
                        let shortcut = DiagnosticsVerdict.signatureBlocksMessages(
                            signatureRead: problem == nil, passesGate: gate, allowsProviderIPC: ipc,
                            allFailed: inputs.messages.allFailed
                        )
                        XCTAssertEqual(shortcut, DiagnosticsVerdict.make(inputs).rule == 2, "\(problem ?? "-") \(gate) \(ipc) \(outcomes)")
                    }
                }
            }
        }
    }

    func testOutcomesWhileTheTunnelIsDownAreNoEvidence() {
        var ledger = MessageLedger()
        ledger.record(.ping, .nilReply, millis: 1, sinceLaunch: 1, whileUp: false)
        XCTAssertEqual(ledger.evidence, MessageEvidence())
        XCTAssertNil(ledger.first)
        XCTAssertEqual(ledger.tally(.ping).nils, 1)
    }

    // MARK: Document

    private func signing(identifier: String = "dev.cuven.vpn", appID: String? = "ABCDE12345.dev.cuven.vpn",
                         team: String? = DiagnosticsTests.team, values: [String]? = ["packet-tunnel-provider"],
                         groups: [String]? = ["ABCDE12345.dev.cuven.vpn.shared"], status: CodeSignature.Status = .ok,
                         profile: ProvisioningProfile.Reading = .missing, build: String? = "85") -> BundleSigning {
        BundleSigning(
            bundleIdentifier: identifier, build: build,
            signature: CodeSignature(status: status, identifier: identifier, teamID: team, entitlements: status == .ok
                ? SignedEntitlements(applicationIdentifier: appID, networkExtension: values, keychainAccessGroups: groups,
                                     teamIdentifier: team)
                : nil),
            profile: profile
        )
    }

    private func facts(app: BundleSigning? = nil, appex: BundleSigning? = nil, ledger: MessageLedger = MessageLedger(),
                       ping: DiagnosticsFacts.Ping = .notSent, configurations: [DiagnosticsFacts.Configuration]? = nil,
                       provider: String? = "dev.cuven.vpn.tunnel",
                       mailbox: DiagnosticsFacts.MailboxState = .init(keyConfigured: true)) -> DiagnosticsFacts {
        DiagnosticsFacts(
            app: app ?? signing(),
            appex: appex ?? signing(identifier: "dev.cuven.vpn.tunnel", appID: "ABCDE12345.dev.cuven.vpn.tunnel"),
            credentialGroup: "ABCDE12345.dev.cuven.vpn.shared", ledger: ledger, uptime: 125,
            revisions: .init(notifyAcknowledged: 0, notifyCurrent: 7, exemptionsAcknowledged: 3, exemptionsCurrent: 3),
            ping: ping,
            connection: .init(status: "已连接", connectedSeconds: 61, lastDisconnect: nil, providerBundleIdentifier: provider,
                              includeAllNetworks: true, enforceRoutes: false, onDemand: true),
            configurations: configurations ?? [.init(isCuven: true, isEnabled: true, isOnDemandEnabled: true,
                                                     status: "已连接", inUse: true)],
            runtimeProviderIdentifier: "dev.cuven.vpn.tunnel", providerIdentifierDiscovered: true,
            appVersion: "0.2.1 (85)", now: Date(timeIntervalSince1970: 1_800_000_000), mailbox: mailbox
        )
    }

    private func row(_ document: DiagnosticsDocument, _ section: Int, _ key: String) -> DiagnosticsDocument.Row? {
        document.sections[section].rows.first { $0.key == key }
    }

    func testDocumentLayoutAndGateRow() throws {
        var ledger = MessageLedger()
        ledger.sent(.ping)
        ledger.record(.ping, .nilReply, millis: 4, sinceLaunch: 30, whileUp: true)
        let document = DiagnosticsDocument.make(facts(
            app: signing(appID: "ABCDE12345.com.other.app"), ledger: ledger, ping: .unanswered(.nilReply)
        ))
        XCTAssertEqual(document.verdict, .signatureBlocksMessages(.applicationIdentifier))
        XCTAssertEqual(document.sections.map(\.title),
                       ["A. 应用签名", "A. 隧道扩展签名", "B. 消息（本次运行，只在内存中）", "C. 隧道与配置", "D. 扩展心跳（统计中转）"])
        let gate = try XCTUnwrap(row(document, 0, "通信检查"))
        XCTAssertEqual(gate.mark, .fail)
        XCTAssertEqual(gate.shownValue, "✗ App ID 不以签名标识符开头")
        XCTAssertEqual(row(document, 2, "ping")?.value, "扩展未回复 ping")
        XCTAssertEqual(row(document, 2, "ping")?.mark, nil)
        // One ping row, with its counts; nothing else answered, so no old extension is suggested.
        XCTAssertEqual(document.sections[2].rows.filter { $0.key == "ping" }.count, 1)
        XCTAssertEqual(row(document, 2, "ping")?.footnote, "其他消息也没有回复，见页首结论；发送 1 · nil 1；到 nil 最近 4 ms，中位 4 ms")
        XCTAssertEqual(row(document, 2, "本次运行的首个结果")?.value, "ping · nil · 4 ms")
        XCTAssertEqual(row(document, 2, "通知设置版本")?.value, "扩展未确认")
        XCTAssertEqual(row(document, 2, "例外规则版本")?.mark, .pass)
        // Block D: the mailbox, unused in this run.
        XCTAssertEqual(row(document, 4, "统计中转密钥")?.shownValue, "✓ 已配置")
        XCTAssertEqual(row(document, 4, "统计中转")?.value, "本次运行未使用")
        XCTAssertEqual(row(document, 3, "配置中的扩展")?.mark, .pass)
        XCTAssertEqual(row(document, 3, "路由")?.value, "全部网络 开 · 强制路由 关 · 按需连接 开")
        let text = document.text
        XCTAssertTrue(text.hasPrefix("Cuven Solomon 诊断\n应用版本：0.2.1 (85)\n结论：签名不允许应用与隧道扩展通信"))
        XCTAssertTrue(text.contains("（规则 2）"))
        // Nothing came through the mailbox, so the verdict says nothing about it.
        XCTAssertEqual(document.verdictLine, document.verdict.line)
        XCTAssertTrue(text.contains("【D. 扩展心跳（统计中转）】\n统计中转密钥：✓ 已配置\n统计中转：本次运行未使用"))
    }

    func testDocumentMasksEveryTeamIdentifier() {
        let profile = ProvisioningProfile(applicationIdentifier: "ZYXWV98765.*", kind: .enterprise,
                                          expiration: Date(timeIntervalSince1970: 1_700_000_000))
        // A bundle identifier that carries the team, as some signing services make it.
        let app = signing(identifier: "dev.cuven.vpn.ABCDE12345", appID: "ABCDE12345.dev.cuven.vpn", profile: .profile(profile))
        let document = DiagnosticsDocument.make(facts(app: app))
        let text = document.text
        for team in ["ABCDE12345", "ZYXWV98765"] {
            XCTAssertFalse(text.contains(team), team)
        }
        XCTAssertTrue(text.contains("AB…45.dev.cuven.vpn.shared"))
        XCTAssertTrue(text.contains("dev.cuven.vpn.AB…45"))
        XCTAssertTrue(text.contains("ZY…65.*"))
        // The profile covers the app, but it has expired.
        let profileRow = row(document, 0, "描述文件")
        XCTAssertEqual(profileRow?.mark, .fail)
        XCTAssertTrue(profileRow?.footnote?.contains("已过期") == true)
        XCTAssertTrue(profileRow?.footnote?.contains("企业") == true)
    }

    func testDocumentRowsForMismatchesAndDuplicates() {
        let appex = signing(identifier: "com.other.tunnel", appID: "ZYXWV98765.com.other.tunnel", team: "ZYXWV98765",
                            groups: ["ZYXWV98765.*"], build: "84")
        let document = DiagnosticsDocument.make(facts(
            appex: appex,
            configurations: [
                .init(isCuven: true, isEnabled: true, isOnDemandEnabled: true, status: "已连接", inUse: true),
                .init(isCuven: true, isEnabled: false, isOnDemandEnabled: false, status: "未连接", inUse: false),
            ],
            provider: "dev.cuven.vpn.old"
        ))
        // Rule 9 needs no message.
        XCTAssertEqual(document.verdict, .configurationConflict)
        XCTAssertEqual(DiagnosticsDocument.configurationConflict(facts(provider: "dev.cuven.vpn.old")), true)
        XCTAssertEqual(DiagnosticsDocument.configurationConflict(facts()), false)
        XCTAssertEqual(row(document, 1, "标识符")?.mark, .fail)
        XCTAssertEqual(row(document, 1, "团队")?.mark, .fail)
        XCTAssertEqual(row(document, 1, "钥匙串组")?.mark, .warn)
        XCTAssertEqual(row(document, 3, "配置数量")?.mark, .warn)
        XCTAssertEqual(row(document, 3, "配置 1")?.value, "★ 正在使用 · Cuven Solomon · 已启用 · 按需连接开 · 已连接")
        XCTAssertEqual(row(document, 3, "配置中的扩展")?.mark, .fail)
        XCTAssertEqual(row(document, 3, "扩展包版本")?.mark, .warn)
    }

    func testUnreadableSignatureRows() {
        let app = signing(status: .unreadable(.truncated))
        let document = DiagnosticsDocument.make(facts(app: app))
        XCTAssertEqual(document.verdict, .signatureUnreadable("数据不完整"))
        XCTAssertEqual(row(document, 0, "通信检查")?.value, "—")
        XCTAssertEqual(row(document, 0, "签名解析")?.shownValue, "✗ 数据不完整")
        // Never a passing check without a parsed signature; unknown values show 「—」.
        XCTAssertEqual(row(document, 0, "Network Extensions")?.shownValue, "—")
        XCTAssertEqual(row(document, 0, "钥匙串组")?.value, "—")
        XCTAssertFalse(document.sections[0].rows.contains { $0.mark == .pass && $0.key != "团队" })
    }

    func testPingAnswered() {
        let ping = ExtensionPing(build: "85", process: "0a1b2c3d", board: .ready)
        let document = DiagnosticsDocument.make(facts(ping: .answered(ping)))
        let pingRow = row(document, 2, "ping")
        XCTAssertEqual(pingRow?.value, "扩展 85 · 进程 0a1b2c3d · 会话已就绪")
        XCTAssertEqual(pingRow?.mark, .pass)
        let older = DiagnosticsDocument.make(facts(ping: .answered(ExtensionPing(build: "81", process: "1", board: .none))))
        XCTAssertEqual(row(older, 2, "ping")?.mark, .warn)
        // Not sent: no counts, one row.
        let idle = DiagnosticsDocument.make(facts())
        XCTAssertEqual(row(idle, 2, "ping")?.value, "未发送")
        XCTAssertEqual(row(idle, 2, "ping")?.footnote, "VPN 连接后打开此页时发送")
        XCTAssertEqual(idle.sections[2].rows.filter { $0.key == "ping" }.count, 1)
    }

    func testPingNilFromAnOlderExtension() {
        // Ping got nil, but the statistics request that follows was answered: the channel works.
        var ledger = MessageLedger()
        ledger.sent(.ping)
        ledger.record(.ping, .nilReply, millis: 2, sinceLaunch: 10, whileUp: true)
        ledger.sent(.stats)
        ledger.record(.stats, snapshot, millis: 9, sinceLaunch: 10, whileUp: true)
        let document = DiagnosticsDocument.make(facts(ledger: ledger, ping: .unanswered(.nilReply)))
        XCTAssertEqual(document.verdict, .healthy)
        XCTAssertEqual(row(document, 2, "ping")?.footnote?.hasPrefix("早于此版本的扩展不认识 ping；发送 1 · nil 1"), true)
    }

    func testRowsReadMarksAsWords() {
        let failed = DiagnosticsDocument.Row(key: "团队", value: "AB…45", mark: .fail, footnote: "与扩展不同")
        XCTAssertEqual(failed.shownValue, "✗ AB…45")
        XCTAssertEqual(failed.spokenText, "团队，未通过，AB…45，与扩展不同")
        XCTAssertEqual(DiagnosticsDocument.Row(key: "统计", value: "发送 5", mark: .pass).spokenText, "统计，通过，发送 5")
        XCTAssertEqual(DiagnosticsDocument.Row(key: "钥匙串组", value: "x", mark: .warn).spokenText, "钥匙串组，注意，x")
        XCTAssertEqual(DiagnosticsDocument.Row(key: "隧道状态", value: "已连接").spokenText, "隧道状态，已连接")
        // No row speaks a bare symbol.
        let document = DiagnosticsDocument.make(facts())
        for row in document.sections.flatMap(\.rows) {
            XCTAssertFalse(row.spokenText.contains("✓") || row.spokenText.contains("✗") || row.spokenText.contains("⚠"), row.key)
        }
    }

    func testDuration() {
        XCTAssertEqual(DiagnosticsDocument.duration(42), "42 秒")
        XCTAssertEqual(DiagnosticsDocument.duration(185), "3 分 5 秒")
        XCTAssertEqual(DiagnosticsDocument.duration(7_620), "2 小时 7 分")
        XCTAssertEqual(DiagnosticsDocument.duration(-5), "0 秒")
        XCTAssertEqual(DiagnosticsDocument.duration(.infinity), "0 秒")
    }

    // MARK: Configuration choice (RESEARCH7-ipc-code §6.2)

    func testConfigurationChoice() {
        typealias Candidate = ConfigurationChoice.Candidate
        XCTAssertNil(ConfigurationChoice.preferred([]))
        let idle = Candidate(running: false, enabled: false, namesExtension: false)
        let named = Candidate(running: false, enabled: false, namesExtension: true)
        let enabled = Candidate(running: false, enabled: true, namesExtension: false)
        let running = Candidate(running: true, enabled: false, namesExtension: false)
        XCTAssertEqual(ConfigurationChoice.preferred([idle, idle]), 0)
        XCTAssertEqual(ConfigurationChoice.preferred([idle, named]), 1)
        XCTAssertEqual(ConfigurationChoice.preferred([named, enabled]), 1)
        XCTAssertEqual(ConfigurationChoice.preferred([enabled, running, named]), 1)
    }

    // MARK: Block D: the statistics mailbox (SPEC8-mailbox)

    private func mailboxTally(build: String = "85", trigger: MailboxTrigger = .doorbell, acceptedAgo: TimeInterval = 3)
        -> MailboxTally {
        let at = Date(timeIntervalSince1970: 1_800_000_000 - acceptedAgo)
        var tally = MailboxTally()
        let snapshot = MailboxSnapshot(v: 1, requestNonce: Data(count: 16), seq: 1, at: Mailbox.millis(at), build: build,
                                       trigger: trigger, stats: Data("{}".utf8), carrier: "https3", transport: "cuvenWG")
        tally.record(wroteRequest: true, read: .rejected(.nonce), at: at)
        tally.record(wroteRequest: nil, read: .rejected(.unreadable), at: at)
        tally.record(wroteRequest: true, read: .rejected(.unreadable), at: at)
        tally.record(wroteRequest: nil, read: .accepted(snapshot), at: at)
        return tally
    }

    func testMailboxRowsWhenItDelivered() throws {
        var ledger = MessageLedger()
        ledger.sent(.stats)
        ledger.record(.stats, .nilReply, millis: 1, sinceLaunch: 14, whileUp: true)
        let document = DiagnosticsDocument.make(facts(
            app: signing(appID: "ABCDE12345.app.pepper9933.squash4280"), ledger: ledger,
            mailbox: .init(keyConfigured: true, tally: mailboxTally())
        ))
        XCTAssertEqual(document.verdict, .signatureBlocksMessages(.applicationIdentifier))
        // Rule 2 stays the verdict; it adds that 监控 reads through the mailbox.
        XCTAssertEqual(document.verdictLine, document.verdict.line + "统计已改用钥匙串中转。")
        XCTAssertTrue(document.text.contains("隧道本身不受影响。统计已改用钥匙串中转。（规则 2）"))
        let d = 4
        XCTAssertEqual(row(document, d, "统计中转密钥")?.mark, .pass)
        XCTAssertEqual(row(document, d, "请求")?.value, "写入 2")
        let snapshots = try XCTUnwrap(row(document, d, "快照"))
        XCTAssertEqual(snapshots.shownValue, "✓ 接受 1 · 拒绝 3")
        XCTAssertEqual(snapshots.footnote, "无法解密 2、不是本应用的请求 1")
        XCTAssertEqual(row(document, d, "最近快照")?.value, "3 秒前")
        XCTAssertEqual(row(document, d, "快照中的扩展版本")?.shownValue, "✓ 85")
        XCTAssertEqual(row(document, d, "送达方式")?.value, "门铃（应用通知扩展）")
    }

    func testMailboxRowsForAnOlderExtensionAndThePoll() {
        let document = DiagnosticsDocument.make(facts(
            mailbox: .init(keyConfigured: true, tally: mailboxTally(build: "84", trigger: .poll, acceptedAgo: 75))
        ))
        let d = 4
        XCTAssertEqual(row(document, d, "快照中的扩展版本")?.shownValue, "✗ 84")
        XCTAssertEqual(row(document, d, "快照中的扩展版本")?.footnote, "与应用版本 85 不同")
        XCTAssertEqual(row(document, d, "送达方式")?.value, "轮询（扩展每 5 秒检查一次）")
        XCTAssertEqual(row(document, d, "最近快照")?.value, "1 分 15 秒前")
        // Not rule 2 (messages were never tried), so no note on the verdict.
        XCTAssertNil(document.verdictNote)
    }

    func testMailboxRowsWithoutAKeyOrWithoutSnapshots() {
        var document = DiagnosticsDocument.make(facts(mailbox: .init(keyConfigured: false)))
        XCTAssertEqual(row(document, 4, "统计中转密钥")?.shownValue, "⚠ 未配置")
        XCTAssertEqual(row(document, 4, "统计中转密钥")?.footnote, "断开 VPN 后重新连接一次即可配置")
        document = DiagnosticsDocument.make(facts(mailbox: .init(keyConfigured: true, keyAwaitsReconnect: true)))
        XCTAssertEqual(row(document, 4, "统计中转密钥")?.shownValue, "⚠ 已配置 · 隧道尚未使用")
        // Requests written, nothing came back.
        var tally = MailboxTally()
        tally.record(wroteRequest: true, read: .empty, at: Date(timeIntervalSince1970: 1_800_000_000))
        tally.record(wroteRequest: true, read: .empty, at: Date(timeIntervalSince1970: 1_800_000_000))
        var ledger = MessageLedger()
        ledger.sent(.stats)
        ledger.record(.stats, .nilReply, millis: 1, sinceLaunch: 14, whileUp: true)
        document = DiagnosticsDocument.make(facts(app: signing(appID: "ABCDE12345.com.other.app"), ledger: ledger,
                                                  mailbox: .init(keyConfigured: true, tally: tally)))
        XCTAssertEqual(row(document, 4, "请求")?.value, "写入 2")
        XCTAssertEqual(row(document, 4, "快照")?.shownValue, "✗ 接受 0 · 拒绝 0")
        XCTAssertEqual(row(document, 4, "最近快照")?.value, "—")
        XCTAssertNil(row(document, 4, "送达方式"))
        XCTAssertNil(document.verdictNote, "nothing was delivered")
        // The keychain refused every request.
        var refused = MailboxTally()
        refused.record(wroteRequest: false, read: .empty, at: Date(timeIntervalSince1970: 1_800_000_000))
        document = DiagnosticsDocument.make(facts(mailbox: .init(keyConfigured: true, tally: refused)))
        XCTAssertEqual(row(document, 4, "请求")?.shownValue, "✗ 写入 0 · 失败 1")
        XCTAssertEqual(row(document, 4, "请求")?.footnote, "钥匙串拒绝写入")
    }

    // MARK: Credential cleanup (RESEARCH7-ipc-code §6.2, RESEARCH7-ipc-verdict §6 item 3)

    func testDeleteKeepsOnlyAnotherCopysCredentials() {
        func removes(_ item: String?, _ own: String?) -> Bool {
            CredentialCleanup.removesOnDelete(itemTag: item, ownTag: own)
        }
        XCTAssertTrue(removes("dev.cuven.vpn", "dev.cuven.vpn"))
        // Saved before tags: nobody can tell whose, and the user asked for the keys to go.
        XCTAssertTrue(removes(nil, "dev.cuven.vpn"))
        XCTAssertTrue(removes("", "dev.cuven.vpn"))
        // Another copy's configuration, which this app cannot see, still refers to it.
        XCTAssertFalse(removes("com.other.app", "dev.cuven.vpn"))
    }

    func testLaunchFinishesAFailedDelete() {
        func removes(_ count: Int, _ item: String?, pending: Bool) -> Bool {
            CredentialCleanup.removesAtLaunch(configurationCount: count, itemTag: item, ownTag: "dev.cuven.vpn",
                                              pendingWipe: pending)
        }
        XCTAssertTrue(removes(0, nil, pending: true))
        XCTAssertTrue(removes(0, "dev.cuven.vpn", pending: true))
        XCTAssertFalse(removes(0, "com.other.app", pending: true))
        // A configuration exists again (scanned after the failed delete): back to the launch rule.
        XCTAssertFalse(removes(1, nil, pending: true))
        XCTAssertFalse(removes(0, nil, pending: false))
    }

    /// DESIGN19 FP-3: bare IP + pin without SNI on a TLS carrier is a ⚠ line recommending a domain
    /// relay; a domain passes; raw UDP has no line.
    func testBareIPServerIsAWarning() throws {
        typealias Name = DiagnosticsFacts.ServerName
        let wg = WireGuardProfile(tunnelAddresses: ["10.66.66.2/32"], peerPublicKey: "BmAkMV/wQBpsSkPpxpkV3vlOxd/4WQj60mUv9x7D2YA=")
        XCTAssertEqual(Name.of(try VPNProfile(host: "203.0.113.1", transport: .hy2)), .bareIP, "Hysteria 2 by IP, no SNI")
        XCTAssertEqual(Name.of(try VPNProfile(host: "203.0.113.1", transport: .hy2, serverName: "relay.example.com")), .domain)
        XCTAssertEqual(Name.of(try VPNProfile(host: "relay.example.com", transport: .hy2)), .domain)
        XCTAssertEqual(Name.of(try VPNProfile(host: "203.0.113.1", transport: .hy2, serverName: "203.0.113.1")), .bareIP)
        XCTAssertEqual(Name.of(try VPNProfile(host: "relay.example.com", transport: .hy2, serverName: "203.0.113.1")), .bareIP,
                       "serverName decides when set: an IP literal sends no SNI")
        XCTAssertEqual(Name.of(try VPNProfile(host: "203.0.113.1", transport: .cuvenWG, wireGuard: wg,
                                              https3Camouflage: true)), .bareIP)
        XCTAssertEqual(Name.of(try VPNProfile(host: "203.0.113.1", transport: .cuvenWG, wireGuard: wg)), .notApplicable,
                       "raw UDP sends no TLS")

        func row(_ name: Name?) -> DiagnosticsDocument.Row? {
            var base = facts()
            base.serverName = name
            return DiagnosticsDocument.make(base).sections.flatMap(\.rows).first { $0.key == "服务器名称" }
        }
        let bare = try XCTUnwrap(row(.bareIP))
        XCTAssertEqual(bare.mark, .warn)
        XCTAssertTrue(bare.footnote?.contains("更容易被识别") == true)
        XCTAssertTrue(bare.footnote?.contains("--domain") == true)
        XCTAssertTrue(bare.footnote?.contains("仍可继续使用") == true, "bare IP stays supported")
        XCTAssertEqual(row(.domain)?.mark, .pass)
        XCTAssertNil(row(.notApplicable))
        XCTAssertNil(row(nil))
    }

    /// hs's capsule counters: one 诊断 line with counts only, on HTTPS/3 with the counters known, in the
    /// copy too; nothing on TCP or raw UDP, nor while uncounted. No mark.
    func testHTTP3PacketsLine() throws {
        var live = CoreStatsValues()
        live.datagramsSent = 38_120
        live.capsulesSent = 1_234
        live.capsuleDrops = 5
        let packets = try XCTUnwrap(TunnelStatsSnapshot.HTTP3Packets(carrier: "https3", live: live))
        var base = facts()
        base.http3Packets = packets
        let document = DiagnosticsDocument.make(base)
        let row = try XCTUnwrap(document.sections.flatMap(\.rows).first { $0.key == "HTTP/3 报文（本次连接）" })
        XCTAssertEqual(row.value, "数据报 38,120 · 数据流 1,234（3.1%）· 丢弃 5")
        XCTAssertNil(row.mark, "no mark until there is device data")
        XCTAssertTrue(document.text.contains("HTTP/3 报文（本次连接）：数据报 38,120 · 数据流 1,234（3.1%）· 丢弃 5"),
                      "the counts are the tunnel session's, across reconnects")

        XCTAssertNil(TunnelStatsSnapshot.HTTP3Packets(carrier: "tcp", live: live), "TCP carrier: no line")
        XCTAssertNil(TunnelStatsSnapshot.HTTP3Packets(carrier: "udp", live: live), "raw UDP: no line")
        XCTAssertNil(TunnelStatsSnapshot.HTTP3Packets(carrier: nil, live: live), "reconnecting: no line")
        XCTAssertNil(TunnelStatsSnapshot.HTTP3Packets(carrier: "https3", live: CoreStatsValues()), "uncounted: no line")
        XCTAssertNil(DiagnosticsDocument.make(facts()).sections.flatMap(\.rows).first { $0.key.hasPrefix("HTTP/3 报文") })
        XCTAssertEqual(DiagnosticsFacts.http3PacketsText(.init(carrier: "https3", live: {
            var none = CoreStatsValues(); none.datagramsSent = 0; none.capsulesSent = 0; none.capsuleDrops = 0; return none
        }())!), "数据报 0 · 数据流 0（0.0%）· 丢弃 0")
        XCTAssertEqual(DiagnosticsFacts.grouped(1_234_567), "1,234,567")

        // hs's split envelopes (option C): each part appears only when counted and above zero.
        var split = live
        split.splitPiecesSent = 0
        split.splitPiecesReceived = 0
        split.splitIncomplete = 0
        XCTAssertEqual(DiagnosticsFacts.http3PacketsText(try XCTUnwrap(.init(carrier: "https3", live: split))),
                       "数据报 38,120 · 数据流 1,234（3.1%）· 丢弃 5", "zero: no split parts")
        split.splitPiecesSent = 2_400
        split.splitPiecesReceived = 1_802
        XCTAssertEqual(DiagnosticsFacts.http3PacketsText(try XCTUnwrap(.init(carrier: "https3", live: split))),
                       "数据报 38,120 · 数据流 1,234（3.1%）· 丢弃 5 · 拆分 发出 2,400 / 收到 1,802")
        split.splitIncomplete = 3
        XCTAssertEqual(DiagnosticsFacts.http3PacketsText(try XCTUnwrap(.init(carrier: "https3", live: split))),
                       "数据报 38,120 · 数据流 1,234（3.1%）· 丢弃 5 · 拆分 发出 2,400 / 收到 1,802 · 拆分未拼合 3")
        var onlyIncomplete = split
        onlyIncomplete.splitPiecesSent = 0
        onlyIncomplete.splitPiecesReceived = 0
        XCTAssertEqual(DiagnosticsFacts.http3PacketsText(try XCTUnwrap(.init(carrier: "https3", live: onlyIncomplete))),
                       "数据报 38,120 · 数据流 1,234（3.1%）· 丢弃 5 · 拆分未拼合 3", "incomplete alone shows alone")
        XCTAssertNil(TunnelStatsSnapshot.HTTP3Packets(carrier: "https3", live: live)?.splitSent,
                     "a core before option C: not counted, no split part")
    }

    func testRevisionRowsWithoutATunnel() {
        func revisionRows(_ revisions: DiagnosticsFacts.Revisions) -> [DiagnosticsDocument.Row] {
            var base = facts()
            base.revisions = revisions
            return DiagnosticsDocument.make(base).sections.flatMap(\.rows).filter { ["通知设置版本", "例外规则版本"].contains($0.key) }
        }
        // VPN off: no extension can confirm anything, so no warning when the saved configuration holds them.
        let off = revisionRows(.init(notifyAcknowledged: 0, notifyCurrent: 7, exemptionsAcknowledged: 0,
                                     exemptionsCurrent: 3, tunnelConnected: false, notifySaved: 7, exemptionsSaved: 3))
        XCTAssertEqual(off.count, 2)
        XCTAssertTrue(off.allSatisfy { $0.mark == nil && $0.value.contains("已写入配置") })
        let unsaved = revisionRows(.init(notifyAcknowledged: 0, notifyCurrent: 7, exemptionsAcknowledged: 0,
                                         exemptionsCurrent: 3, tunnelConnected: false, notifySaved: 7, exemptionsSaved: 2))
        XCTAssertEqual(unsaved.filter { $0.mark == .warn }.count, 1)
        // Connected and not acknowledged: the warning stays.
        let connected = revisionRows(.init(notifyAcknowledged: 0, notifyCurrent: 7, exemptionsAcknowledged: 3,
                                           exemptionsCurrent: 3))
        XCTAssertEqual(connected.map(\.mark), [.warn, .pass])
    }

    func testLaunchCleanupKeepsAnotherCopysCredentials() {
        func removes(_ count: Int, _ item: String?, _ own: String?) -> Bool {
            CredentialCleanup.removesAtLaunch(configurationCount: count, itemTag: item, ownTag: own)
        }
        // A copy renamed by a signing tool, sharing the access group with the original: on its
        // first launch it has no configuration, and the original's items are not its own.
        XCTAssertFalse(removes(0, "dev.cuven.vpn", "com.other.app"))
        // Items saved before tags existed stay; only 删除配置 removes them.
        XCTAssertFalse(removes(0, nil, "dev.cuven.vpn"))
        // This app's own leftovers, once its configuration is gone (removed in Settings, reinstalled).
        XCTAssertTrue(removes(0, "dev.cuven.vpn", "dev.cuven.vpn"))
        // Any configuration of this app may still refer to them.
        XCTAssertFalse(removes(1, "dev.cuven.vpn", "dev.cuven.vpn"))
        XCTAssertFalse(removes(2, "dev.cuven.vpn", "dev.cuven.vpn"))
        // Without its own identifier the app cannot tell, so nothing goes.
        XCTAssertFalse(removes(0, nil, nil))
        XCTAssertFalse(removes(0, "", ""))
    }

    func testRemovedDuplicatesLeaveNoOrphanedCredentials() {
        let kept = Data([1]), shared = Data([2]), primary = Data([3]), alternate = Data([4]), stuck = Data([5])
        // The duplicate's own items go; one the configuration in use also refers to stays.
        XCTAssertEqual(
            CredentialCleanup.orphanedReferences(removed: [[primary, primary, alternate, shared]], kept: [kept, shared]),
            [primary, alternate]
        )
        // Items of a duplicate that could not be removed are in `kept`, so they stay even when
        // a removed duplicate referred to them as well.
        XCTAssertEqual(CredentialCleanup.orphanedReferences(removed: [[stuck, primary], [primary]], kept: [stuck]), [primary])
        XCTAssertEqual(CredentialCleanup.orphanedReferences(removed: [], kept: [kept]), [])
    }

    // MARK: 诊断's grouping (DiagnosticsChecks)

    /// Problems once, failures first; passing checks apart; rows without a mark only on 详细信息;
    /// a key shared by two blocks names its block.
    func testChecksShowEachProblemOnceAndNameSharedKeys() {
        typealias Row = DiagnosticsDocument.Row
        let document = DiagnosticsDocument(verdict: .healthy, sections: [
            .init(title: "A. 应用签名", rows: [Row(key: "团队", value: "AB…45", mark: .pass),
                                           Row(key: "标识符", value: "dev.cuven.vpn")]),
            .init(title: "A. 隧道扩展签名", rows: [Row(key: "团队", value: "XY…99", mark: .warn)]),
            .init(title: "D. 扩展心跳（统计中转）", rows: [
                Row(key: "统计中转密钥", value: "未配置", mark: .warn, footnote: "断开 VPN 后重新连接一次即可配置"),
                Row(key: "签名解析", value: "无法读取", mark: .fail),
            ]),
        ], verdictNote: nil)
        let issues = DiagnosticsChecks.issues(document)
        XCTAssertEqual(issues.map(\.title), ["签名解析", "隧道扩展签名 · 团队", "统计中转密钥"])
        XCTAssertEqual(issues[2].hint, "未配置 · 断开 VPN 后重新连接一次即可配置")
        XCTAssertEqual(Set(issues.map(\.id)).count, issues.count)
        XCTAssertEqual(DiagnosticsChecks.passing(document).map(\.title), ["应用签名 · 团队"])
        XCTAssertEqual(DiagnosticsChecks.headline(document), document.verdictLine, "not 全部正常 with problems")
        XCTAssertEqual(DiagnosticsChecks.shortTitle("B. 消息（本次运行，只在内存中）"), "消息")
        XCTAssertEqual(DiagnosticsChecks.shortTitle("C. 隧道与配置"), "隧道与配置")

        let clean = DiagnosticsDocument(verdict: .healthy, sections: [
            .init(title: "A. 应用签名", rows: [Row(key: "签名解析", value: "已读取", mark: .pass)]),
        ], verdictNote: nil)
        XCTAssertTrue(DiagnosticsChecks.issues(clean).isEmpty)
        XCTAssertEqual(DiagnosticsChecks.headline(clean), DiagnosticsVerdict.healthy.level == .ok ? "全部正常" : clean.verdictLine)
    }

    /// The version row carries the build's commit (Info.plist CuvenCommit, from CI), 12 hex digits,
    /// or 「未知」.
    func testVersionTextCarriesTheCommit() {
        let info: [String: Any] = ["CFBundleShortVersionString": "0.2.1", "CFBundleVersion": "123",
                                   "CuvenCommit": "1A2B3C4D5E6F7890abcdef1234567890abcdef12"]
        XCTAssertEqual(AppVersionText.make(info), "0.2.1 (123) · 提交 1a2b3c4d5e6f")
        var missing = info
        missing.removeValue(forKey: "CuvenCommit")
        XCTAssertEqual(AppVersionText.make(missing), "0.2.1 (123) · 提交 未知", "a missing key reads 未知")
        for odd in ["unknown", "", "$(CUVEN_COMMIT)", "1a2b3c", "zz2b3c4d5e6f7890"] {
            XCTAssertEqual(AppVersionText.commit(odd), "未知", odd)
        }
        XCTAssertEqual(AppVersionText.make(nil), "— · 提交 未知")
    }

    /// A pasted report names its build on its first lines, and the extension's row carries its own
    /// commit: an extension built from another commit is marked even with the same build number.
    func testTheReportAndTheExtensionRowNameTheBuild() {
        var f = facts()
        f.appVersion = "0.2.1 (123) · 提交 1a2b3c4d5e6f"
        let document = DiagnosticsDocument.make(f)
        XCTAssertEqual(document.text.split(separator: "\n").dropFirst().first, "应用版本：0.2.1 (123) · 提交 1a2b3c4d5e6f")

        var app = signing()
        app.build = "123"
        app.commit = "1a2b3c4d5e6f7890abcdef1234567890abcdef12"
        var appex = signing(identifier: "dev.cuven.vpn.tunnel", appID: "ABCDE12345.dev.cuven.vpn.tunnel")
        appex.build = "123"
        appex.commit = app.commit
        let same = DiagnosticsDocument.make(facts(app: app, appex: appex))
        XCTAssertEqual(row(same, 3, "扩展包版本")?.value, "123 · 提交 1a2b3c4d5e6f")
        XCTAssertEqual(row(same, 3, "扩展包版本")?.mark, .pass)
        appex.commit = "ffffffffffff7890abcdef1234567890abcdef12"
        XCTAssertEqual(row(DiagnosticsDocument.make(facts(app: app, appex: appex)), 3, "扩展包版本")?.mark, .warn)
    }

    /// 「服务器 IP」 appears only while the core's IP-freeze mark holds.
    func testServerIPRowOnlyWhileMarked() {
        XCTAssertNil(row(DiagnosticsDocument.make(facts()), 3, "服务器 IP"))
        var marked = facts()
        marked.serverIPLikelyBlocked = true
        let shown = row(DiagnosticsDocument.make(marked), 3, "服务器 IP")
        XCTAssertEqual(shown?.mark, .warn)
        XCTAssertEqual(shown?.value, "可能已被封锁")
    }

    /// 路由 names device communication once the configuration is read.
    func testRoutingRowNamesDeviceCommunication() {
        var f = facts()
        f.connection.deviceCommunication = true
        XCTAssertEqual(row(DiagnosticsDocument.make(f), 3, "路由")?.value,
                       "全部网络 开 · 强制路由 关 · 按需连接 开 · 设备通信 经隧道")
        f.connection.deviceCommunication = false
        XCTAssertEqual(row(DiagnosticsDocument.make(f), 3, "路由")?.value,
                       "全部网络 开 · 强制路由 关 · 按需连接 开 · 设备通信 可绕过")
    }

    /// F7: 诊断 carries 监控's key-exchange rows while connected, none otherwise.
    func testKeyExchangeRowsWhileConnected() {
        XCTAssertNil(row(DiagnosticsDocument.make(facts()), 3, "密钥交换 · TLS"))
        var f = facts()
        f.keyExchange = KeyExchangeRows.rows(transport: "cuvenWG", carrier: "https3", tlsGroup: "X25519MLKEM768")
        let document = DiagnosticsDocument.make(f)
        XCTAssertEqual(row(document, 3, "密钥交换 · TLS")?.value, "X25519MLKEM768（混合后量子）")
        XCTAssertEqual(row(document, 3, "密钥交换 · WireGuard")?.value, "X25519（Noise IK）")
        XCTAssertNotNil(row(document, 3, "密钥交换 · 信封"))
        XCTAssertTrue(document.text.contains("密钥交换 · TLS：X25519MLKEM768（混合后量子）"))
    }

    /// iOS's own DNS over HTTPS: the key exchange is named as not visible, and only on that path.
    func testDNSKeyExchangeRowOnlyForTheSystemsDoH() {
        XCTAssertNil(row(DiagnosticsDocument.make(facts()), 3, "DNS 密钥交换"))
        var f = facts()
        f.dnsPath = .osDoH
        XCTAssertEqual(row(DiagnosticsDocument.make(f), 3, "DNS 密钥交换")?.value, "由 iOS 决定（不可见）")
        f.dnsPath = .corePlain
        XCTAssertNil(row(DiagnosticsDocument.make(f), 3, "DNS 密钥交换"))
        f.dnsPath = .plain
        XCTAssertNil(row(DiagnosticsDocument.make(f), 3, "DNS 密钥交换"))
    }

    /// 「上次结束」: a start iOS ended without a report stays 「启动中」 and is named so once no tunnel
    /// runs; the other endings show their code or reason; the record holds no text.
    func testLastStopRecord() throws {
        let at = Date(timeIntervalSince1970: 1_800_000_000)
        let starting = LastStopRecord(event: .starting, at: at)
        XCTAssertNil(starting.text(tunnelRunning: true, time: "t"), "the running start has not ended")
        XCTAssertEqual(starting.text(tunnelRunning: false, time: "t"),
                       "启动中被 iOS 结束，扩展未能报告原因（超时、崩溃或内存不足）· t")
        XCTAssertEqual(LastStopRecord(event: .startFailed, code: 3, at: at).text(tunnelRunning: false, time: "t"),
                       "启动失败：无法连接 VPN 服务器，请检查地址、凭据和服务端配置。（代码 3）· t")
        // The connection card's reason when iOS reports none: recent records only, never a success.
        XCTAssertEqual(starting.cardText(now: at + 60), "iOS 在连接时结束了 VPN。请重试。")
        XCTAssertNil(starting.cardText(now: at + 3600), "an old record says nothing about this failure")
        XCTAssertEqual(LastStopRecord(event: .startFailed, code: 9, at: at).cardText(now: at),
                       "读不到连接密钥。请在「其它 › 关于 › 诊断」查看原因。")
        // 主屏幕's words are plain and say what to do; 诊断 keeps the technical text for the same code.
        XCTAssertEqual(LastStopRecord(event: .startFailed, code: 3, at: at).cardText(now: at),
                       "连不上服务器。请检查网络，或联系服务器管理员。")
        XCTAssertEqual(LastStopRecord(event: .stopped, code: 16, at: at).cardText(now: at), "iOS 停止了 VPN（应用更新）。")
        XCTAssertNil(LastStopRecord(event: .connected, at: at).cardText(now: at))
        XCTAssertEqual(LastStopRecord(event: .stopped, code: 16, at: at).text(tunnelRunning: false, time: "t"),
                       "已停止（应用更新）· t")
        XCTAssertEqual(LastStopRecord.stopReason(99), "原因 99")
        XCTAssertEqual(LastStopRecord(event: .connected, at: at).date, at, "whole minutes")

        let data = try XCTUnwrap(starting.encoded)
        XCTAssertEqual(LastStopRecord.decode(data), starting)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(Set(object.keys), ["v", "event", "code", "minute"], "an event, a number and the minute only")
        XCTAssertNil(LastStopRecord.decode(Data(repeating: 0x20, count: 300)))

        var f = facts()
        f.lastStop = starting
        let row = row(DiagnosticsDocument.make(f), 3, "上次结束")
        XCTAssertEqual(row?.mark, .warn)
        XCTAssertTrue(row?.value.hasPrefix("启动中被 iOS 结束") == true)
        f.tunnelRunning = true
        XCTAssertNil(self.row(DiagnosticsDocument.make(f), 3, "上次结束"))
    }

    /// hs's recovered core panic: 「上次结束」 shows where and when; the frames go only into the copy.
    func testCorePanicRowAndBound() {
        var f = facts()
        f.corePanic = "wg.(*tunnel).readLoop: runtime error: index out of range\nwg.(*tunnel).readLoop\n\twg/tunnel.go:120"
        f.corePanicMinute = 30_000_000
        f.lastStop = LastStopRecord(event: .connected, at: Date(timeIntervalSince1970: 0))
        let document = DiagnosticsDocument.make(f)
        let shown = row(document, 3, "上次结束")
        XCTAssertEqual(shown?.mark, .warn)
        XCTAssertTrue(shown?.value.hasPrefix("内部错误（已自动重连）· wg.(*tunnel).readLoop · ") == true, shown?.value ?? "")
        XCTAssertFalse(shown?.value.contains("tunnel.go:120") == true, "frames are not shown")
        XCTAssertTrue(document.text.hasSuffix("【隧道核心内部错误】\n" + f.corePanic!), "frames go into the copy")
        XCTAssertNil(DiagnosticsDocument.make(facts()).appendix)
    }

    /// The owner's field case: one App ID for app and extension, every configuration 「其他」. 诊断
    /// names the cause (rule 9) instead of 「配置重复」.
    /// The field result: connected from the keychain mirror under a shared App ID. 诊断 says so
    /// instead of rule 9's 「请重新签名」, marks the refused messages as expected, takes 监控 and the
    /// revisions from the mailbox, and names the reason for the empty 「配置中的扩展」.
    func testReSignedConnectedTellsTheTruth() throws {
        let shared = "WJ00000A6.app.example.squash"
        let other = DiagnosticsFacts.Configuration(isCuven: false, isEnabled: true, isOnDemandEnabled: true,
                                                   status: "已连接", inUse: true)
        var ledger = MessageLedger()
        for kind in [ProviderMessageKind.ping, .stats, .activeTransport, .notify, .exemptSettings] {
            ledger.sent(kind)
            ledger.record(kind, .nilReply, millis: 3, sinceLaunch: 30, whileUp: true)
        }
        var f = facts(app: signing(appID: shared), appex: signing(identifier: "dev.cuven.vpn.tunnel", appID: shared),
                      ledger: ledger, ping: .unanswered(.nilReply), configurations: [other], provider: nil)
        f.tunnelRunning = true
        f.reSigned = true
        f.mirrorKeyBound = true
        f.mailboxDelivered = true
        f.running = TunnelStatsSnapshot.Running(notifications: 7, exemptions: 2, trackers: nil, mirror: "v2")
        f.revisions = .init(notifyAcknowledged: 0, notifyCurrent: 7, exemptionsAcknowledged: 0, exemptionsCurrent: 3)
        let document = DiagnosticsDocument.make(f)
        XCTAssertEqual(document.verdict, .reSignedConnected)
        XCTAssertEqual(document.verdict.rule, 9)
        XCTAssertEqual(document.verdict.line, "已通过重签名兼容方式连接。签名把应用和隧道扩展设成了同一个 App ID，iOS 拒收两者之间的消息；连接详情、当前协议和通知确认改走统计中转，例外规则在重新连接后生效。")
        XCTAssertEqual(row(document, 2, "ping")?.value, "经统计中转")
        XCTAssertEqual(row(document, 2, "ping")?.mark, .pass)
        XCTAssertEqual(row(document, 2, ProviderMessageKind.stats.title)?.value, "经统计中转")
        XCTAssertEqual(row(document, 2, ProviderMessageKind.activeTransport.title)?.value, "经统计中转")
        for kind in [ProviderMessageKind.notify, .exemptSettings] {
            XCTAssertEqual(row(document, 2, kind.title)?.value, "预期（重签名）", kind.title)
            XCTAssertEqual(row(document, 2, kind.title)?.mark, .warn, "⚠, never ✗")
        }
        XCTAssertFalse(document.sections[2].rows.contains { $0.mark == .fail }, "nothing in block B fails for the shared App ID alone")
        XCTAssertEqual(row(document, 2, "通知设置版本")?.value, "已确认（经统计中转）")
        XCTAssertEqual(row(document, 2, "例外规则版本")?.value, "重新连接后生效")
        XCTAssertEqual(row(document, 3, "配置中的扩展")?.value, "—（iOS 未保存，重签名所致）")
        XCTAssertEqual(row(document, 4, "统计中转密钥")?.value, "已配置（钥匙串副本）")

        // The tunnel started from a version 1 mirror (before K was mirrored).
        f.running?.mirror = "v1"
        XCTAssertEqual(row(DiagnosticsDocument.make(f), 4, "统计中转密钥")?.value, "已配置 · 重新连接一次后可用")
        f.mirrorKeyBound = false
        XCTAssertEqual(row(DiagnosticsDocument.make(f), 4, "统计中转密钥")?.value, "未配置")
        // Without a mailbox snapshot, block B still marks the refusals as expected.
        f.mailboxDelivered = false
        f.running = nil
        let quiet = DiagnosticsDocument.make(f)
        XCTAssertEqual(row(quiet, 2, "ping")?.value, "预期（重签名）")
        XCTAssertEqual(row(quiet, 2, "通知设置版本")?.value, "—")

        // Not connected: rule 9's conclusion as before.
        f.tunnelRunning = false
        XCTAssertEqual(DiagnosticsDocument.make(f).verdict, .sharedApplicationIdentifier)
    }

    /// A 2-in-1 server: 诊断 says which protocol is in use and whether the other is ready, so a switch
    /// that cannot happen is not offered as possible.
    func testProtocolSwitchRow() {
        var f = facts()
        f.protocolSwitch = ProtocolSwitch.State(active: "solomon", draining: "", lastError: "", otherReady: false)
        var row = DiagnosticsDocument.make(f).sections.flatMap(\.rows).first { $0.key == "协议切换" }
        XCTAssertEqual(row?.value, "当前 Cuven Solomon · 另一协议暂不可用")
        XCTAssertEqual(row?.mark, .warn)
        f.protocolSwitch = ProtocolSwitch.State(active: "rome", draining: "solomon", lastError: "", otherReady: true)
        row = DiagnosticsDocument.make(f).sections.flatMap(\.rows).first { $0.key == "协议切换" }
        XCTAssertEqual(row?.value, "当前 Cuven Rome · Cuven Solomon 上的连接正在结束")
        f.protocolSwitch = nil
        XCTAssertNil(DiagnosticsDocument.make(f).sections.flatMap(\.rows).first { $0.key == "协议切换" })
        XCTAssertTrue(ProtocolSwitch.explanation.contains("2 分钟"), "the drain bound (protocolDrain) is stated")
    }

    /// TunnelCrack LocalNet: 诊断 names a routable "LAN" while local traffic bypasses.
    func testLocalNetworkExposureRow() {
        var f = facts()
        XCTAssertFalse(DiagnosticsDocument.make(f).sections.flatMap(\.rows).contains { $0.key == "局域网" })
        f.localNetworkExposed = true
        let row = DiagnosticsDocument.make(f).sections.flatMap(\.rows).first { $0.key == "局域网" }
        XCTAssertEqual(row?.mark, .warn)
        XCTAssertEqual(row?.value, "使用公网地址，局域网流量可能绕过 VPN")
    }

    func testSharedApplicationIdentifierIsNamed() {
        let shared = "WJ00000A6.app.example.squash"
        let other = DiagnosticsFacts.Configuration(isCuven: false, isEnabled: true, isOnDemandEnabled: false,
                                                   status: "未连接", inUse: false)
        let f = facts(app: signing(appID: shared), appex: signing(identifier: "dev.cuven.vpn.tunnel", appID: shared),
                      configurations: [other, other, other])
        let document = DiagnosticsDocument.make(f)
        XCTAssertEqual(document.verdict, .sharedApplicationIdentifier)
        XCTAssertEqual(document.verdict.rule, 9)
        XCTAssertEqual(document.verdict.level, .critical)
        XCTAssertEqual(document.verdict.line,
                       "签名把应用和隧道扩展设成了同一个 App ID，iOS 不保存 VPN 配置。请重新签名，让隧道扩展使用自己的 App ID。")
        // A recognised configuration, or distinct App IDs: today's rules.
        let mine = DiagnosticsFacts.Configuration(isCuven: true, isEnabled: true, isOnDemandEnabled: false,
                                                  status: "未连接", inUse: true)
        XCTAssertNotEqual(DiagnosticsDocument.make(facts(app: signing(appID: shared),
            appex: signing(identifier: "dev.cuven.vpn.tunnel", appID: shared), configurations: [mine, other])).verdict,
                          .sharedApplicationIdentifier)
        XCTAssertNotEqual(DiagnosticsDocument.make(facts(configurations: [other, other])).verdict,
                          .sharedApplicationIdentifier)
    }

    /// The field bug's Plan B: the extension uses the configuration's own values whenever they carry
    /// a profile, and the app's keychain mirror only when they do not, and then only a mirror that
    /// belongs to this configuration (R1: another app with the same wildcard keychain group could
    /// plant one): same endpoint, same credential reference, same digest. This mirror carries no
    /// mailbox key and no 例外规则; version 2's are in ConfigurationMirrorBindingTests.
    func testStartConfigurationFallsBackToTheMirrorOnly() throws {
        let profile = try JSONEncoder().encode(try VPNProfile(host: "203.0.113.7", transport: .hy2))
        let endpoint = try XCTUnwrap(try VPNProfile.decode(profile).endpoint)
        let mirror = ConfigurationMirror(profile: profile, credential: Data([2]), alternateProfile: nil,
                                         alternateCredential: nil, automaticFallback: true, notifications: Data([5]),
                                         trackers: nil)
        let username = mirror.username
        XCTAssertTrue(username.hasPrefix("cuven2:"), "version 2 binds every field (ConfigurationMirrorBindingTests)")
        var read = 0
        let own: [String: Any] = [TunnelConfiguration.profileKey: Data([9]), TunnelConfiguration.credentialKey: Data([8])]
        let fromOwn = try XCTUnwrap(StartConfiguration.resolve(provider: own, passwordReference: Data([7]),
                                                               serverAddress: endpoint, username: username) {
            read += 1
            return [mirror]
        })
        XCTAssertFalse(fromOwn.fromMirror)
        XCTAssertEqual(fromOwn.credential, Data([7]), "the configuration's passwordReference first")
        XCTAssertEqual(read, 0, "the mirror is not read when the configuration is whole")

        for stripped in [nil, [TunnelConfiguration.credentialKey: Data([8])] as [String: Any]] {
            let fromMirror = try XCTUnwrap(StartConfiguration.resolve(provider: stripped, passwordReference: Data([2]),
                                                                      serverAddress: endpoint, username: username) { [mirror] })
            XCTAssertTrue(fromMirror.fromMirror)
            XCTAssertEqual(fromMirror.credential, Data([2]))
            XCTAssertEqual(fromMirror.values[TunnelConfiguration.profileKey] as? Data, profile)
            XCTAssertEqual(fromMirror.values[TunnelConfiguration.automaticFallbackKey] as? Bool, true)
            XCTAssertEqual(Set(fromMirror.values.keys).count, 4, "profile, credential, fallback, notifications; no mailbox key or 例外规则")
        }

        // R1: a planted mirror is ignored, and with no matching one the start has no configuration.
        var plantedPin = mirror
        plantedPin.profile = try JSONEncoder().encode(try VPNProfile(host: "203.0.113.7", transport: .hy2, certificatePin: String(repeating: "a", count: 64)))
        var plantedServer = mirror
        plantedServer.profile = try JSONEncoder().encode(try VPNProfile(host: "198.51.100.9", transport: .hy2))
        var plantedCredential = mirror
        plantedCredential.credential = Data([66])
        for planted in [plantedPin, plantedServer, plantedCredential] {
            XCTAssertNil(StartConfiguration.resolve(provider: nil, passwordReference: Data([2]), serverAddress: endpoint,
                                                    username: username) { [planted] })
        }
        XCTAssertNil(StartConfiguration.resolve(provider: nil, passwordReference: Data([2]), serverAddress: nil,
                                                username: username) { [mirror] }, "no server address: no mirror")
        // Every candidate is checked, not just the first.
        let chosen = try XCTUnwrap(StartConfiguration.resolve(provider: nil, passwordReference: Data([2]),
                                                              serverAddress: endpoint, username: username) {
            [plantedPin, plantedCredential, mirror]
        })
        XCTAssertEqual(chosen.values[TunnelConfiguration.profileKey] as? Data, profile)
        XCTAssertNil(StartConfiguration.resolve(provider: nil, passwordReference: nil, serverAddress: nil, username: nil) { [] })

        let data = try XCTUnwrap(mirror.encoded)
        XCTAssertEqual(ConfigurationMirror.decode(data), mirror)
        XCTAssertNil(ConfigurationMirror.decode(Data(count: ConfigurationMirror.maxBytes + 1)))
        var single = mirror
        single.alternateProfile = Data([3])
        XCTAssertNil(single.values[TunnelConfiguration.alternateProfileKey], "an alternate only with its credential")
        XCTAssertNotEqual(single.username, mirror.username, "the digest covers the alternate profile")

        // Erased with the configuration: 删除配置和密钥 and a launch that finds no configuration.
        var root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while !FileManager.default.fileExists(atPath: root.appendingPathComponent("ios/App").path) {
            guard root.pathComponents.count > 1 else { throw XCTSkip("sources not found") }
            root.deleteLastPathComponent()
        }
        let source = try String(contentsOf: root.appendingPathComponent("ios/App/VPNController.swift"), encoding: .utf8)
        XCTAssertEqual(source.components(separatedBy: "ConfigurationMirrorKeychain.removeAll()").count - 1, 3,
                       "删除配置和密钥, a launch without configuration, and a removed Hysteria 2 configuration")
    }

    /// 诊断 says when the tunnel's last start read the keychain mirror.
    func testMirrorUseIsShown() {
        XCTAssertNil(row(DiagnosticsDocument.make(facts()), 3, "配置来源"))
        var record = LastStopRecord(event: .connected, at: Date(timeIntervalSince1970: 0))
        record.fromMirror = true
        var f = facts()
        f.lastStop = record
        XCTAssertEqual(row(DiagnosticsDocument.make(f), 3, "配置来源")?.value, "隧道从钥匙串读取了配置（重签名兼容）")
        XCTAssertNotNil(row(DiagnosticsDocument.make(f), 3, "上次结束"), "the ending still shows")
    }
}
