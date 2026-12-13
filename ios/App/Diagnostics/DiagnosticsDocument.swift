import Foundation

// What 诊断与安全 › 诊断 shows and what 「复制诊断信息」 copies (RESEARCH7-ipc-verdict §5): the
// verdict, then blocks A (signatures), B (message outcomes), C (tunnel and configuration) and D
// (the statistics mailbox, SPEC8-mailbox, which stands in for the extension heartbeat). One
// builder makes both, so the copied text is the screen, masked the same way. Pure values,
// Foundation only.
//
// Privacy: team identifiers are masked everywhere (`IdentifierMask`); the facts carry no host,
// address, key, profile name or device identifier, so none can appear.

/// Everything 诊断 shows, as plain values. `DiagnosticsModel` gathers it.
struct DiagnosticsFacts: Sendable {
    struct Revisions: Equatable, Sendable {
        var notifyAcknowledged: UInt64
        var notifyCurrent: UInt64
        var exemptionsAcknowledged: UInt64
        var exemptionsCurrent: UInt64
        /// A tunnel is connected, so an extension could acknowledge. Without one, the revisions
        /// written into the saved configuration (`*Saved`) are what the next connection starts from.
        var tunnelConnected = true
        var notifySaved: UInt64 = 0
        var exemptionsSaved: UInt64 = 0
    }

    /// One configuration `loadAllFromPreferences` returned.
    struct Configuration: Equatable, Sendable {
        var isCuven: Bool
        var isEnabled: Bool
        var isOnDemandEnabled: Bool
        var status: String
        /// The configuration the app uses (★).
        var inUse: Bool
    }

    /// The configuration in use and its connection.
    struct Connection: Equatable, Sendable {
        var status: String
        /// Seconds since `connectedDate`; nil while not connected.
        var connectedSeconds: Int?
        /// `fetchLastDisconnectError`, domain and code only.
        var lastDisconnect: ErrorCode?
        var providerBundleIdentifier: String?
        var includeAllNetworks: Bool?
        var enforceRoutes: Bool?
        var onDemand: Bool?
        /// The configuration routes device communication (AirPlay, CarPlay) through the tunnel.
        var deviceCommunication: Bool? = nil
    }

    /// Block D: the statistics mailbox in this app process.
    struct MailboxState: Equatable, Sendable {
        /// The saved configuration holds the key K.
        var keyConfigured: Bool
        /// K was saved after the running tunnel started, so the extension does not have it yet.
        var keyAwaitsReconnect = false
        var tally = MailboxTally()
    }

    enum Ping: Equatable, Sendable {
        /// Not sent: the tunnel was not connected when the page opened.
        case notSent
        case answered(ExtensionPing)
        /// No ping reply: how the request ended. An extension older than `cuven.ping` answers nil.
        case unanswered(ProviderOutcomeClass)
    }

    var app: BundleSigning
    /// nil when no packet tunnel extension was found in PlugIns.
    var appex: BundleSigning?
    /// The keychain access group of the saved credential; nil when unknown.
    var credentialGroup: String?
    var ledger: MessageLedger
    /// Seconds since the app process started.
    var uptime: TimeInterval
    var revisions: Revisions
    var ping: Ping
    var connection: Connection
    /// nil when `loadAllFromPreferences` failed.
    var configurations: [Configuration]?
    var runtimeProviderIdentifier: String
    /// The runtime identifier came from PlugIns, not from the fallback.
    var providerIdentifierDiscovered: Bool
    /// `{CFBundleShortVersionString} ({CFBundleVersion}) · 提交 {commit}` (`AppVersionText`).
    var appVersion: String
    var now: Date
    var mailbox = MailboxState(keyConfigured: false)
    /// How the saved profile names its server on a TLS carrier (DESIGN19 FP-3); nil without one.
    var serverName: ServerName? = nil
    /// How the tunnel's HTTPS/3 carriers sent their envelopes over this tunnel session (cumulative
    /// across reconnects), from one statistics reply; nil on another carrier, while the counters are
    /// unknown, or with no reply.
    var http3Packets: TunnelStatsSnapshot.HTTP3Packets? = nil
    /// The core's IP-freeze mark from the same reply; shown only while true.
    var serverIPLikelyBlocked = false
    /// 监控's key-exchange rows (TLS group, envelope, WireGuard) from the same reply; nil while not
    /// connected or without a reply.
    var keyExchange: [KeyExchangeRows.Row]? = nil
    /// 监控's Cuven Rome rows (carrier, 0-RTT, resumption counters) from the same reply; empty for
    /// other transports.
    var rome: [RomeSessionRows.Row] = []
    /// How the system's DNS leaves the device, from the same reply.
    var dnsPath: TunnelDNSPath? = nil
    /// The extension's record of how the last start or session ended (LastStopRecord), with whether a
    /// tunnel runs now.
    var lastStop: LastStopRecord? = nil
    /// The core's last recovered panic from the stats reply; shown only when present.
    var corePanic: String? = nil
    /// The minute the extension first read that report (minutes since 1970).
    var corePanicMinute: Int64? = nil
    var tunnelRunning = false
    /// A re-signed install whose tunnel runs from the keychain mirror: the app read its configuration
    /// from the mirror, or the extension's 「上次结束」 record says this start did.
    var reSigned = false
    /// K is in the verified version 2 mirror, the app's source of K on a re-signed install.
    var mirrorKeyBound = false
    /// What the running session reported through the statistics mailbox on this refresh (its settings
    /// revisions and mirror binding); nil without such a snapshot.
    var running: TunnelStatsSnapshot.Running? = nil
    /// The mailbox delivered a snapshot on this refresh.
    var mailboxDelivered = false
    /// TunnelCrack LocalNet: the running tunnel lets local traffic bypass on a routable "LAN".
    var localNetworkExposed = false
    /// A 2-in-1 server's protocol state from the same reply; nil for one protocol or without a reply.
    var protocolSwitch: ProtocolSwitch.State? = nil

    /// 「数据报 38,120 · 数据流 1,234（3.1%）· 丢弃 5」: counts only. The stream share is of the envelopes
    /// sent either way. No mark: there is no agreed threshold yet.
    static func http3PacketsText(_ packets: TunnelStatsSnapshot.HTTP3Packets) -> String {
        let total = packets.datagrams + packets.capsules
        let share = total > 0 ? (Double(packets.capsules) / Double(total) * 1000).rounded() / 10 : 0
        var text = "数据报 \(grouped(packets.datagrams)) · 数据流 \(grouped(packets.capsules))（\(String(format: "%.1f", share))%）· 丢弃 \(grouped(packets.drops))"
        // hs's split envelopes (option C): shown only once some were sent, received or left incomplete.
        let sent = packets.splitSent ?? 0, received = packets.splitReceived ?? 0
        if sent > 0 || received > 0 { text += " · 拆分 发出 \(grouped(sent)) / 收到 \(grouped(received))" }
        if let incomplete = packets.splitIncomplete, incomplete > 0 { text += " · 拆分未拼合 \(grouped(incomplete))" }
        return text
    }

    /// 1234567 → 「1,234,567」, whatever the locale.
    static func grouped(_ value: Int64) -> String {
        let digits = String(value.magnitude)
        var out = ""
        for (index, digit) in digits.enumerated() {
            if index > 0, (digits.count - index) % 3 == 0 { out.append(",") }
            out.append(digit)
        }
        return value < 0 ? "-" + out : out
    }

    /// FP-3: a server reached by bare IP with a certificate pin and no TLS server name (SNI) is
    /// easier to identify than one behind a domain; the owner chose to recommend a domain relay and
    /// warn on bare IP (DESIGN19 Q6).
    enum ServerName: Equatable, Sendable {
        /// A domain is sent as SNI.
        case domain
        /// Bare IP + pin, no SNI.
        case bareIP
        /// No TLS carrier (raw UDP): the question does not arise.
        case notApplicable

        static func of(_ profile: VPNProfile) -> ServerName {
            guard profile.transport == .hy2 || profile.https3Camouflage else { return .notApplicable }
            // The core sends serverName when set (an IP literal sends no SNI), the host otherwise.
            if let name = profile.serverName, !name.isEmpty { return VPNProfile.isIP(name) ? .bareIP : .domain }
            return VPNProfile.isIP(profile.host) ? .bareIP : .domain
        }
    }
}

/// The app's version as 诊断 and its copies show it: 「0.2.1 (123) · 提交 1a2b3c4d5e6f」, with the
/// commit the build was made from (Info.plist `CuvenCommit`, set by CI; the first 12 hex digits),
/// or 「提交 未知」 when the key is missing, "unknown" or not a commit. Read from the bundle, never stored.
enum AppVersionText {
    static let commitKey = "CuvenCommit"

    static func make(_ info: [String: Any]?) -> String {
        let version = info?["CFBundleShortVersionString"] as? String ?? "—"
        var text = version
        if let build = info?["CFBundleVersion"] as? String, !build.isEmpty { text += " (\(build))" }
        return text + " · 提交 " + commit(info?[commitKey] as? String)
    }

    /// The first 12 hex digits of `value`, or 「未知」.
    static func commit(_ value: String?) -> String {
        guard let value = value?.trimmingCharacters(in: .whitespaces).lowercased(), value.count >= 12,
              value.allSatisfy({ $0.isHexDigit && $0.isASCII }) else { return "未知" }
        return String(value.prefix(12))
    }
}

struct DiagnosticsDocument: Equatable, Sendable {
    struct Row: Equatable, Sendable {
        enum Mark: String, Equatable, Sendable {
            case pass = "✓"
            case fail = "✗"
            case warn = "⚠"

            /// What VoiceOver says for the mark, which it would read by its Unicode name or not at all.
            var spoken: String {
                switch self {
                case .pass: "通过"
                case .fail: "未通过"
                case .warn: "注意"
                }
            }
        }

        var key: String
        var value: String
        var mark: Mark?
        var footnote: String?

        /// The value as shown: the mark first, so it never depends on color.
        var shownValue: String { mark.map { "\($0.rawValue) \(value)" } ?? value }

        /// The row as VoiceOver reads it: key, the mark as a word, value and footnote.
        var spokenText: String {
            ([key] + (mark.map { [$0.spoken] } ?? []) + [value] + (footnote.map { [$0] } ?? [])).joined(separator: "，")
        }
    }

    struct Section: Equatable, Sendable {
        var title: String
        var rows: [Row]
    }

    var verdict: DiagnosticsVerdict
    var sections: [Section]
    /// Added to the verdict line: under rule 2, once the mailbox delivered statistics.
    var verdictNote: String?
    /// 「应用版本」 as the copied text's first line, so a pasted report names its build.
    var appVersion: String = ""
    /// Copied after the sections only (the core's panic frames), never shown.
    var appendix: String? = nil

    /// The verdict line as shown and copied.
    var verdictLine: String {
        verdictNote.map { verdict.line + $0 } ?? verdict.line
    }

    /// Under rule 2: 监控 reads its statistics through the mailbox although messages are refused.
    static let mailboxNote = "统计已改用钥匙串中转。"

    static func make(_ facts: DiagnosticsFacts) -> DiagnosticsDocument {
        let mask = IdentifierMask(
            signatures: [facts.app] + (facts.appex.map { [$0] } ?? []),
            extra: facts.credentialGroup.map { [$0] } ?? []
        )
        let verdict = DiagnosticsVerdict.make(verdictInputs(facts))
        var sections = [
            Section(title: "A. 应用签名", rows: signingRows(facts.app, facts: facts, isApp: true)),
            Section(title: "A. 隧道扩展签名", rows: facts.appex.map { signingRows($0, facts: facts, isApp: false) }
                ?? [Row(key: "隧道扩展", value: "未在 PlugIns 中找到", mark: .fail)]),
            Section(title: "B. 消息（本次运行，只在内存中）", rows: messageRows(facts)),
            Section(title: "C. 隧道与配置", rows: connectionRows(facts)),
            Section(title: "D. 扩展心跳（统计中转）", rows: mailboxRows(facts)),
        ]
        for index in sections.indices {
            sections[index].rows = sections[index].rows.map { row in
                Row(key: row.key, value: mask.apply(row.value), mark: row.mark, footnote: row.footnote.map(mask.apply))
            }
        }
        let note = verdict.rule == 2 && facts.mailbox.tally.accepted > 0 ? mailboxNote : nil
        return DiagnosticsDocument(verdict: verdict, sections: sections, verdictNote: note, appVersion: facts.appVersion,
                                   appendix: facts.corePanic.map { "【隧道核心内部错误】\n" + $0 })
    }

    /// The core panic report's entry point: its first line up to 「: 」 (crash.Report: "where: value").
    static func panicWhere(_ report: String) -> String {
        let first = report.split(separator: "\n", maxSplits: 1).first.map(String.init) ?? report
        return first.components(separatedBy: ": ").first ?? first
    }

    /// 「12月7日 15:04」 in the device's time zone.
    static func minuteText(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.dateFormat = "M月d日 HH:mm"
        return formatter.string(from: date)
    }

    /// The text 「复制诊断信息」 copies: the same lines as the screen, masked the same way.
    var text: String {
        var lines = ["Cuven Solomon 诊断"]
        if !appVersion.isEmpty { lines.append("应用版本：\(appVersion)") }
        lines.append("结论：\(verdictLine)" + (verdict.rule.map { "（规则 \($0)）" } ?? ""))
        for section in sections {
            lines.append("")
            lines.append("【\(section.title)】")
            for row in section.rows {
                lines.append("\(row.key)：\(row.shownValue)" + (row.footnote.map { "（\($0)）" } ?? ""))
            }
        }
        if let appendix {
            lines.append("")
            lines.append(appendix)
        }
        return lines.joined(separator: "\n")
    }

    // MARK: Verdict

    static func verdictInputs(_ facts: DiagnosticsFacts) -> DiagnosticsVerdict.Inputs {
        let status = facts.app.signature.status
        return DiagnosticsVerdict.Inputs(
            appSignatureProblem: status == .ok ? nil : status.title,
            passesGate: facts.app.passesGate,
            allowsProviderIPC: facts.app.allowsProviderIPC,
            messages: facts.ledger.evidence,
            configurationConflict: configurationConflict(facts),
            sharedApplicationIdentifier: sharedApplicationIdentifier(facts),
            reSignedConnected: facts.reSigned && facts.tunnelRunning
        )
    }

    /// The app and the extension carry one application-identifier, and every configuration iOS
    /// returns lacks both the provider and the profile (诊断 shows each as 「其他」).
    static func sharedApplicationIdentifier(_ facts: DiagnosticsFacts) -> Bool {
        guard let app = facts.app.signature.entitlements?.applicationIdentifier,
              app == facts.appex?.signature.entitlements?.applicationIdentifier,
              let configurations = facts.configurations, !configurations.isEmpty else { return false }
        return configurations.allSatisfy { !$0.isCuven }
    }

    /// C2 > 1, or the configuration in use names another extension; nil while unknown.
    static func configurationConflict(_ facts: DiagnosticsFacts) -> Bool? {
        if let provider = facts.connection.providerBundleIdentifier, provider != facts.runtimeProviderIdentifier {
            return true
        }
        guard let configurations = facts.configurations else { return nil }
        return configurations.count > 1
    }

    // MARK: A. Signatures

    private static func signingRows(_ signing: BundleSigning, facts: DiagnosticsFacts, isApp: Bool) -> [Row] {
        let signature = signing.signature
        let read = signature.status == .ok
        var rows: [Row] = []

        // A1
        if isApp {
            rows.append(Row(key: "标识符", value: signing.bundleIdentifier ?? "—"))
        } else {
            let parent = facts.app.bundleIdentifier
            let child = signing.bundleIdentifier.flatMap { id in parent.map { id.hasPrefix($0 + ".") } }
            rows.append(Row(key: "标识符", value: signing.bundleIdentifier ?? "—",
                            mark: child.map { $0 ? .pass : .fail },
                            footnote: child == false ? "应为主应用标识符加 . 和后缀" : nil))
        }
        // A2
        let differs = signature.identifier != nil && signing.bundleIdentifier != nil
            && signature.identifier != signing.bundleIdentifier
        rows.append(Row(key: "签名标识符", value: signature.identifier ?? "—", mark: differs ? .warn : nil,
                        footnote: differs ? "与标识符不同" : nil))
        // A3
        rows.append(Row(key: "App ID", value: signing.applicationIdentifier.map(IdentifierMask.prefixed) ?? "—",
                        footnote: read && signing.applicationIdentifier == nil ? "签名中没有 application-identifier" : nil))
        // A4, the decisive check, for the app only.
        if isApp {
            if read {
                rows.append(Row(key: "通信检查",
                                value: signing.passesGate ? "App ID 以签名标识符开头" : "App ID 不以签名标识符开头",
                                mark: signing.passesGate ? .pass : .fail))
            } else {
                rows.append(Row(key: "通信检查", value: "—", footnote: "签名无法读取"))
            }
        }
        // A5
        // Unknown (「—」) without parsed entitlements; 「无」 when they lack the key.
        let absent = read ? "无" : "—"
        let values = signature.entitlements?.networkExtension
        rows.append(Row(key: "Network Extensions",
                        value: values.map { $0.isEmpty ? absent : $0.joined(separator: "、") } ?? absent,
                        mark: read ? (signing.allowsProviderIPC ? .pass : .fail) : nil))
        // A6
        rows.append(Row(key: "团队", value: signing.team.map(IdentifierMask.team) ?? "—", mark: teamsMark(facts),
                        footnote: isApp ? "与扩展和凭据所在钥匙串组的团队比较" : nil))
        // A7
        let groups = signature.entitlements?.keychainAccessGroups
        let literalWildcard = groups?.contains { $0.contains("*") } == true
        var groupNotes: [String] = []
        if literalWildcard { groupNotes.append("含字面 *，其他用同一授权签名的应用也能读取") }
        if isApp { groupNotes.append("凭据所在组：" + (facts.credentialGroup.map(IdentifierMask.prefixed) ?? "—")) }
        rows.append(Row(key: "钥匙串组",
                        value: groups.map { $0.isEmpty ? absent : $0.map(IdentifierMask.prefixed).joined(separator: "、") } ?? absent,
                        mark: literalWildcard ? .warn : nil,
                        footnote: groupNotes.isEmpty ? nil : groupNotes.joined(separator: "；")))
        // A8
        rows.append(profileRow(signing, now: facts.now))
        // A9
        rows.append(Row(key: "签名解析", value: signature.status.title, mark: read ? .pass : .fail))
        return rows
    }

    /// ✓ when the app's team, the extension's and the credential group's prefix agree.
    private static func teamsMark(_ facts: DiagnosticsFacts) -> Row.Mark? {
        let known = [facts.app.team, facts.appex?.team, facts.credentialGroup.flatMap(SigningCheck.prefix(of:))]
            .compactMap { $0 }
        guard known.count >= 2 else { return nil }
        return Set(known).count == 1 ? .pass : .fail
    }

    private static func profileRow(_ signing: BundleSigning, now: Date) -> Row {
        switch signing.profile {
        case .missing:
            return Row(key: "描述文件", value: "未找到")
        case .unreadable:
            return Row(key: "描述文件", value: "无法读取", mark: .warn)
        case .profile(let profile):
            let covers = signing.bundleIdentifier.map { profile.covers(bundleIdentifier: $0) } ?? false
            var notes = [profile.kind.title]
            var mark: Row.Mark = covers ? .pass : .fail
            if let expiration = profile.expiration {
                notes.append("\(day(expiration)) 到期")
                if expiration < now {
                    notes.append("已过期")
                    mark = .fail
                }
            }
            if !covers { notes.append("App ID 不包含标识符") }
            return Row(key: "描述文件", value: profile.applicationIdentifier.map(IdentifierMask.prefixed) ?? "—",
                       mark: mark, footnote: notes.joined(separator: " · "))
        }
    }

    // MARK: B. Messages

    /// The kinds listed with a row of counts each, in this order; `other` only once something was
    /// sent. Ping has its own row (`pingRow`), which carries its counts.
    static let listedKinds: [ProviderMessageKind] = [.stats, .probe, .activeTransport, .notify, .exemptSettings, .capture]

    private static func messageRows(_ facts: DiagnosticsFacts) -> [Row] {
        let reSigned = facts.reSigned && facts.tunnelRunning
        var rows = [reSigned ? reSignedRow("ping", facts.ledger.tally(.ping), delivered: facts.mailboxDelivered)
            : pingRow(facts)]
        let ledger = facts.ledger
        var kinds = listedKinds
        if ledger.tally(.other).sent > 0 { kinds.append(.other) }
        for kind in kinds {
            if reSigned {
                // 监控 and 当前协议 come through the mailbox's snapshot; the rest wait for a reconnect.
                let viaMailbox = facts.mailboxDelivered && (kind == .stats || kind == .activeTransport)
                rows.append(reSignedRow(kind.title, ledger.tally(kind), delivered: viaMailbox))
            } else {
                rows.append(tallyRow(kind.title, ledger.tally(kind)))
            }
        }
        if let first = ledger.first {
            rows.append(Row(key: "本次运行的首个结果",
                            value: "\(first.kind.title) · \(first.outcome.title) · \(first.millis) ms",
                            footnote: "启动后 \(duration(first.sinceLaunch))；应用已运行 \(duration(facts.uptime))"))
        } else {
            rows.append(Row(key: "本次运行的首个结果", value: "—",
                            footnote: "VPN 连接期间还没有发出消息；应用已运行 \(duration(facts.uptime))"))
        }
        let revisions = facts.revisions
        if reSigned {
            rows.append(reSignedRevisionRow("通知设置版本", running: facts.running?.notifications,
                                            current: revisions.notifyCurrent))
            rows.append(reSignedRevisionRow("例外规则版本", running: facts.running?.exemptions,
                                            current: revisions.exemptionsCurrent))
            return rows
        }
        rows.append(revisionRow("通知设置版本", acknowledged: revisions.notifyAcknowledged, current: revisions.notifyCurrent,
                                saved: revisions.notifySaved, connected: revisions.tunnelConnected))
        rows.append(revisionRow("例外规则版本", acknowledged: revisions.exemptionsAcknowledged,
                                current: revisions.exemptionsCurrent, saved: revisions.exemptionsSaved,
                                connected: revisions.tunnelConnected))
        return rows
    }

    /// Re-sign mode: a message kind is 「经统计中转 ✓」 when the mailbox delivered what it asks for,
    /// otherwise its refusal is expected (⚠ 「预期（重签名）」), never ✗.
    private static func reSignedRow(_ title: String, _ tally: MessageTally, delivered: Bool) -> Row {
        let counts = tallySummary(tally).map { [$0.value] + $0.notes } ?? []
        if delivered {
            return Row(key: title, value: "经统计中转", mark: .pass,
                       footnote: (["iOS 拒收消息（重签名）"] + counts).joined(separator: "；"))
        }
        guard tally.sent > 0 else { return Row(key: title, value: "未发送") }
        let failing = tally.replies == 0 && tally.late == 0
        return Row(key: title, value: failing ? "预期（重签名）" : counts.first ?? "—", mark: failing ? .warn : .pass,
                   footnote: failing ? counts.joined(separator: "；") : nil)
    }

    /// Re-sign mode: the revision the running session started with (through the mailbox) against
    /// the app's: 「已确认」 or 「重新连接后生效」.
    private static func reSignedRevisionRow(_ key: String, running: UInt64?, current: UInt64) -> Row {
        if current == 0 { return Row(key: key, value: "未设置") }
        guard let running else {
            return Row(key: key, value: "—", footnote: "打开「连接详情」后经统计中转确认")
        }
        if running >= current { return Row(key: key, value: "已确认（经统计中转）", mark: .pass) }
        return Row(key: key, value: "重新连接后生效", mark: .warn, footnote: "重签名模式下，改动在重新连接后生效")
    }

    /// The one ping row: the latest answer, with this run's ping counts in the footnote.
    private static func pingRow(_ facts: DiagnosticsFacts) -> Row {
        var row = pingAnswerRow(facts)
        let counts = tallySummary(facts.ledger.tally(.ping))
        let notes = (row.footnote.map { [$0] } ?? []) + (counts.map { [$0.value] + $0.notes } ?? [])
        row.footnote = notes.isEmpty ? nil : notes.joined(separator: "；")
        return row
    }

    private static func pingAnswerRow(_ facts: DiagnosticsFacts) -> Row {
        switch facts.ping {
        case .notSent:
            return Row(key: "ping", value: "未发送", footnote: "VPN 连接后打开此页时发送")
        case .answered(let ping):
            let same = ping.build == facts.app.build
            return Row(key: "ping", value: "扩展 \(ping.build) · 进程 \(ping.process) · \(boardTitle(ping.board))",
                       mark: same ? .pass : .warn, footnote: same ? nil : "扩展版本与应用不同")
        case .unanswered(.nilReply):
            // An extension older than ping answers nil while it answers the rest; when nothing
            // answers, the verdict names the cause and an old extension is not offered as one.
            let othersAnswered = facts.ledger.evidence.replies + facts.ledger.evidence.late > 0
            return Row(key: "ping", value: "扩展未回复 ping",
                       footnote: othersAnswered ? "早于此版本的扩展不认识 ping" : "其他消息也没有回复，见页首结论")
        case .unanswered(.reply):
            return Row(key: "ping", value: "无法识别 ping 的回复", mark: .warn)
        case .unanswered(let outcome):
            return Row(key: "ping", value: "扩展未回复 ping（\(outcome.title)）")
        }
    }

    private static func boardTitle(_ board: ExtensionPing.Board) -> String {
        switch board {
        case .none: "没有会话"
        case .starting: "会话未就绪"
        case .ready: "会话已就绪"
        }
    }

    /// 「发送 n」 and every nonzero outcome; latencies and the send error under it.
    static func tallyRow(_ title: String, _ tally: MessageTally) -> Row {
        guard let summary = tallySummary(tally) else { return Row(key: title, value: "未发送") }
        let failing = tally.replies == 0 && tally.late == 0 && tally.sent > tally.noSession
        return Row(key: title, value: summary.value,
                   mark: tally.replies > 0 ? .pass : (failing ? .fail : nil),
                   footnote: summary.notes.isEmpty ? nil : summary.notes.joined(separator: "；"))
    }

    /// The counts (「发送 n · nil n …」) and the notes on latency and the send error; nil when
    /// nothing was sent.
    private static func tallySummary(_ tally: MessageTally) -> (value: String, notes: [String])? {
        guard tally.sent > 0 else { return nil }
        var parts = ["发送 \(tally.sent)"]
        let counts: [(String, Int)] = [
            ("回复", tally.replies), ("nil", tally.nils), ("空数据", tally.empties), ("超时", tally.timeouts),
            ("发送失败", tally.sendFailures), ("无会话", tally.noSession), ("迟到回复", tally.late),
        ]
        for (name, count) in counts where count > 0 {
            parts.append("\(name) \(count)")
        }
        var notes: [String] = []
        if let last = tally.lastNilMillis, let median = tally.medianNilMillis {
            notes.append("到 nil 最近 \(last) ms，中位 \(median) ms")
        }
        if let last = tally.lastReplyMillis, let median = tally.medianReplyMillis {
            notes.append("到回复最近 \(last) ms，中位 \(median) ms")
        }
        if let failure = tally.lastSendFailure {
            notes.append("发送失败 \(failure.text)")
        }
        return (parts.joined(separator: " · "), notes)
    }

    private static func revisionRow(_ key: String, acknowledged: UInt64, current: UInt64, saved: UInt64, connected: Bool) -> Row {
        if current == 0 { return Row(key: key, value: "未设置") }
        if acknowledged >= current { return Row(key: key, value: "扩展已确认当前版本", mark: .pass) }
        if !connected {
            // No extension runs that could confirm anything.
            if saved >= current { return Row(key: key, value: "VPN 未连接 · 已写入配置") }
            return Row(key: key, value: "VPN 未连接 · 尚未写入配置", mark: .warn, footnote: "断开状态下会自动写入")
        }
        if acknowledged == 0 {
            return Row(key: key, value: "扩展未确认", mark: .warn, footnote: "随配置在下次连接时生效")
        }
        return Row(key: key, value: "扩展确认的是较早版本", mark: .warn)
    }

    // MARK: C. Tunnel and configuration

    private static func connectionRows(_ facts: DiagnosticsFacts) -> [Row] {
        let connection = facts.connection
        var rows = [
            Row(key: "隧道状态", value: connection.status,
                footnote: connection.connectedSeconds.map { "已连接 \(duration(TimeInterval($0)))" }),
            Row(key: "上次断开原因", value: connection.lastDisconnect?.text ?? "无"),
        ]
        if let configurations = facts.configurations {
            rows.append(Row(key: "配置数量", value: "\(configurations.count)",
                            mark: configurations.count > 1 ? .warn : nil,
                            footnote: configurations.count > 1 ? "只应有一个；断开 VPN 后点「连接」时删除多余的" : nil))
            for (index, configuration) in configurations.enumerated() {
                let parts = [
                    configuration.inUse ? "★ 正在使用" : nil,
                    configuration.isCuven ? "Cuven Solomon" : "其他",
                    configuration.isEnabled ? "已启用" : "未启用",
                    configuration.isOnDemandEnabled ? "按需连接开" : "按需连接关",
                    configuration.status,
                ].compactMap { $0 }
                rows.append(Row(key: "配置 \(index + 1)", value: parts.joined(separator: " · ")))
            }
        } else {
            rows.append(Row(key: "配置数量", value: "无法读取", mark: .warn))
        }
        rows.append(Row(key: "扩展标识符", value: facts.runtimeProviderIdentifier,
                        mark: facts.providerIdentifierDiscovered ? .pass : .warn,
                        footnote: facts.providerIdentifierDiscovered ? "从 PlugIns 读取" : "PlugIns 中没有找到，按应用标识符推断"))
        if let provider = connection.providerBundleIdentifier {
            let matches = provider == facts.runtimeProviderIdentifier
            rows.append(Row(key: "配置中的扩展", value: provider, mark: matches ? .pass : .fail,
                            footnote: matches ? nil : "与本应用的扩展不同；断开 VPN 后点「连接」时更正"))
        } else if facts.reSigned {
            rows.append(Row(key: "配置中的扩展", value: "—（iOS 未保存，重签名所致）", mark: .warn))
        } else {
            rows.append(Row(key: "配置中的扩展", value: "—", footnote: "尚未保存配置"))
        }
        switch facts.serverName {
        case .bareIP:
            rows.append(Row(key: "服务器名称", value: "仅 IP 地址（无 SNI）", mark: .warn,
                            footnote: "直接用 IP 地址和自签名证书指纹连接、不发送域名，这是备用方式，更容易被识别：普通网页几乎都发送域名，连到一台服务器 IP、不带域名的 TLS 或 QUIC 握手，一条简单规则就能把它挑出来并封锁该 IP。默认应使用你自己的域名：在服务器上重新运行一键部署脚本并加 --domain 你的域名（以及伪装站点）；没有域名时可加 --auto-domain，使用免费的 A-B-C-D.sslip.io 名称。IP 地址方式仍可继续使用。"))
        case .domain:
            rows.append(Row(key: "服务器名称", value: "域名（发送 SNI）", mark: .pass))
        case .notApplicable, nil:
            break
        }
        for exchange in facts.keyExchange ?? [] {
            rows.append(Row(key: exchange.title, value: exchange.value))
        }
        // iOS's own DNS over HTTPS: its TLS key exchange is not visible to the app or the extension.
        if facts.dnsPath == .osDoH {
            rows.append(Row(key: "DNS 密钥交换", value: "由 iOS 决定（不可见）"))
        }
        if let state = facts.protocolSwitch {
            let active = state.activeTransport?.title ?? "—"
            if state.otherReady == false {
                rows.append(Row(key: "协议切换", value: "当前 \(active) · 另一协议暂不可用", mark: .warn,
                                footnote: ProtocolSwitch.unavailableReason))
            } else if let draining = state.drainingTransport {
                rows.append(Row(key: "协议切换", value: "当前 \(active) · \(draining.title) 上的连接正在结束"))
            } else {
                rows.append(Row(key: "协议切换", value: "当前 \(active) · 可切换", mark: .pass,
                                footnote: state.lastError.isEmpty ? nil : "上次切换未完成"))
            }
        }
        if facts.localNetworkExposed {
            rows.append(Row(key: "局域网", value: "使用公网地址，局域网流量可能绕过 VPN", mark: .warn,
                            footnote: "当前网络把公网地址段当作局域网。应用打开时会改为让局域网流量也经过 VPN，并重新连接一次"))
        }
        if facts.serverIPLikelyBlocked {
            rows.append(Row(key: "服务器 IP", value: "可能已被封锁", mark: .warn,
                            footnote: "连接多次在收到少量数据后中断。可在服务器上更换 IP 或使用其他服务器。"))
        }
        if let packets = facts.http3Packets {
            rows.append(Row(key: "HTTP/3 报文（本次连接）", value: DiagnosticsFacts.http3PacketsText(packets)))
        }
        for row in facts.rome {
            rows.append(Row(key: row.title, value: row.value, footnote: row.footnote))
        }
        rows.append(Row(key: "路由", value: [
            "全部网络 \(onOff(connection.includeAllNetworks))",
            "强制路由 \(onOff(connection.enforceRoutes))",
            "按需连接 \(onOff(connection.onDemand))",
        ].joined(separator: " · ") + (connection.deviceCommunication.map { " · 设备通信 \($0 ? "经隧道" : "可绕过")" } ?? "")))
        if let panic = facts.corePanic {
            // The frames go only into the copied text (`appendix`).
            let time = facts.corePanicMinute.map { Self.minuteText(Date(timeIntervalSince1970: TimeInterval($0) * 60)) }
            rows.append(Row(key: "上次结束", value: "内部错误（已自动重连）· "
                                + ([Self.panicWhere(panic)] + (time.map { [$0] } ?? [])).joined(separator: " · "), mark: .warn,
                            footnote: "复制诊断信息时附上错误位置"))
        }
        if facts.lastStop?.fromMirror == true || facts.running?.mirror != nil {
            let full = facts.running?.mirror == "v2"
            rows.append(Row(key: "配置来源", value: "隧道从钥匙串读取了配置（重签名兼容）", mark: .warn,
                            footnote: full || facts.running == nil
                                ? "iOS 交给隧道的 VPN 配置缺少应用保存的内容；连接详情、当前协议和通知确认经统计中转，例外规则在重新连接后生效"
                                : "这次连接读取的是旧版副本，没有统计中转密钥和例外规则；重新连接一次后可用"))
        }
        if facts.corePanic == nil, let record = facts.lastStop,
           let text = record.text(tunnelRunning: facts.tunnelRunning, time: Self.minuteText(record.date)) {
            rows.append(Row(key: "上次结束", value: text, mark: record.event == .starting ? .warn : nil))
        }
        rows.append(Row(key: "应用版本", value: facts.appVersion))
        let appexBuild = facts.appex?.build
        let sameBuild = appexBuild != nil && appexBuild == facts.app.build && facts.appex?.commit == facts.app.commit
        let appexText = appexBuild.map { "\($0) · 提交 \(AppVersionText.commit(facts.appex?.commit))" }
        rows.append(Row(key: "扩展包版本", value: appexText ?? "—", mark: appexBuild == nil ? nil : (sameBuild ? .pass : .warn),
                        footnote: appexBuild != nil && !sameBuild ? "与应用不同" : nil))
        return rows
    }

    // MARK: D. The statistics mailbox

    /// Whether K is in the configuration, then (once 监控 used the mailbox in this run) the
    /// requests written, the snapshots accepted and rejected with the reasons, the last snapshot's
    /// age, its extension build against the app's, and whether the doorbell or the poll delivered
    /// the request.
    static func mailboxRows(_ facts: DiagnosticsFacts) -> [Row] {
        let state = facts.mailbox
        let tally = state.tally
        var rows: [Row]
        if facts.reSigned {
            // K lives in the bound keychain mirror; a tunnel that started from an older mirror lacks it.
            if !facts.mirrorKeyBound {
                rows = [Row(key: "统计中转密钥", value: "未配置", mark: .warn,
                            footnote: "点「例外网络」或「通知」页的「重新连接」即可配置")]
            } else if facts.running?.mirror == "v1" || state.keyAwaitsReconnect {
                rows = [Row(key: "统计中转密钥", value: "已配置 · 重新连接一次后可用", mark: .warn,
                            footnote: "隧道在密钥写入钥匙串副本之前启动")]
            } else {
                rows = [Row(key: "统计中转密钥", value: "已配置（钥匙串副本）", mark: .pass)]
            }
        } else if !state.keyConfigured {
            rows = [Row(key: "统计中转密钥", value: "未配置", mark: .warn, footnote: "断开 VPN 后重新连接一次即可配置")]
        } else if state.keyAwaitsReconnect {
            rows = [Row(key: "统计中转密钥", value: "已配置 · 隧道尚未使用", mark: .warn,
                        footnote: "密钥在本次连接之后写入；断开 VPN 后重新连接一次")]
        } else {
            rows = [Row(key: "统计中转密钥", value: "已配置", mark: .pass)]
        }
        guard !tally.unused else {
            rows.append(Row(key: "统计中转", value: "本次运行未使用", footnote: "「连接详情」收不到隧道扩展的回复时使用"))
            return rows
        }
        var requests = "写入 \(tally.requestsWritten)"
        if tally.requestFailures > 0 { requests += " · 失败 \(tally.requestFailures)" }
        rows.append(Row(key: "请求", value: requests,
                        mark: tally.requestsWritten == 0 && tally.requestFailures > 0 ? .fail : nil,
                        footnote: tally.requestFailures > 0 ? "钥匙串拒绝写入" : nil))
        let reasons: [(MailboxRejection, String)] = [
            (.unreadable, "无法解密"), (.nonce, "不是本应用的请求"), (.stale, "时间不符"), (.replay, "重放"),
        ]
        let rejected = reasons.compactMap { reason, title in
            tally.rejected[reason].flatMap { $0 > 0 ? "\(title) \($0)" : nil }
        }
        rows.append(Row(key: "快照", value: "接受 \(tally.accepted) · 拒绝 \(tally.rejectedTotal)",
                        mark: tally.accepted > 0 ? .pass : (tally.requestsWritten > 0 ? .fail : nil),
                        footnote: rejected.isEmpty ? nil : rejected.joined(separator: "、")))
        guard let at = tally.lastAcceptedAt else {
            rows.append(Row(key: "最近快照", value: "—", footnote: "还没有收到隧道扩展的快照"))
            return rows
        }
        rows.append(Row(key: "最近快照", value: "\(duration(facts.now.timeIntervalSince(at)))前"))
        let build = tally.lastBuild.flatMap { $0.isEmpty ? nil : $0 }
        let same = build != nil && build == facts.app.build
        rows.append(Row(key: "快照中的扩展版本", value: build ?? "—", mark: same ? .pass : .fail,
                        footnote: same ? nil : "与应用版本 \(facts.app.build ?? "—") 不同"))
        let trigger: String
        switch tally.lastTrigger {
        case .doorbell?: trigger = "门铃（应用通知扩展）"
        case .poll?: trigger = "轮询（扩展每 5 秒检查一次）"
        case nil: trigger = "—"
        }
        rows.append(Row(key: "送达方式", value: trigger))
        return rows
    }

    // MARK: Formatting

    private static func onOff(_ value: Bool?) -> String {
        value.map { $0 ? "开" : "关" } ?? "—"
    }

    /// 「42 秒」, 「3 分 5 秒」, 「2 小时 7 分」.
    static func duration(_ seconds: TimeInterval) -> String {
        let total = Int(max(0, seconds.isFinite ? seconds : 0))
        if total < 60 { return "\(total) 秒" }
        if total < 3600 { return "\(total / 60) 分 \(total % 60) 秒" }
        return "\(total / 3600) 小时 \(total % 3600 / 60) 分"
    }

    private static func day(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.dateFormat = "yyyy-MM-dd"
        return formatter.string(from: date)
    }
}

extension CodeSignature.Status {
    /// The A9 text.
    var title: String {
        switch self {
        case .ok: "正常"
        case .noSignature: "没有签名"
        case .noEntitlements: "签名中没有 XML 授权"
        case .unreadable(.file): "无法读取文件"
        case .unreadable(.notMachO): "不是 Mach-O 文件"
        case .unreadable(.truncated): "数据不完整"
        case .unreadable(.malformed): "结构异常"
        }
    }
}
