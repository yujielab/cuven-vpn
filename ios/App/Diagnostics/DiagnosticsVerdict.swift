import Foundation

/// The verdict line of 诊断 (RESEARCH7-ipc-verdict §5): one sentence that names the most likely
/// reason why app↔extension messages fail, from plain values. The rules apply in order and the
/// first match wins. Rules 4, 5 and 8 need the extension heartbeat (block D), which does not exist,
/// so they are left out; `notTested` stands in for 「一切正常」 while no message was tried.
enum DiagnosticsVerdict: Equatable, Sendable {
    /// Rule 1: the app's own signature could not be read; the text is its parser status (A9).
    case signatureUnreadable(String)
    /// Rule 2: the signature fails the IPC gate and messages fail.
    case signatureBlocksMessages(SignatureFault)
    /// Rule 3: every send threw.
    case sendRejected(ErrorCode)
    /// Rule 6: the signature passes, no message was answered, and the first one timed out.
    case channelNotEstablished
    /// Rule 7: the signature passes and messages come back nil.
    case notDelivered
    /// Rule 9: more than one configuration, or the one in use names another extension.
    case configurationConflict
    /// Rule 9, its cause named: the app and the extension are signed with one App ID, and iOS
    /// returns every configuration without its provider and profile (all 「其他」).
    case sharedApplicationIdentifier
    /// The same signature, with the tunnel connected through the keychain mirror (re-sign mode).
    case reSignedConnected
    /// No message was tried while the tunnel was up; the fault is a failed gate check, if any.
    case notTested(SignatureFault?)
    /// Rule 10.
    case healthy

    /// Why the signature fails the gate.
    enum SignatureFault: Equatable, Sendable {
        /// A4: the App ID does not begin with the app's signing identifier.
        case applicationIdentifier
        /// A5: the app's NetworkExtension entitlement has no packet tunnel or app proxy value.
        case networkExtension
    }

    /// How the line is shown.
    enum Level: Equatable, Sendable { case ok, info, warning, critical }

    struct Inputs: Equatable, Sendable {
        /// The app's A9 status when it is not ok, as shown; nil when the signature was read.
        var appSignatureProblem: String?
        /// A4.
        var passesGate: Bool
        /// A5 for the app.
        var allowsProviderIPC: Bool
        var messages: MessageEvidence
        /// C2 > 1 or C3 mismatch; nil while unknown.
        var configurationConflict: Bool?
        /// The app and the extension share one application-identifier and no configuration is
        /// recognisable as Cuven Solomon's.
        var sharedApplicationIdentifier = false
        /// The tunnel is connected from the keychain mirror (配置来源: 重签名兼容).
        var reSignedConnected = false

        init(appSignatureProblem: String?, passesGate: Bool, allowsProviderIPC: Bool,
             messages: MessageEvidence, configurationConflict: Bool?, sharedApplicationIdentifier: Bool = false,
             reSignedConnected: Bool = false) {
            self.reSignedConnected = reSignedConnected
            self.appSignatureProblem = appSignatureProblem
            self.passesGate = passesGate
            self.allowsProviderIPC = allowsProviderIPC
            self.messages = messages
            self.configurationConflict = configurationConflict
            self.sharedApplicationIdentifier = sharedApplicationIdentifier
        }

        var signatureFault: SignatureFault? {
            if !passesGate { return .applicationIdentifier }
            if !allowsProviderIPC { return .networkExtension }
            return nil
        }
    }

    /// Rule 2 alone, for the callouts outside 诊断 (监控, 例外网络 capture): `make` gives rule 2
    /// exactly when this holds. Rule 1 is the only rule before it.
    static func signatureBlocksMessages(signatureRead: Bool, passesGate: Bool, allowsProviderIPC: Bool,
                                        allFailed: Bool) -> Bool {
        signatureRead && (!passesGate || !allowsProviderIPC) && allFailed
    }

    static func make(_ inputs: Inputs) -> DiagnosticsVerdict {
        if let problem = inputs.appSignatureProblem {
            return .signatureUnreadable(problem)
        }
        // Connected all the same, from the keychain mirror: the refused messages are expected.
        if inputs.reSignedConnected {
            return .reSignedConnected
        }
        // The cause of everything below it (no tunnel, so no messages either).
        if inputs.sharedApplicationIdentifier {
            return .sharedApplicationIdentifier
        }
        let messages = inputs.messages
        let fault = inputs.signatureFault
        if let fault, messages.allFailed {
            return .signatureBlocksMessages(fault)
        }
        if messages.allFailed, messages.nils + messages.empties + messages.timeouts == 0,
           let failure = messages.lastSendFailure {
            return .sendRejected(failure)
        }
        if messages.allFailed {
            // A request that never gets through first, nil later: the setup of the channel never
            // completed (RESEARCH7-ipc-verdict §2.2). Only nil: the system did not deliver.
            if messages.first == .timeout || messages.nils + messages.empties == 0 {
                return .channelNotEstablished
            }
            return .notDelivered
        }
        if inputs.configurationConflict == true {
            return .configurationConflict
        }
        if messages.replies == 0 && messages.late == 0 {
            return .notTested(fault)
        }
        return .healthy
    }

    /// The rule of RESEARCH7-ipc-verdict §5 that matched; nil for `notTested`.
    var rule: Int? {
        switch self {
        case .signatureUnreadable: 1
        case .signatureBlocksMessages: 2
        case .sendRejected: 3
        case .channelNotEstablished: 6
        case .notDelivered: 7
        case .configurationConflict, .sharedApplicationIdentifier, .reSignedConnected: 9
        case .notTested: nil
        case .healthy: 10
        }
    }

    static let reSignedConnectedLine = "已通过重签名兼容方式连接。签名把应用和隧道扩展设成了同一个 App ID，iOS 拒收两者之间的消息；连接详情、当前协议和通知确认改走统计中转，例外规则在重新连接后生效。"

    var line: String {
        switch self {
        case .signatureUnreadable(let problem):
            return "无法读取应用签名（\(problem)），不能判断签名是否允许通信。"
        case .signatureBlocksMessages(.applicationIdentifier):
            return "签名不允许应用与隧道扩展通信：App ID 不以应用标识符开头。请用与应用标识符一致的描述文件重签，或让签名工具把应用标识符改成描述文件的 App ID。隧道本身不受影响。"
        case .signatureBlocksMessages(.networkExtension):
            return "签名不允许应用与隧道扩展通信：应用的 Network Extensions 授权缺少 packet-tunnel-provider。请用启用 Network Extensions 的描述文件重签。隧道本身不受影响。"
        case .sendRejected(let failure):
            return "系统拒绝发送消息（\(failure.text)）。"
        case .channelNotEstablished:
            return "系统未能建立与扩展的通信通道（签名正常）。请断开 VPN 后重新连接；仍失败时，按 README「诊断」一节的步骤收集 sysdiagnose。"
        case .notDelivered:
            return "系统没有把消息交给扩展（签名正常）。请按 README「诊断」一节的步骤收集 sysdiagnose。"
        case .sharedApplicationIdentifier:
            return "签名把应用和隧道扩展设成了同一个 App ID，iOS 不保存 VPN 配置。请重新签名，让隧道扩展使用自己的 App ID。"
        case .reSignedConnected:
            return Self.reSignedConnectedLine
        case .configurationConflict:
            return "VPN 配置重复或指向其他扩展。断开 VPN 后点「连接」，应用会重新保存配置并删除多余的配置。"
        case .notTested(.applicationIdentifier):
            return "签名检查未通过：App ID 不以应用标识符开头。连接 VPN 后再打开此页确认。"
        case .notTested(.networkExtension):
            return "签名检查未通过：应用的 Network Extensions 授权缺少 packet-tunnel-provider。连接 VPN 后再打开此页确认。"
        case .notTested(nil):
            return "VPN 未连接，还不能检查应用与隧道扩展的通信。连接后再打开此页。"
        case .healthy:
            return "一切正常：应用能与隧道扩展通信。"
        }
    }

    var level: Level {
        switch self {
        case .healthy: .ok
        case .notTested(nil): .info
        case .signatureBlocksMessages, .sharedApplicationIdentifier: .critical
        case .reSignedConnected: .info
        default: .warning
        }
    }
}
