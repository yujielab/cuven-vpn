import Foundation

/// What the 协议 picker offers (DESIGN-UI §5.5). Each choice maps onto codes the user has
/// scanned: it picks which saved server is the primary and whether automatic fallback is on.
/// Nothing here loosens a code's requirements: every profile keeps its own carrier and pin, and
/// fallback still needs `VPNProfile.allowsFallback`.
enum ProtocolChoice: String, Hashable, CaseIterable, Identifiable {
    /// 自动（推荐）: start with the primary, switch to the other saved protocol when blocked.
    case automatic
    /// Cuven Solomon over the HTTPS/3 carrier.
    case cuvenHTTPS3
    /// Cuven Solomon over TCP. Never listed and cannot be selected: the core falls back to the
    /// TCP carrier by itself (`CoreFeatures.tcpFallback`), and the carrier order is the separate
    /// 传输方式 setting (`TransportPreference`).
    case cuvenTCP
    /// Cuven Solomon over plain UDP, as saved by an early version.
    case cuvenLegacyUDP
    /// Hysteria 2.
    case hysteria2

    var id: Self { self }

    var title: String {
        switch self {
        case .automatic: "自动（推荐）"
        case .cuvenHTTPS3: "Cuven Solomon · HTTPS/3"
        case .cuvenTCP: "Cuven Solomon · TCP"
        case .cuvenLegacyUDP: "Cuven Solomon · UDP（旧版）"
        case .hysteria2: "Hysteria 2"
        }
    }

    /// The short form for chips and value labels.
    var shortTitle: String {
        switch self {
        case .automatic: "自动"
        case .cuvenHTTPS3, .cuvenTCP, .cuvenLegacyUDP: "Cuven Solomon"
        case .hysteria2: "Hysteria 2"
        }
    }

    /// The picker row's description.
    var detail: String {
        switch self {
        case .automatic:
            "保存了两种协议时，从当前首选协议开始；所在网络阻断它时自动切换到另一种。"
        case .cuvenHTTPS3:
            CoreFeatures.tcpFallback
                ? "默认先用 HTTP/3（QUIC），网络阻断或限制 UDP 时自动改用 TCP 443 上的 TLS；可在「传输方式」中更改。"
                : "WireGuard 经 HTTP/3（QUIC）传输，速度和稳定性最好。需要网络允许 UDP。"
        case .cuvenTCP:
            "经 TCP 443 上的 TLS 传输，适合阻断或限速 UDP 的网络，速度较慢。"
        case .cuvenLegacyUDP:
            "早期版本保存的原始 UDP 配置。重新扫描二维码可改用 HTTPS/3。"
        case .hysteria2:
            "标准 Hysteria 2 协议，经 QUIC 传输，可要求后量子密钥交换。"
        }
    }

    /// The server icon of the protocol (DESIGN-UI §3.5).
    var systemImage: String {
        switch self {
        case .automatic: "arrow.triangle.2.circlepath"
        case .cuvenHTTPS3, .cuvenTCP, .cuvenLegacyUDP: "lock.shield"
        case .hysteria2: "bolt.horizontal"
        }
    }

    /// The transport a concrete choice uses; nil for automatic.
    var transport: VPNTransport? {
        switch self {
        case .automatic: nil
        case .cuvenHTTPS3, .cuvenTCP, .cuvenLegacyUDP: .cuvenWG
        case .hysteria2: .hy2
        }
    }

    /// The concrete choice of one scanned code. `https3` is the effective flag of the profile
    /// (smart mode turns it on), not only the code's own.
    static func concrete(transport: VPNTransport, https3: Bool) -> ProtocolChoice {
        switch transport {
        case .cuvenWG: return https3 ? .cuvenHTTPS3 : .cuvenLegacyUDP
        case .hy2: return .hysteria2
        }
    }

    /// The selected choice, first match wins:
    /// 1. automatic fallback is on and usable → automatic;
    /// 2. no primary → automatic (nothing concrete to select);
    /// 3. otherwise the primary's concrete choice.
    /// The core picks the TCP carrier by itself, so the carrier never decides the choice.
    static func derive(primary: VPNTransport?, https3: Bool, fallbackActive: Bool) -> ProtocolChoice {
        if fallbackActive { return .automatic }
        guard let primary else { return .automatic }
        return concrete(transport: primary, https3: https3)
    }

    static let singleProtocolReason = "只有一种协议可用。扫描另一种协议的二维码后可自动切换。"
    static let pairingReason = "智能模式只与智能模式配对；高安全模式和严格后量子模式保持当前协议。"
    static let domainSmartModeNote = "此服务器地址为域名，切换后智能模式关闭。"

    /// The picker's rows for the scanned codes, from plain inputs.
    /// - Parameters:
    ///   - codes: one per transport, the draft primary first.
    ///   - fallbackAllowed: the draft primary may fall back to the other saved code.
    static func options(for codes: [ProtocolCode], fallbackAllowed: Bool) -> [ProtocolOption] {
        let transports = Set(codes.map(\.transport))
        let automaticReason: String?
        if fallbackAllowed && transports.count > 1 {
            automaticReason = nil
        } else if transports.count > 1 {
            automaticReason = pairingReason
        } else {
            automaticReason = singleProtocolReason
        }
        var options = [ProtocolOption(choice: .automatic, title: ProtocolChoice.automatic.title,
                                      detail: ProtocolChoice.automatic.detail, reason: automaticReason)]
        // A stable order: Cuven Solomon before Hysteria 2, whichever is the primary.
        let ordered = codes.sorted { lhs, rhs in
            lhs.transport == .cuvenWG && rhs.transport != .cuvenWG
        }
        for code in ordered {
            let choice = concrete(transport: code.transport, https3: code.https3)
            guard !options.contains(where: { $0.choice == choice }) else { continue }
            var detail = choice.detail
            if code.turnsOffSmartMode { detail += domainSmartModeNote }
            options.append(ProtocolOption(choice: choice, title: choice.title, detail: detail, reason: nil))
        }
        return options
    }
}

/// One scanned code as the picker sees it.
struct ProtocolCode: Equatable {
    var transport: VPNTransport
    /// The profile's effective HTTPS/3 flag.
    var https3: Bool
    /// Switching to this code turns smart mode off, because its server address is a domain.
    var turnsOffSmartMode = false
}

/// A row of the 协议 picker.
struct ProtocolOption: Identifiable, Equatable {
    let choice: ProtocolChoice
    let title: String
    let detail: String
    /// Why the row cannot be chosen; nil when it can.
    let reason: String?
    /// A live note such as 「正在使用：Hysteria 2」.
    var activeNote: String? = nil

    var id: ProtocolChoice { choice }
    var isEnabled: Bool { reason == nil }
}

extension VPNController {
    /// The picker's rows: automatic, then one row per scanned code. While a newly scanned
    /// primary is unsaved, only that code is offered, because picking another saved code would
    /// discard the scan.
    var protocolOptions: [ProtocolOption] {
        var options = ProtocolChoice.options(for: protocolCodes, fallbackAllowed: hasAlternateTransport)
        if let index = options.firstIndex(where: { $0.choice == .automatic }),
           automaticFallback && hasAlternateTransport, status == .connected,
           let active = displayedServer {
            options[index].activeNote = "正在使用：\(activeTransportUnknown ? "未知" : active.protocolTitle)"
        }
        return options
    }

    /// The selected row.
    var protocolChoice: ProtocolChoice {
        ProtocolChoice.derive(
            primary: server?.transport, https3: draftHTTPS3,
            fallbackActive: automaticFallback && hasAlternateTransport
        )
    }

    /// The picker footer note while only the new scan is offered.
    var protocolPickerNote: String? {
        guard hasNewCredential, savedServers.contains(where: { $0.transport != server?.transport }) else {
            return nil
        }
        return "保存新扫描的服务器后可选择其他协议。"
    }

    /// Applies a picker choice to the draft. The SaveBar saves it with `save(connect:)`, which
    /// restarts a running always-on tunnel as for any other change.
    func selectProtocol(_ choice: ProtocolChoice) {
        guard canEdit, protocolOptions.contains(where: { $0.choice == choice && $0.isEnabled }) else { return }
        switch choice {
        case .automatic:
            // The current primary stays the protocol a connection starts with.
            automaticFallback = true
        case .cuvenHTTPS3, .cuvenLegacyUDP, .hysteria2:
            if let transport = choice.transport, transport != server?.transport {
                selectPrimary(transport)
            }
            automaticFallback = false
        case .cuvenTCP:
            break
        }
    }

    /// The codes the picker considers, the draft primary first.
    private var protocolCodes: [ProtocolCode] {
        guard let server else { return [] }
        var codes = [ProtocolCode(transport: server.transport, https3: draftHTTPS3)]
        guard !hasNewCredential else { return codes }
        for saved in savedServers where saved.transport != server.transport {
            codes.append(ProtocolCode(
                transport: saved.transport, https3: saved.https3,
                turnsOffSmartMode: smartMode && !VPNProfile.isIP(saved.host)
            ))
        }
        return codes
    }

    /// The draft's effective HTTPS/3 flag: smart mode turns it on for Cuven Solomon. 传输方式 applies
    /// only while it is set.
    var draftHTTPS3: Bool {
        guard let server else { return false }
        return server.transport == .cuvenWG && (server.https3 || smartMode)
    }
}
