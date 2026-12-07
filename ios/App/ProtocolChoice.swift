import Foundation

/// What the 协议 picker offers (DESIGN-UI §5.5). Each choice maps onto the code the user has
/// scanned: a Cuven Solomon code or a Cuven Rome link, one protocol per code. Hysteria 2 is no longer
/// supported, and with it went automatic fallback between protocols. Nothing here loosens a code's
/// requirements: the profile keeps its own carrier and pin.
enum ProtocolChoice: String, Hashable, CaseIterable, Identifiable {
    /// Cuven Solomon over the HTTPS/3 carrier.
    case cuvenHTTPS3
    /// Cuven Solomon over TCP. Never listed and cannot be selected: the core falls back to the
    /// TCP carrier by itself (`CoreFeatures.tcpFallback`), and the carrier order is the separate
    /// 传输方式 setting (`TransportPreference`).
    case cuvenTCP
    /// Cuven Solomon over plain UDP, as saved by an early version.
    case cuvenLegacyUDP
    /// Cuven Rome, from a `ROME1:` link.
    case cuvenRome

    var id: Self { self }

    var title: String {
        switch self {
        case .cuvenHTTPS3: "Cuven Solomon · HTTPS/3"
        case .cuvenTCP: "Cuven Solomon · TCP"
        case .cuvenLegacyUDP: "Cuven Solomon · UDP（旧版）"
        case .cuvenRome: "Cuven Rome"
        }
    }

    /// The short form for chips and value labels.
    var shortTitle: String { transport.title }

    /// The picker row's description.
    var detail: String {
        switch self {
        case .cuvenHTTPS3:
            CoreFeatures.tcpFallback
                ? "默认先用 HTTP/3（QUIC），网络阻断或限制 UDP 时自动改用 TCP 443 上的 TLS；可在「传输方式」中更改。"
                : "WireGuard 经 HTTP/3（QUIC）传输，速度和稳定性最好。需要网络允许 UDP。"
        case .cuvenTCP:
            "经 TCP 443 上的 TLS 传输，适合阻断或限速 UDP 的网络，速度较慢。"
        case .cuvenLegacyUDP:
            "早期版本保存的原始 UDP 配置。重新扫描二维码可改用 HTTPS/3。"
        case .cuvenRome:
            "经 HTTP/3（QUIC）或 TCP 443 上的 HTTP/2 传输；网络切换后会尽量恢复会话和已有的 TCP 连接，无法恢复的连接会重置。尚未经过实地测试。"
        }
    }

    /// The server icon of the protocol (DESIGN-UI §3.5).
    var systemImage: String { self == .cuvenRome ? "building.columns" : "lock.shield" }

    /// The transport a choice uses.
    var transport: VPNTransport { self == .cuvenRome ? .rome : .cuvenWG }

    /// The choice of one scanned code. `https3` is the effective flag of the profile (smart mode
    /// turns it on), not only the code's own; a Rome link has one choice.
    static func concrete(transport: VPNTransport = .cuvenWG, https3: Bool) -> ProtocolChoice {
        if transport == .rome { return .cuvenRome }
        return https3 ? .cuvenHTTPS3 : .cuvenLegacyUDP
    }

    /// The picker's rows for the scanned code, from plain inputs. The core picks the TCP carrier by
    /// itself, so the carrier never decides the choice.
    static func options(for code: ProtocolCode?) -> [ProtocolOption] {
        guard let code else { return [] }
        guard code.both else {
            let choice = concrete(transport: code.transport, https3: code.https3)
            return [ProtocolOption(choice: choice, title: choice.title, detail: choice.detail, reason: nil)]
        }
        // A 2-in-1 code: both protocols, switchable at any time (智能模式 has no Rome pairing).
        let solomon = concrete(https3: code.https3)
        return [
            ProtocolOption(choice: solomon, title: solomon.title, detail: solomon.detail, reason: nil),
            ProtocolOption(choice: .cuvenRome, title: ProtocolChoice.cuvenRome.title, detail: ProtocolChoice.cuvenRome.detail,
                           reason: code.smartMode ? ProfileError.romeSmart.localizedDescription : nil),
        ]
    }

    /// The live note of a 2-in-1 row: 「正在使用」, 「切换中…」, or 「进行中的连接正在结束」 while its flows
    /// drain after a switch away from it; nil otherwise.
    static func activeNote(for transport: VPNTransport, state: ProtocolSwitch.State?, switching: VPNTransport?) -> String? {
        if switching == transport { return "切换中…" }
        guard let state else { return nil }
        if state.activeTransport == transport { return "正在使用" }
        if state.drainingTransport == transport { return "进行中的连接正在结束" }
        return nil
    }
}

/// The scanned code as the picker sees it.
struct ProtocolCode: Equatable {
    /// The profile's effective HTTPS/3 flag.
    var https3: Bool
    /// The code's protocol.
    var transport: VPNTransport = .cuvenWG
    /// A 2-in-1 code: both protocols.
    var both = false
    var smartMode = false
}

/// A row of the 协议 picker.
struct ProtocolOption: Identifiable, Equatable {
    let choice: ProtocolChoice
    let title: String
    let detail: String
    /// Why the row cannot be chosen; nil when it can.
    let reason: String?
    /// A live note such as 「正在使用」.
    var activeNote: String? = nil

    var id: ProtocolChoice { choice }
    var isEnabled: Bool { reason == nil }
}
