import Foundation

/// What the 协议 picker offers (DESIGN-UI §5.5). Each choice maps onto the code the user has
/// scanned. Cuven Solomon is the only protocol until Cuven Rome joins as another choice; Hysteria 2
/// is no longer supported, and with it went automatic fallback between protocols. Nothing here
/// loosens a code's requirements: the profile keeps its own carrier and pin.
enum ProtocolChoice: String, Hashable, CaseIterable, Identifiable {
    /// Cuven Solomon over the HTTPS/3 carrier.
    case cuvenHTTPS3
    /// Cuven Solomon over TCP. Never listed and cannot be selected: the core falls back to the
    /// TCP carrier by itself (`CoreFeatures.tcpFallback`), and the carrier order is the separate
    /// 传输方式 setting (`TransportPreference`).
    case cuvenTCP
    /// Cuven Solomon over plain UDP, as saved by an early version.
    case cuvenLegacyUDP

    var id: Self { self }

    var title: String {
        switch self {
        case .cuvenHTTPS3: "Cuven Solomon · HTTPS/3"
        case .cuvenTCP: "Cuven Solomon · TCP"
        case .cuvenLegacyUDP: "Cuven Solomon · UDP（旧版）"
        }
    }

    /// The short form for chips and value labels.
    var shortTitle: String { "Cuven Solomon" }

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
        }
    }

    /// The server icon of the protocol (DESIGN-UI §3.5).
    var systemImage: String { "lock.shield" }

    /// The transport a choice uses.
    var transport: VPNTransport { .cuvenWG }

    /// The choice of one scanned code. `https3` is the effective flag of the profile (smart mode
    /// turns it on), not only the code's own.
    static func concrete(https3: Bool) -> ProtocolChoice {
        https3 ? .cuvenHTTPS3 : .cuvenLegacyUDP
    }

    /// The picker's rows for the scanned code, from plain inputs. The core picks the TCP carrier by
    /// itself, so the carrier never decides the choice.
    static func options(for code: ProtocolCode?) -> [ProtocolOption] {
        guard let code else { return [] }
        let choice = concrete(https3: code.https3)
        return [ProtocolOption(choice: choice, title: choice.title, detail: choice.detail, reason: nil)]
    }
}

/// The scanned code as the picker sees it.
struct ProtocolCode: Equatable {
    /// The profile's effective HTTPS/3 flag.
    var https3: Bool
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

extension VPNController {
    /// The picker's rows: one for the scanned code.
    var protocolOptions: [ProtocolOption] {
        ProtocolChoice.options(for: server.map { _ in ProtocolCode(https3: draftHTTPS3) })
    }

    /// The selected row.
    var protocolChoice: ProtocolChoice {
        ProtocolChoice.concrete(https3: draftHTTPS3)
    }

    /// No note: there is one protocol.
    var protocolPickerNote: String? { nil }

    /// Applies a picker choice to the draft: with one protocol there is nothing to change.
    func selectProtocol(_ choice: ProtocolChoice) {}

    /// The draft's effective HTTPS/3 flag: smart mode turns it on for Cuven Solomon. 传输方式 applies
    /// only while it is set.
    var draftHTTPS3: Bool {
        guard let server else { return false }
        return server.transport == .cuvenWG && (server.https3 || smartMode)
    }
}
