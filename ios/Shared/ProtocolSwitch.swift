import Foundation

/// Switching a 2-in-1 server between Cuven Solomon and Cuven Rome while the tunnel runs (the owner's
/// final IPA). The app asks the extension with `cuven.protocol.switch <solomon|rome>`; the extension
/// calls the engine's `SwitchProtocol`, which is make-before-break: the VPN never drops, new flows go
/// to the new protocol at once, flows in progress finish on the old one, and a failed switch stays on
/// the old protocol. The reply, and every statistics snapshot, carry the engine's `ProtocolState`.
enum ProtocolSwitch {
    static let prefix = "cuven.protocol.switch "

    /// The engine's name of a protocol: "solomon" or "rome"; nil for anything else.
    static func coreName(_ transport: VPNTransport) -> String? {
        switch transport {
        case .cuvenWG: "solomon"
        case .rome: "rome"
        case .hy2: nil
        }
    }

    static func transport(coreName: String) -> VPNTransport? {
        switch coreName {
        case "solomon": .cuvenWG
        case "rome": .rome
        default: nil
        }
    }

    static func message(_ transport: VPNTransport) -> Data? {
        coreName(transport).map { Data((prefix + $0).utf8) }
    }

    /// The protocol a switch message asks for; nil when `data` is not one.
    static func decode(_ data: Data) -> VPNTransport? {
        guard data.count <= 64, let text = String(data: data, encoding: .utf8), text.hasPrefix(prefix) else {
            return nil
        }
        return transport(coreName: String(text.dropFirst(prefix.count)))
    }

    /// The engine's `ProtocolState` (`{"active","draining","lastError"}`), as the app shows it: which
    /// protocol carries new flows, which one's flows are still finishing, and why the last switch
    /// failed. `ok` is set on a switch reply only.
    struct State: Codable, Equatable, Sendable {
        var active: String
        var draining: String
        var lastError: String
        var ok: Bool?

        var activeTransport: VPNTransport? { ProtocolSwitch.transport(coreName: active) }
        var drainingTransport: VPNTransport? { ProtocolSwitch.transport(coreName: draining) }

        /// The engine's JSON; nil for anything else (an older engine answers "").
        static func decode(_ json: String) -> State? {
            guard !json.isEmpty, json.utf8.count <= 4096,
                  var state = try? JSONDecoder().decode(State.self, from: Data(json.utf8)) else { return nil }
            state.lastError = String(state.lastError.prefix(200))
            return state
        }

        static func decode(reply data: Data?) -> State? {
            guard let data, data.count <= 4096 else { return nil }
            return try? JSONDecoder().decode(State.self, from: data)
        }

        var encoded: Data { (try? JSONEncoder().encode(self)) ?? Data("{}".utf8) }
    }

    /// 「切换时不断开 VPN，进行中的连接在原协议上完成」: what a switch does, for the picker.
    static let explanation = "切换时不断开 VPN，进行中的连接在原协议上完成。"
    static let failedNotice = "切换未完成，仍在使用原协议。"
    /// Re-sign mode: provider messages are refused, so the choice applies at the next connection.
    static let reSignedNote = "重签名模式下，协议切换在重新连接后生效。"
}
