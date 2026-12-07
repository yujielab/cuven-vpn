import Foundation

/// Which handler of the extension's `handleAppMessage` a provider message goes to. A pure function
/// of the bytes, so the order of the decoders is tested in one place (RESEARCH7-ipc-code §6.5).
/// The order matters: `cuven.ping` first, then the decoders in the order the extension has always
/// tried them. A message that no decoder claims is answered with nil.
enum AppMessageRoute: Equatable {
    /// `cuven.ping`: answered at once on the calling queue.
    case ping
    /// `cuven.exempt.capture\n` + JSON (the JSON request).
    case capture(String)
    /// `cuven.exempt.settings\n` + JSON.
    case exemptionSettings(ExemptionSettings)
    /// `cuven.notify.prefs\n` + JSON, or `cuven.notify.stop-intent`.
    case notification(NotificationMessage)
    /// `cuven.stats.v1`.
    case stats
    /// `cuven.active-transport`.
    case activeTransport
    /// `cuven.privacy.v1 ` + the control JSON (`PrivacyReply`).
    case privacy(String)
    /// `cuven.protocol.switch <solomon|rome>` (`ProtocolSwitch`).
    case switchProtocol(VPNTransport)
    /// Anything else, including a known prefix with an unreadable body.
    case unknown

    static let activeTransportName = "cuven.active-transport"

    static func route(_ data: Data) -> AppMessageRoute {
        if data == ExtensionPing.messageData { return .ping }
        if let request = CaptureMessage.request(data) { return .capture(request) }
        if let settings = ExemptionMessage.decode(data) { return .exemptionSettings(settings) }
        if let message = NotificationMessage.decode(data) { return .notification(message) }
        if data == TunnelStatsSnapshot.messageData { return .stats }
        if data == Data(activeTransportName.utf8) { return .activeTransport }
        if let control = PrivacyReply.controlJSON(data) { return .privacy(control) }
        if let transport = ProtocolSwitch.decode(data) { return .switchProtocol(transport) }
        return .unknown
    }
}

/// `cuven.ping` (RESEARCH7-ipc-verdict §5): which extension process answers, without touching a
/// queue. The reply is `{"v":1,"build":…,"process":…,"board":"none|starting|ready"}`: the
/// extension's `CFBundleVersion`, a random token made once per extension process, and the state of
/// its statistics board. It carries no address, key or identifier of the device. An extension from
/// before this message answers nil.
struct ExtensionPing: Codable, Equatable, Sendable {
    static let message = "cuven.ping"
    static var messageData: Data { Data(message.utf8) }
    static let currentVersion = 1
    /// Longest build string sent; a signing tool may rewrite `CFBundleVersion`.
    static let maxBuildLength = 32

    enum Board: String, Codable, Sendable {
        /// No tunnel session in this process.
        case none
        /// A session exists but is not connected yet, or is reconnecting.
        case starting
        /// The session is connected.
        case ready
    }

    var v: Int
    var build: String
    var process: String
    var board: Board

    init(build: String, process: String, board: Board) {
        v = Self.currentVersion
        self.build = String(build.prefix(Self.maxBuildLength))
        self.process = process
        self.board = board
    }

    /// The reply bytes; never nil.
    var encoded: Data {
        (try? JSONEncoder().encode(self)) ?? Data(#"{"v":1,"build":"","process":"","board":"none"}"#.utf8)
    }

    /// nil for anything that is not a ping reply of a version this app reads.
    static func decode(_ data: Data?) -> ExtensionPing? {
        guard let data, !data.isEmpty, data.count <= 1024,
              let ping = try? JSONDecoder().decode(ExtensionPing.self, from: data),
              ping.v == currentVersion else { return nil }
        return ping
    }

    /// A random token for one process: 8 hex digits, new for every extension launch, never stored.
    static func makeProcessToken() -> String {
        let value = UInt32.random(in: 0...UInt32.max)
        let hex = String(value, radix: 16)
        return String(repeating: "0", count: 8 - hex.count) + hex
    }
}
