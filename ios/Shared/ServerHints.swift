import Foundation

/// What the app keeps about the saved server between connections, in one keychain item
/// (`SessionTicketKeychain.hints`): not secret, but never shared, synced or backed up, and removed with the
/// server. The core stores nothing itself: the extension reads this before a start and writes it after a connect.
struct ServerHints: Codable, Equatable, Sendable {
    /// The server granted the speculative first flight the last time a Cuven Solomon session connected to it
    /// (`Engine.relayGrantedSpeculative`). The core speculates only when this is true.
    var speculativeGranted = false
    /// The server that granted it: its WireGuard public key, the server's stable identity. The item is one per
    /// access group, so a grant must not carry over to another server scanned later. nil (an item from before this
    /// field) matches no server: the next connect learns the grant again.
    var server: String?

    init(speculativeGranted: Bool = false, server: String? = nil) {
        self.speculativeGranted = speculativeGranted
        self.server = server
    }

    /// Whether `server` granted the speculative first flight: the bit to give the core before its next start.
    func granted(by server: String?) -> Bool {
        guard let server, !server.isEmpty else { return false }
        return speculativeGranted && self.server == server
    }

    /// The hints after a read of the engine's answer for `server`, or nil when nothing changes.
    /// - Parameters:
    ///   - grantedNow: `Engine.relayGrantedSpeculative`.
    ///   - carrierUp: the session was connected when it was read, so a false answer is the server's own: the
    ///     stored grant of this server is cleared, and the core stops speculating against a server (or a different
    ///     relay in front of the same WireGuard server) that no longer grants it. The engine also answers false
    ///     while no carrier is up (a reconnect, a stop), which says nothing about the server and clears nothing.
    func recording(grantedNow: Bool, carrierUp: Bool, by server: String?) -> ServerHints? {
        guard let server, !server.isEmpty else { return nil }
        if grantedNow {
            guard !granted(by: server) else { return nil }
            var next = self
            next.speculativeGranted = true
            next.server = server
            return next
        }
        guard carrierUp, granted(by: server) else { return nil }
        return ServerHints()
    }

    /// The saved hints; unreadable or absent data gives the defaults, which change nothing.
    static func decode(_ data: Data?) -> ServerHints {
        data.flatMap { try? JSONDecoder().decode(ServerHints.self, from: $0) } ?? ServerHints()
    }

    var encoded: Data { (try? JSONEncoder().encode(self)) ?? Data() }
}
