import Foundation

/// What the app keeps about the saved server between connections, in one keychain item
/// (`SessionTicketKeychain.hints`): not secret, but never shared, synced or backed up, and removed with the
/// server. The core stores nothing itself: the extension reads this before a start and writes it after a connect.
struct ServerHints: Codable, Equatable, Sendable {
    /// The server granted the speculative first flight the last time a Cuven Solomon session connected to it
    /// (`Engine.relayGrantedSpeculative`). The core speculates only when this is true.
    var speculativeGranted = false

    init(speculativeGranted: Bool = false) {
        self.speculativeGranted = speculativeGranted
    }

    /// The saved hints; unreadable or absent data gives the defaults, which change nothing.
    static func decode(_ data: Data?) -> ServerHints {
        data.flatMap { try? JSONDecoder().decode(ServerHints.self, from: $0) } ?? ServerHints()
    }

    var encoded: Data { (try? JSONEncoder().encode(self)) ?? Data() }
}
