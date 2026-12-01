import CuvenCore
import Foundation

/// The running session's 例外网络 layer for app messages that must not wait behind the state queue (capture
/// status polls every second). The provider sets it when a session with the layer starts and clears it when the
/// session ends; the `replies` queue reads it. The Go calls it makes take a mutex for microseconds.
///
/// Like `StatsBoard`, only the session that `begin` installed can clear it: an older provider object of the same
/// process that stops after a new one began must not take the new session's layer away (RESEARCH7-ipc-code §6.1).
final class ExemptionBoard: @unchecked Sendable {
    static let shared = ExemptionBoard()

    private let lock = NSLock()
    private var bypass: MobileBypass?
    /// The session that `begin` installed; nil without one.
    private var session: UUID?

    /// A session started; `bypass` is nil when it has no 例外网络 layer.
    func begin(session: UUID, bypass: MobileBypass?) {
        lock.lock()
        self.bypass = bypass
        self.session = session
        lock.unlock()
    }

    /// The session ended. Ignored unless it is the current session.
    func end(session: UUID) {
        lock.lock()
        if self.session == session {
            bypass = nil
            self.session = nil
        }
        lock.unlock()
    }

    /// Answers a capture request.
    func capture(_ request: String) -> Data {
        lock.lock()
        let bypass = self.bypass
        let hasSession = session != nil
        lock.unlock()
        guard let bypass else {
            return CaptureMessage.unavailable(hasSession ? "inactive" : "noSession")
        }
        return Data(bypass.capture(request).utf8)
    }
}
