import CuvenCore
import Foundation

/// The running session's 例外网络 layer for app messages that must not wait behind the state queue (capture
/// status polls every second). The provider sets it when a session with the layer starts and clears it when the
/// session ends; the `replies` queue reads it. The Go calls it makes take a mutex for microseconds.
final class ExemptionBoard: @unchecked Sendable {
    static let shared = ExemptionBoard()

    private let lock = NSLock()
    private var bypass: MobileBypass?
    private var hasSession = false

    /// A session started; `bypass` is nil when it has no 例外网络 layer.
    func begin(_ bypass: MobileBypass?) {
        lock.lock()
        self.bypass = bypass
        hasSession = true
        lock.unlock()
    }

    func end() {
        lock.lock()
        bypass = nil
        hasSession = false
        lock.unlock()
    }

    /// Answers a capture request.
    func capture(_ request: String) -> Data {
        lock.lock()
        let bypass = self.bypass
        let hasSession = self.hasSession
        lock.unlock()
        guard let bypass else {
            return CaptureMessage.unavailable(hasSession ? "inactive" : "noSession")
        }
        return Data(bypass.capture(request).utf8)
    }
}
