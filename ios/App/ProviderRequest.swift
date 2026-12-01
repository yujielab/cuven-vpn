import Foundation

/// One provider message, independent of NetworkExtension: `send` hands the message to the system
/// with a response handler, or throws. `VPNController.providerRequest` passes the packet tunnel
/// session's `sendProviderMessage`; tests pass a fake that answers nil, empty data, late, or throws
/// (RESEARCH7-ipc-code §6.5).
enum ProviderRequest {
    /// Resumes exactly once: with the system's response (nil and empty data kept apart), the send
    /// error's domain and code, or `.timedOut`, whichever comes first. A response that carries data
    /// and arrives after that goes to `late`, if given.
    static func run(
        timeout: Duration, late: (@Sendable (Data) -> Void)? = nil,
        send: (@escaping @Sendable (Data?) -> Void) throws -> Void
    ) async -> ProviderMessageOutcome {
        await withCheckedContinuation { (continuation: CheckedContinuation<ProviderMessageOutcome, Never>) in
            let reply = ProviderReply(continuation, late: late)
            do {
                try send { response in
                    reply.respond(response)
                }
            } catch {
                reply.finish(ProviderMessageOutcome(sendError: error))
                return
            }
            reply.expire(after: timeout)
        }
    }
}

/// One provider message: resumes its continuation exactly once, with the system's response, the
/// send error, or `.timedOut`. A response after that goes to `late` (when it carries data).
final class ProviderReply: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<ProviderMessageOutcome, Never>?
    private var timer: Task<Void, Never>?
    private let late: (@Sendable (Data) -> Void)?

    init(_ continuation: CheckedContinuation<ProviderMessageOutcome, Never>, late: (@Sendable (Data) -> Void)?) {
        self.continuation = continuation
        self.late = late
    }

    func expire(after timeout: Duration) {
        let timer = Task {
            try? await Task.sleep(for: timeout)
            self.finish(.timedOut)
        }
        lock.lock()
        let pending = continuation != nil
        if pending { self.timer = timer }
        lock.unlock()
        if !pending { timer.cancel() }
    }

    /// The system's response handler. nil and empty data stay apart: nil is `.nilReply`, empty
    /// data is `.reply(Data())`.
    func respond(_ response: Data?) {
        let outcome: ProviderMessageOutcome = response.map { .reply($0) } ?? .nilReply
        if !finish(outcome), let response, let late {
            late(response)
        }
    }

    /// Returns false when the continuation was already resumed.
    @discardableResult
    func finish(_ outcome: ProviderMessageOutcome) -> Bool {
        lock.lock()
        let continuation = self.continuation
        self.continuation = nil
        let timer = self.timer
        self.timer = nil
        lock.unlock()
        guard let continuation else { return false }
        timer?.cancel()
        continuation.resume(returning: outcome)
        return true
    }
}
