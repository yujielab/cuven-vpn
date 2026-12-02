import Foundation
import Network

/// The network a real speed test uses (SPEC10 §2): URLSession to speed.cloudflare.com, a UDP
/// NWConnection to 1.1.1.1:53 and NWPathMonitor for the data caps, all in the app process. While
/// the VPN is connected, all-network routing sends this traffic through the tunnel.
struct LiveSpeedTestNetwork: SpeedTestNetwork {
    func now() -> TimeInterval {
        ProcessInfo.processInfo.systemUptime
    }

    func sleep(_ seconds: TimeInterval) async throws {
        try await Task.sleep(nanoseconds: UInt64(max(0, seconds) * 1_000_000_000))
    }

    func pathCost() async -> PathCost {
        await PathCostReader.current()
    }

    func makeHTTPClient(requestTimeout: TimeInterval) -> SpeedTestHTTPClient {
        URLSessionSpeedTestClient(requestTimeout: requestTimeout)
    }

    func makeDatagramChannel(to target: PacketLossTarget) -> SpeedTestDatagramChannel {
        NWDatagramChannel(target: target)
    }
}

extension SpeedTestModel {
    /// The one model of the app, so the results survive switching destinations.
    static let shared = SpeedTestModel()

    /// A model on the real network with the standard plan.
    convenience init() {
        self.init(network: LiveSpeedTestNetwork())
    }
}

/// A connected UDP socket for the packet loss probes.
final class NWDatagramChannel: SpeedTestDatagramChannel, @unchecked Sendable {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "dev.cuven.speedtest.udp")
    private let lock = NSLock()
    private var closed = false
    private var opening: CheckedContinuation<Void, Error>?
    private var receiver: (@Sendable (Data) -> Void)?

    init(target: PacketLossTarget) {
        connection = NWConnection(
            host: NWEndpoint.Host(target.host), port: NWEndpoint.Port(rawValue: target.port) ?? 53, using: .udp
        )
    }

    func open(received: @escaping @Sendable (Data) -> Void) async throws {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                // Under the lock, so `close` cannot cancel the connection between the check and the
                // start. Both calls return at once; the handlers run later on `queue`.
                lock.lock()
                guard !closed else {
                    lock.unlock()
                    continuation.resume(throwing: CancellationError())
                    return
                }
                opening = continuation
                receiver = received
                connection.stateUpdateHandler = { [weak self] state in
                    self?.stateChanged(state)
                }
                connection.start(queue: queue)
                lock.unlock()
            }
        } onCancel: {
            close()
        }
    }

    func send(_ datagram: Data) {
        lock.lock()
        let closed = self.closed
        lock.unlock()
        guard !closed else { return }
        // Fire and forget: a send that fails is a lost packet, which the tracker counts.
        connection.send(content: datagram, completion: .contentProcessed { _ in })
    }

    func close() {
        lock.lock()
        guard !closed else {
            lock.unlock()
            return
        }
        closed = true
        let opening = self.opening
        self.opening = nil
        receiver = nil
        connection.cancel()
        lock.unlock()
        opening?.resume(throwing: CancellationError())
    }

    private func stateChanged(_ state: NWConnection.State) {
        switch state {
        case .ready:
            if resumeOpening(nil) {
                receiveNext()
            }
        case .waiting, .failed:
            // No network, or no route: fail now rather than wait for one.
            _ = resumeOpening(SpeedTestError.datagramChannel)
        case .cancelled:
            _ = resumeOpening(CancellationError())
        default:
            break
        }
    }

    /// Resumes `open` once. Returns whether it opened.
    private func resumeOpening(_ error: Error?) -> Bool {
        lock.lock()
        let opening = self.opening
        self.opening = nil
        lock.unlock()
        guard let opening else { return false }
        if let error {
            opening.resume(throwing: error)
            return false
        }
        opening.resume()
        return true
    }

    private func receiveNext() {
        connection.receiveMessage { [weak self] data, _, _, error in
            guard let self else { return }
            self.lock.lock()
            let receiver = self.closed ? nil : self.receiver
            self.lock.unlock()
            guard let receiver else { return }
            if let data, !data.isEmpty {
                receiver(data)
            }
            if error == nil {
                self.receiveNext()
            }
        }
    }
}

/// Whether the current path is expensive or constrained (Low Data Mode), from NWPathMonitor. Both
/// the default path and the physical one under a VPN are asked; either one being limited lowers
/// the caps.
enum PathCostReader {
    /// How long to wait for a monitor's first path.
    static let firstPathWait: TimeInterval = 0.5

    static func current() async -> PathCost {
        async let general = firstPath(NWPathMonitor())
        // The tunnel's interface is of type other; without it the monitor describes the network
        // the tunnel runs over. Ignored when it is not satisfied.
        async let physical = firstPath(NWPathMonitor(prohibitedInterfaceTypes: [.other]))
        let paths = await [general, physical].compactMap { $0 }
        return PathCost(
            isExpensive: paths.contains { $0.isExpensive }, isConstrained: paths.contains { $0.isConstrained }
        )
    }

    /// The monitor's first satisfied path's cost, or nil after `firstPathWait`.
    private static func firstPath(_ monitor: NWPathMonitor) async -> PathCost? {
        await withCheckedContinuation { (continuation: CheckedContinuation<PathCost?, Never>) in
            let queue = DispatchQueue(label: "dev.cuven.speedtest.path")
            let once = ResumeOnce(continuation)
            monitor.pathUpdateHandler = { path in
                let cost = path.status == .satisfied
                    ? PathCost(isExpensive: path.isExpensive, isConstrained: path.isConstrained) : nil
                monitor.cancel()
                once.resume(returning: cost)
            }
            monitor.start(queue: queue)
            queue.asyncAfter(deadline: .now() + firstPathWait) {
                // Also releases the handler, which holds the monitor.
                monitor.pathUpdateHandler = nil
                monitor.cancel()
                once.resume(returning: nil)
            }
        }
    }

    private final class ResumeOnce: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<PathCost?, Never>?

        init(_ continuation: CheckedContinuation<PathCost?, Never>) {
            self.continuation = continuation
        }

        func resume(returning value: PathCost?) {
            lock.lock()
            let continuation = self.continuation
            self.continuation = nil
            lock.unlock()
            continuation?.resume(returning: value)
        }
    }
}
