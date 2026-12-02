import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// speed.cloudflare.com over one ephemeral URLSession (SPEC10 §2): no cookies, no cache, no
/// credential storage, a generic User-Agent and no identifiers. In the app process, so the
/// requests go through the tunnel while the VPN is connected (all-network routing) and directly
/// otherwise.
///
/// Each client is one session, so its requests share their own connection; the loaded-latency
/// prober is a second client. URLSession keeps its delegate until `invalidate`, which the runner
/// always calls.
final class URLSessionSpeedTestClient: SpeedTestHTTPClient, @unchecked Sendable {
    /// Says nothing about the app or the device.
    static let userAgent = "Mozilla/5.0"

    private let delegate: SpeedTestSessionDelegate
    private let session: URLSession
    private let requestTimeout: TimeInterval
    /// Guards task creation against invalidation: a task made in an invalidated session raises an
    /// exception.
    private let lock = NSLock()
    private var invalidated = false

    init(requestTimeout: TimeInterval) {
        self.requestTimeout = requestTimeout
        delegate = SpeedTestSessionDelegate()
        session = URLSession(
            configuration: Self.configuration(requestTimeout: requestTimeout),
            delegate: delegate, delegateQueue: delegate.operationQueue
        )
    }

    static func configuration(requestTimeout: TimeInterval) -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpShouldSetCookies = false
        configuration.urlCredentialStorage = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        // Idle time before a request fails. waitsForConnectivity stays false (the default): an
        // unreachable server fails the request at once instead of waiting for a network.
        configuration.timeoutIntervalForRequest = requestTimeout
        // A backstop only: the runner ends every transfer on time, and a request that ends a few
        // milliseconds before its phase must not fail it.
        configuration.timeoutIntervalForResource = requestTimeout * 2
        configuration.httpMaximumConnectionsPerHost = 1
        configuration.httpAdditionalHeaders = [
            "User-Agent": userAgent,
            // Any language: the system's preferred languages are not sent.
            "Accept-Language": "*",
        ]
        return configuration
    }

    func latencySample() async throws -> Double? {
        let request = makeRequest(SpeedTestPlan.downloadURL(bytes: 0), method: "GET")
        let task = try makeTask { $0.dataTask(with: request) }
        let outcome = try await run(task, counter: nil, wantsMetrics: true)
        let transaction = outcome.metrics?.transactionMetrics.last { $0.resourceFetchType == .networkLoad }
        return ServerTiming.latencyMs(
            requestStart: transaction?.requestStartDate, responseStart: transaction?.responseStartDate,
            serverTiming: outcome.serverTiming
        )
    }

    func download(bytes: Int, received: @escaping @Sendable (Int64) -> Void) async throws {
        let request = makeRequest(SpeedTestPlan.downloadURL(bytes: bytes), method: "GET")
        let task = try makeTask { $0.dataTask(with: request) }
        _ = try await run(task, counter: .received(received), wantsMetrics: false)
    }

    func upload(_ body: Data, sent: @escaping @Sendable (Int64) -> Void) async throws {
        var request = makeRequest(SpeedTestPlan.uploadURL, method: "POST")
        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        let task = try makeTask { $0.uploadTask(with: request, from: body) }
        _ = try await run(task, counter: .sent(sent), wantsMetrics: false)
    }

    func invalidate() {
        lock.lock()
        let first = !invalidated
        invalidated = true
        lock.unlock()
        guard first else { return }
        let pending = delegate.invalidate()
        session.invalidateAndCancel()
        for exchange in pending {
            exchange.resume(throwing: CancellationError())
        }
    }

    /// A new task in the session; CancellationError once invalidated.
    private func makeTask(_ make: (URLSession) -> URLSessionTask) throws -> URLSessionTask {
        lock.lock()
        defer { lock.unlock() }
        guard !invalidated else { throw CancellationError() }
        return make(session)
    }

    private func makeRequest(_ url: URL, method: String) -> URLRequest {
        var request = URLRequest(
            url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: requestTimeout
        )
        request.httpMethod = method
        request.httpShouldHandleCookies = false
        // The byte counts must be the bytes on the wire: nothing may arrive compressed.
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        return request
    }

    /// Runs `task` and returns when it completed (and, if wanted, its metrics arrived). Cancelling
    /// the Swift task cancels it.
    private func run(
        _ task: URLSessionTask, counter: SpeedTestExchange.Counter?, wantsMetrics: Bool
    ) async throws -> SpeedTestExchange.Outcome {
        typealias Continuation = CheckedContinuation<SpeedTestExchange.Outcome, Error>
        let delegate = self.delegate
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: Continuation) in
                let exchange = SpeedTestExchange(continuation, counter: counter, wantsMetrics: wantsMetrics)
                guard !Task.isCancelled, delegate.register(exchange, for: task) else {
                    exchange.resume(throwing: CancellationError())
                    return
                }
                task.resume()
            }
        } onCancel: {
            task.cancel()
        }
    }
}

/// One request's continuation and what has arrived for it. Changed only under the delegate's lock.
final class SpeedTestExchange: @unchecked Sendable {
    enum Counter {
        case received(@Sendable (Int64) -> Void)
        case sent(@Sendable (Int64) -> Void)
    }

    struct Outcome {
        var metrics: URLSessionTaskMetrics?
        var serverTiming: String?
    }

    let counter: Counter?
    let wantsMetrics: Bool
    var metrics: URLSessionTaskMetrics?
    var completion: Result<Outcome, Error>?
    /// The metrics did not come within `metricsGrace` of the completion.
    var metricsOverdue = false
    private var continuation: CheckedContinuation<Outcome, Error>?

    init(_ continuation: CheckedContinuation<Outcome, Error>, counter: Counter?, wantsMetrics: Bool) {
        self.continuation = continuation
        self.counter = counter
        self.wantsMetrics = wantsMetrics
    }

    /// Completed, with its metrics when they are wanted (or overdue).
    var isReady: Bool {
        guard let completion else { return false }
        if case .failure = completion { return true }
        return !wantsMetrics || metrics != nil || metricsOverdue
    }

    /// Resumes once; later calls do nothing.
    func resume(throwing error: Error) {
        let continuation = self.continuation
        self.continuation = nil
        continuation?.resume(throwing: error)
    }

    /// Resumes with the completion, adding the metrics; once.
    func resumeReady() {
        guard var result = completion else { return }
        if case .success(var outcome) = result {
            outcome.metrics = metrics
            result = .success(outcome)
        }
        let continuation = self.continuation
        self.continuation = nil
        continuation?.resume(with: result)
    }
}

/// The session's delegate: routes callbacks to the request's exchange. Callbacks arrive on one
/// serial queue; registration comes from any thread, so the table is locked.
final class SpeedTestSessionDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    /// How long a completed latency request waits for metrics that some systems deliver after the
    /// completion.
    static let metricsGrace: TimeInterval = 0.5

    let operationQueue: OperationQueue
    private let queue = DispatchQueue(label: "dev.cuven.speedtest.http")
    private let lock = NSLock()
    private var exchanges: [Int: SpeedTestExchange] = [:]
    private var invalidated = false

    override init() {
        operationQueue = OperationQueue()
        operationQueue.maxConcurrentOperationCount = 1
        operationQueue.underlyingQueue = queue
        super.init()
    }

    /// False once invalidated.
    func register(_ exchange: SpeedTestExchange, for task: URLSessionTask) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !invalidated else { return false }
        exchanges[task.taskIdentifier] = exchange
        return true
    }

    /// Forgets every request; returns those still waiting, for the caller to cancel.
    func invalidate() -> [SpeedTestExchange] {
        lock.lock()
        defer { lock.unlock() }
        invalidated = true
        let pending = Array(exchanges.values)
        exchanges = [:]
        return pending
    }

    private func exchange(for task: URLSessionTask) -> SpeedTestExchange? {
        lock.lock()
        defer { lock.unlock() }
        return exchanges[task.taskIdentifier]
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard case .received(let count)? = exchange(for: dataTask)?.counter else { return }
        // An error page is not throughput.
        guard let response = dataTask.response as? HTTPURLResponse, (200..<300).contains(response.statusCode) else {
            return
        }
        count(Int64(data.count))
    }

    func urlSession(
        _ session: URLSession, task: URLSessionTask, didSendBodyData bytesSent: Int64, totalBytesSent: Int64,
        totalBytesExpectedToSend: Int64
    ) {
        guard case .sent(let count)? = exchange(for: task)?.counter else { return }
        count(bytesSent)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didFinishCollecting metrics: URLSessionTaskMetrics) {
        finish(task) { $0.metrics = metrics }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let result = Self.result(of: task, error: error)
        finish(task) { $0.completion = result }
        guard case .success = result else { return }
        queue.asyncAfter(deadline: .now() + Self.metricsGrace) { [weak self] in
            self?.finish(task) { $0.metricsOverdue = true }
        }
    }

    /// Applies `change` and resumes the request once it is ready.
    private func finish(_ task: URLSessionTask, _ change: (SpeedTestExchange) -> Void) {
        lock.lock()
        guard let exchange = exchanges[task.taskIdentifier] else {
            lock.unlock()
            return
        }
        change(exchange)
        let ready = exchange.isReady
        if ready {
            exchanges[task.taskIdentifier] = nil
        }
        lock.unlock()
        if ready {
            exchange.resumeReady()
        }
    }

    private static func result(of task: URLSessionTask, error: Error?) -> Result<SpeedTestExchange.Outcome, Error> {
        if let error {
            if let urlError = error as? URLError, urlError.code == .cancelled {
                return .failure(CancellationError())
            }
            return .failure(SpeedTestError.unreachable)
        }
        guard let response = task.response as? HTTPURLResponse else {
            return .failure(SpeedTestError.unreachable)
        }
        guard (200..<300).contains(response.statusCode) else {
            return .failure(SpeedTestError.httpStatus(response.statusCode))
        }
        return .success(SpeedTestExchange.Outcome(serverTiming: response.value(forHTTPHeaderField: "Server-Timing")))
    }
}
