import Foundation

// What a speed test needs from the network (SPEC10 §2). The live implementation
// (SpeedTestLiveNetwork.swift and friends) uses URLSession, NWConnection and NWPathMonitor in the
// app process; tests pass fakes. Foundation only.

protocol SpeedTestNetwork: Sendable {
    /// Monotonic seconds; every time in a test comes from here.
    func now() -> TimeInterval
    /// Suspends for `seconds`; throws CancellationError when the task is cancelled.
    func sleep(_ seconds: TimeInterval) async throws
    /// Whether the current path is expensive or constrained, for the data caps.
    func pathCost() async -> PathCost
    /// A new HTTP client to speed.cloudflare.com on its own connection. The caller invalidates it.
    func makeHTTPClient(requestTimeout: TimeInterval) -> SpeedTestHTTPClient
    /// A new datagram channel to `target`. The caller closes it.
    func makeDatagramChannel(to target: PacketLossTarget) -> SpeedTestDatagramChannel
}

/// One session with its own connection(s). Every call is cancelled with its Swift task: it then
/// throws CancellationError. A failure to reach the server throws `SpeedTestError`.
protocol SpeedTestHTTPClient: AnyObject, Sendable {
    /// `GET /__down?bytes=0`: its round trip in milliseconds, minus the server's processing time
    /// (ServerTiming.latencyMs). nil when the system gave no timing for it.
    func latencySample() async throws -> Double?
    /// `GET /__down?bytes=<bytes>`: `received` gets the size of every chunk of the body as it
    /// arrives. Returns when the response is complete.
    func download(bytes: Int, received: @escaping @Sendable (Int64) -> Void) async throws
    /// `POST /__up` with `body`: `sent` gets the bytes of the body as they are sent. Returns when
    /// the response is complete.
    func upload(_ body: Data, sent: @escaping @Sendable (Int64) -> Void) async throws
    /// Cancels every request at once and releases the session. Idempotent.
    func invalidate()
}

/// A connected UDP socket.
protocol SpeedTestDatagramChannel: AnyObject, Sendable {
    /// Starts the channel and returns once it can send. `received` gets every datagram that
    /// arrives until `close`. Throws `SpeedTestError.datagramChannel` when it cannot start.
    func open(received: @escaping @Sendable (Data) -> Void) async throws
    func send(_ datagram: Data)
    /// Cancels the channel at once; nothing is delivered afterwards. Idempotent.
    func close()
}

enum SpeedTestError: Error, Equatable, Sendable {
    /// speed.cloudflare.com could not be reached, or a request failed or timed out.
    case unreachable
    /// The server answered with an HTTP error status.
    case httpStatus(Int)
    /// The packet loss socket could not start.
    case datagramChannel

    /// The failure as 测速 shows it.
    var message: String {
        switch self {
        case .unreachable: "无法连接测速服务器"
        case .httpStatus: "测速服务器暂时不可用"
        case .datagramChannel: "无法发送丢包测试数据包"
        }
    }
}
