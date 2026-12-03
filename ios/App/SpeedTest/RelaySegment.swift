import Foundation

// The relay segment of the speed test (SPEC11 §5): phone → tunnel → the user's own Cuven relay,
// measured by the core's in-house client (core/speedtest through core/mobilespeed) before the
// Cloudflare test, so 主屏幕 can say which part of the path is slow. Foundation only, so the Linux
// XCTests run; the gomobile binding is behind `RelaySpeedClient` (LiveRelaySpeedClient.swift).
//
// Privacy: the segment runs only when the user starts a test, contacts only the user's own relay
// (its HTTPS port, through the tunnel, authenticated with the profile's relay key and pinned
// certificate), and its results live in memory only. The relay key is read from the keychain
// right before the start, passed once and never logged.

/// The carrier the relay segment dials, the same as the tunnel's.
enum RelaySpeedCarrier: String, Encodable, Sendable {
    case https3, tcp
}

/// What `MobilespeedRelaySpeedTest.start` takes (core/mobilespeed): a strict JSON object, the
/// optional keys absent rather than null.
struct RelaySpeedParams: Encodable, Sendable {
    let v = 1
    let endpoint: String
    let relayKey: String
    let carrier: RelaySpeedCarrier
    let sni: String?
    let pin: String?
    let limited: Bool

    private enum CodingKeys: String, CodingKey { case v, endpoint, relayKey, carrier, sni, pin, limited }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(v, forKey: .v)
        try c.encode(endpoint, forKey: .endpoint)
        try c.encode(relayKey, forKey: .relayKey)
        try c.encode(carrier, forKey: .carrier)
        try c.encodeIfPresent(sni, forKey: .sni)
        try c.encodeIfPresent(pin, forKey: .pin)
        try c.encode(limited, forKey: .limited)
    }

    /// The JSON bytes, built in memory for the one start call.
    func json() -> Data? {
        try? JSONEncoder().encode(self)
    }
}

/// Where the relay segment goes, from the saved Cuven Solomon profile: no secret here; the key is
/// read from the keychain by `RelaySegmentRequest.params` only when the test starts.
struct RelaySpeedTarget: Equatable, Sendable {
    let endpoint: String
    let serverName: String?
    let pin: String?
    let carrier: RelaySpeedCarrier

    /// The segment applies to a Cuven Solomon profile on its HTTPS relay (HTTPS/3 camouflage, which
    /// smart mode always uses) while the tunnel runs it; Hysteria 2, the raw UDP relay and a
    /// disconnected tunnel have no segment (and no line). Neither has a tunnel whose protocol is
    /// unknown (automatic fallback, and the extension did not say): it may run the alternate, and
    /// the segment would measure and name a relay that carries nothing.
    static func make(profile: VPNProfile, connected: Bool, activeTransport: VPNTransport?,
                     transportUnknown: Bool = false) -> RelaySpeedTarget? {
        guard connected, !transportUnknown, profile.transport == .cuvenWG,
              (activeTransport ?? profile.transport) == .cuvenWG, profile.https3Camouflage else { return nil }
        return RelaySpeedTarget(endpoint: profile.endpoint, serverName: profile.serverName, pin: profile.certificatePin,
                                carrier: profile.prefersTCPCarrier ? .tcp : .https3)
    }

    func params(relayKey: String, limited: Bool) -> RelaySpeedParams {
        RelaySpeedParams(endpoint: endpoint, relayKey: relayKey, carrier: carrier, sni: serverName, pin: pin,
                         limited: limited)
    }
}

/// The core's relay speed test (`MobilespeedRelaySpeedTest`): none of the calls blocks on the
/// network.
protocol RelaySpeedClient: AnyObject, Sendable {
    /// Starts a test; throws for invalid params or while one runs.
    func start(_ paramsJSON: String) throws
    /// The current state as JSON (core/speedtest Snapshot).
    func snapshot() -> String
    /// Ends a running test at once, keeping the results so far.
    func stop()
}

/// A relay segment to run before the Cloudflare test.
struct RelaySegmentRequest: Sendable {
    let client: RelaySpeedClient
    /// The params JSON for the path's cost (Low Data Mode lowers the caps), or nil when the key
    /// cannot be read. Called once.
    let params: @Sendable (_ limited: Bool) -> Data?
}

/// `MobilespeedRelaySpeedTest.snapshot()` (core/speedtest Snapshot), decoded leniently: unknown
/// fields are ignored and a missing value reads as not measured.
struct RelaySegmentSnapshot: Decodable, Equatable, Sendable {
    struct Direction: Decodable, Equatable, Sendable {
        var reading: Double?
    }

    var phase: String
    var progress: Double
    var latencyMs: Double?
    var download: Direction
    var upload: Direction
    var bytesUsed: Int64
    var error: String?
    var retryAfter: Int64?

    init(phase: String, progress: Double = 0, latencyMs: Double? = nil, download: Double? = nil,
         upload: Double? = nil, bytesUsed: Int64 = 0, error: String? = nil, retryAfter: Int64? = nil) {
        self.phase = phase
        self.progress = progress
        self.latencyMs = latencyMs
        self.download = Direction(reading: download)
        self.upload = Direction(reading: upload)
        self.bytesUsed = bytesUsed
        self.error = error
        self.retryAfter = retryAfter
    }

    private enum CodingKeys: String, CodingKey {
        case phase, progress, latencyMs, download, upload, bytesUsed, error, retryAfter
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        phase = try c.decodeIfPresent(String.self, forKey: .phase) ?? "failed"
        progress = try c.decodeIfPresent(Double.self, forKey: .progress) ?? 0
        latencyMs = try c.decodeIfPresent(Double.self, forKey: .latencyMs)
        download = try c.decodeIfPresent(Direction.self, forKey: .download) ?? Direction()
        upload = try c.decodeIfPresent(Direction.self, forKey: .upload) ?? Direction()
        bytesUsed = try c.decodeIfPresent(Int64.self, forKey: .bytesUsed) ?? 0
        error = try c.decodeIfPresent(String.self, forKey: .error)
        retryAfter = try c.decodeIfPresent(Int64.self, forKey: .retryAfter)
    }

    static func decode(_ json: String) -> RelaySegmentSnapshot {
        (try? JSONDecoder().decode(Self.self, from: Data(json.utf8)))
            ?? RelaySegmentSnapshot(phase: "failed", error: "protocol")
    }

    /// The test ended: finished, stopped or failed.
    var isOver: Bool { phase == "finished" || phase == "stopped" || phase == "failed" }
}

/// The relay segment as 主屏幕 shows it (`SpeedTestSnapshot.relay`; nil means no line).
struct RelaySegmentResult: Equatable, Sendable {
    enum Status: Equatable, Sendable {
        case measuring, finished, stopped
        /// The relay does not offer the speed test (older, or another key): 「更新服务器后可测到中继的速度」.
        case unsupported
        /// Another failure, as the quiet line's text.
        case failed(String)
    }

    var status: Status = .measuring
    var downloadMbps: Double?
    var uploadMbps: Double?
    var latencyMs: Double?
    var bytesUsed: Int64 = 0

    /// Takes a snapshot of the core's test; values that were measured stay when a later snapshot
    /// fails.
    mutating func apply(_ snapshot: RelaySegmentSnapshot) {
        downloadMbps = snapshot.download.reading ?? downloadMbps
        uploadMbps = snapshot.upload.reading ?? uploadMbps
        latencyMs = snapshot.latencyMs ?? latencyMs
        bytesUsed = max(bytesUsed, snapshot.bytesUsed)
        switch snapshot.phase {
        case "finished": status = .finished
        case "stopped": status = .stopped
        case "failed": status = Self.status(error: snapshot.error)
        default: status = .measuring
        }
    }

    static func status(error: String?) -> Status {
        switch error {
        case "unsupported": .unsupported
        case "busy": .failed("中继正忙，稍后再测")
        case "budget": .failed("本小时到中继的测速用量已满")
        default: .failed("未能测到中继的速度")
        }
    }

    /// Something was measured.
    var hasValues: Bool { downloadMbps != nil || uploadMbps != nil || latencyMs != nil }
}

/// Which part of the path is clearly the slower one (SPEC11 §5).
enum RelayBottleneck: Equatable, Sendable {
    /// The full path is well below what the phone reaches at its relay: the relay's own
    /// connection to the internet (or the far side) limits it.
    case relayToInternet
    /// The full path runs as fast as the phone ↔ relay segment: that segment sets the speed.
    case phoneToRelay

    var text: String {
        switch self {
        case .relayToInternet: "瓶颈在中继到互联网"
        case .phoneToRelay: "瓶颈在手机到中继"
        }
    }

    /// Below this share of the relay segment, the rest of the path is clearly the bottleneck.
    static let clearlySlower = 0.6
    /// At or above this share, the full path runs at the relay segment's speed.
    static let reachesSegment = 0.9

    /// From the relay segment's and the full path's readings of one direction; nil when the two do
    /// not say clearly.
    static func judge(segment: Double?, fullPath: Double?) -> RelayBottleneck? {
        guard let segment, let fullPath, segment.isFinite, fullPath.isFinite, segment > 0, fullPath > 0 else {
            return nil
        }
        let ratio = fullPath / segment
        if ratio < clearlySlower { return .relayToInternet }
        if ratio >= reachesSegment { return .phoneToRelay }
        return nil
    }

    /// The download decides (it is the page's main reading); the upload when download says nothing.
    /// Only a full-path reading whose phase ran to its end counts: a test stopped or failed during
    /// a phase keeps a partial reading (slow start included), which proves nothing.
    static func judge(_ relay: RelaySegmentResult, _ snapshot: SpeedTestSnapshot) -> RelayBottleneck? {
        guard relay.status == .finished else { return nil }
        if snapshot.downloadComplete,
           let verdict = judge(segment: relay.downloadMbps, fullPath: snapshot.download.reading) {
            return verdict
        }
        if snapshot.downloadComplete, snapshot.uploadComplete {
            return judge(segment: relay.uploadMbps, fullPath: snapshot.upload.reading)
        }
        return nil
    }
}

/// The quiet lines under the metrics row (SPEC11 §5, VISUAL11 §3.1).
enum RelaySegmentText {
    /// 「到中继 ↓ 48.2 · ↑ 12.1 Mbps · 38 ms」; 「–」 where nothing is measured yet. nil when the
    /// segment has no line of values (old relay: see `line`).
    static func values(_ relay: RelaySegmentResult) -> String {
        let numbers = numbers(relay)
        return "到中继 ↓ \(numbers.down) · ↑ \(numbers.up) Mbps · \(numbers.latency) ms"
    }

    /// The three numbers of the values line, 「–」 where nothing is measured yet, so the page can
    /// tick only them and keep the words around them still.
    static func numbers(_ relay: RelaySegmentResult) -> (down: String, up: String, latency: String) {
        (relay.downloadMbps.map(SpeedFormat.mbps) ?? "–",
         relay.uploadMbps.map(SpeedFormat.mbps) ?? "–",
         relay.latencyMs.map(SpeedFormat.milliseconds) ?? "–")
    }

    /// The first line shows the values (rather than a reason).
    static func showsValues(_ relay: RelaySegmentResult) -> Bool {
        switch relay.status {
        case .unsupported: false
        case .failed where !relay.hasValues: false
        default: true
        }
    }

    /// The first line: the values, or why there are none.
    static func line(_ relay: RelaySegmentResult) -> String {
        switch relay.status {
        case .unsupported:
            return "更新服务器后可测到中继的速度"
        case .failed(let text) where !relay.hasValues:
            return text
        default:
            return values(relay)
        }
    }

    /// The second line: the bottleneck, or a failure after some values were measured.
    static func detail(_ relay: RelaySegmentResult, _ snapshot: SpeedTestSnapshot) -> String? {
        if case .failed(let text) = relay.status, relay.hasValues { return text }
        return RelayBottleneck.judge(relay, snapshot)?.text
    }

    /// VoiceOver: the line with the arrows spoken.
    static func spoken(_ relay: RelaySegmentResult) -> String {
        switch relay.status {
        case .unsupported:
            return line(relay)
        case .failed(let text) where !relay.hasValues:
            return text
        default:
            let down = relay.downloadMbps.map { SpeedFormat.mbps($0) + " Mbps" } ?? "尚未测量"
            let up = relay.uploadMbps.map { SpeedFormat.mbps($0) + " Mbps" } ?? "尚未测量"
            let latency = relay.latencyMs.map { SpeedFormat.milliseconds($0) + " 毫秒" } ?? "尚未测量"
            return "到中继，下载 \(down)，上传 \(up)，延迟 \(latency)"
        }
    }

    static let explanation = "测速分两段：手机经隧道到你自己的中继服务器（这一行），以及经中继到 Cloudflare 的完整路径（上面的读数）。"
        + "完整路径明显慢于到中继的速度时，瓶颈在中继到互联网；两者接近时，瓶颈在手机到中继。"
        + "到中继的测速只连接你自己的服务器，用二维码中的密钥和证书指纹认证，结果只留在本机内存。"
}

/// Runs the relay segment on the core's client and writes it into the test's state: polls the
/// client's snapshot until it ends, then hands over to the Cloudflare test. Cancelling stops the
/// client at once.
final class RelaySegmentRunner: @unchecked Sendable {
    /// How often the core's snapshot is read (the page publishes at most 20 times a second).
    static let pollInterval: TimeInterval = 0.1
    /// The core's segment takes about 21 s (20 pings, 10 s down, 10 s up) and times out its own
    /// requests; past this the page stops waiting and moves on to the Cloudflare test.
    static let maxDuration: TimeInterval = 90

    private let request: RelaySegmentRequest
    private let network: SpeedTestNetwork
    private let recorder: SpeedTestRecorder
    private let lock = NSLock()
    private var cancelled = false
    private var started = false

    init(request: RelaySegmentRequest, network: SpeedTestNetwork, recorder: SpeedTestRecorder) {
        self.request = request
        self.network = network
        self.recorder = recorder
    }

    func run() async {
        let cost = await network.pathCost()
        guard !isCancelled else { return }
        guard var params = request.params(cost.isLimited) else {
            recorder.update { $0.endRelay(.failed("未能测到中继的速度")) }
            return
        }
        let json = String(decoding: params, as: UTF8.self)
        // The bytes holding the key go at once; the core clears its own copy when the test ends.
        params.resetBytes(in: 0..<params.count)
        do {
            guard markStarted() else { return }
            try request.client.start(json)
        } catch {
            recorder.update { $0.endRelay(.failed("未能测到中继的速度")) }
            return
        }
        // A stop between the check above and the start reached a client that was not running yet.
        if isCancelled {
            request.client.stop()
            return
        }
        let began = network.now()
        while true {
            do {
                try await network.sleep(Self.pollInterval)
            } catch {
                request.client.stop()
                return
            }
            if isCancelled { return }
            let snapshot = RelaySegmentSnapshot.decode(request.client.snapshot())
            recorder.update { $0.recordRelay(snapshot) }
            if snapshot.isOver { break }
            if network.now() - began > Self.maxDuration {
                request.client.stop()
                recorder.update { $0.endRelay(.failed("未能测到中继的速度")) }
                return
            }
        }
        recorder.update { $0.endRelay(nil) }
    }

    /// Stops the core's test now. Idempotent.
    func cancel() {
        lock.lock()
        let wasStarted = started && !cancelled
        cancelled = true
        lock.unlock()
        if wasStarted { request.client.stop() }
    }

    /// Marks the client as started unless the runner was cancelled first.
    private func markStarted() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !cancelled else { return false }
        started = true
        return true
    }

    private var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }
}
