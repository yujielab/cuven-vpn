import Foundation

/// The traffic monitor's view of the running tunnel, read with `cuven.stats.v1`. It carries no
/// address, host name, key or flow detail, and neither side logs it. Neither side stores it either,
/// except when iOS refuses the app's provider messages: then the extension passes it to 监控 as a
/// sealed keychain item (Mailbox.swift), only while 监控 asks, deleted after reading and at stop.
struct TunnelStatsSnapshot: Codable, Equatable, Sendable {
    static let message = "cuven.stats.v1"
    static var messageData: Data { Data(message.utf8) }
    static let currentVersion = 1

    enum Phase: String, Sendable { case starting, connected, reconnecting }

    struct Direction: Codable, Equatable, Sendable {
        /// Inner IP bytes.
        var payload: Int64
        /// Inner IP packets.
        var packets: Int64
        /// Carrier bytes on the network; nil when some engine of the session could not measure them.
        var wire: Int64?
        /// Cuven Solomon envelope padding (SPEC4); nil when some engine of the session did not
        /// count it (Hysteria 2) or the core predates it.
        var padding: Int64?
        /// Cover envelopes (SPEC4); for Hysteria 2 the keeper's datagrams sent and 0 received.
        var cover: Int64?
    }

    struct Protection: Codable, Equatable, Sendable {
        var alwaysOn: Bool
        var includeAllNetworks: Bool
        var systemServices: Bool
        var blockLAN: Bool
        var strictInbound: Bool
        /// "https" | "tunnel"
        var dns: String
        /// "required" | "negotiated" | "classical" | "notApplicable" | "unknown"
        var postQuantum: String
        /// The effective `ObfuscationLevel` raw value: "off" | "balanced" | "strong". Strong runs
        /// as balanced in Low Data Mode.
        var obfuscation: String?
        /// The cover level the server granted on the current connection: 0 | 1 | 2; nil while no
        /// engine runs.
        var relayCover: Int64?
        /// "tunneled" | "blocked"
        var ipv4: String
        /// "tunneled" | "blocked"
        var ipv6: String
    }

    var v: Int
    /// UUID string, new for every tunnel start.
    var session: String
    /// Milliseconds of `DispatchTime` uptime at sampling, for rates.
    var t: Int64
    /// A `Phase` raw value.
    var phase: String
    /// Seconds since the current phase began (wall clock).
    var phaseSeconds: Int64
    /// A `VPNTransport` raw value: "cuvenWG" | "hy2".
    var transport: String
    /// "https3" | "tcp" | "udp" | "hy2"; nil while no engine runs.
    var carrier: String?
    /// Seconds since the current connection became ready.
    var connectedFor: Int64?
    /// Established connections lost in this session.
    var reconnects: Int64
    /// Smart-mode protocol switches in this session.
    var transportSwitches: Int64
    var rttMs: Int64?
    var minRttMs: Int64?
    var keyExchange: String?
    var up: Direction
    var down: Direction
    var protection: Protection
    // SPEC4 counters of the session; nil when some engine did not count them.
    /// Carriers the core replaced after a failure, without restarting the engine.
    var carrierReconnects: Int64?
    /// Successful QUIC migrations or Hysteria 2 socket swaps.
    var migrations: Int64?
    /// Swaps from HTTPS/3 to the TCP carrier.
    var carrierFallbacks: Int64?

    var phaseValue: Phase? { Phase(rawValue: phase) }
    var transportValue: VPNTransport? { VPNTransport(rawValue: transport) }
}

/// The reply to `cuven.stats.v1` when the extension has no snapshot to give, for example
/// `{"v":1,"unavailable":"noSession"}` while no tunnel session exists. The extension never answers
/// the request with nil, so the app can tell this from a request the system did not deliver. The
/// app reads it only after the reply failed to decode as a snapshot, so an app that predates it
/// treats it as an unreadable reply.
struct TunnelStatsUnavailable: Codable, Equatable, Sendable {
    /// The provider has no tunnel session (before the start read its configuration, or after a
    /// stop or a failed start).
    static let noSession = "noSession"
    /// The snapshot could not be encoded.
    static let encoding = "encoding"

    var v: Int
    var unavailable: String

    init(_ reason: String) {
        v = TunnelStatsSnapshot.currentVersion
        unavailable = reason
    }

    /// The reply bytes. The reasons are fixed ASCII names, so the literal fallback is the same JSON
    /// and the reply is never nil.
    var encoded: Data {
        (try? JSONEncoder().encode(self)) ?? Data("{\"v\":\(v),\"unavailable\":\"\(unavailable)\"}".utf8)
    }
}

/// One engine's counters (`MobileStats`) as plain values. -1 means unknown, as in Go. The SPEC4
/// counters default to -1, which is what a value without them means.
struct CoreStatsValues: Equatable, Sendable {
    var payloadBytesSent: Int64 = 0, payloadBytesReceived: Int64 = 0
    var payloadPacketsSent: Int64 = 0, payloadPacketsReceived: Int64 = 0
    var wireBytesSent: Int64 = 0, wireBytesReceived: Int64 = 0
    var smoothedRTTMillis: Int64 = -1, minRTTMillis: Int64 = -1
    var carrier = "", keyExchange = ""
    var paddingBytesSent: Int64 = -1, paddingBytesReceived: Int64 = -1
    var coverBytesSent: Int64 = -1, coverBytesReceived: Int64 = -1
    var carrierReconnects: Int64 = -1, pathMigrations: Int64 = -1, carrierFallbacks: Int64 = -1
}

/// Totals of the engines a tunnel session has retired.
struct CoreTotals: Equatable, Sendable {
    var payloadBytesSent: Int64 = 0, payloadBytesReceived: Int64 = 0
    var payloadPacketsSent: Int64 = 0, payloadPacketsReceived: Int64 = 0
    var wireBytesSent: Int64 = 0, wireBytesReceived: Int64 = 0
    /// Some engine reported wire bytes as unknown (-1): wire totals are unknown.
    var wireUnknown = false
    // The SPEC4 counters, summed like the wire bytes: nil once any engine did not count them.
    var paddingBytesSent: Int64? = 0, paddingBytesReceived: Int64? = 0
    var coverBytesSent: Int64? = 0, coverBytesReceived: Int64? = 0
    var carrierReconnects: Int64? = 0, pathMigrations: Int64? = 0, carrierFallbacks: Int64? = 0

    /// Adds one engine's counters, saturating at `Int64.max`. Negative payload counts add 0; a
    /// negative wire count makes the wire totals unknown. A negative padding or cover count makes
    /// both directions of it unknown, and a negative event counter makes that counter unknown.
    mutating func add(_ engine: CoreStatsValues) {
        payloadBytesSent = Self.sum(payloadBytesSent, engine.payloadBytesSent)
        payloadBytesReceived = Self.sum(payloadBytesReceived, engine.payloadBytesReceived)
        payloadPacketsSent = Self.sum(payloadPacketsSent, engine.payloadPacketsSent)
        payloadPacketsReceived = Self.sum(payloadPacketsReceived, engine.payloadPacketsReceived)
        if engine.wireBytesSent < 0 || engine.wireBytesReceived < 0 {
            wireUnknown = true
        }
        wireBytesSent = Self.sum(wireBytesSent, engine.wireBytesSent)
        wireBytesReceived = Self.sum(wireBytesReceived, engine.wireBytesReceived)
        let paddingCounted = engine.paddingBytesSent >= 0 && engine.paddingBytesReceived >= 0
        paddingBytesSent = Self.sum(paddingBytesSent, engine.paddingBytesSent, counted: paddingCounted)
        paddingBytesReceived = Self.sum(paddingBytesReceived, engine.paddingBytesReceived, counted: paddingCounted)
        let coverCounted = engine.coverBytesSent >= 0 && engine.coverBytesReceived >= 0
        coverBytesSent = Self.sum(coverBytesSent, engine.coverBytesSent, counted: coverCounted)
        coverBytesReceived = Self.sum(coverBytesReceived, engine.coverBytesReceived, counted: coverCounted)
        carrierReconnects = Self.sum(carrierReconnects, engine.carrierReconnects,
                                     counted: engine.carrierReconnects >= 0)
        pathMigrations = Self.sum(pathMigrations, engine.pathMigrations, counted: engine.pathMigrations >= 0)
        carrierFallbacks = Self.sum(carrierFallbacks, engine.carrierFallbacks, counted: engine.carrierFallbacks >= 0)
    }

    func adding(_ live: CoreStatsValues?) -> CoreTotals {
        guard let live else { return self }
        var totals = self
        totals.add(live)
        return totals
    }

    private static func sum(_ total: Int64, _ value: Int64) -> Int64 {
        guard value > 0 else { return total }
        let (result, overflow) = total.addingReportingOverflow(value)
        return overflow ? .max : result
    }

    private static func sum(_ total: Int64?, _ value: Int64, counted: Bool) -> Int64? {
        guard counted, let total else { return nil }
        return sum(total, value)
    }
}

/// The session's phase timing, by wall clock so device sleep counts.
struct SessionClock: Equatable, Sendable {
    let startedAt: Date
    private(set) var connectedSince: Date?
    private(set) var outageSince: Date?

    init(startedAt: Date) {
        self.startedAt = startedAt
    }

    mutating func connected(at now: Date) {
        connectedSince = now
        outageSince = nil
    }

    /// Returns true when an established connection was lost (a reconnect to count). The outage
    /// keeps the time it began across repeated failures.
    @discardableResult
    mutating func connectionLost(wasReady: Bool, at now: Date) -> Bool {
        if outageSince == nil {
            outageSince = now
        }
        connectedSince = nil
        return wasReady
    }

    static func phase(ready: Bool, routesInstalled: Bool) -> TunnelStatsSnapshot.Phase {
        if ready { return .connected }
        return routesInstalled ? .reconnecting : .starting
    }

    func phaseSeconds(_ phase: TunnelStatsSnapshot.Phase, now: Date) -> Int64 {
        let since: Date
        switch phase {
        case .connected: since = connectedSince ?? startedAt
        case .reconnecting: since = outageSince ?? startedAt
        case .starting: since = startedAt
        }
        return Self.seconds(from: since, to: now)
    }

    func connectedSeconds(now: Date) -> Int64? {
        connectedSince.map { Self.seconds(from: $0, to: now) }
    }

    /// Whole seconds, never negative (the clock may have been set back).
    private static func seconds(from start: Date, to end: Date) -> Int64 {
        let interval = end.timeIntervalSince(start)
        guard interval > 0, interval.isFinite else { return 0 }
        return Int64(min(interval.rounded(.down), Double(Int64.max / 2)))
    }
}

/// What the provider knows about its session, as plain values.
struct TunnelStatsFacts: Equatable, Sendable {
    var session: UUID
    var phase: TunnelStatsSnapshot.Phase
    var phaseSeconds: Int64
    var connectedSeconds: Int64?
    var transport: VPNTransport
    var reconnects: Int64
    var transportSwitches: Int64
    var alwaysOn: Bool
    var includeAllNetworks: Bool
    var systemServices: Bool
    var blockLAN: Bool
    var strictInbound: Bool
    var dnsOverHTTPS: Bool
    var requirePostQuantum: Bool
    var ipv4Tunneled: Bool
    var ipv6Tunneled: Bool
    /// The effective obfuscation level's raw value.
    var obfuscation: String? = nil
    /// `relayCoverLevel()` of the running engine; nil while none runs.
    var relayCover: Int64? = nil
}

extension TunnelStatsSnapshot {
    static func make(
        facts: TunnelStatsFacts, retired: CoreTotals, live: CoreStatsValues?, uptimeMillis: Int64
    ) -> TunnelStatsSnapshot {
        let totals = retired.adding(live)
        let carrier = live.flatMap { $0.carrier.isEmpty ? nil : $0.carrier }
        let keyExchange = live.flatMap { $0.keyExchange.isEmpty ? nil : $0.keyExchange }
        let postQuantum: String
        if facts.transport == .hy2 && facts.requirePostQuantum {
            postQuantum = "required"
        } else if keyExchange?.contains("MLKEM") == true {
            postQuantum = "negotiated"
        } else if carrier == "udp" {
            postQuantum = "notApplicable"
        } else if keyExchange != nil {
            postQuantum = "classical"
        } else {
            postQuantum = "unknown"
        }
        return TunnelStatsSnapshot(
            v: currentVersion,
            session: facts.session.uuidString,
            t: uptimeMillis,
            phase: facts.phase.rawValue,
            phaseSeconds: facts.phaseSeconds,
            transport: facts.transport.rawValue,
            carrier: carrier,
            connectedFor: facts.connectedSeconds,
            reconnects: facts.reconnects,
            transportSwitches: facts.transportSwitches,
            rttMs: live.flatMap { $0.smoothedRTTMillis >= 0 ? $0.smoothedRTTMillis : nil },
            minRttMs: live.flatMap { $0.minRTTMillis >= 0 ? $0.minRTTMillis : nil },
            keyExchange: keyExchange,
            up: Direction(
                payload: totals.payloadBytesSent,
                packets: totals.payloadPacketsSent,
                wire: totals.wireUnknown ? nil : totals.wireBytesSent,
                padding: totals.paddingBytesSent,
                cover: totals.coverBytesSent
            ),
            down: Direction(
                payload: totals.payloadBytesReceived,
                packets: totals.payloadPacketsReceived,
                wire: totals.wireUnknown ? nil : totals.wireBytesReceived,
                padding: totals.paddingBytesReceived,
                cover: totals.coverBytesReceived
            ),
            protection: Protection(
                alwaysOn: facts.alwaysOn,
                includeAllNetworks: facts.includeAllNetworks,
                systemServices: facts.systemServices,
                blockLAN: facts.blockLAN,
                strictInbound: facts.strictInbound,
                dns: facts.dnsOverHTTPS ? "https" : "tunnel",
                postQuantum: postQuantum,
                obfuscation: facts.obfuscation,
                relayCover: facts.relayCover,
                ipv4: facts.ipv4Tunneled ? "tunneled" : "blocked",
                ipv6: facts.ipv6Tunneled ? "tunneled" : "blocked"
            ),
            carrierReconnects: totals.carrierReconnects,
            migrations: totals.pathMigrations,
            carrierFallbacks: totals.carrierFallbacks
        )
    }
}
