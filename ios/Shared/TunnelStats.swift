import Foundation

/// The traffic monitor's view of the running tunnel, read with `cuven.stats.v1`. It carries no
/// address, host name, key or flow detail, and neither side logs or stores it.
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
        /// Phase 2 (SPEC4); absent in phase 1.
        var padding: Int64?
        /// Phase 2 (SPEC4); absent in phase 1.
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
        /// Phase 2: "off" | "balanced" | "strong".
        var obfuscation: String?
        /// Phase 2: 0 | 1 | 2.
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
    // Reserved for phase 2 (SPEC4); absent in phase 1.
    var carrierReconnects: Int64?
    var migrations: Int64?
    var carrierFallbacks: Int64?

    var phaseValue: Phase? { Phase(rawValue: phase) }
    var transportValue: VPNTransport? { VPNTransport(rawValue: transport) }
}

/// One engine's counters (`MobileStats`) as plain values. -1 means unknown, as in Go.
struct CoreStatsValues: Equatable, Sendable {
    var payloadBytesSent: Int64 = 0, payloadBytesReceived: Int64 = 0
    var payloadPacketsSent: Int64 = 0, payloadPacketsReceived: Int64 = 0
    var wireBytesSent: Int64 = 0, wireBytesReceived: Int64 = 0
    var smoothedRTTMillis: Int64 = -1, minRTTMillis: Int64 = -1
    var carrier = "", keyExchange = ""
}

/// Totals of the engines a tunnel session has retired.
struct CoreTotals: Equatable, Sendable {
    var payloadBytesSent: Int64 = 0, payloadBytesReceived: Int64 = 0
    var payloadPacketsSent: Int64 = 0, payloadPacketsReceived: Int64 = 0
    var wireBytesSent: Int64 = 0, wireBytesReceived: Int64 = 0
    /// Some engine reported wire bytes as unknown (-1): wire totals are unknown.
    var wireUnknown = false

    /// Adds one engine's counters, saturating at `Int64.max`. Negative payload counts add 0; a
    /// negative wire count makes the wire totals unknown.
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
    /// Phase 2.
    var obfuscation: String? = nil
    /// Phase 2.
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
                padding: nil,
                cover: nil
            ),
            down: Direction(
                payload: totals.payloadBytesReceived,
                packets: totals.payloadPacketsReceived,
                wire: totals.wireUnknown ? nil : totals.wireBytesReceived,
                padding: nil,
                cover: nil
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
            carrierReconnects: nil,
            migrations: nil,
            carrierFallbacks: nil
        )
    }
}
