import CuvenCore
import Foundation

/// What `cuven.stats.v1` reads from a tunnel session, as plain values plus the running engine.
/// The session publishes a new copy on the state queue whenever one of these changes, so the
/// reply never waits for the state queue. Nothing here is logged or stored; the statistics mailbox
/// (TunnelMailbox) seals the same reply for 监控 when iOS refuses the app's messages.
struct StatsSource {
    let session: UUID
    let ready: Bool
    let routesInstalled: Bool
    let statistics: SessionStatistics
    /// The running engine; nil between connections. Its `stats()` and `relayCoverLevel()` are safe
    /// to call from any thread, also while or after it stops, and never block on the network.
    let engine: MobileEngine?
    let transport: VPNTransport
    let obfuscation: ObfuscationLevel
    let requirePostQuantum: Bool
    let strict: Bool
    let alwaysOn: Bool
    let routing: TunnelRoutingPolicy
    let blockLAN: Bool
    let dnsOverHTTPS: Bool
    let ipv4Tunneled: Bool
    let ipv6Tunneled: Bool
    /// The physical path is constrained (Low Data Mode).
    let constrainedPath: Bool

    func facts(relayCover: Int64?, now: Date = Date()) -> TunnelStatsFacts {
        let phase = SessionClock.phase(ready: ready, routesInstalled: routesInstalled)
        // The core runs strong as balanced in Low Data Mode.
        let effectiveObfuscation: ObfuscationLevel = obfuscation == .strong && constrainedPath ? .balanced : obfuscation
        return TunnelStatsFacts(
            session: session,
            phase: phase,
            phaseSeconds: statistics.clock.phaseSeconds(phase, now: now),
            connectedSeconds: statistics.clock.connectedSeconds(now: now),
            transport: transport,
            reconnects: statistics.reconnects,
            transportSwitches: statistics.transportSwitches,
            alwaysOn: alwaysOn,
            includeAllNetworks: routing.includeAllNetworks,
            systemServices: routing.includeSystemServices,
            blockLAN: blockLAN,
            strictInbound: strict && transport == .cuvenWG,
            dnsOverHTTPS: dnsOverHTTPS,
            requirePostQuantum: requirePostQuantum,
            ipv4Tunneled: ipv4Tunneled,
            ipv6Tunneled: ipv6Tunneled,
            obfuscation: effectiveObfuscation.rawValue,
            relayCover: relayCover.flatMap { $0 >= 0 ? $0 : nil }
        )
    }

    /// The reply to `cuven.stats.v1` and the live carrier, from one read of the engine.
    func read() -> (reply: Data, carrier: String?) {
        let live = engine?.stats()
        let relayCover = engine?.relayCoverLevel()
        let snapshot = statistics.snapshot(facts: facts(relayCover: relayCover), live: live)
        guard let data = try? JSONEncoder().encode(snapshot) else {
            return (TunnelStatsUnavailable(TunnelStatsUnavailable.encoding).encoded, live?.carrier)
        }
        return (data, live?.carrier)
    }
}

/// The process's current statistics source. It is process-wide, so `cuven.stats.v1` finds the
/// running session whichever provider object the system hands the message to. Only the session
/// that `begin` installed can replace or clear it.
final class StatsBoard: @unchecked Sendable {
    static let shared = StatsBoard()

    private let lock = NSLock()
    private var source: StatsSource?

    /// A session became the provider's session.
    func begin(_ source: StatsSource) {
        lock.lock()
        self.source = source
        lock.unlock()
    }

    /// The session changed. Ignored unless it is the current session.
    func update(_ source: StatsSource) {
        lock.lock()
        if self.source?.session == source.session {
            self.source = source
        }
        lock.unlock()
    }

    /// The session ended. Ignored unless it is the current session.
    func end(session: UUID) {
        lock.lock()
        if source?.session == session {
            source = nil
        }
        lock.unlock()
    }

    var current: StatsSource? {
        lock.lock()
        defer { lock.unlock() }
        return source
    }

    /// The board's state for `cuven.ping`: no session, a session not connected (starting or
    /// reconnecting), or a connected one.
    var board: ExtensionPing.Board {
        guard let source = current else { return .none }
        return source.ready ? .ready : .starting
    }
}
