import CuvenCore
#if canImport(Darwin)
import Darwin
#endif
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
    /// The DNS the session installed, or before the first install the one it will install.
    let dnsPath: TunnelDNSPath
    let ipv4Tunneled: Bool
    let ipv6Tunneled: Bool
    /// The physical path is constrained (Low Data Mode).
    let constrainedPath: Bool
    /// 隧道拥塞控制's engine mode for the session (0 NewReno).
    var tunnelCC: Int64 = 0
    /// The 实验性功能 ids ExperimentalSet turned on for the session.
    var experiments: [String] = []
    /// The session's shield (追踪器拦截); its `statsJSON` never blocks.
    var shield: MobileShield? = nil
    /// 追踪器拦截 is on for the session: without a shield the report says it is not working.
    var shieldWanted = false
    /// The settings revisions the session started with.
    var running: TunnelStatsSnapshot.Running? = nil
    /// TunnelCrack LocalNet exposure on the current network.
    var localNetworkExposed = false
    /// The server has both protocols, so the engine's protocol state is reported.
    var switchable = false
    /// The other protocol is registered with the engine (a switch is possible).
    var otherProtocolReady = false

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
            // Unknown (nil) before iOS 17.4, where the flag does not exist.
            deviceCommunication: DeviceCommunication.supported ? routing.includeDeviceCommunication : nil,
            blockLAN: blockLAN,
            strictInbound: strict && transport == .cuvenWG,
            dnsPath: dnsPath,
            requirePostQuantum: requirePostQuantum,
            ipv4Tunneled: ipv4Tunneled,
            ipv6Tunneled: ipv6Tunneled,
            obfuscation: effectiveObfuscation.rawValue,
            relayCover: relayCover.flatMap { $0 >= 0 ? $0 : nil },
            tunnelCC: tunnelCC,
            wakes: TunnelStatsSnapshot.Wakes(solomon: statistics.solomonWakes),
            experiments: experiments,
            running: running,
            localNetworkExposed: localNetworkExposed
        )
    }

    /// The reply to `cuven.stats.v1` and the live carrier, from one read of the engine and one of
    /// the process's memory.
    func read() -> (reply: Data, carrier: String?) {
        let live = engine?.stats()
        let relayCover = engine?.relayCoverLevel()
        let privacy = shield.map { PrivacyReport.decode(Data($0.statsJSON().utf8)) ?? .unavailable }
            ?? (shieldWanted ? .unavailable : nil)
        var memory = ExtensionMemory.sample()
        // COST-A: the running connection's outer packets sent while idle (agile's counter).
        if let idle = live?.idlePacketsSent, idle >= 0 {
            memory = memory ?? TunnelStatsSnapshot.Memory(footprint: nil, peak: nil, available: nil, goHeap: nil)
            memory?.idlePackets = idle
        }
        var facts = facts(relayCover: relayCover)
        if switchable {
            var state = engine.flatMap { ProtocolSwitch.State.decode($0.protocolState()) }
                ?? ProtocolSwitch.State(active: "", draining: "", lastError: "")
            state.otherReady = otherProtocolReady
            facts.protocolSwitch = state
        }
        if let panic = CorePanic.current() {
            facts.corePanic = panic.report
            facts.corePanicMinute = panic.minute
        }
        let snapshot = statistics.snapshot(facts: facts, live: live,
                                           memory: memory, privacy: privacy)
        guard let data = try? JSONEncoder().encode(snapshot) else {
            return (TunnelStatsUnavailable(TunnelStatsUnavailable.encoding).encoded, live?.carrier)
        }
        return (data, live?.carrier)
    }
}

/// hs's MobileLastPanic: the core's last recovered panic report (sanitized, no addresses), read per
/// reply; nil until the core reports one.
enum CorePanic {
    static func read() -> String? {
        let report = MobileLastPanic()
        return report.isEmpty ? nil : report
    }

    private static let lock = NSLock()
    nonisolated(unsafe) private static var seen: (report: String, minute: Int64)?

    /// The report and the minute this process first read it (kept in memory only).
    static func current(now: Date = Date()) -> (report: String, minute: Int64)? {
        guard let report = read() else { return nil }
        lock.lock()
        defer { lock.unlock() }
        if seen?.report != report { seen = (report, Int64(now.timeIntervalSince1970 / 60)) }
        return seen
    }
}

/// The extension's memory for 诊断 › 扩展资源 (ROADMAP16 §1.7): one `task_info` call and one read of
/// the Go runtime's figure, made only when a reply is (once a second while 监控 is open, by message or
/// through the mailbox). No timer, no wake-up, nothing kept.
enum ExtensionMemory {
    static func sample() -> TunnelStatsSnapshot.Memory? {
        let core = MobileReadMemory()
        return TunnelStatsSnapshot.Memory.make(task: taskVMInfo(), goHeapLive: core?.goHeapLive,
                                               gcCycles: core?.gcCycles, cpuMillis: cpuMillis(),
                                               wakeups: wakeups())
    }

    /// This process's wake-ups since it started (`task_info(TASK_POWER_INFO)`, COST-A): interrupt
    /// wake-ups and those from platform idle; nil when the call fails.
    static func wakeups() -> (all: Int64, idle: Int64)? {
        var info = task_power_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_power_info_data_t>.size / MemoryLayout<natural_t>.size)
        let status = withUnsafeMutablePointer(to: &info) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { words in
                task_info(mach_task_self_, task_flavor_t(TASK_POWER_INFO), words, &count)
            }
        }
        guard status == KERN_SUCCESS else { return nil }
        return (Int64(clamping: info.task_interrupt_wakeups), Int64(clamping: info.task_platform_idle_wakeups))
    }

    /// CPU time this process has used since it started, user and system, in milliseconds (COST-A).
    static func cpuMillis() -> Int64? {
        var usage = rusage()
        #if os(Linux)
        // The Linux typecheck harness: glibc spells RUSAGE_SELF as an enum.
        let who = __rusage_who_t(RUSAGE_SELF.rawValue)
        #else
        let who = RUSAGE_SELF
        #endif
        guard getrusage(who, &usage) == 0 else { return nil }
        let seconds = Int64(usage.ru_utime.tv_sec) + Int64(usage.ru_stime.tv_sec)
        let micros = Int64(usage.ru_utime.tv_usec) + Int64(usage.ru_stime.tv_usec)
        return seconds * 1000 + micros / 1000
    }

    /// `task_info(TASK_VM_INFO)` of this process; nil when the call fails.
    static func taskVMInfo() -> TaskVMReading? {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let status = withUnsafeMutablePointer(to: &info) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { words in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), words, &count)
            }
        }
        guard status == KERN_SUCCESS else { return nil }
        return TaskVMReading(
            filledWords: UInt32(count),
            footprint: .init(value: Int64(clamping: info.phys_footprint), end: footprintEnd),
            peak: .init(value: Int64(clamping: info.ledger_phys_footprint_peak), end: peakEnd),
            available: .init(value: Int64(clamping: info.limit_bytes_remaining), end: availableEnd)
        )
    }

    // Where each field ends, in the 32-bit words `task_info` counts (the SDK's TASK_VM_INFO_REVn_COUNT
    // macros, which Swift does not import).
    private static let footprintEnd = end(of: \task_vm_info_data_t.phys_footprint)
    private static let peakEnd = end(of: \task_vm_info_data_t.ledger_phys_footprint_peak)
    private static let availableEnd = end(of: \task_vm_info_data_t.limit_bytes_remaining)

    private static func end<Field>(of field: KeyPath<task_vm_info_data_t, Field>) -> UInt32 {
        guard let offset = MemoryLayout<task_vm_info_data_t>.offset(of: field) else { return .max }
        return UInt32((offset + MemoryLayout<Field>.size) / MemoryLayout<natural_t>.size)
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
