import Foundation

/// The traffic monitor's view of the running tunnel, read with `cuven.stats.v1`. It carries no
/// address, host name, key or flow detail (the extension's memory figures are numbers too), and
/// neither side logs it. Neither side stores it either, except when iOS refuses the app's provider
/// messages: then the extension passes it to 监控 as a sealed keychain item (Mailbox.swift), only
/// while 监控 asks, deleted after reading and at stop.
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
        /// AirPlay, CarPlay and other device communication use the tunnel; nil from an extension that
        /// predates it.
        var deviceCommunication: Bool? = nil
        var blockLAN: Bool
        var strictInbound: Bool
        /// "https" | "tunnel": "https" only while iOS itself encrypts the system's DNS (`dnsPath`
        /// os-doh). Before the first network settings are installed, what the start installs.
        var dns: String
        /// How the system's DNS leaves the device, from the settings the extension installed: a
        /// `TunnelDNSPath` raw value, "os-doh" | "core-plain" | "plain" (DESIGN13 adds "core-doh" and
        /// "core-dot", so the app reads it as a string). nil from an extension that predates it.
        var dnsPath: String?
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
    /// A `VPNTransport` raw value: "cuvenWG" or "rome" (an extension older than Hysteria 2's removal
    /// may say "hy2").
    var transport: String
    /// "https3" | "tcp" | "udp" | "hy2", or for Cuven Rome "rome-q" (HTTP/3) | "rome-t" (HTTP/2 over
    /// TCP) | "rome" (between connections); nil while no engine runs.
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
    /// The extension's memory when the reply was made; nil from an extension that predates it, or
    /// when neither the system nor the core reported a figure.
    var memory: Memory?
    /// 隧道拥塞控制 (实验性, DESIGN17 E7), only while the session runs another choice than NewReno;
    /// nil otherwise and from an extension that predates it.
    var tunnelCC: TunnelCC? = nil
    /// 追踪器拦截's report (`Shield.statsJSON`: counts and catalogue ids only); nil while the switch
    /// is off and from an extension that predates it.
    var privacy: PrivacyReport? = nil
    /// Wakes of the session while it ran Cuven Solomon with a usable path, and how many of them
    /// redialled (唤醒后立即重连's 对比测试, DESIGN19 REL-B); nil from an extension that predates it.
    var wakes: Wakes? = nil
    /// The 实验性功能 ids ExperimentalSet turned on for this session (saved and 对比测试's arm), so
    /// 对比测试 counts a connection only while the feature under test ran; nil from an extension that
    /// predates it. Feature ids only, never kept by the app.
    var experiments: [String]? = nil
    /// The core's last recovered panic (MobileLastPanic, sanitized by the core: no addresses), at most
    /// `maxCorePanic` characters; nil when there was none.
    var corePanic: String? = nil
    static let maxCorePanic = 600
    /// The minute the extension first read `corePanic` (minutes since 1970).
    var corePanicMinute: Int64? = nil
    /// How the tunnel's HTTPS/3 carriers sent their envelopes: cumulative over every HTTPS/3 carrier
    /// this tunnel session has had (the counts survive reconnects and a fallback to TCP and back).
    /// Counts only. nil while the current carrier is not HTTPS/3, while the core does not count them,
    /// and from an extension that predates it.
    var http3Packets: HTTP3Packets? = nil
    /// The core's IP-freeze mark (Stats.ServerIPLikelyBlocked): connections to the relay's address were
    /// repeatedly cut after a little data on this network. Present only while true; it clears after a
    /// sustained connection, at the latest after an hour.
    var serverIPLikelyBlocked: Bool? = nil
    /// The settings revisions this session started with, and how its configuration was read: what
    /// the app compares with its own to show 「已确认」 or 「重新连接后生效」 when provider messages are
    /// refused (a re-signed install) and only the mailbox gets through. Revisions only: no rule,
    /// host or address. nil from an extension that predates it.
    var running: Running? = nil
    /// TunnelCrack LocalNet: local traffic leaves outside the tunnel and the current Wi-Fi's "LAN" is
    /// routable (LocalNetworkGuard). Present only while true.
    var localNetworkExposed: Bool? = nil
    /// The engine's protocol state on a 2-in-1 server (`ProtocolSwitch.State`: active, draining, last
    /// failed switch); nil for a server with one protocol and from an extension that predates it.
    var protocolSwitch: ProtocolSwitch.State? = nil

    struct Running: Codable, Equatable, Sendable {
        var notifications: UInt64?
        var exemptions: UInt64?
        var trackers: Int64?
        /// "v2" (the keychain mirror, bound by every field), "v1" (an older mirror, without K and
        /// 例外网络), nil (the configuration's own values).
        var mirror: String?
    }

    /// Cuven Rome's session (ROME-CLIENT §8): counters only, no addresses; nil for other transports
    /// and from an extension that predates it.
    var rome: Rome? = nil

    struct Rome: Codable, Equatable, Sendable {
        /// The current connection's session request went in 0-RTT and was accepted.
        var early: Bool
        /// Sessions resumed on a new connection.
        var resumed: Int64
        /// TCP connections carried across a reconnect, and those reset because they could not be.
        var flowsResumed: Int64
        var flowsLost: Int64

        init?(live: CoreStatsValues?) {
            guard let live, live.carrier == "rome" else { return nil }
            early = live.romeEarly
            resumed = max(0, live.romeResumed)
            flowsResumed = max(0, live.romeFlowsResumed)
            flowsLost = max(0, live.romeFlowsLost)
        }

        /// The snapshot's carrier for the core's "rome" and its `romeCarrier`.
        static func carrier(_ romeCarrier: String) -> String {
            switch romeCarrier {
            case "q": "rome-q"
            case "t": "rome-t"
            default: "rome"
            }
        }
    }

    /// 「服务器 IP 可能已被封锁」, as 诊断 and the connection card show it while the mark holds.
    static let serverIPBlockedText = "服务器 IP 可能已被封锁：连接多次在收到少量数据后中断。可在服务器上更换 IP 或使用其他服务器。"

    struct HTTP3Packets: Codable, Equatable, Sendable {
        let datagrams: Int64
        let capsules: Int64
        let drops: Int64
        /// Split pieces sent and received, and pairs left incomplete; nil while not counted (a core
        /// before option C).
        var splitSent: Int64? = nil
        var splitReceived: Int64? = nil
        var splitIncomplete: Int64? = nil

        /// From the engine's cumulative counters, only while on HTTPS/3 and only when all are counted.
        init?(carrier: String?, live: CoreStatsValues?) {
            guard carrier == "https3", let live, live.datagramsSent >= 0, live.capsulesSent >= 0,
                  live.capsuleDrops >= 0 else { return nil }
            datagrams = live.datagramsSent
            capsules = live.capsulesSent
            drops = live.capsuleDrops
            splitSent = live.splitPiecesSent >= 0 ? live.splitPiecesSent : nil
            splitReceived = live.splitPiecesReceived >= 0 ? live.splitPiecesReceived : nil
            splitIncomplete = live.splitIncomplete >= 0 ? live.splitIncomplete : nil
        }
    }

    struct Wakes: Codable, Equatable, Sendable {
        let solomon: Int64
        /// The core's wake redials (唤醒后立即重连 is the core's, DESIGN19 REL-B); nil until the core
        /// counts them, so 对比测试 never compares one arm's app-side count with the other's.
        var redials: Int64? = nil
    }

    /// The running connection's tunnel congestion control.
    struct TunnelCC: Codable, Equatable, Sendable {
        /// The engine mode the session asked for: 1 断路器, 2 BBRv3, 3 自动.
        var mode: Int64
        /// The upload controller in effect: "newreno" | "breaker" | "bbr3"; nil off HTTPS/3, while
        /// no engine runs, or when the core does not say.
        var upload: String?
        /// The download controller the server granted: "newreno" | "breaker" | "bbr3"; "none" when
        /// the server did not enable one; nil when unknown.
        var download: String?
        /// 自动's controller changes on this connection.
        var switches: Int64?
        /// Falls back to NewReno after a controller broke an invariant (`ccFallbacks`).
        var fallbacks: Int64?
        /// BBRv3 was chosen and NewReno uploads instead: BBRv3 has not passed its gate. nil when not
        /// so, and from an extension that predates it.
        var bbr3Unavailable: Bool?
        /// The upload controller asked for, 自动 resolved: "newreno" | "breaker" | "bbr3"; nil unknown.
        var requested: String?

        /// nil for mode 0 (NewReno), unless TCP 加速 (TCP-TERM) pins the upload to BBRv1 ("bbr1"):
        /// otherwise nothing experimental to show.
        init?(mode: Int64, live: CoreStatsValues?) {
            let pinned = live?.tunnelCCUpload == "bbr1" || live?.tunnelCCUpload == "losstol"
            guard (1...3).contains(mode) || (mode == 0 && pinned) else { return nil }
            self.mode = mode
            upload = live.flatMap { Self.known($0.tunnelCCUpload, ["newreno", "breaker", "bbr3", "bbr1", "losstol"]) }
            download = live.flatMap { Self.known($0.tunnelCCDownload, ["newreno", "breaker", "bbr3", "bbr1", "losstol", "trm", "none"]) }
            switches = live.flatMap { $0.tunnelCCAutoSwitches >= 0 ? $0.tunnelCCAutoSwitches : nil }
            fallbacks = live.flatMap { $0.tunnelCCFallbacks >= 0 ? $0.tunnelCCFallbacks : nil }
            bbr3Unavailable = live?.tunnelCCBBR3Unavailable == true ? true : nil
            requested = live.flatMap { Self.known($0.tunnelCCRequested, ["newreno", "breaker", "bbr3"]) }
        }

        private static func known(_ value: String, _ names: Set<String>) -> String? {
            names.contains(value) ? value : nil
        }
    }

    /// The extension's memory for 诊断 › 扩展资源 and the ROADMAP16 §1.7 ledgers, in bytes. Numbers
    /// only. A value is nil when the system or the core did not report it.
    struct Memory: Codable, Equatable, Sendable {
        /// `phys_footprint`: what iOS counts against the extension's memory limit (the dirty and
        /// compressed memory of the whole process: the Go core, Swift and the system's frameworks).
        var footprint: Int64?
        /// The highest footprint since the extension process started (the kernel's ledger peak, so
        /// it also catches spikes between replies); never below `footprint`.
        var peak: Int64?
        /// How much more the extension may use before iOS ends it for memory; nil when the system
        /// names no limit.
        var available: Int64?
        /// The Go core's heap that its last garbage collection found live (`ReadMemory` in
        /// core/mobile); 0 before the first collection.
        var goHeap: Int64?
        /// The Go core's garbage collections since the extension process started (DESIGN19 COST-A).
        var gcCycles: Int64? = nil
        /// CPU time the extension process has used since it started, user and system, in
        /// milliseconds (`getrusage`; COST-A). Read on each reply, kept nowhere.
        var cpuMillis: Int64? = nil
        /// Outer packets the running connection sent while no inner packet had crossed for a while
        /// (keepalives, cover, probes): the radio's idle wake-ups (COST-A, the core's
        /// `Stats.IdlePacketsSent`, agile COST-5a); nil when the core does not count them.
        var idlePackets: Int64? = nil
        /// The extension process's CPU wake-ups since it started (`task_info(TASK_POWER_INFO)`:
        /// interrupt wake-ups, timers included), and of those the ones from the platform's idle
        /// state, the costliest for the battery (COST-A). Read on each reply, kept nowhere; nil from
        /// an extension that predates them.
        var wakeups: Int64? = nil
        var idleWakeups: Int64? = nil

        /// ROADMAP16 §1.7 (core/REGISTRY.md ledgers): the extension's footprint stays at or below
        /// 40 MiB (p99), and the live Go heap at or below 24 MiB.
        static let footprintCeiling: Int64 = 40 << 20
        static let goHeapCeiling: Int64 = 24 << 20
    }

    var phaseValue: Phase? { Phase(rawValue: phase) }
    var transportValue: VPNTransport? { VPNTransport(rawValue: transport) }
}

extension TunnelStatsSnapshot.Protection {
    /// nil for a value this version does not know, or from an extension that predates it.
    var dnsPathValue: TunnelDNSPath? { dnsPath.flatMap(TunnelDNSPath.init(rawValue:)) }
}

// MARK: - DNS as installed (extension side)

/// How the system's DNS queries leave the device while the tunnel runs, as the extension installed
/// it (DESIGN13 §3.4 `dnsPath`; its resolver stages add core-doh and core-dot).
enum TunnelDNSPath: String, Codable, Equatable, Sendable, CaseIterable {
    /// iOS sends DNS over HTTPS to the profile's resolver (`NEDNSOverHTTPSSettings`), inside the
    /// tunnel: neither the network nor the server reads the names.
    case osDoH = "os-doh"
    /// The system asks the 例外网络 layer's resolver in the extension. It resolves exempt names
    /// outside the tunnel and forwards every other query as plain DNS, inside the tunnel, to the
    /// profile's first IPv4 DNS server; after the server it travels in clear.
    case corePlain = "core-plain"
    /// The system sends plain DNS to the profile's DNS servers, inside the tunnel; after the server
    /// it travels in clear.
    case plain

    /// `Protection.dns`: "https" only when iOS itself encrypts the queries.
    var protectionDNS: String { self == .osDoH ? "https" : "tunnel" }
}

/// The DNS settings of the tunnel's network settings, decided in this one place, so the path the
/// extension reports is the one it installed (D13-TRUTH: 智能模式 with 例外网络 installs the
/// plain resolver, never DNS over HTTPS).
enum TunnelDNSChoice: Equatable, Sendable {
    /// The 例外网络 layer's synthetic resolver address.
    case exemptionResolver(String)
    /// DNS over HTTPS at `url`, bootstrapped from `servers`.
    case https(url: URL, servers: [String])
    /// Plain DNS to `servers`.
    case plain(servers: [String])

    /// The 例外网络 resolver whenever the session has one, because it must see every query; else
    /// DNS over HTTPS when the plan has a URL (高安全模式 and 智能模式); else plain DNS.
    init(resolver: String?, dohURL: URL?, servers: [String]) {
        if let resolver {
            self = .exemptionResolver(resolver)
        } else if let dohURL {
            self = .https(url: dohURL, servers: servers)
        } else {
            self = .plain(servers: servers)
        }
    }

    init(plan: TunnelNetworkPlan, resolver: String?) {
        self.init(resolver: resolver, dohURL: plan.dnsOverHTTPSURL, servers: plan.dnsServers)
    }

    var path: TunnelDNSPath {
        switch self {
        case .exemptionResolver: .corePlain
        case .https: .osDoH
        case .plain: .plain
        }
    }
}

// MARK: - Memory (extension side)

/// One `task_info(TASK_VM_INFO)` reply as plain values (the call is in StatsBoard.swift). The kernel
/// fills the structure up to `filledWords` 32-bit words; an older kernel fills fewer revisions, so a
/// field counts only when it ends within them.
struct TaskVMReading: Equatable, Sendable {
    struct Field: Equatable, Sendable {
        var value: Int64
        /// 32-bit words of `task_vm_info` through the end of the field.
        var end: UInt32
    }

    var filledWords: UInt32
    /// `phys_footprint` (revision 1).
    var footprint: Field
    /// `ledger_phys_footprint_peak` (revision 3).
    var peak: Field
    /// `limit_bytes_remaining` (revision 4); 0 when the process has no limit.
    var available: Field

    /// The field's value when the kernel filled it and it is positive.
    func value(_ field: Field) -> Int64? {
        field.end <= filledWords && field.value > 0 ? field.value : nil
    }
}

extension TunnelStatsSnapshot.Memory {
    /// From the kernel's reply (nil when `task_info` failed) and the core's live heap (nil when not
    /// read). nil when neither reported a figure.
    static func make(task: TaskVMReading?, goHeapLive: Int64?, gcCycles: Int64? = nil, cpuMillis: Int64? = nil,
                     idlePackets: Int64? = nil, wakeups: (all: Int64, idle: Int64)? = nil) -> Self? {
        let footprint = task.flatMap { $0.value($0.footprint) }
        let recordedPeak = task.flatMap { $0.value($0.peak) }
        // The ledger peak is never below the footprint; a late read must not show it so.
        let peak = recordedPeak.map { max($0, footprint ?? 0) }
        let available = task.flatMap { $0.value($0.available) }
        let goHeap = goHeapLive.flatMap { $0 >= 0 ? $0 : nil }
        let gc = gcCycles.flatMap { $0 >= 0 ? $0 : nil }
        let cpu = cpuMillis.flatMap { $0 >= 0 ? $0 : nil }
        let idle = idlePackets.flatMap { $0 >= 0 ? $0 : nil }
        let wake = wakeups.flatMap { $0.all >= 0 && $0.idle >= 0 ? $0 : nil }
        guard footprint != nil || peak != nil || available != nil || goHeap != nil || gc != nil || cpu != nil
            || idle != nil || wake != nil else { return nil }
        return Self(footprint: footprint, peak: peak, available: available, goHeap: goHeap, gcCycles: gc, cpuMillis: cpu,
                    idlePackets: idle, wakeups: wake?.all, idleWakeups: wake?.idle)
    }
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
    /// 隧道拥塞控制 (decide's Stats, handoff/decide.md DESIGN17 E7), of the running connection: the
    /// upload controller in effect ("newreno" | "breaker" | "bbr3"; "" unknown), the download
    /// controller the server granted (a controller name; "none" not enabled; "" unknown), 自动's
    /// changes (-1 unless 自动) and the fallbacks to NewReno (-1 unknown).
    var tunnelCCUpload = "", tunnelCCDownload = ""
    var tunnelCCAutoSwitches: Int64 = -1, tunnelCCFallbacks: Int64 = -1
    var tunnelCCBBR3Unavailable = false
    var tunnelCCRequested = ""
    /// Envelopes the tunnel's HTTPS/3 carriers sent as QUIC DATAGRAMs, sent as DATAGRAM capsules on the
    /// request stream, and dropped (the relay's receive window had no room, or the request stream's unsent
    /// backlog would exceed about 50 ms of sending: hs's backlog bound), cumulative for the tunnel
    /// session; -1 when not counted.
    var datagramsSent: Int64 = -1, capsulesSent: Int64 = -1, capsuleDrops: Int64 = -1
    /// hs's split envelopes (option C): pieces sent (2 per split envelope) and authenticated pieces
    /// received, and pairs the reassembler gave up on (receive side; each is one lost inner packet);
    /// cumulative for the tunnel session, -1 when not counted. Split pieces are not in datagramsSent.
    var splitPiecesSent: Int64 = -1, splitPiecesReceived: Int64 = -1, splitIncomplete: Int64 = -1
    /// Stats.ServerIPLikelyBlocked (decide's IP-freeze rule); false when the core does not report it.
    var serverIPLikelyBlocked = false
    /// Cuven Rome (carrier "rome"): the current connection "q" | "t" ("" between connections), whether
    /// it used 0-RTT, and the session's resumption counters.
    var romeCarrier = ""
    var romeEarly = false
    var romeResumed: Int64 = 0, romeFlowsResumed: Int64 = 0, romeFlowsLost: Int64 = 0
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
    var deviceCommunication: Bool? = nil
    var blockLAN: Bool
    var strictInbound: Bool
    /// The DNS the extension installed (before the first install, the one the start installs).
    var dnsPath: TunnelDNSPath
    var requirePostQuantum: Bool
    var ipv4Tunneled: Bool
    var ipv6Tunneled: Bool
    /// The effective obfuscation level's raw value.
    var obfuscation: String? = nil
    /// `relayCoverLevel()` of the running engine; nil while none runs.
    var relayCover: Int64? = nil
    /// 隧道拥塞控制's engine mode for the session (`ExperimentalStart.tunnelCCMode`); 0 NewReno.
    var tunnelCC: Int64 = 0
    /// Solomon wakes and their redials (`TunnelStatsSnapshot.wakes`).
    var wakes: TunnelStatsSnapshot.Wakes? = nil
    /// The 实验性功能 ids on for the session (`TunnelStatsSnapshot.experiments`).
    var experiments: [String]? = nil
    /// hs's MobileLastPanic: the core's last recovered panic, sanitized (no addresses); nil when none.
    var corePanic: String? = nil
    var corePanicMinute: Int64? = nil
    /// The settings revisions the session started with (`TunnelStatsSnapshot.running`).
    var running: TunnelStatsSnapshot.Running? = nil
    var localNetworkExposed = false
    /// The engine's protocol state on a 2-in-1 server.
    var protocolSwitch: ProtocolSwitch.State? = nil
}

extension TunnelStatsSnapshot {
    static func make(
        facts: TunnelStatsFacts, retired: CoreTotals, live: CoreStatsValues?, uptimeMillis: Int64,
        memory: Memory? = nil, privacy: PrivacyReport? = nil
    ) -> TunnelStatsSnapshot {
        let totals = retired.adding(live)
        let carrier = live.flatMap { live in
            live.carrier == "rome" ? Rome.carrier(live.romeCarrier) : (live.carrier.isEmpty ? nil : live.carrier)
        }
        let keyExchange = live.flatMap { $0.keyExchange.isEmpty ? nil : $0.keyExchange }
        let postQuantum: String
        if keyExchange?.contains("MLKEM") == true {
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
                deviceCommunication: facts.deviceCommunication,
                blockLAN: facts.blockLAN,
                strictInbound: facts.strictInbound,
                dns: facts.dnsPath.protectionDNS,
                dnsPath: facts.dnsPath.rawValue,
                postQuantum: postQuantum,
                obfuscation: facts.obfuscation,
                relayCover: facts.relayCover,
                ipv4: facts.ipv4Tunneled ? "tunneled" : "blocked",
                ipv6: facts.ipv6Tunneled ? "tunneled" : "blocked"
            ),
            carrierReconnects: totals.carrierReconnects,
            migrations: totals.pathMigrations,
            carrierFallbacks: totals.carrierFallbacks,
            memory: memory,
            tunnelCC: TunnelCC(mode: facts.tunnelCC, live: live),
            privacy: privacy,
            wakes: facts.wakes,
            experiments: facts.experiments,
            corePanic: facts.corePanic.flatMap { $0.isEmpty ? nil : String($0.prefix(maxCorePanic)) },
            corePanicMinute: facts.corePanic?.isEmpty == false ? facts.corePanicMinute : nil,
            http3Packets: HTTP3Packets(carrier: carrier, live: live),
            serverIPLikelyBlocked: live?.serverIPLikelyBlocked == true ? true : nil,
            running: facts.running,
            localNetworkExposed: facts.localNetworkExposed ? true : nil,
            protocolSwitch: facts.protocolSwitch,
            rome: Rome(live: live)
        )
    }
}
