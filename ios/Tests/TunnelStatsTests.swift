import Foundation
import XCTest
@testable import Cuven

/// The `cuven.stats.v1` snapshot (SPEC-UI §6.2, §6.5) and what 监控 derives from it (§7.6–7.8):
/// decoding, the extension-side totals and clock, rates and their reset rules, the traffic
/// composition, number formatting and the protection rows. Logic only; no UI.
final class TunnelStatsTests: XCTestCase {
    /// The phase-1 shape, as the extension encodes it.
    static let sampleJSON = """
    {"v":1,"session":"5E0F2C9A-6A0B-4C1E-9D1B-2C3D4E5F6A7B","t":183456789,"phase":"connected",
     "phaseSeconds":5077,"transport":"cuvenWG","carrier":"https3","connectedFor":5077,"reconnects":1,
     "transportSwitches":0,"rttMs":42,"minRttMs":38,"keyExchange":"X25519MLKEM768",
     "up":{"payload":1203400,"packets":2100,"wire":1450000},
     "down":{"payload":9877000,"packets":8100,"wire":10790000},
     "protection":{"alwaysOn":true,"includeAllNetworks":true,"systemServices":true,"blockLAN":true,
       "strictInbound":true,"dns":"https","postQuantum":"negotiated","ipv4":"tunneled","ipv6":"tunneled"}}
    """

    private func sample() throws -> TunnelStatsSnapshot {
        try JSONDecoder().decode(TunnelStatsSnapshot.self, from: Data(Self.sampleJSON.utf8))
    }

    /// The sample at time `t` (ms) with the given payload counters.
    private func snapshot(session: String = "A", t: Int64, up: Int64, down: Int64) throws -> TunnelStatsSnapshot {
        var s = try sample()
        s.session = session
        s.t = t
        s.up.payload = up
        s.down.payload = down
        return s
    }

    // MARK: Decoding

    func testDecodesSample() throws {
        let s = try sample()
        XCTAssertEqual(s.v, 1)
        XCTAssertEqual(s.session, "5E0F2C9A-6A0B-4C1E-9D1B-2C3D4E5F6A7B")
        XCTAssertEqual(s.t, 183_456_789)
        XCTAssertEqual(s.phase, "connected")
        XCTAssertEqual(s.phaseSeconds, 5077)
        XCTAssertEqual(s.transport, "cuvenWG")
        XCTAssertEqual(s.carrier, "https3")
        XCTAssertEqual(s.connectedFor, 5077)
        XCTAssertEqual(s.reconnects, 1)
        XCTAssertEqual(s.rttMs, 42)
        XCTAssertEqual(s.minRttMs, 38)
        XCTAssertEqual(s.keyExchange, "X25519MLKEM768")
        XCTAssertEqual(s.up.payload, 1_203_400)
        XCTAssertEqual(s.up.packets, 2100)
        XCTAssertEqual(s.up.wire, 1_450_000)
        XCTAssertNil(s.up.padding)
        XCTAssertNil(s.down.cover)
        XCTAssertEqual(s.down.wire, 10_790_000)
        XCTAssertEqual(s.protection.dns, "https")
        XCTAssertEqual(s.protection.postQuantum, "negotiated")
        XCTAssertNil(s.protection.obfuscation)
        XCTAssertNil(s.protection.relayCover)
        XCTAssertNil(s.carrierReconnects)
        XCTAssertNil(s.migrations)
        XCTAssertNil(s.carrierFallbacks)
    }

    func testRoundTripOmitsNilOptionals() throws {
        let s = try sample()
        let data = try JSONEncoder().encode(s)
        XCTAssertEqual(try JSONDecoder().decode(TunnelStatsSnapshot.self, from: data), s)

        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertNil(object["carrierReconnects"])
        XCTAssertNil(object["migrations"])
        let up = try XCTUnwrap(object["up"] as? [String: Any])
        XCTAssertNil(up["padding"])
        XCTAssertNil(up["cover"])
        let protection = try XCTUnwrap(object["protection"] as? [String: Any])
        XCTAssertNil(protection["obfuscation"])
    }

    func testIgnoresUnknownKeys() throws {
        let extended = Self.sampleJSON.replacingOccurrences(of: "{\"v\":1,", with: "{\"v\":1,\"future\":[1,2],")
        let s = try JSONDecoder().decode(TunnelStatsSnapshot.self, from: Data(extended.utf8))
        XCTAssertEqual(s, try sample())
    }

    // MARK: CoreTotals (extension side)

    func testCoreTotalsAddEngines() {
        var totals = CoreTotals()
        totals.add(CoreStatsValues(payloadBytesSent: 100, payloadBytesReceived: 200, payloadPacketsSent: 1,
                                   payloadPacketsReceived: 2, wireBytesSent: 150, wireBytesReceived: 260))
        totals.add(CoreStatsValues(payloadBytesSent: 10, payloadBytesReceived: 20, payloadPacketsSent: 3,
                                   payloadPacketsReceived: 4, wireBytesSent: 15, wireBytesReceived: 26))
        XCTAssertEqual(totals.payloadBytesSent, 110)
        XCTAssertEqual(totals.payloadBytesReceived, 220)
        XCTAssertEqual(totals.payloadPacketsSent, 4)
        XCTAssertEqual(totals.payloadPacketsReceived, 6)
        XCTAssertEqual(totals.wireBytesSent, 165)
        XCTAssertEqual(totals.wireBytesReceived, 286)
        XCTAssertFalse(totals.wireUnknown)
    }

    func testCoreTotalsWireUnknown() {
        var unknown = CoreTotals()
        unknown.add(CoreStatsValues(payloadBytesSent: 5, wireBytesSent: -1, wireBytesReceived: 7))
        XCTAssertTrue(unknown.wireUnknown)

        // An engine that never started reports zeros, which are known values.
        var idle = CoreTotals()
        idle.add(CoreStatsValues())
        XCTAssertFalse(idle.wireUnknown)
    }

    func testCoreTotalsSaturate() {
        var totals = CoreTotals()
        totals.add(CoreStatsValues(payloadBytesSent: .max - 1, wireBytesSent: .max))
        totals.add(CoreStatsValues(payloadBytesSent: 10, payloadBytesReceived: -5, wireBytesSent: 10))
        XCTAssertEqual(totals.payloadBytesSent, .max)
        XCTAssertEqual(totals.payloadBytesReceived, 0)
        XCTAssertEqual(totals.wireBytesSent, .max)
    }

    // MARK: TunnelStatsSnapshot.make (extension side)

    private func facts(transport: VPNTransport = .cuvenWG, requirePostQuantum: Bool = false,
                       dnsPath: TunnelDNSPath = .osDoH) -> TunnelStatsFacts {
        TunnelStatsFacts(
            session: UUID(uuidString: "5E0F2C9A-6A0B-4C1E-9D1B-2C3D4E5F6A7B")!,
            phase: .connected, phaseSeconds: 12, connectedSeconds: 12, transport: transport,
            reconnects: 2, transportSwitches: 1, alwaysOn: true, includeAllNetworks: true,
            systemServices: false, blockLAN: true, strictInbound: false, dnsPath: dnsPath,
            requirePostQuantum: requirePostQuantum, ipv4Tunneled: true, ipv6Tunneled: false
        )
    }

    func testMakeWithoutLiveEngine() {
        var retired = CoreTotals()
        retired.add(CoreStatsValues(payloadBytesSent: 100, payloadBytesReceived: 200, wireBytesSent: 120,
                                    wireBytesReceived: 230))
        let s = TunnelStatsSnapshot.make(facts: facts(), retired: retired, live: nil, uptimeMillis: 99)
        XCTAssertEqual(s.v, 1)
        XCTAssertEqual(s.session, "5E0F2C9A-6A0B-4C1E-9D1B-2C3D4E5F6A7B")
        XCTAssertEqual(s.t, 99)
        XCTAssertEqual(s.phase, "connected")
        XCTAssertEqual(s.transport, "cuvenWG")
        XCTAssertNil(s.carrier)
        XCTAssertNil(s.rttMs)
        XCTAssertNil(s.keyExchange)
        XCTAssertEqual(s.up.payload, 100)
        XCTAssertEqual(s.down.payload, 200)
        XCTAssertEqual(s.up.wire, 120)
        XCTAssertNil(s.up.padding)
        XCTAssertNil(s.carrierReconnects)
        XCTAssertNil(s.migrations)
        XCTAssertNil(s.carrierFallbacks)
        XCTAssertEqual(s.protection.postQuantum, "unknown")
    }

    /// REL-B: the Solomon wake counts travel in the reply; an older extension sends none.
    func testWakesTravelInTheReplyAndAreOptional() throws {
        var f = facts()
        f.wakes = .init(solomon: 3, redials: 1)
        let s = TunnelStatsSnapshot.make(facts: f, retired: CoreTotals(), live: nil, uptimeMillis: 1)
        let decoded = try JSONDecoder().decode(TunnelStatsSnapshot.self, from: try JSONEncoder().encode(s))
        XCTAssertEqual(decoded.wakes, .init(solomon: 3, redials: 1))
        let old = try JSONDecoder().decode(TunnelStatsSnapshot.self, from: Data(Self.sampleJSON.utf8))
        XCTAssertNil(old.wakes)
    }

    /// COST-5a's UI sampling: 监控 polls only while live, active and visible; any one off stops it.
    func testMonitorPollsOnlyWhileLiveActiveAndVisible() {
        for live in [false, true] {
            for active in [false, true] {
                for visible in [false, true] {
                    XCTAssertEqual(MonitorPollKey(live: live, active: active, visible: visible).polls,
                                   live && active && visible, "live \(live) active \(active) visible \(visible)")
                }
            }
        }
    }

    func testMakeWithLiveEngine() {
        var retired = CoreTotals()
        retired.add(CoreStatsValues(payloadBytesSent: 100, payloadBytesReceived: 200))
        let live = CoreStatsValues(payloadBytesSent: 1, payloadBytesReceived: 2, smoothedRTTMillis: -1,
                                   minRTTMillis: 30, carrier: "https3", keyExchange: "X25519")
        let s = TunnelStatsSnapshot.make(facts: facts(), retired: retired, live: live, uptimeMillis: 1)
        XCTAssertEqual(s.up.payload, 101)
        XCTAssertEqual(s.down.payload, 202)
        XCTAssertEqual(s.carrier, "https3")
        XCTAssertNil(s.rttMs)
        XCTAssertEqual(s.minRttMs, 30)
        XCTAssertEqual(s.keyExchange, "X25519")
    }

    func testMakePostQuantumBranches() {
        func postQuantum(_ transport: VPNTransport, required: Bool, carrier: String, curve: String) -> String {
            let live = CoreStatsValues(carrier: carrier, keyExchange: curve)
            return TunnelStatsSnapshot.make(facts: facts(transport: transport, requirePostQuantum: required),
                                            retired: CoreTotals(), live: live, uptimeMillis: 0).protection.postQuantum
        }
        XCTAssertEqual(postQuantum(.cuvenWG, required: false, carrier: "https3", curve: "X25519MLKEM768"), "negotiated")
        XCTAssertEqual(postQuantum(.cuvenWG, required: false, carrier: "udp", curve: ""), "notApplicable")
        XCTAssertEqual(postQuantum(.cuvenWG, required: false, carrier: "https3", curve: "X25519"), "classical")
        XCTAssertEqual(postQuantum(.cuvenWG, required: false, carrier: "https3", curve: ""), "unknown")
    }

    func testMakeProtectionMapping() {
        let s = TunnelStatsSnapshot.make(facts: facts(), retired: CoreTotals(), live: nil, uptimeMillis: 0)
        XCTAssertEqual(s.protection.dns, "https")
        XCTAssertEqual(s.protection.dnsPath, "os-doh")
        XCTAssertNil(s.memory)
        XCTAssertEqual(s.protection.ipv4, "tunneled")
        XCTAssertEqual(s.protection.ipv6, "blocked")
        XCTAssertTrue(s.protection.alwaysOn)
        XCTAssertTrue(s.protection.blockLAN)
        XCTAssertNil(s.protection.obfuscation)
        XCTAssertNil(s.protection.relayCover)
    }

    // MARK: DNS as installed (D13-TRUTH, extension side)

    func testDNSChoiceInstallsTheExemptionResolverBeforeAnything() throws {
        let url = try XCTUnwrap(URL(string: TunnelNetworkPlan.cloudflareDNSOverHTTPS))
        let servers = ["1.1.1.1", "1.0.0.1"]
        // 例外网络 must see every query, so its resolver wins even over DNS over HTTPS.
        let resolver = TunnelDNSChoice(resolver: "198.19.255.9", dohURL: url, servers: servers)
        XCTAssertEqual(resolver, .exemptionResolver("198.19.255.9"))
        XCTAssertEqual(resolver.path, .corePlain)
        XCTAssertEqual(TunnelDNSChoice(resolver: "198.19.255.9", dohURL: nil, servers: servers).path, .corePlain)
        let https = TunnelDNSChoice(resolver: nil, dohURL: url, servers: servers)
        XCTAssertEqual(https, .https(url: url, servers: servers))
        XCTAssertEqual(https.path, .osDoH)
        let plain = TunnelDNSChoice(resolver: nil, dohURL: nil, servers: servers)
        XCTAssertEqual(plain, .plain(servers: servers))
        XCTAssertEqual(plain.path, .plain)
    }

    /// The 监控 row said 加密 DNS · HTTPS whenever the plan had a DoH URL, also in 智能模式 with 例外网络,
    /// whose resolver forwards plain DNS inside the tunnel. The report now follows the installed DNS.
    func testSmartModeWithExemptionsReportsPlainDNS() throws {
        let smart = try TunnelNetworkPlan(profile: VPNProfile(host: "203.0.113.2", transport: .hy2, smartMode: true))
        XCTAssertNotNil(smart.dnsOverHTTPSURL)
        let withExemptions = TunnelDNSChoice(plan: smart, resolver: "198.19.255.9")
        XCTAssertEqual(withExemptions.path, .corePlain)
        let exempted = TunnelStatsSnapshot.make(facts: facts(dnsPath: withExemptions.path), retired: CoreTotals(),
                                                live: nil, uptimeMillis: 0)
        XCTAssertEqual(exempted.protection.dns, "tunnel")
        XCTAssertEqual(exempted.protection.dnsPath, "core-plain")
        let row = try XCTUnwrap(ProtectionStatus.live(exempted).rows.first { $0.kind == .dns })
        XCTAssertNotEqual(row.pill, "HTTPS")
        XCTAssertNotEqual(row.level, .on)

        // Without 例外网络 the same plan installs DNS over HTTPS, and says so.
        let encrypted = TunnelDNSChoice(plan: smart, resolver: nil)
        XCTAssertEqual(encrypted, .https(url: try XCTUnwrap(smart.dnsOverHTTPSURL), servers: smart.dnsServers))
        let s = TunnelStatsSnapshot.make(facts: facts(dnsPath: encrypted.path), retired: CoreTotals(), live: nil,
                                         uptimeMillis: 0)
        XCTAssertEqual(s.protection.dns, "https")
        XCTAssertEqual(ProtectionStatus.live(s).rows.first { $0.kind == .dns }?.pill, "HTTPS")

        // 标准 profiles have no DoH URL: plain DNS to the chosen servers.
        let standard = try TunnelNetworkPlan(profile: VPNProfile(host: "203.0.113.2", transport: .hy2))
        XCTAssertEqual(TunnelDNSChoice(plan: standard, resolver: nil).path, .plain)
        XCTAssertEqual(TunnelDNSChoice(plan: standard, resolver: "198.19.255.9").path, .corePlain)
    }

    func testEveryPathMapsToTheLegacyDNSField() {
        for path in TunnelDNSPath.allCases {
            let s = TunnelStatsSnapshot.make(facts: facts(dnsPath: path), retired: CoreTotals(), live: nil,
                                             uptimeMillis: 0)
            XCTAssertEqual(s.protection.dns, path == .osDoH ? "https" : "tunnel", path.rawValue)
            XCTAssertEqual(s.protection.dnsPath, path.rawValue)
            XCTAssertEqual(s.protection.dnsPathValue, path)
        }
        XCTAssertEqual(TunnelDNSPath.allCases.map(\.rawValue), ["os-doh", "core-plain", "plain"])
    }

    func testDNSPathFromNewerOrOlderExtensions() throws {
        // An extension before D13-TRUTH sends no dnsPath.
        XCTAssertNil(try sample().protection.dnsPath)
        XCTAssertNil(try sample().protection.dnsPathValue)
        // A newer one may send a path this version does not know (DESIGN13: core-doh): the snapshot
        // still decodes, and only the typed value is nil.
        let newer = Self.sampleJSON.replacingOccurrences(of: #""dns":"https","#,
                                                         with: #""dns":"https","dnsPath":"core-doh","#)
        let s = try JSONDecoder().decode(TunnelStatsSnapshot.self, from: Data(newer.utf8))
        XCTAssertEqual(s.protection.dnsPath, "core-doh")
        XCTAssertNil(s.protection.dnsPathValue)
    }

    // MARK: Memory (extension side)

    /// A `task_info` reply with the iOS SDK's revision ends: phys_footprint ends at word 38
    /// (TASK_VM_INFO_REV1_COUNT), the ledger peak at 44 (within REV3, 84 words), and
    /// limit_bytes_remaining at 86 (REV4).
    private func reading(filled: UInt32, footprint: Int64 = 21 << 20, peak: Int64 = 30 << 20,
                         available: Int64 = 20 << 20) -> TaskVMReading {
        TaskVMReading(filledWords: filled, footprint: .init(value: footprint, end: 38),
                      peak: .init(value: peak, end: 44), available: .init(value: available, end: 86))
    }

    func testMemoryTakesOnlyWhatTheKernelFilled() {
        XCTAssertEqual(TunnelStatsSnapshot.Memory.make(task: reading(filled: 87), goHeapLive: 9 << 20),
                       .init(footprint: 21 << 20, peak: 30 << 20, available: 20 << 20, goHeap: 9 << 20))
        // Revision 3: no limit field yet.
        XCTAssertEqual(TunnelStatsSnapshot.Memory.make(task: reading(filled: 84), goHeapLive: nil),
                       .init(footprint: 21 << 20, peak: 30 << 20, available: nil, goHeap: nil))
        // Revisions 1 and 2: the footprint only.
        XCTAssertEqual(TunnelStatsSnapshot.Memory.make(task: reading(filled: 42), goHeapLive: nil),
                       .init(footprint: 21 << 20, peak: nil, available: nil, goHeap: nil))
        // Revision 0 has no footprint: only the core's figure is left.
        XCTAssertEqual(TunnelStatsSnapshot.Memory.make(task: reading(filled: 36), goHeapLive: 0),
                       .init(footprint: nil, peak: nil, available: nil, goHeap: 0))
        XCTAssertNil(TunnelStatsSnapshot.Memory.make(task: reading(filled: 36), goHeapLive: nil))
        // task_info failed.
        XCTAssertEqual(TunnelStatsSnapshot.Memory.make(task: nil, goHeapLive: 5)?.goHeap, 5)
        XCTAssertNil(TunnelStatsSnapshot.Memory.make(task: nil, goHeapLive: nil))
    }

    func testMemoryDropsValuesThatMeanNothing() {
        // No limit (0), and nonsense from the kernel or the core.
        let unlimited = TunnelStatsSnapshot.Memory.make(task: reading(filled: 87, available: 0), goHeapLive: -1)
        XCTAssertEqual(unlimited, .init(footprint: 21 << 20, peak: 30 << 20, available: nil, goHeap: nil))
        let zero = TunnelStatsSnapshot.Memory.make(task: reading(filled: 87, footprint: 0, peak: -4), goHeapLive: nil)
        XCTAssertEqual(zero, .init(footprint: nil, peak: nil, available: 20 << 20, goHeap: nil))
        // A peak read before a footprint that has since grown is never shown below it.
        let late = TunnelStatsSnapshot.Memory.make(task: reading(filled: 87, footprint: 31 << 20, peak: 30 << 20),
                                                   goHeapLive: nil)
        XCTAssertEqual(late?.peak, 31 << 20)
        XCTAssertEqual(late?.footprint, 31 << 20)
    }

    func testMemoryTravelsInTheReplyAndIsOptional() throws {
        let memory = TunnelStatsSnapshot.Memory(footprint: 22_020_096, peak: 31_457_280, available: 30_408_704,
                                                goHeap: 9_437_184)
        let s = TunnelStatsSnapshot.make(facts: facts(), retired: CoreTotals(), live: nil, uptimeMillis: 0,
                                         memory: memory)
        XCTAssertEqual(s.memory, memory)
        let data = try JSONEncoder().encode(s)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let encoded = try XCTUnwrap(object["memory"] as? [String: Any])
        XCTAssertEqual(Set(encoded.keys), ["footprint", "peak", "available", "goHeap"])
        // Numbers only.
        XCTAssertTrue(encoded.values.allSatisfy { $0 is NSNumber })
        XCTAssertEqual(try JSONDecoder().decode(TunnelStatsSnapshot.self, from: data), s)

        // Absent figures are left out, and a snapshot without them (an older extension) decodes.
        var partial = s
        partial.memory = TunnelStatsSnapshot.Memory(footprint: 22_020_096)
        let partialObject = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(partial)) as? [String: Any]
        )
        XCTAssertEqual((partialObject["memory"] as? [String: Any]).map { Set($0.keys) }, ["footprint"])
        XCTAssertNil(try sample().memory)
        var none = s
        none.memory = nil
        let noneObject = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(none)) as? [String: Any])
        XCTAssertNil(noneObject["memory"])
    }

    // MARK: SessionClock (extension side)

    func testSessionClockPhases() {
        let start = Date(timeIntervalSince1970: 1000)
        XCTAssertEqual(SessionClock.phase(ready: true, routesInstalled: true), .connected)
        XCTAssertEqual(SessionClock.phase(ready: false, routesInstalled: true), .reconnecting)
        XCTAssertEqual(SessionClock.phase(ready: false, routesInstalled: false), .starting)

        var clock = SessionClock(startedAt: start)
        XCTAssertEqual(clock.phaseSeconds(.starting, now: start.addingTimeInterval(5.9)), 5)
        XCTAssertNil(clock.connectedSeconds(now: start))
        clock.connected(at: start.addingTimeInterval(10))
        XCTAssertEqual(clock.phaseSeconds(.connected, now: start.addingTimeInterval(70)), 60)
        XCTAssertEqual(clock.connectedSeconds(now: start.addingTimeInterval(70)), 60)
        // The clock was set back: never negative.
        XCTAssertEqual(clock.phaseSeconds(.connected, now: start), 0)
        XCTAssertEqual(clock.connectedSeconds(now: start), 0)
    }

    func testSessionClockOutage() {
        let start = Date(timeIntervalSince1970: 1000)
        var clock = SessionClock(startedAt: start)
        XCTAssertFalse(clock.connectionLost(wasReady: false, at: start.addingTimeInterval(1)))
        clock.connected(at: start.addingTimeInterval(2))
        XCTAssertNil(clock.outageSince)
        XCTAssertTrue(clock.connectionLost(wasReady: true, at: start.addingTimeInterval(10)))
        XCTAssertEqual(clock.outageSince, start.addingTimeInterval(10))
        XCTAssertNil(clock.connectedSince)
        // A second failure keeps the outage's start.
        clock.connectionLost(wasReady: false, at: start.addingTimeInterval(20))
        XCTAssertEqual(clock.outageSince, start.addingTimeInterval(10))
        XCTAssertEqual(clock.phaseSeconds(.reconnecting, now: start.addingTimeInterval(25)), 15)
        clock.connected(at: start.addingTimeInterval(30))
        XCTAssertNil(clock.outageSince)
    }

    // MARK: Rates and their reset rules (app side)

    func testFirstSampleHasNoRate() throws {
        var accumulator = StatsAccumulator()
        accumulator.ingest(try snapshot(t: 1000, up: 0, down: 0))
        XCTAssertNil(accumulator.rates)
        XCTAssertTrue(accumulator.history.isEmpty)
        XCTAssertEqual(accumulator.latest?.t, 1000)
    }

    func testRatesFromPayloadDeltas() throws {
        var accumulator = StatsAccumulator()
        accumulator.ingest(try snapshot(t: 1000, up: 1000, down: 5000))
        accumulator.ingest(try snapshot(t: 1500, up: 2000, down: 9000))
        XCTAssertEqual(accumulator.rates, TrafficRates(up: 2000, down: 8000))
        XCTAssertEqual(accumulator.history, [RateSample(t: 1500, up: 2000, down: 8000)])
    }

    func testCounterDecreaseGivesZero() throws {
        var accumulator = StatsAccumulator()
        accumulator.ingest(try snapshot(t: 1000, up: 5000, down: 5000))
        accumulator.ingest(try snapshot(t: 2000, up: 4000, down: 6000))
        XCTAssertEqual(accumulator.rates, TrafficRates(up: 0, down: 1000))
    }

    func testNewSessionOrClockGapStartsOver() throws {
        var accumulator = StatsAccumulator()
        accumulator.ingest(try snapshot(t: 1000, up: 0, down: 0))
        accumulator.ingest(try snapshot(t: 2000, up: 100, down: 100))
        XCTAssertNotNil(accumulator.rates)

        // Another tunnel session.
        accumulator.ingest(try snapshot(session: "B", t: 3000, up: 10, down: 10))
        XCTAssertNil(accumulator.rates)
        XCTAssertTrue(accumulator.history.isEmpty)
        XCTAssertEqual(accumulator.latest?.session, "B")

        // A gap of more than 3 s, then a clock that did not move.
        accumulator.ingest(try snapshot(session: "B", t: 4000, up: 20, down: 20))
        XCTAssertNotNil(accumulator.rates)
        accumulator.ingest(try snapshot(session: "B", t: 7001, up: 30, down: 30))
        XCTAssertNil(accumulator.rates)
        XCTAssertTrue(accumulator.history.isEmpty)
        accumulator.ingest(try snapshot(session: "B", t: 7001, up: 40, down: 40))
        XCTAssertNil(accumulator.rates)

        // Exactly 3 s still counts.
        accumulator.ingest(try snapshot(session: "B", t: 10001, up: 3040, down: 40))
        XCTAssertEqual(accumulator.rates, TrafficRates(up: 1000, down: 0))
    }

    func testNewerVersionIsIgnored() throws {
        var accumulator = StatsAccumulator()
        accumulator.ingest(try snapshot(t: 1000, up: 0, down: 0))
        var future = try snapshot(t: 2000, up: 1000, down: 1000)
        future.v = 2
        accumulator.ingest(future)
        XCTAssertEqual(accumulator.latest?.t, 1000)
        XCTAssertNil(accumulator.rates)
    }

    func testHistoryKeepsSixtySamples() throws {
        var accumulator = StatsAccumulator()
        for index in 0..<71 {
            let t = Int64(1000 + index * 1000)
            accumulator.ingest(try snapshot(t: t, up: Int64(index) * 100, down: 0))
        }
        // 71 snapshots give 70 rates; the newest 60 remain, from the 11th rate on.
        XCTAssertEqual(accumulator.history.count, StatsAccumulator.historyLimit)
        XCTAssertEqual(accumulator.history.first?.t, 12_000)
        XCTAssertEqual(accumulator.history.last?.t, 71_000)

        accumulator.reset()
        XCTAssertNil(accumulator.latest)
        XCTAssertTrue(accumulator.history.isEmpty)
    }

    // MARK: Composition

    func testCompositionOfSample() throws {
        let composition = try XCTUnwrap(TrafficComposition.make(try sample()))
        XCTAssertEqual(composition.totalWireBytes, 12_240_000)
        XCTAssertEqual(composition.segments.map(\.part), [.payload, .overhead])
        XCTAssertEqual(composition.segments[0].bytes, 11_080_400)
        XCTAssertEqual(composition.segments[1].bytes, 1_159_600)
        XCTAssertEqual(composition.segments[1].label, "协议开销与填充")
        XCTAssertEqual(composition.segments[0].fraction + composition.segments[1].fraction, 1, accuracy: 1e-9)
        XCTAssertFalse(composition.hasObfuscationTraffic)
    }

    func testNoCompositionForHY2UDPOrUnmeasuredWire() throws {
        var hy2 = try sample()
        hy2.transport = "hy2"
        hy2.carrier = "hy2"
        XCTAssertNil(TrafficComposition.make(hy2))

        var udp = try sample()
        udp.carrier = "udp"
        XCTAssertNil(TrafficComposition.make(udp))

        var unmeasured = try sample()
        unmeasured.down.wire = nil
        XCTAssertNil(TrafficComposition.make(unmeasured))

        var empty = try sample()
        empty.up.wire = 0
        empty.down.wire = 0
        XCTAssertNil(TrafficComposition.make(empty))
    }

    func testCompositionWithPaddingAndCoverClampsOverhead() throws {
        var s = try sample()
        s.up.padding = 100
        s.down.padding = 0
        s.up.cover = 50
        s.up.payload = 2000
        s.down.payload = 0
        s.up.wire = 1000
        s.down.wire = 0
        // The payload exceeds the wire bytes: overhead is 0 and shares use payload + padding + cover.
        let composition = try XCTUnwrap(TrafficComposition.make(s))
        XCTAssertEqual(composition.segments.map(\.part), [.payload, .padding, .cover, .overhead])
        XCTAssertEqual(composition.segments.last?.bytes, 0)
        XCTAssertEqual(composition.segments.last?.label, "协议开销")
        XCTAssertEqual(composition.segments[0].fraction, 2000.0 / 2150.0, accuracy: 1e-9)
        XCTAssertTrue(composition.hasObfuscationTraffic)
    }

    // MARK: SPEC4 counters

    /// The sample with the SPEC4 fields, as a new extension encodes it.
    static let spec4JSON = sampleJSON
        .replacingOccurrences(of: #""up":{"payload":1203400,"packets":2100,"wire":1450000}"#,
                              with: #""up":{"payload":1203400,"packets":2100,"wire":1450000,"padding":100000,"cover":40000}"#)
        .replacingOccurrences(of: #""down":{"payload":9877000,"packets":8100,"wire":10790000}"#,
                              with: #""down":{"payload":9877000,"packets":8100,"wire":10790000,"padding":500000,"cover":160000}"#)
        .replacingOccurrences(of: #""postQuantum":"negotiated","#,
                              with: #""postQuantum":"negotiated","obfuscation":"balanced","relayCover":1,"#)
        .replacingOccurrences(of: #""transportSwitches":0,"#,
                              with: #""transportSwitches":0,"carrierReconnects":2,"migrations":3,"carrierFallbacks":1,"#)

    func testSPEC4SnapshotDecodesAndFeedsTheComposition() throws {
        let s = try JSONDecoder().decode(TunnelStatsSnapshot.self, from: Data(Self.spec4JSON.utf8))
        XCTAssertEqual(s.up.padding, 100_000)
        XCTAssertEqual(s.down.padding, 500_000)
        XCTAssertEqual(s.up.cover, 40000)
        XCTAssertEqual(s.down.cover, 160_000)
        XCTAssertEqual(s.carrierReconnects, 2)
        XCTAssertEqual(s.migrations, 3)
        XCTAssertEqual(s.carrierFallbacks, 1)
        XCTAssertEqual(s.protection.obfuscation, "balanced")
        XCTAssertEqual(s.protection.relayCover, 1)

        let composition = try XCTUnwrap(TrafficComposition.make(s))
        XCTAssertEqual(composition.segments.map(\.part), [.payload, .padding, .cover, .overhead])
        XCTAssertEqual(composition.segments.map(\.bytes), [11_080_400, 600_000, 200_000, 359_600])
        XCTAssertEqual(composition.segments.last?.label, "协议开销")
        XCTAssertTrue(composition.paddingReported)
        XCTAssertTrue(composition.hasObfuscationTraffic)
        XCTAssertEqual(ProtectionStatus.live(s).rows.first { $0.kind == .obfuscation }?.level, .on)
    }

    func testCoreTotalsSumSPEC4CountersAndMapUncountedToNil() {
        let counted = CoreStatsValues(
            paddingBytesSent: 10, paddingBytesReceived: 20, coverBytesSent: 3, coverBytesReceived: 4,
            carrierReconnects: 1, pathMigrations: 2, carrierFallbacks: 0
        )
        var totals = CoreTotals()
        totals.add(counted)
        totals.add(counted)
        XCTAssertEqual(totals.paddingBytesSent, 20)
        XCTAssertEqual(totals.paddingBytesReceived, 40)
        XCTAssertEqual(totals.coverBytesSent, 6)
        XCTAssertEqual(totals.coverBytesReceived, 8)
        XCTAssertEqual(totals.carrierReconnects, 2)
        XCTAssertEqual(totals.pathMigrations, 4)
        XCTAssertEqual(totals.carrierFallbacks, 0)

        // A Hysteria 2 engine counts no padding or carrier fallbacks (-1), like an unknown wire
        // count: those totals become unknown for the session, the others keep adding up.
        var mixed = totals
        mixed.add(CoreStatsValues(paddingBytesSent: -1, paddingBytesReceived: -1, coverBytesSent: 5,
                                  coverBytesReceived: 0, carrierReconnects: 1, pathMigrations: 1,
                                  carrierFallbacks: -1))
        XCTAssertNil(mixed.paddingBytesSent)
        XCTAssertNil(mixed.paddingBytesReceived)
        XCTAssertEqual(mixed.coverBytesSent, 11)
        XCTAssertEqual(mixed.carrierReconnects, 3)
        XCTAssertEqual(mixed.pathMigrations, 5)
        XCTAssertNil(mixed.carrierFallbacks)
        mixed.add(counted)
        XCTAssertNil(mixed.paddingBytesSent)
        XCTAssertNil(mixed.carrierFallbacks)
    }

    func testMakeMapsSPEC4CountersOfRetiredAndLiveEngines() throws {
        var retired = CoreTotals()
        retired.add(CoreStatsValues(wireBytesSent: 900, wireBytesReceived: 900, paddingBytesSent: 10,
                                    paddingBytesReceived: 20, coverBytesSent: 3, coverBytesReceived: 4,
                                    carrierReconnects: 1, pathMigrations: 0, carrierFallbacks: 1))
        let live = CoreStatsValues(wireBytesSent: 100, wireBytesReceived: 100, carrier: "tcp",
                                   paddingBytesSent: 1, paddingBytesReceived: 2, coverBytesSent: 0,
                                   coverBytesReceived: 6, carrierReconnects: 0, pathMigrations: 2,
                                   carrierFallbacks: 1)
        var spec4Facts = facts()
        spec4Facts.obfuscation = "strong"
        spec4Facts.relayCover = 2
        let s = TunnelStatsSnapshot.make(facts: spec4Facts, retired: retired, live: live, uptimeMillis: 5)
        XCTAssertEqual(s.up.padding, 11)
        XCTAssertEqual(s.down.padding, 22)
        XCTAssertEqual(s.up.cover, 3)
        XCTAssertEqual(s.down.cover, 10)
        XCTAssertEqual(s.carrierReconnects, 1)
        XCTAssertEqual(s.migrations, 2)
        XCTAssertEqual(s.carrierFallbacks, 2)
        XCTAssertEqual(s.protection.obfuscation, "strong")
        XCTAssertEqual(s.protection.relayCover, 2)

        // -1 from the core maps to nil.
        let uncounted = TunnelStatsSnapshot.make(facts: spec4Facts, retired: CoreTotals(), live: CoreStatsValues(),
                                                 uptimeMillis: 5)
        XCTAssertNil(uncounted.up.padding)
        XCTAssertNil(uncounted.down.cover)
        XCTAssertNil(uncounted.carrierReconnects)
        XCTAssertNil(uncounted.migrations)
        XCTAssertNil(uncounted.carrierFallbacks)
    }

    // MARK: Formatting

    func testTrafficFormat() {
        func pair(_ value: (value: String, unit: String)) -> String { "\(value.value) \(value.unit)" }
        XCTAssertEqual(pair(TrafficFormat.bytes(0)), "0 B")
        XCTAssertEqual(pair(TrafficFormat.bytes(999)), "999 B")
        XCTAssertEqual(pair(TrafficFormat.bytes(1000)), "1.00 KB")
        XCTAssertEqual(pair(TrafficFormat.bytes(1234)), "1.23 KB")
        XCTAssertEqual(pair(TrafficFormat.bytes(12_345)), "12.3 KB")
        XCTAssertEqual(pair(TrafficFormat.bytes(123_456)), "123 KB")
        XCTAssertEqual(pair(TrafficFormat.bytes(999_400)), "999 KB")
        XCTAssertEqual(pair(TrafficFormat.bytes(999_600)), "1.00 MB")
        XCTAssertEqual(pair(TrafficFormat.bytes(1_000_000_000)), "1.00 GB")
        XCTAssertEqual(pair(TrafficFormat.bytes(-5)), "0 B")
        XCTAssertEqual(pair(TrafficFormat.rate(0)), "0 B/s")
        XCTAssertEqual(pair(TrafficFormat.rate(999.4)), "999 B/s")
        XCTAssertEqual(pair(TrafficFormat.rate(999.6)), "1.00 KB/s")
        XCTAssertEqual(pair(TrafficFormat.rate(9_996)), "10.0 KB/s")
        XCTAssertEqual(pair(TrafficFormat.rate(1_023_400)), "1.02 MB/s")
        XCTAssertEqual(pair(TrafficFormat.rate(.nan)), "0 B/s")

        XCTAssertEqual(TrafficFormat.duration(0), "0:00:00")
        XCTAssertEqual(TrafficFormat.duration(5077), "1:24:37")
        XCTAssertEqual(TrafficFormat.duration(86_399), "23:59:59")
        XCTAssertEqual(TrafficFormat.duration(86_400), "1 天 0:00:00")
        XCTAssertEqual(TrafficFormat.duration(200_000), "2 天 7:33:20")
        XCTAssertEqual(TrafficFormat.duration(-5), "0:00:00")

        XCTAssertEqual(TrafficFormat.milliseconds(nil), "—")
        XCTAssertEqual(TrafficFormat.milliseconds(-1), "—")
        XCTAssertEqual(TrafficFormat.milliseconds(42), "42 ms")

        XCTAssertEqual(TrafficFormat.percent(0), "0%")
        XCTAssertEqual(TrafficFormat.percent(1), "100%")
        XCTAssertEqual(TrafficFormat.percent(0.5), "50%")
        XCTAssertEqual(TrafficFormat.percent(0.1234), "12.3%")
        XCTAssertEqual(TrafficFormat.percent(0.9996), "100%")

        XCTAssertEqual(TrafficFormat.spokenUnit("MB/s"), "兆字节每秒")
        XCTAssertEqual(TrafficFormat.spokenUnit("KB"), "千字节")
    }

    // MARK: Protection rows

    func testLiveProtection() throws {
        let s = try sample()
        let summary = ProtectionStatus.live(s)
        // No obfuscation in phase 1: five rows, all on.
        XCTAssertEqual(summary.rows.map(\.kind), [.killSwitch, .bypass, .dns, .postQuantum, .ipv6])
        XCTAssertEqual(summary.enabledCount, 5)
        XCTAssertEqual(summary.header, "5 项已开启")
        XCTAssertFalse(summary.configured)
        XCTAssertEqual(summary.rows[3].pill, "已协商")
        XCTAssertEqual(summary.rows[3].detail, "X25519MLKEM768（TLS 1.3 载体）")

        // IPv6 counts only with all-network routing; reconnecting holds traffic.
        var bypassable = s
        bypassable.protection.includeAllNetworks = false
        bypassable.phase = "reconnecting"
        let rows = ProtectionStatus.live(bypassable).rows
        XCTAssertEqual(rows.first { $0.kind == .ipv6 }?.level, .partial)
        XCTAssertEqual(rows.first { $0.kind == .killSwitch }?.level, .intercepting)
        XCTAssertEqual(rows.first { $0.kind == .killSwitch }?.pill, "拦截中")

        var legacy = s
        legacy.protection.postQuantum = "notApplicable"
        XCTAssertEqual(ProtectionStatus.live(legacy).rows[3].level, .unavailable)

        // Phase 2: the server sends no cover traffic.
        var obfuscated = s
        obfuscated.protection.obfuscation = "balanced"
        obfuscated.protection.relayCover = 0
        let obfuscation = ProtectionStatus.live(obfuscated).rows.first { $0.kind == .obfuscation }
        XCTAssertEqual(obfuscation?.pill, "仅上行")
        obfuscated.protection.relayCover = 1
        XCTAssertEqual(ProtectionStatus.live(obfuscated).rows.first { $0.kind == .obfuscation }?.level, .on)
    }

    func testConfiguredProtection() throws {
        let profile = try VPNProfile(host: "203.0.113.2", transport: .hy2, requirePostQuantum: true, preventBypass: false)
        let summary = ProtectionStatus.configured(profile, exemptionsEnabled: false, obfuscationTitle: nil)
        XCTAssertTrue(summary.configured)
        XCTAssertEqual(summary.header, "未连接 · 下次连接时生效")
        XCTAssertFalse(summary.rows.contains { $0.kind == .obfuscation })
        XCTAssertEqual(summary.rows.first { $0.kind == .killSwitch }?.pill, "仅连接期间")
        XCTAssertEqual(summary.rows.first { $0.kind == .postQuantum }?.pill, "连接后可见",
                       "nothing to require: Hysteria 2's switch is gone")
        XCTAssertEqual(summary.rows.first { $0.kind == .ipv6 }?.pill, "可绕过")

        let alwaysOn = try VPNProfile(host: "203.0.113.2", transport: .hy2, alwaysOn: true)
        let ipv6 = ProtectionStatus.configured(alwaysOn, exemptionsEnabled: false, obfuscationTitle: nil)
            .rows.first { $0.kind == .ipv6 }
        XCTAssertEqual(ipv6?.pill, "连接后生效")
        XCTAssertEqual(ipv6?.level, .unavailable)
    }

    /// decide's IP-freeze mark travels only while true: absent from the reply otherwise.
    func testServerIPMarkIsSentOnlyWhileTrue() throws {
        var live = CoreStatsValues()
        XCTAssertNil(TunnelStatsSnapshot.make(facts: facts(), retired: CoreTotals(), live: live, uptimeMillis: 1)
            .serverIPLikelyBlocked)
        XCTAssertNil(TunnelStatsSnapshot.make(facts: facts(), retired: CoreTotals(), live: nil, uptimeMillis: 1)
            .serverIPLikelyBlocked)
        live.serverIPLikelyBlocked = true
        let marked = TunnelStatsSnapshot.make(facts: facts(), retired: CoreTotals(), live: live, uptimeMillis: 1)
        XCTAssertEqual(marked.serverIPLikelyBlocked, true)
        let decoded = try JSONDecoder().decode(TunnelStatsSnapshot.self, from: JSONEncoder().encode(marked))
        XCTAssertEqual(decoded.serverIPLikelyBlocked, true)
    }

    /// The core's panic report travels only when non-empty, cut to maxCorePanic characters.
    func testCorePanicIsBoundedAndOmittedWhenEmpty() {
        var f = facts()
        f.corePanic = ""
        XCTAssertNil(TunnelStatsSnapshot.make(facts: f, retired: CoreTotals(), live: nil, uptimeMillis: 1).corePanic)
        f.corePanic = String(repeating: "x", count: 2000)
        XCTAssertEqual(TunnelStatsSnapshot.make(facts: f, retired: CoreTotals(), live: nil, uptimeMillis: 1).corePanic?.count,
                       TunnelStatsSnapshot.maxCorePanic)
    }
}
