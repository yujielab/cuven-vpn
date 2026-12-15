import XCTest
@testable import Cuven

/// What the app keeps about the saved server between connections (`ServerHints`).
final class ServerHintsTests: XCTestCase {
    func testNothingKeptChangesNothing() {
        XCTAssertEqual(ServerHints.decode(nil), ServerHints())
        XCTAssertFalse(ServerHints.decode(nil).speculativeGranted, "without a grant the core never speculates")
        XCTAssertEqual(ServerHints.decode(Data("not json".utf8)), ServerHints(), "unreadable data gives the defaults")
    }

    func testAGrantRoundTrips() {
        let kept = ServerHints(speculativeGranted: true, server: "serverA")
        XCTAssertEqual(ServerHints.decode(kept.encoded), kept)
        XCTAssertTrue(ServerHints.decode(kept.encoded).granted(by: "serverA"))
    }

    /// One item per access group: a grant is the server's that gave it, never another server scanned later.
    func testAGrantBelongsToItsServer() {
        let kept = ServerHints(speculativeGranted: true, server: "serverA")
        XCTAssertTrue(kept.granted(by: "serverA"))
        XCTAssertFalse(kept.granted(by: "serverB"), "another server never inherits the grant")
        XCTAssertFalse(kept.granted(by: nil), "a Cuven Rome-only server has no Solomon key")
        XCTAssertFalse(kept.granted(by: ""))
        // An item from before the server field: it matches no server, so the next connect learns the grant again.
        let old = ServerHints.decode(Data(#"{"speculativeGranted":true}"#.utf8))
        XCTAssertTrue(old.speculativeGranted)
        XCTAssertFalse(old.granted(by: "serverA"))
    }

    /// What a read writes: a new grant, bound to the server; nothing while the answer says nothing (no carrier).
    func testOnlyANewGrantIsRecorded() {
        let none = ServerHints()
        XCTAssertNil(none.recording(grantedNow: false, carrierUp: true, by: "serverA"), "no grant: nothing written")
        let learned = none.recording(grantedNow: true, carrierUp: true, by: "serverA")
        XCTAssertEqual(learned, ServerHints(speculativeGranted: true, server: "serverA"))
        XCTAssertNil(learned?.recording(grantedNow: true, carrierUp: true, by: "serverA"), "already kept: nothing written")
        XCTAssertEqual(learned?.recording(grantedNow: true, carrierUp: false, by: "serverB"),
                       ServerHints(speculativeGranted: true, server: "serverB"), "a new server's grant replaces it")
        XCTAssertNil(none.recording(grantedNow: true, carrierUp: true, by: nil))
    }

    /// A server that stops granting (or another relay in front of the same WireGuard server) loses its grant at the
    /// next read with the carrier up; a false answer without a carrier (a redial, a stop) keeps it.
    func testAGrantIsClearedWhenTheServerNoLongerGivesIt() {
        let kept = ServerHints(speculativeGranted: true, server: "serverA")
        let cleared = kept.recording(grantedNow: false, carrierUp: true, by: "serverA")
        XCTAssertEqual(cleared, ServerHints())
        XCTAssertFalse(cleared?.granted(by: "serverA") ?? true, "the next start no longer speculates")
        XCTAssertNil(kept.recording(grantedNow: false, carrierUp: false, by: "serverA"),
                     "no carrier: the answer says nothing, the grant stays")
        XCTAssertNil(kept.recording(grantedNow: false, carrierUp: true, by: "serverB"),
                     "another server's refusal leaves nothing to clear for it")
        XCTAssertNil(kept.recording(grantedNow: false, carrierUp: true, by: nil))
    }

    /// The extension arms the core from the kept grant of this start's server, and records the grant with the server.
    func testTheExtensionArmsAndRecordsPerServer() throws {
        var root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while !FileManager.default.fileExists(atPath: root.appendingPathComponent("ios/Tunnel").path) {
            guard root.pathComponents.count > 1 else { return XCTFail("sources not found from \(#filePath)") }
            root.deleteLastPathComponent()
        }
        let tunnel = try String(contentsOf: root.appendingPathComponent("ios/Tunnel/PacketTunnelProvider.swift"),
                                encoding: .utf8)
        XCTAssertTrue(tunnel.contains("MobileSetSpeculativeFirstFlight(true)"))
        XCTAssertTrue(tunnel.contains(".granted(by: connection.solomon?.peerPublicKey)"))
        XCTAssertTrue(tunnel.contains("kept.recording(grantedNow: granted, carrierUp: up, by: server)"))
        // Only the read after a connect may clear; sleep and stop pass false.
        XCTAssertTrue(tunnel.contains("self.keepTickets(session, carrierUp: session.ready)"))
        XCTAssertTrue(tunnel.contains("self.keepTickets(self.session, carrierUp: false)"))
        XCTAssertTrue(tunnel.contains("keepTickets?(engine, false)"))
    }
}
