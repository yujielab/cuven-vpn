import XCTest
@testable import Cuven

/// TunnelCrack LocalNet (§5.4.2, §6.1.2): local network access stays outside the tunnel only while
/// every Wi-Fi or wired prefix is non-routable.
final class LocalNetworkGuardTests: XCTestCase {
    private func prefix(_ text: String, _ length: Int) throws -> LocalNetworkGuard.Prefix {
        try XCTUnwrap(LocalNetworkGuard.Prefix(text, length: length))
    }

    func testOnlyNonRoutablePrefixesAreAllowed() throws {
        for (text, length) in [("192.168.1.0", 24), ("10.0.0.0", 8), ("10.20.0.0", 16), ("172.16.5.0", 24),
                               ("172.31.255.0", 24), ("169.254.0.0", 16), ("fd12:3456::", 64), ("fe80::", 64)] {
            XCTAssertTrue(LocalNetworkGuard.isPrivate(try prefix(text, length)), "\(text)/\(length)")
        }
        // A rogue AP's "LAN": public ranges, a private range too wide to be private, and global IPv6.
        for (text, length) in [("142.250.0.0", 24), ("8.8.8.0", 24), ("172.32.0.0", 24), ("10.0.0.0", 7),
                               ("192.168.0.0", 15), ("100.64.0.0", 10), ("198.18.0.0", 15),
                               ("2001:db8::", 64), ("2607:f8b0:4005:80b::", 64), ("0.0.0.0", 0)] {
            XCTAssertFalse(LocalNetworkGuard.isPrivate(try prefix(text, length)), "\(text)/\(length)")
        }
    }

    func testVerdict() throws {
        XCTAssertEqual(LocalNetworkGuard.verdict([]), .unknown, "cellular only: keep what is saved")
        XCTAssertEqual(LocalNetworkGuard.verdict([try prefix("192.168.1.0", 24), try prefix("fe80::", 64)]), .allow)
        XCTAssertEqual(LocalNetworkGuard.verdict([try prefix("192.168.1.0", 24), try prefix("142.250.0.0", 24)]), .block)
        XCTAssertEqual(LocalNetworkGuard.verdict([try prefix("192.168.1.0", 24), try prefix("2001:db8:1::", 64)]), .block,
                       "a routable IPv6 on-link prefix is the same attack")
        XCTAssertTrue(LocalNetworkGuard.exposes(includeAllNetworks: true, excludeLocalNetworks: true, verdict: .block))
        XCTAssertFalse(LocalNetworkGuard.exposes(includeAllNetworks: true, excludeLocalNetworks: false, verdict: .block))
        XCTAssertFalse(LocalNetworkGuard.exposes(includeAllNetworks: true, excludeLocalNetworks: true, verdict: .allow))
        XCTAssertTrue(LocalNetworkGuard.judges(interface: "en0"))
        XCTAssertFalse(LocalNetworkGuard.judges(interface: "pdp_ip0"))
        XCTAssertFalse(LocalNetworkGuard.judges(interface: "utun3"))
        XCTAssertEqual(LocalNetworkGuard.maskLength([255, 255, 255, 0]), 24)
        XCTAssertNil(LocalNetworkGuard.Prefix("not an address", length: 8))
        XCTAssertNil(LocalNetworkGuard.Prefix("10.0.0.0", length: 33))
    }
}
