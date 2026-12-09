import Foundation
import XCTest
@testable import Cuven

/// CUVEN1 decoding, scanned-code import and DNS presets.
final class CuvenPayloadTests: XCTestCase {
    /// The golden vector of the Go package: core/cuvenpayload/testdata/golden.txt holds this line
    /// and golden.json the fields asserted in testGoldenPayloadDecodes.
    static let golden = "CUVEN1:eyJ2IjoxLCJ0Ijoid2ciLCJuIjoiaG9tZS1yZWxheSIsImgiOiIyMDMuMC4xMTMuMTAiLCJwIjo0NDMsInNuaSI6InJlbGF5LmV4YW1wbGUuY29tIiwicGluIjoiNmZiNzAzODJhZTZlOThmNTQ4MzA1OWU1Y2Y1ZWY3MWYxNjcwMTZmNDIwMjE0MzI3MTgxYTI1Njg5ZjE2Yjg3MiIsImsiOiJXcHZMUG9PdjIwa1R0NTcwVndBWjEza1BPQllubERJVmJVWll3TzRBU3k0PSIsInBrIjoiQm1Ba01WL3dRQnBzU2tQcHhwa1YzdmxPeGQvNFdRajYwbVV2OXg3RDJZQT0iLCJwc2siOiJoNlZPZlBFU2cxZ3B0RDQ2cUlIT1MxNFUxeUpZb2Q5WDlzaEE4ZXVVNmtrPSIsInJrIjoiUHVyMlNCWXhGZzlTRlducCtvZW5hVHFjMVJKNlFCRW9yWkxoV0FCZlJxdz0iLCJhIjpbIjEwLjY2LjY2LjIvMzIiLCJmZDY2OjY2OjoyLzEyOCJdfQ"

    static let pin = "6fb70382ae6e98f5483059e5cf5ef71f167016f420214327181a25689f16b872"
    static let privateKey = "WpvLPoOv20kTt570VwAZ13kPOBYnlDIVbUZYwO4ASy4="
    static let peerPublicKey = "BmAkMV/wQBpsSkPpxpkV3vlOxd/4WQj60mUv9x7D2YA="
    static let presharedKey = "h6VOfPESg1gptD46qIHOS14U1yJYod9X9shA8euU6kk="
    static let relayKey = "Pur2SBYxFg9SFWnp+oenaTqc1RJ6QBEorZLhWABfRqw="

    /// The members of golden.json in encoder order, as raw JSON.
    static let members: [(key: String, value: String)] = [
        ("v", "1"), ("t", #""wg""#), ("n", #""home-relay""#), ("h", #""203.0.113.10""#), ("p", "443"),
        ("sni", #""relay.example.com""#), ("pin", "\"\(pin)\""), ("k", "\"\(privateKey)\""),
        ("pk", "\"\(peerPublicKey)\""), ("psk", "\"\(presharedKey)\""), ("rk", "\"\(relayKey)\""),
        ("a", #"["10.66.66.2/32","fd66:66::2/128"]"#)
    ]

    /// The golden JSON with `changes`: a nil value removes a member, an unknown key is appended.
    static func json(_ changes: [String: String?] = [:]) -> String {
        var parts: [String] = []
        for member in members {
            if let change = changes[member.key] {
                if let value = change { parts.append("\"\(member.key)\":\(value)") }
            } else {
                parts.append("\"\(member.key)\":\(member.value)")
            }
        }
        for (key, value) in changes.sorted(by: { $0.key < $1.key })
        where !members.contains(where: { $0.key == key }) {
            if let value { parts.append("\"\(key)\":\(value)") }
        }
        return "{" + parts.joined(separator: ",") + "}"
    }

    static func payload(_ json: String) -> String {
        payload(bytes: Data(json.utf8))
    }

    static func payload(bytes: Data) -> String {
        let base64URL = bytes.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return CuvenPayload.prefix + base64URL
    }

    func testGoldenPayloadDecodes() throws {
        XCTAssertEqual(Self.payload(Self.json()), Self.golden)
        let payload = try CuvenPayload.decode(Self.golden)
        XCTAssertEqual(payload.name, "home-relay")
        XCTAssertEqual(payload.host, "203.0.113.10")
        XCTAssertEqual(payload.port, 443)
        XCTAssertEqual(payload.serverName, "relay.example.com")
        XCTAssertEqual(payload.certificatePin, Self.pin)
        XCTAssertEqual(payload.privateKey, Self.privateKey)
        XCTAssertEqual(payload.peerPublicKey, Self.peerPublicKey)
        XCTAssertEqual(payload.presharedKey, Self.presharedKey)
        XCTAssertEqual(payload.relayKey, Self.relayKey)
        XCTAssertEqual(payload.tunnelAddresses, ["10.66.66.2/32", "fd66:66::2/128"])
    }

    /// The Go package's vector files are bundled with the tests, so both decoders stay in step.
    func testGoVectorsAgree() throws {
        let bundle = Bundle(for: Self.self)
        let goldenURL = try XCTUnwrap(bundle.url(forResource: "golden", withExtension: "txt"))
        let golden = try String(contentsOf: goldenURL, encoding: .utf8)
        XCTAssertEqual(golden.trimmingCharacters(in: .newlines), Self.golden)

        let invalidURL = try XCTUnwrap(bundle.url(forResource: "invalid", withExtension: "txt"))
        let lines = try String(contentsOf: invalidURL, encoding: .utf8)
            .split(separator: "\n", omittingEmptySubsequences: true)
            .filter { !$0.hasPrefix("#") }
        XCTAssertGreaterThan(lines.count, 100)
        for line in lines {
            let parts = line.split(separator: "\t", maxSplits: 1, omittingEmptySubsequences: false)
            XCTAssertEqual(parts.count, 2, String(line.prefix(40)))
            guard parts.count == 2 else { continue }
            XCTAssertThrowsError(try CuvenPayload.decode(String(parts[1])), String(parts[0]))
        }
    }

    // MARK: Multi-device codes ("t":"enroll", SPEC5 §3)

    /// core/cuvenpayload/testdata/enroll-golden.txt; its fields are those of enroll-golden.json.
    static let enrollGolden = "CUVEN1:eyJ2IjoxLCJ0IjoiZW5yb2xsIiwibiI6ImhvbWUiLCJoIjoiMjAzLjAuMTEzLjEwIiwicCI6NDQzLCJzbmkiOiJyZWxheS5leGFtcGxlLmNvbSIsInBpbiI6IjZmYjcwMzgyYWU2ZTk4ZjU0ODMwNTllNWNmNWVmNzFmMTY3MDE2ZjQyMDIxNDMyNzE4MWEyNTY4OWYxNmI4NzIiLCJrIjoiQVFJREJBVUdCd2dKQ2dzTURRNFBFQkVTRXhRVkZoY1lHUm9iSEIwZUh5QT0iLCJwayI6IldHbXY5RkJVbHpMTHF1MWVYZm16Q20yakhMRGxkQ3V0V3RTaHAyanhwbnM9In0"
    static let enrollPeerPublicKey = "WGmv9FBUlzLLqu1eXfmzCm2jHLDldCutWtShp2jxpns="

    func testEnrollGoldenDecodesAsMultiDeviceCode() throws {
        let decoded = try CuvenPayload.decodeAny(Self.enrollGolden)
        guard case .multiDevice(let code) = decoded else { return XCTFail("\(decoded)") }
        XCTAssertEqual(code.name, "home")
        XCTAssertEqual(code.host, "203.0.113.10")
        XCTAssertEqual(code.port, 443)
        XCTAssertEqual(code.serverName, "relay.example.com")
        XCTAssertEqual(code.certificatePin, Self.pin)
        XCTAssertEqual(code.peerPublicKey, Self.enrollPeerPublicKey)
        XCTAssertEqual(code.codeSecret, Data(1...32))

        // decode keeps its contract: wg codes only.
        XCTAssertThrowsError(try CuvenPayload.decode(Self.enrollGolden)) { error in
            XCTAssertEqual(error as? CuvenPayloadError, .unsupportedKind)
        }
        XCTAssertThrowsError(try ScannedConfiguration.parse(Self.enrollGolden)) { error in
            XCTAssertEqual(error as? CuvenPayloadError, .unsupportedKind)
        }
        guard case .wireGuard(let payload) = try CuvenPayload.decodeAny(Self.golden) else {
            return XCTFail("the wg golden is not a wg code")
        }
        XCTAssertEqual(payload, try CuvenPayload.decode(Self.golden))
    }

    /// The Go package's enroll vectors: the golden text, and every invalid line is rejected by
    /// decodeAny. No line of invalid.txt decodes as either kind.
    func testGoEnrollVectorsAgree() throws {
        let bundle = Bundle(for: Self.self)
        let goldenURL = try XCTUnwrap(bundle.url(forResource: "enroll-golden", withExtension: "txt"))
        let golden = try String(contentsOf: goldenURL, encoding: .utf8)
        XCTAssertEqual(golden.trimmingCharacters(in: .newlines), Self.enrollGolden)

        for (name, minimum) in [("enroll-invalid", 28), ("invalid", 100)] {
            let url = try XCTUnwrap(bundle.url(forResource: name, withExtension: "txt"))
            let lines = try String(contentsOf: url, encoding: .utf8)
                .split(separator: "\n", omittingEmptySubsequences: true)
                .filter { !$0.hasPrefix("#") }
            XCTAssertGreaterThanOrEqual(lines.count, minimum, name)
            for line in lines {
                let parts = line.split(separator: "\t", maxSplits: 1, omittingEmptySubsequences: false)
                XCTAssertEqual(parts.count, 2, String(line.prefix(40)))
                guard parts.count == 2 else { continue }
                XCTAssertThrowsError(try CuvenPayload.decodeAny(String(parts[1])), String(parts[0]))
            }
        }
    }

    func testEnrollFieldsAreChecked() {
        let head = #"{"v":1,"t":"enroll","h":"203.0.113.10","p":443,"pin":"\#(Self.pin)","pk":"\#(Self.enrollPeerPublicKey)""#
        let secret = #""k":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=""#
        func rejects(_ json: String, _ expected: CuvenPayloadError, line: UInt = #line) {
            XCTAssertThrowsError(try CuvenPayload.decodeAny(Self.payload(json)), line: line) { error in
                XCTAssertEqual(error as? CuvenPayloadError, expected, line: line)
            }
        }
        XCTAssertNoThrow(try CuvenPayload.decodeAny(Self.payload(head + "," + secret + "}")))
        rejects(head + "}", .codeSecret)
        rejects(head + #","k":"\#(Data(count: 32).base64EncodedString())"}"#, .codeSecret)
        rejects(head + #","k":5}"#, .codeSecret)
        // The keys of a wg code that an enroll code does not have.
        rejects(head + "," + secret + #","rk":"\#(Self.relayKey)"}"#, .format)
        rejects(head + "," + secret + #","psk":"\#(Self.presharedKey)"}"#, .format)
        rejects(head + "," + secret + #","a":["10.66.66.2/32"]}"#, .format)
        rejects(head + "," + secret + #","x":1}"#, .format)
        rejects(#"{"v":2,"t":"enroll"}"#, .unsupportedVersion)
        rejects(#"{"v":1,"t":"Enroll"}"#, .unsupportedKind)
        // The error never contains the code secret.
        XCTAssertEqual(CuvenPayloadError.codeSecret.localizedDescription, "二维码中的登记密钥无效。")
    }

    func testScannedCodeDispatchesEachKind() throws {
        guard case .configuration(let wg) = try ScannedCode.parse(" " + Self.golden + "\r\n") else {
            return XCTFail("wg")
        }
        XCTAssertEqual(wg.server.transport, .cuvenWG)
        XCTAssertEqual(wg.server.name, "home-relay")
        guard case .multiDevice(let code) = try ScannedCode.parse(Self.enrollGolden + "\n") else {
            return XCTFail("enroll")
        }
        XCTAssertEqual(code.name, "home")
        // Hysteria 2 is no longer supported: its links are refused with the removal notice.
        XCTAssertThrowsError(try ScannedCode.parse("hy2://secret@203.0.113.2:8443/?sni=edge.example.com")) { error in
            XCTAssertEqual(error as? ProfileError, .hysteriaRemoved)
            XCTAssertFalse(error.localizedDescription.contains("secret"))
        }
        XCTAssertThrowsError(try ScannedCode.parse("https://example.com")) { error in
            XCTAssertEqual(error as? CuvenPayloadError, .notCuven)
        }
    }

    func testTunnelAddressesAreSingleHostsInCanonicalForm() {
        for address in ["10.66.66.3/32", "fd66:66::3/128", "fd66:66::10/128", "2001:db8::1:0:0:1/128",
                        "2001:0:0:1::1/128", "2001:db8:0:1:1:1:1:1/128"] {
            XCTAssertTrue(CuvenPayload.isTunnelAddress(address), address)
        }
        for address in ["10.66.66.3/24", "10.66.66.3/032", "10.66.66.3", "010.66.66.3/32", "fd66:66::3/64",
                        "fd66:66:0:0::3/128", "FD66:66::3/128", "fd66:066::3/128", "2001:db8:0:0:1:0:0:1/128",
                        "2001:db8::1:1:1:1:1/128", "::ffff:1.2.3.4/128", "::ffff:102:304/128", "fe80::1%en0/128"] {
            XCTAssertFalse(CuvenPayload.isTunnelAddress(address), address)
        }
    }

    func testOptionalFieldsAndJSONSyntax() throws {
        let pinOnly = try CuvenPayload.decode(Self.payload(Self.json(["n": nil, "sni": nil, "psk": nil])))
        XCTAssertNil(pinOnly.name)
        XCTAssertNil(pinOnly.serverName)
        XCTAssertNil(pinOnly.presharedKey)
        XCTAssertEqual(pinOnly.certificatePin, Self.pin)

        let nameOnly = try CuvenPayload.decode(Self.payload(Self.json(["pin": nil, "a": #"["10.66.66.2/32"]"#])))
        XCTAssertNil(nameOnly.certificatePin)
        XCTAssertEqual(nameOnly.serverName, "relay.example.com")
        XCTAssertEqual(nameOnly.tunnelAddresses, ["10.66.66.2/32"])

        // Any key order, insignificant whitespace and escapes are valid JSON, as in the Go decoder.
        let spaced = "{ \"a\" : [ \"fd66:66::2/128\" ] ,\"t\":\"w\\u0067\", \"h\":\"2001:db8::10\",\"p\":51821,"
            + "\"pin\":\"\(Self.pin)\",\"k\":\"\(Self.privateKey)\",\"pk\":\"\(Self.peerPublicKey.replacingOccurrences(of: "/", with: "\\/"))\","
            + "\"rk\":\"\(Self.relayKey)\",\"v\":1}\n"
        let decoded = try CuvenPayload.decode(Self.payload(spaced))
        XCTAssertEqual(decoded.host, "2001:db8::10")
        XCTAssertEqual(decoded.port, 51821)
        XCTAssertEqual(decoded.peerPublicKey, Self.peerPublicKey)
        XCTAssertEqual(decoded.tunnelAddresses, ["fd66:66::2/128"])
    }

    /// "ha" (备用服务器地址): one or two numeric alternates, as the Go decoder; absent gives none.
    func testHostAlternates() throws {
        XCTAssertEqual(try CuvenPayload.decode(Self.golden).altHosts, [])
        let one = try CuvenPayload.decode(Self.payload(Self.json(["ha": #"["198.51.100.7"]"#])))
        XCTAssertEqual(one.altHosts, ["198.51.100.7"])
        let two = try CuvenPayload.decode(Self.payload(Self.json(["ha": #"["198.51.100.7","2001:db8::7"]"#])))
        XCTAssertEqual(two.altHosts, ["198.51.100.7", "2001:db8::7"])
        assertRejected(["ha": "[]"], .field(.altHosts))
        assertRejected(["ha": #"["198.51.100.7","198.51.100.8","198.51.100.9"]"#], .field(.altHosts))
        assertRejected(["ha": #"["relay.example.com"]"#], .field(.altHosts))
        assertRejected(["ha": #"["203.0.113.10"]"#], .field(.altHosts))
        assertRejected(["ha": #"["198.51.100.7","198.51.100.7"]"#], .field(.altHosts))
        assertRejected(["ha": #""198.51.100.7""#], .field(.altHosts))

        // A Cuven Solomon profile needs its WireGuard part (ProfileError.wireGuard otherwise).
        let wireGuard = WireGuardProfile(tunnelAddresses: two.tunnelAddresses, peerPublicKey: two.peerPublicKey)
        let profile = try VPNProfile(host: "203.0.113.10", altHosts: two.altHosts, wireGuard: wireGuard, port: 443)
        XCTAssertEqual(profile.alternateEndpointsString, "198.51.100.7:443\n[2001:db8::7]:443")
        XCTAssertEqual(try VPNProfile(host: "203.0.113.10", wireGuard: wireGuard, port: 443).alternateEndpointsString, "")
        let saved = try JSONDecoder().decode(VPNProfile.self, from: JSONEncoder().encode(profile))
        XCTAssertEqual(saved.altHosts, two.altHosts)
    }

    func testMalformedTextIsRejected() {
        let body = String(Self.golden.dropFirst(CuvenPayload.prefix.count))
        let head = CuvenPayload.prefix + String(body.prefix(40))
        let tail = String(body.dropFirst(40))
        let compact = Self.json()
        let unclosed = String(compact.dropLast())
        let byteOrderMark = Data([0xEF, 0xBB, 0xBF]) + Data(compact.utf8)
        let nonASCII = Data(Self.json(["n": "\"home\u{E9}\""]).utf8)

        assertRejected("", .notCuven)
        assertRejected(body, .notCuven)
        assertRejected("CUVEN2:" + body, .notCuven)
        assertRejected("cuven1:" + body, .notCuven)
        assertRejected(" " + Self.golden, .notCuven)
        assertRejected(CuvenPayload.prefix, .encoding)
        assertRejected(Self.golden + " ", .encoding)
        assertRejected(Self.golden + "\n", .encoding)
        assertRejected(Self.golden + "=", .encoding)
        assertRejected(CuvenPayload.prefix + "A", .encoding)
        assertRejected(head + "+" + tail, .encoding)
        assertRejected(head + "/" + tail, .encoding)
        assertRejected(head + "\n" + tail, .encoding)
        assertRejected(Self.golden + String(repeating: "A", count: 2048), .tooLong)
        assertRejected(Self.payload(bytes: nonASCII), .encoding)
        assertRejected(Self.payload(bytes: byteOrderMark), .encoding)
        assertRejected(Self.payload(unclosed), .format)
        assertRejected(Self.payload(compact + "x"), .format)
        assertRejected(Self.payload(compact + "{}"), .format)
        assertRejected(Self.payload("[" + compact + "]"), .format)
        assertRejected(Self.payload("null"), .format)
        assertRejected(Self.payload(unclosed + ",\"v\":1}"), .format)
        assertRejected(Self.payload(unclosed + ",\"\\u0076\":1}"), .format)
        assertRejected(Self.payload(Self.json(["x": "1"])), .format)
        assertRejected(Self.payload(Self.json(["v": nil, "V": "1"])), .format)
        assertRejected(Self.payload(Self.json(["insecure": "true"])), .format)
    }

    func testInvalidFieldsAreRejected() {
        let zeroKey = "\"\(Data(count: 32).base64EncodedString())\""
        let shortKey = "\"\(Data(repeating: 7, count: 31).base64EncodedString())\""
        let longName = "\"\(String(repeating: "a.", count: 126))com\""
        let urlAlphabetKey = "\"\(Self.peerPublicKey.replacingOccurrences(of: "/", with: "_"))\""

        assertRejected(["v": nil], .unsupportedVersion)
        assertRejected(["v": "2"], .unsupportedVersion)
        assertRejected(["v": #""1""#], .unsupportedVersion)
        assertRejected(["v": "1.0"], .format)
        assertRejected(["v": "1e0"], .format)
        assertRejected(["t": nil], .unsupportedKind)
        assertRejected(["t": #""hy2""#], .unsupportedKind)
        assertRejected(["t": #""WG""#], .unsupportedKind)
        assertRejected(["n": #""""#], .field(.name))
        assertRejected(["n": "\"\(String(repeating: "n", count: 33))\""], .field(.name))
        assertRejected(["n": #""home relay""#], .field(.name))
        assertRejected(["n": "5"], .field(.name))
        assertRejected(["n": #""caf\u00e9""#], .format)
        assertRejected(["h": nil], .field(.host))
        assertRejected(["h": #""relay.example.com""#], .field(.host))
        assertRejected(["h": #""[2001:db8::10]""#], .field(.host))
        assertRejected(["h": #""fe80::1%en0""#], .field(.host))
        assertRejected(["h": #""203.0.113.10:443""#], .field(.host))
        assertRejected(["p": nil], .field(.port))
        assertRejected(["p": "0"], .field(.port))
        assertRejected(["p": "65536"], .field(.port))
        assertRejected(["p": "-443"], .field(.port))
        assertRejected(["p": #""443""#], .field(.port))
        assertRejected(["p": "0443"], .format)
        assertRejected(["p": "443.0"], .format)
        assertRejected(["sni": #""Relay.example.com""#], .field(.serverName))
        assertRejected(["sni": #""relay.example.com.""#], .field(.serverName))
        assertRejected(["sni": #""-relay.example.com""#], .field(.serverName))
        assertRejected(["sni": #""relay..example.com""#], .field(.serverName))
        assertRejected(["sni": #""re_lay.example.com""#], .field(.serverName))
        assertRejected(["sni": #""203.0.113.10""#], .field(.serverName))
        assertRejected(["sni": longName], .field(.serverName))
        assertRejected(["sni": "null"], .format)
        assertRejected(["pin": "\"\(Self.pin.uppercased())\""], .field(.certificatePin))
        assertRejected(["pin": "\"\(Self.pin.dropLast())\""], .field(.certificatePin))
        assertRejected(["pin": "\"ab:\(Self.pin.dropFirst(2))\""], .field(.certificatePin))
        assertRejected(["sni": nil, "pin": nil], .noCertificate)
        assertRejected(["k": nil], .field(.privateKey))
        assertRejected(["k": zeroKey], .field(.privateKey))
        assertRejected(["k": shortKey], .field(.privateKey))
        assertRejected(["k": "\"\(Self.privateKey.dropLast())\""], .field(.privateKey))
        assertRejected(["k": "\" \(Self.privateKey)\""], .field(.privateKey))
        // The same bytes with a nonzero unused bit in the last character.
        assertRejected(["k": #""WpvLPoOv20kTt570VwAZ13kPOBYnlDIVbUZYwO4ASy5=""#], .field(.privateKey))
        assertRejected(["pk": nil], .field(.peerPublicKey))
        assertRejected(["pk": urlAlphabetKey], .field(.peerPublicKey))
        assertRejected(["psk": #""""#], .field(.presharedKey))
        assertRejected(["psk": zeroKey], .field(.presharedKey))
        assertRejected(["psk": "true"], .format)
        assertRejected(["rk": nil], .field(.relayKey))
        assertRejected(["rk": zeroKey], .field(.relayKey))
        assertRejected(["a": nil], .field(.tunnelAddresses))
        assertRejected(["a": "[]"], .field(.tunnelAddresses))
        assertRejected(["a": #"["10.66.66.2/32","10.66.67.2/32"]"#], .field(.tunnelAddresses))
        assertRejected(["a": #"["10.66.66.2/32","fd66:66::2/128","10.66.67.2/32"]"#], .field(.tunnelAddresses))
        assertRejected(["a": #"["10.66.66.2"]"#], .field(.tunnelAddresses))
        assertRejected(["a": #"["10.66.66.2/0"]"#], .field(.tunnelAddresses))
        assertRejected(["a": #"["10.66.66.2/33"]"#], .field(.tunnelAddresses))
        assertRejected(["a": #"["10.66.66.2/+32"]"#], .field(.tunnelAddresses))
        assertRejected(["a": #"["10.66.66.2/032"]"#], .field(.tunnelAddresses))
        assertRejected(["a": #""10.66.66.2/32""#], .field(.tunnelAddresses))
        assertRejected(["a": "[1]"], .format)
    }

    private func assertRejected(
        _ text: String, _ expected: CuvenPayloadError, file: StaticString = #filePath, line: UInt = #line
    ) {
        XCTAssertThrowsError(try CuvenPayload.decode(text), file: file, line: line) { error in
            XCTAssertEqual(error as? CuvenPayloadError, expected, file: file, line: line)
        }
    }

    /// Checks the golden JSON with `changes`; see `json(_:)`.
    private func assertRejected(
        _ changes: [String: String?], _ expected: CuvenPayloadError,
        file: StaticString = #filePath, line: UInt = #line
    ) {
        assertRejected(Self.payload(Self.json(changes)), expected, file: file, line: line)
    }

    func testLengthLimitAndCanonicalBase64() throws {
        // Whitespace pads the JSON to a chosen length: 1530 bytes encode to 2047 characters with the
        // prefix, 1531 bytes to 2049.
        let compact = Self.json()
        let fits = String(compact.dropLast()) + String(repeating: " ", count: 1530 - compact.utf8.count) + "}"
        XCTAssertEqual(Self.payload(fits).utf8.count, 2047)
        XCTAssertNoThrow(try CuvenPayload.decode(Self.payload(fits)))
        let over = String(compact.dropLast()) + String(repeating: " ", count: 1531 - compact.utf8.count) + "}"
        XCTAssertThrowsError(try CuvenPayload.decode(Self.payload(over))) { error in
            XCTAssertEqual(error as? CuvenPayloadError, .tooLong)
        }

        // Each payload has one encoding: unused bits of the last character must be zero.
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        var checked = false
        for name in ["a", "ab", "abc"] {
            var text = Self.payload(Self.json(["n": "\"\(name)\""]))
            XCTAssertNoThrow(try CuvenPayload.decode(text))
            guard (text.count - CuvenPayload.prefix.count) % 4 != 0,
                  let last = text.last, let value = alphabet.firstIndex(of: last) else { continue }
            text.removeLast()
            text.append(alphabet[value | 1])
            XCTAssertThrowsError(try CuvenPayload.decode(text)) { error in
                XCTAssertEqual(error as? CuvenPayloadError, .encoding)
            }
            checked = true
            break
        }
        XCTAssertTrue(checked)
    }

    func testScannedCuvenCodeKeepsItsRequirements() throws {
        // QR generators may add a line break; the scanner ignores surrounding whitespace.
        let scanned = try ScannedConfiguration.parse("\n" + Self.golden + "\r\n")
        let server = scanned.server
        XCTAssertEqual(server.transport, .cuvenWG)
        XCTAssertTrue(server.https3)
        XCTAssertEqual(server.name, "home-relay")
        XCTAssertEqual(server.title, "home-relay")
        XCTAssertEqual(server.endpoint, "203.0.113.10:443")
        XCTAssertEqual(server.serverName, "relay.example.com")
        XCTAssertEqual(server.certificatePin, Self.pin)
        XCTAssertEqual(
            server.wireGuard,
            WireGuardProfile(tunnelAddresses: ["10.66.66.2/32", "fd66:66::2/128"], peerPublicKey: Self.peerPublicKey)
        )
        let keys = try WireGuardCredential.decode(scanned.credential)
        XCTAssertEqual(keys.privateKey, Self.privateKey)
        XCTAssertEqual(keys.relayKey, Self.relayKey)
        XCTAssertEqual(keys.presharedKey, Self.presharedKey)

        // Smart mode is the default for a Cuven code.
        let profile = try server.defaultProfile()
        XCTAssertTrue(profile.smartMode)
        XCTAssertTrue(profile.https3Camouflage)
        XCTAssertEqual(profile.certificatePin, Self.pin)
        XCTAssertEqual(profile.name, "home-relay")
        XCTAssertEqual(ServerDetails(profile: profile), server)
        XCTAssertTrue(server.matches(profile))
        XCTAssertEqual(try VPNProfile.decode(JSONEncoder().encode(profile)), profile)

        // Switches only tighten: turning the strict modes off keeps the carrier and the pin.
        let relaxed = try profile.withSwitches(of: VPNProfile(host: "198.51.100.1", transport: .hy2, preventBypass: false))
        XCTAssertFalse(relaxed.strict)
        XCTAssertFalse(relaxed.preventBypass)
        XCTAssertTrue(relaxed.https3Camouflage)
        XCTAssertEqual(relaxed.certificatePin, Self.pin)
        XCTAssertTrue(server.matches(relaxed))
        // Another server is not a match, so a saved credential is never sent to it.
        let other = try ScannedConfiguration.parse(Self.payload(Self.json(["h": #""203.0.113.11""#])))
        XCTAssertFalse(other.server.matches(profile))
    }

    func testScannedHY2LinksAndOtherCodes() throws {
        // Hysteria 2 links (either scheme, any case) are refused with the removal notice, never imported.
        for link in ["hysteria2://secret@203.0.113.2:8443/?sni=edge.example.com", "HY2://secret@203.0.113.2:443"] {
            XCTAssertThrowsError(try ScannedConfiguration.parse(link), link) { error in
                XCTAssertEqual(error as? ProfileError, .hysteriaRemoved)
                XCTAssertEqual(error.localizedDescription, ProfileError.hysteriaRemovedText)
            }
        }

        for text in ["", "https://example.com", "WIFI:S:home;T:WPA;P:secret;;", "CUVEN1"] {
            XCTAssertThrowsError(try ScannedConfiguration.parse(text), text) { error in
                XCTAssertEqual(error as? CuvenPayloadError, .notCuven)
            }
        }
    }

    func testErrorsNeverContainTheCode() {
        let secret = Data(repeating: 7, count: 32).base64EncodedString()
        let texts = [
            Self.payload(Self.json(["k": "\"\(secret)\"", "p": "0"])),
            Self.payload(Self.json(["k": "\"\(secret)x\""])),
            Self.payload(Self.json(["rk": "\"\(secret)\"", "x": "1"])),
            Self.golden + "%",
            "hy2://\(secret)@203.0.113.2/?obfs=salamander"
        ]
        for text in texts {
            XCTAssertThrowsError(try ScannedConfiguration.parse(text)) { error in
                let message = error.localizedDescription
                XCTAssertFalse(message.contains(String(secret.prefix(12))), message)
                XCTAssertFalse(message.contains("CUVEN1"), message)
                XCTAssertFalse(message.contains(String(Self.privateKey.prefix(12))), message)
            }
        }
    }

    func testAlternateTakesThePrimarySwitchesItsServerAllows() throws {
        let smartWG = try ScannedConfiguration.parse(Self.golden).server.defaultProfile()
        let hy2 = try VPNProfile(host: "203.0.113.2", transport: .hy2)
        let aligned = try hy2.withSwitches(of: smartWG)
        XCTAssertTrue(aligned.smartMode)
        XCTAssertTrue(aligned.requirePostQuantum)
        XCTAssertTrue(smartWG.allowsFallback(to: aligned))
        XCTAssertTrue(TunnelRoutingPolicy(profiles: [smartWG, aligned]).satisfies(aligned))
        // Strict modes need a numeric server, so a named HY2 server cannot follow them.
        XCTAssertThrowsError(try VPNProfile(host: "edge.example.com", transport: .hy2).withSwitches(of: smartWG))
        // A switch only one protocol has keeps the alternate's own value.
        let normalWG = try smartWG.withSwitches(of: VPNProfile(host: "198.51.100.1", transport: .hy2))
        XCTAssertFalse(normalWG.smartMode)
        XCTAssertTrue(normalWG.https3Camouflage)
        let strictPQ = try VPNProfile(host: "edge.example.com", transport: .hy2, requirePostQuantum: true)
        XCTAssertTrue(try strictPQ.withSwitches(of: normalWG).requirePostQuantum)
    }

    func testDNSPresetsMapToProfileFields() throws {
        // Profiles saved before presets existed, without custom DNS, read as Cloudflare.
        XCTAssertEqual(try DNSPreset(profile: VPNProfile(host: "203.0.113.2", transport: .hy2)), .cloudflare)
        XCTAssertNotNil(DNSPreset.quad9.values.encrypted)
        XCTAssertNotNil(DNSPreset.google.values.encrypted)
        for preset in DNSPreset.allCases {
            let values = preset.values
            for strict in [false, true] {
                let profile = try VPNProfile(
                    host: "203.0.113.2", transport: .hy2, customDNSServers: values.servers, useCustomDNS: values.useCustom,
                    encryptedDNS: values.encrypted, smartMode: strict
                )
                let decoded = try VPNProfile.decode(JSONEncoder().encode(profile))
                XCTAssertEqual(DNSPreset(profile: decoded), preset)
                let plan = try TunnelNetworkPlan(profile: decoded)
                if strict {
                    let url = values.encrypted?.url ?? URL(string: TunnelNetworkPlan.cloudflareDNSOverHTTPS)
                    XCTAssertEqual(plan.dnsOverHTTPSURL, url)
                    XCTAssertEqual(plan.dnsServers, values.encrypted?.bootstrapServers ?? TunnelNetworkPlan.cloudflareDNSServers)
                } else {
                    XCTAssertNil(plan.dnsOverHTTPSURL)
                    XCTAssertEqual(plan.dnsServers, values.servers)
                }
            }
        }
        // Servers typed into an earlier version match no preset and are kept as they are.
        let custom = try VPNProfile(host: "203.0.113.2", transport: .hy2, customDNSServers: ["192.0.2.53"], useCustomDNS: true)
        XCTAssertNil(DNSPreset(profile: custom))
        XCTAssertEqual(DNSValues(profile: custom).servers, ["192.0.2.53"])
    }
}
