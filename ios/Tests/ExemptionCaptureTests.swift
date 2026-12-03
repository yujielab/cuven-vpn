import XCTest
@testable import Cuven

/// The capture protocol and the review copy (DESIGN6-capture §5, §11.10): logic only.
final class ExemptionCaptureTests: XCTestCase {
    func testRequestEncodingRoundTrip() throws {
        let message = CaptureMessage.encode(.start, id: "ABC")
        XCTAssertTrue(message.starts(with: Data("cuven.exempt.capture\n".utf8)))
        let request = try XCTUnwrap(CaptureMessage.request(message))
        XCTAssertEqual(request, #"{"id":"ABC","op":"start","v":1}"#)
        XCTAssertNil(CaptureMessage.request(Data("cuven.stats.v1".utf8)))
        XCTAssertNil(CaptureMessage.request(Data("cuven.exempt.capture\n".utf8) + Data(repeating: 0x20, count: 300)))
    }

    func testStatusDecoding() throws {
        let capturing = try XCTUnwrap(CaptureStatus.decode(Data(
            #"{"v":1,"state":"capturing","id":"A","session":"S","started":1,"seconds":42,"names":23,"dropped":0,"stop":"","expires":0,"reason":""}"#.utf8
        )))
        XCTAssertEqual(capturing.state, "capturing")
        XCTAssertEqual(capturing.names, 23)
        XCTAssertNil(capturing.obs)
        let result = try XCTUnwrap(CaptureStatus.decode(Data(
            #"{"v":1,"state":"stopped","id":"A","session":"S","started":1,"seconds":60,"names":1,"dropped":0,"stop":"user","expires":600,"reason":"","obs":[{"n":"api.example.com","c":3,"f":1,"l":40,"a":12,"s":1,"q":1,"b":0,"x":0}]}"#.utf8
        )))
        XCTAssertEqual(result.obs?.first?.n, "api.example.com")
        let unavailable = try XCTUnwrap(CaptureStatus.decode(CaptureMessage.unavailable("inactive")))
        XCTAssertEqual(unavailable.state, "unavailable")
        XCTAssertEqual(unavailable.reason, "inactive")
        XCTAssertNil(CaptureStatus.decode(Data("nope".utf8)))
        XCTAssertNil(CaptureStatus.decode(nil))
    }

    func testCleanResultDecoding() throws {
        let json = #"""
        {"v":1,"candidates":[{"domain":"mybank-online.com","exact":false,"section":"suggested","checked":true,
        "members":[{"name":"api.mybank-online.com","count":12}],"events":12,"active":30,"first":3,"last":45,"sources":3},
        {"domain":"xk7qz9vbw2mtp4rj.com","exact":false,"section":"other","checked":false,
        "risks":[{"code":"dga","detail":"entropy"}],"members":[],"events":3,"active":10,"first":0,"last":40,"sources":1},
        {"domain":"dns.google","exact":false,"section":"blocked","checked":false,"hard":"resolverHost",
        "members":[],"events":2,"active":2,"first":0,"last":30,"sources":1}],
        "ignored":3,"alreadyExempt":1,"capacity":199,"truncated":0}
        """#
        let result = try XCTUnwrap(CaptureCleanResult.decode(json))
        XCTAssertEqual(result.candidates.count, 3)
        XCTAssertTrue(result.candidates[0].checked)
        XCTAssertEqual(result.candidates[0].rule, ExemptionRule(domain: "mybank-online.com", exact: false))
        XCTAssertTrue(result.candidates[1].risky)
        XCTAssertTrue(result.candidates[2].blocked)
    }

    func testReviewCopy() {
        XCTAssertTrue(ExemptionCopy.risk(.init(code: "dga", detail: "entropy")).contains("随机"))
        XCTAssertTrue(ExemptionCopy.risk(.init(code: "typo", detail: "google.com")).contains("google.com"))
        XCTAssertTrue(ExemptionCopy.risk(.init(code: "lookalike", detail: "")).contains("仿冒"))
        for code in ["tracker", "dynamic", "shape"] {
            XCTAssertNotEqual(ExemptionCopy.risk(.init(code: code, detail: nil)), "存在风险", code)
        }
        for code in ["oneOff", "background", "system", "noEffect", "exactOnly"] {
            XCTAssertNotNil(ExemptionCopy.caution(code), code)
        }
        XCTAssertNil(ExemptionCopy.caution("somethingNew"))
        XCTAssertTrue(ExemptionCopy.hard("carveOut").contains("STUN"))
        XCTAssertEqual(ExemptionCopy.hard("publicSuffix"), ExemptionCopy.reason(.publicSuffix))
        XCTAssertEqual(ExemptionCopy.sections.map(\.key), ["suggested", "other", "system", "blocked"])
    }
}
