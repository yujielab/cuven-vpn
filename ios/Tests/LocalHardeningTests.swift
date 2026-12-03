import XCTest
@testable import Cuven

/// 本机加固 in the app (DESIGN13 H2–H4): the cover's phases, what recording hides and how 「拷贝」
/// hands text over. The windows, the views and the pasteboard themselves are device checks.
final class LocalHardeningTests: XCTestCase {
    // MARK: H2 cover

    func testTheCoverShowsFromDeactivationUntilTheSceneIsActiveAgain() {
        var phase = PrivacyCoverPhase.uncovered
        phase = phase.next(.willDeactivate)
        XCTAssertEqual(phase, .covered)
        // App switcher, then background, then back: covered all the way until active.
        for event: PrivacyCoverPhase.Event in [.didEnterBackground, .willEnterForeground] {
            phase = phase.next(event)
            XCTAssertEqual(phase, .covered, "\(event)")
        }
        XCTAssertEqual(phase.next(.didActivate), .uncovered)
        // Entering the foreground never uncovers by itself, from either phase.
        XCTAssertEqual(PrivacyCoverPhase.uncovered.next(.willEnterForeground), .covered)
        XCTAssertEqual(PrivacyCoverPhase.uncovered.next(.didEnterBackground), .covered)
    }

    // MARK: H3 redaction

    func testNothingIsHiddenWhileTheSceneIsNotCaptured() {
        let policy = RedactionPolicy(captured: false)
        XCTAssertFalse(policy.hides)
        XCTAssertEqual(policy.value("203.0.113.7:443"), "203.0.113.7:443")
        XCTAssertEqual(policy.domain("bank.example.com"), "bank.example.com")
        XCTAssertEqual(policy.serverName("relay.example.com"), "relay.example.com")
    }

    func testRecordingHidesAddressesCertificatesAndDomains() {
        let policy = RedactionPolicy(captured: true)
        XCTAssertTrue(policy.hides)
        XCTAssertEqual(policy.value("203.0.113.7:443"), "已隐藏")
        XCTAssertEqual(policy.value("0A1B2C3D 4E5F6071"), "已隐藏")
        XCTAssertEqual(policy.domain("bank.example.com"), "域名已隐藏")
        // A code's name is a label; it is hidden only when it reads like an address.
        XCTAssertEqual(policy.serverName("东京"), "东京")
        XCTAssertEqual(policy.serverName("home"), "home")
        XCTAssertEqual(policy.serverName("relay.example.com"), "名称已隐藏")
        XCTAssertEqual(policy.serverName("HK 203.0.113.7"), "名称已隐藏")
    }

    func testShowAnywayLastsOnlyForTheCurrentCapture() {
        var policy = RedactionPolicy(captured: false)
        // 「仍然显示」 means nothing before a capture.
        policy = policy.revealing()
        policy = policy.capture(true)
        XCTAssertTrue(policy.hides, "a capture always starts hidden")
        policy = policy.revealing()
        XCTAssertFalse(policy.hides)
        XCTAssertEqual(policy.value("203.0.113.7"), "203.0.113.7")
        // Still the same capture.
        policy = policy.capture(true)
        XCTAssertFalse(policy.hides)
        // It ends; the next one is hidden again.
        policy = policy.capture(false)
        XCTAssertFalse(policy.revealed)
        policy = policy.capture(true)
        XCTAssertTrue(policy.hides)
    }

    func testAddressesInNamesAreRecognized() {
        let addresses = [
            "203.0.113.7", "203.0.113.7:443", "relay.example.com", "relay.example.com.", "relay.example.com:8443",
            "HK relay.example.com", "[2001:db8::1]:443", "2001:db8::1", "::1", "fe80::1%en0",
            "2001:0db8:0000:0000:0000:ff00:0042:8329", "::ffff:192.0.2.1", "例子.中国", "xn--fiqs8s.xn--fiqz9s",
            "home.lan", "节点（relay.example.com）", "a@relay.example.com", "HK|203.0.113.7",
            // A device of a multi-device code: the code's name and `.<n>`.
            "203.0.113.7.1", "relay.example.com.12",
        ]
        for text in addresses {
            XCTAssertTrue(AddressText.looksLikeAddress(text), text)
        }
        let labels = [
            "", "home", "iphone", "HK-01", "东京 2", "v1.2", "Tokyo 12:30:45", "1.2.3", "999.1.1.1", "a..b",
            "relay-01", "Relay.01", "未命名服务器", "备用 #2", "-bad.example", "x.y1", "home.1", "1.2.3.4567",
            "v1.2.3",
        ]
        for text in labels {
            XCTAssertFalse(AddressText.looksLikeAddress(text), text)
        }
    }

    /// The scanner's registration card and its VoiceOver announcement name the code and the
    /// device like any other server name (D13-H3).
    func testRegistrationTitlesHideNamesThatReadLikeAddresses() {
        let recorded = RedactionPolicy(captured: true)
        XCTAssertEqual(DeviceRegistrationPhase.registering(codeName: "203.0.113.5").title(recorded), "正在登记到 名称已隐藏…")
        XCTAssertEqual(DeviceRegistrationPhase.registering(codeName: "relay.example.com").title(recorded),
                       "正在登记到 名称已隐藏…")
        XCTAssertEqual(DeviceRegistrationPhase.registered(device: "203.0.113.5.1", unchanged: false).title(recorded),
                       "已登记为 名称已隐藏")
        XCTAssertEqual(DeviceRegistrationPhase.registered(device: "relay.example.com.2", unchanged: true).title(recorded),
                       "此设备已登记为 名称已隐藏")
        // A label stays, recorded or not; nothing is hidden while the screen is not captured.
        XCTAssertEqual(DeviceRegistrationPhase.registered(device: "home.1", unchanged: false).title(recorded),
                       "已登记为 home.1")
        let shown = RedactionPolicy(captured: false)
        XCTAssertEqual(DeviceRegistrationPhase.registering(codeName: "203.0.113.5").title(shown), "正在登记到 203.0.113.5…")
        XCTAssertEqual(DeviceRegistrationPhase.registered(device: "203.0.113.5.1", unchanged: true).title(shown),
                       "此设备已登记为 203.0.113.5.1")
        XCTAssertEqual(DeviceRegistrationPhase.registering(codeName: nil).title(recorded), "正在登记设备…")
        XCTAssertEqual(DeviceRegistrationPhase.cancelled.title(recorded), "已取消登记")
    }

    // MARK: H4 拷贝

    func testACopyStaysTenMinutes() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let copy = LocalCopy("203.0.113.7:443", now: now)
        XCTAssertEqual(copy.text, "203.0.113.7:443")
        XCTAssertEqual(copy.expires, now.addingTimeInterval(600))
        XCTAssertEqual(LocalCopy.lifetime, 600)
        XCTAssertEqual(LocalCopy.note, "只留在本机，10 分钟后清除")
    }
}
