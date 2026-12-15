import XCTest
@testable import Cuven

/// The one screen's mapping (APP.md 「What the app must be」), both ways: stored settings → stops, and stops →
/// settings → the same stops.
final class ScreenControlsTests: XCTestCase {
    private func settings(_ mode: ModeChoice, _ obfuscation: ObfuscationLevel = .balanced,
                          _ transport: TransportPreference = .auto) -> ProtocolSettings {
        mode.applying(to: ProtocolSettings(obfuscationLevel: obfuscation, transportPreference: transport))
    }

    /// Every stored combination maps onto the nearest stops.
    func testStoredSettingsMapOntoStops() {
        XCTAssertEqual(ScreenControls(settings(.standard), blockLAN: false),
                       ScreenControls(security: .low, speed: .mid, privacy: .mid))
        XCTAssertEqual(ScreenControls(settings(.standard), blockLAN: true).security, .mid)
        XCTAssertEqual(ScreenControls(settings(.high), blockLAN: false).security, .high)
        XCTAssertEqual(ScreenControls(settings(.smart), blockLAN: false).security, .mid, "智能 shows as 加强")
        XCTAssertEqual(ScreenControls(settings(.standard, .off, .preferTCP), blockLAN: true),
                       ScreenControls(security: .mid, speed: .low, privacy: .low))
        XCTAssertEqual(ScreenControls(settings(.standard, .strong, .https3Only), blockLAN: true),
                       ScreenControls(security: .mid, speed: .high, privacy: .high))
        // A profile with both 智能 and 高安全 set shows as 智能, as the old 模式 row did.
        let both = ProtocolSettings(smartMode: true, highSecurity: true)
        XCTAssertEqual(ScreenControls(both, blockLAN: false).security, .mid)
    }

    /// Each stop writes settings that read back as the same stop, and touches only its own knobs.
    func testEveryStopRoundTrips() {
        let start = settings(.standard, .strong, .preferTCP)
        for stop in ScreenStop.allCases {
            let security = ScreenControlsMap.applying(security: stop, to: start, blockLAN: true)
            XCTAssertEqual(ScreenControls(security.settings, blockLAN: security.blockLAN).security, stop)
            XCTAssertEqual(security.settings.obfuscationLevel, .strong, "安全性 leaves 混淆强度 alone")
            XCTAssertEqual(security.settings.transportPreference, .preferTCP, "安全性 leaves 传输方式 alone")

            let speed = ScreenControlsMap.applying(speed: stop, to: start)
            XCTAssertEqual(ScreenControls(speed, blockLAN: true).speed, stop)
            XCTAssertEqual(ModeChoice(speed), .standard, "速度 leaves 模式 alone")
            XCTAssertEqual(speed.obfuscationLevel, .strong)

            let privacy = ScreenControlsMap.applying(privacy: stop, to: start, trackerBlocking: false)
            XCTAssertEqual(ScreenControls(privacy.settings, blockLAN: true).privacy, stop)
            XCTAssertEqual(privacy.trackerBlocking, stop != .low)
            XCTAssertEqual(privacy.settings.transportPreference, .preferTCP)
        }
        // 最高 never lowers the tunnel-wide LAN choice it does not own.
        XCTAssertFalse(ScreenControlsMap.applying(security: .high, to: start, blockLAN: false).blockLAN)
    }

    /// Stops only write settings that already exist: the three modes, the three 混淆强度, the three 传输方式.
    func testStopsWriteOnlyExistingValues() {
        let start = ProtocolSettings()
        let modes = Set(ScreenStop.allCases.map {
            ModeChoice(ScreenControlsMap.applying(security: $0, to: start, blockLAN: false).settings)
        })
        XCTAssertEqual(modes, [.standard, .high], "the sliders never pick 智能; only the switch does")
        XCTAssertEqual(Set(ScreenStop.allCases.map { ScreenControlsMap.applying(speed: $0, to: start).transportPreference }),
                       Set(TransportPreference.allCases))
        XCTAssertEqual(Set(ScreenStop.allCases.map {
            ScreenControlsMap.applying(privacy: $0, to: start, trackerBlocking: true).settings.obfuscationLevel
        }), Set(ObfuscationLevel.allCases))
    }

    /// 「智能模式」: Cuven Solomon's 智能; Cuven Rome's defaults. Off keeps what the screen showed.
    func testAutomaticSwitch() {
        let solomonOn = ScreenControlsMap.settingAutomatic(true, solomon: true, settings: settings(.high), blockLAN: false)
        XCTAssertEqual(ModeChoice(solomonOn.settings), .smart)
        XCTAssertTrue(ScreenControlsMap.automatic(solomon: true, settings: solomonOn.settings, romeChoice: nil))
        let shown = ScreenControls(solomonOn.settings, blockLAN: solomonOn.blockLAN)
        let solomonOff = ScreenControlsMap.settingAutomatic(false, solomon: true, settings: solomonOn.settings,
                                                           blockLAN: solomonOn.blockLAN)
        XCTAssertEqual(ScreenControls(solomonOff.settings, blockLAN: solomonOff.blockLAN), shown,
                       "turning it off keeps the shown stops")
        XCTAssertEqual(ModeChoice(solomonOff.settings), .standard)

        let romeOwn = settings(.high, .strong, .preferTCP)
        XCTAssertFalse(ScreenControlsMap.automatic(solomon: false, settings: romeOwn, romeChoice: nil),
                       "an existing user's own Rome settings never read as automatic")
        XCTAssertTrue(ScreenControlsMap.automatic(solomon: false, settings: ProtocolSettings(), romeChoice: nil),
                      "a new install starts automatic")
        let romeOn = ScreenControlsMap.settingAutomatic(true, solomon: false, settings: romeOwn, blockLAN: true)
        XCTAssertEqual(romeOn.settings, ScreenControlsMap.romeAutomatic)
        XCTAssertNotEqual(ModeChoice(romeOn.settings), .smart, "Cuven Rome has no 智能 mode")
        let romeOff = ScreenControlsMap.settingAutomatic(false, solomon: false, settings: romeOn.settings, blockLAN: true)
        XCTAssertEqual(romeOff.settings, romeOn.settings)
        XCTAssertFalse(ScreenControlsMap.automatic(solomon: false, settings: ProtocolSettings(), romeChoice: false))
    }

    /// A slider that cannot reach every stop says why in one line; 「智能模式」 likewise.
    func testLimitsAndLines() {
        let noHigh = ScreenControlsMap.limit(.security, allowedModes: [.standard], transportApplies: true)
        XCTAssertEqual(noHigh?.reachable, 0...1)
        XCTAssertNil(ScreenControlsMap.limit(.security, allowedModes: [.standard, .high], transportApplies: true))
        XCTAssertEqual(ScreenControlsMap.limit(.speed, allowedModes: [.standard], transportApplies: false)?.reachable, 1...1)
        XCTAssertNotNil(ScreenControlsMap.automaticReason(solomon: true, allowedModes: [.standard, .high]))
        XCTAssertNil(ScreenControlsMap.automaticReason(solomon: false, allowedModes: [.standard]))
        for slider in ScreenSlider.allCases {
            for stop in ScreenStop.allCases {
                XCTAssertLessThanOrEqual(slider.line(stop).count, 20, slider.line(stop))
                XCTAssertNil(slider.line(stop).range(of: "TLS|QUIC|HTTP/3|WireGuard|0-RTT|DoH", options: .regularExpression))
            }
        }
    }
}
