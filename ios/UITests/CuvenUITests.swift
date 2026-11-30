import UIKit
import XCTest

/// Smoke test of the launch screen on every simulator CI uses, including iPhone Duo.
final class CuvenUITests: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    @MainActor
    func testScanButtonIsReachableInEveryOrientationAndNothingCanBeTyped() throws {
        let app = XCUIApplication()
        app.launch()
        defer { XCUIDevice.shared.orientation = .portrait }

        for orientation in [UIDeviceOrientation.portrait, .landscapeLeft, .landscapeRight, .portrait] {
            XCUIDevice.shared.orientation = orientation
            // The toolbar button stays visible however the window is shaped.
            let scan = app.buttons["scan"]
            XCTAssertTrue(scan.waitForExistence(timeout: 15), "scan button missing, orientation \(orientation.rawValue)")
            let hittable = expectation(for: NSPredicate(format: "isHittable == true"), evaluatedWith: scan)
            wait(for: [hittable], timeout: 15)
            // Connection details only come from QR codes: no field accepts typed text.
            XCTAssertEqual(app.textFields.count, 0)
            XCTAssertEqual(app.secureTextFields.count, 0)
        }
    }
}
