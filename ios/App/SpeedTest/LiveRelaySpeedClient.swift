import CuvenEnroll
import Foundation

/// The core's relay speed test (core/mobilespeed, bound into CuvenEnroll): `RelaySpeedClient` for
/// the relay segment of 测速 (SPEC11 §5). The Go object locks its own state, so the calls are safe
/// from any thread, and none of them blocks on the network.
final class LiveRelaySpeedClient: RelaySpeedClient, @unchecked Sendable {
    private let test: MobilespeedRelaySpeedTest

    init?() {
        guard let test = MobilespeedNewRelaySpeedTest() else { return nil }
        self.test = test
    }

    func start(_ paramsJSON: String) throws {
        try test.start(paramsJSON)
    }

    func snapshot() -> String {
        test.snapshot()
    }

    func stop() {
        test.stop()
    }
}
