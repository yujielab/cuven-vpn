import CuvenEnroll
import Foundation

/// The core's 实验性功能 catalogue through gomobile: core/mobilemodules' `ExperimentalList`, a
/// passthrough of core/mobile's (see GoModuleCore.swift for why the app binds mobilemodules).
enum ExperimentalCore {
    static func list() -> String {
        MobilemodulesExperimentalList()
    }

    /// Sets the switches of the app process (enrollment and the relay speed test dial here) to the
    /// saved configuration's; none without one.
    /// - Parameter arm: 对比测试's arm B feature for the connection the app starts now, so the relay
    ///   speed test it records runs with the same switches as the tunnel ("" otherwise).
    static func apply(_ profile: VPNProfile?, arm: String = "") {
        guard let profile else {
            _ = MobilemodulesExperimentalSet("", "", "")
            return
        }
        // The same arguments as the extension's (ExperimentalStart): the arm stays apart, so the core
        // holds it to its arm rule (comparable, never fail-closed, never in 高安全模式) here too.
        let args = ExperimentalStart.coreArguments(profile: profile, option: arm)
        _ = MobilemodulesExperimentalSet(args.saved, args.arm, args.conditions)
    }
}

extension ExperimentalCatalog {
    /// This build's catalogue, read once: it is part of the build.
    @MainActor static let current = decode(ExperimentalCore.list())
}
