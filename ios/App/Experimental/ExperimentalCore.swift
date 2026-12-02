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
            _ = MobilemodulesExperimentalSet("", "")
            return
        }
        // The app binding takes no arm of its own: the arm id joins the saved ones, which the core
        // checks against the same requirements. Only comparable features ever arrive as an arm.
        // 高安全模式 takes no arm.
        let saved = profile.experiments + (arm.isEmpty || profile.highSecurity ? [] : [arm])
        _ = MobilemodulesExperimentalSet(saved.joined(separator: ","),
                                         ExperimentalStart.conditions(profile).joined(separator: ","))
    }
}

extension ExperimentalCatalog {
    /// This build's catalogue, read once: it is part of the build.
    @MainActor static let current = decode(ExperimentalCore.list())
}
