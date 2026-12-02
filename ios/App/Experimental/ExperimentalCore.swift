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
    static func apply(_ profile: VPNProfile?) {
        guard let profile else {
            _ = MobilemodulesExperimentalSet("", "")
            return
        }
        _ = MobilemodulesExperimentalSet(profile.experiments.joined(separator: ","),
                                         ExperimentalStart.conditions(profile).joined(separator: ","))
    }
}

extension ExperimentalCatalog {
    /// This build's catalogue, read once: it is part of the build.
    @MainActor static let current = decode(ExperimentalCore.list())
}
