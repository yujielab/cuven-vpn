import CuvenEnroll
import Foundation

/// The core's 实验性功能 catalogue through gomobile: core/mobilemodules' `ExperimentalList`, a
/// passthrough of core/mobile's (see GoModuleCore.swift for why the app binds mobilemodules).
enum ExperimentalCore {
    static func list() -> String {
        MobilemodulesExperimentalList()
    }
}

extension ExperimentalCatalog {
    /// This build's catalogue, read once: it is part of the build.
    @MainActor static let current = decode(ExperimentalCore.list())
}
