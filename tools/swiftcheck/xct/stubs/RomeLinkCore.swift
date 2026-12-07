// RomeLink.coreSummary of ios/App/RomeLinkCore.swift, which imports CuvenEnroll and so is not compiled
// into the Linux XCTests. The tests pass their own summarize closure; this stand-in refuses.
extension RomeLink {
    static func coreSummary(_ link: String) throws -> String { throw ProfileError.rome }
}
