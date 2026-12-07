import CuvenEnroll
import Foundation

extension RomeLink {
    /// The core's summary JSON for `link` (core/mobilemodules' passthrough of
    /// `mobile.RomeLinkSummary`); any error becomes `ProfileError.rome`, without the link's text.
    static func coreSummary(_ link: String) throws -> String {
        var error: NSError?
        let summary = MobilemodulesRomeLinkSummary(link, &error)
        guard error == nil, !summary.isEmpty else { throw ProfileError.rome }
        return summary
    }
}
