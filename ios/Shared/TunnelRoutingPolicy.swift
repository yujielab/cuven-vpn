import Foundation

/// The Network Extension routing flags of a saved configuration.
struct TunnelRoutingPolicy: Equatable, Sendable {
    let includeAllNetworks: Bool
    let enforceRoutes: Bool
    let excludeLocalNetworks: Bool
    /// APNs and cellular services also use the tunnel (excludeAPNs and excludeCellularServices off).
    let includeSystemServices: Bool

    init(includeAllNetworks: Bool, enforceRoutes: Bool, excludeLocalNetworks: Bool, includeSystemServices: Bool) {
        self.includeAllNetworks = includeAllNetworks
        self.enforceRoutes = enforceRoutes
        self.excludeLocalNetworks = excludeLocalNetworks
        self.includeSystemServices = includeSystemServices
    }

    /// The stricter value of each flag across every profile the tunnel may use.
    init(profiles: [VPNProfile]) {
        let blockLAN = profiles.contains { $0.blocksLAN }
        let allNetworks = profiles.contains { $0.preventsBypass }
        includeAllNetworks = allNetworks
        enforceRoutes = blockLAN && !allNetworks
        excludeLocalNetworks = !blockLAN
        includeSystemServices = profiles.contains { $0.strict }
    }

    /// Whether these flags give `profile` the routing it asks for.
    func satisfies(_ profile: VPNProfile) -> Bool {
        let routesLocalNetworks = includeAllNetworks && !excludeLocalNetworks
        if profile.strict && !(routesLocalNetworks && includeSystemServices) { return false }
        if profile.preventsBypass && !includeAllNetworks { return false }
        return !profile.blocksLAN || enforceRoutes || routesLocalNetworks
    }
}
