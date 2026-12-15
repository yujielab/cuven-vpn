import Foundation
import NetworkExtension

/// The Network Extension routing flags of a saved configuration.
struct TunnelRoutingPolicy: Equatable, Sendable {
    let includeAllNetworks: Bool
    let enforceRoutes: Bool
    let excludeLocalNetworks: Bool
    /// APNs and cellular services also use the tunnel (excludeAPNs and excludeCellularServices off).
    let includeSystemServices: Bool
    /// AirPlay, CarPlay and other device-to-device traffic also uses the tunnel
    /// (excludeDeviceCommunication off; iOS 17). Set with `includeSystemServices` (高安全模式, 智能模式);
    /// a configuration saved before it reads false and still starts (reported, not enforced).
    let includeDeviceCommunication: Bool

    init(includeAllNetworks: Bool, enforceRoutes: Bool, excludeLocalNetworks: Bool, includeSystemServices: Bool,
         includeDeviceCommunication: Bool = false) {
        self.includeAllNetworks = includeAllNetworks
        self.enforceRoutes = enforceRoutes
        self.excludeLocalNetworks = excludeLocalNetworks
        self.includeSystemServices = includeSystemServices
        self.includeDeviceCommunication = includeDeviceCommunication
    }

    /// The stricter value of each flag across every profile the tunnel may use. `localNetwork`:
    /// the current network's `LocalNetworkGuard` verdict; on a routable "LAN" (TunnelCrack LocalNet)
    /// local traffic goes through the tunnel even where the profile allows the local network.
    init(profiles: [VPNProfile], localNetwork: LocalNetworkGuard.Verdict = .unknown) {
        let blockLAN = profiles.contains { $0.blocksLAN }
        let allNetworks = profiles.contains { $0.preventsBypass }
        includeAllNetworks = allNetworks
        enforceRoutes = blockLAN && !allNetworks
        excludeLocalNetworks = !blockLAN && !(allNetworks && localNetwork == .block)
        includeSystemServices = profiles.contains { $0.tunnelStrict }
        includeDeviceCommunication = includeSystemServices
    }

    /// A saved configuration that routes the system services but still excludes device communication
    /// (saved before F7, on iOS 17.4 or later): 连接 saves it again so the flag takes effect.
    static func needsDeviceCommunicationSave(includesSystemServices: Bool, excludesDeviceCommunication: Bool?) -> Bool {
        includesSystemServices && excludesDeviceCommunication == true
    }

    /// Whether these flags give `profile` the routing it asks for.
    func satisfies(_ profile: VPNProfile) -> Bool {
        let routesLocalNetworks = includeAllNetworks && !excludeLocalNetworks
        if profile.tunnelStrict && !(routesLocalNetworks && includeSystemServices) { return false }
        if profile.preventsBypass && !includeAllNetworks { return false }
        return !profile.blocksLAN || enforceRoutes || routesLocalNetworks
    }
}

/// `NEVPNProtocol.excludeDeviceCommunication` exists from iOS 17.4; the app targets iOS 17.0.
enum DeviceCommunication {
    static var supported: Bool {
        if #available(iOS 17.4, *) { return true }
        return false
    }

    /// The configuration's flag inverted (device communication goes through the tunnel); nil before
    /// iOS 17.4 or without a configuration.
    static func included(in configuration: NEVPNProtocol?) -> Bool? {
        guard let configuration else { return nil }
        if #available(iOS 17.4, *) { return !configuration.excludeDeviceCommunication }
        return nil
    }
}
