import Foundation

public enum NEVPNStatus: Int { case invalid = 0, disconnected, connecting, connected, reasserting, disconnecting }
public extension Notification.Name {
    static let NEVPNStatusDidChange = Notification.Name("NEVPNStatusDidChangeNotification")
    static let NEVPNConfigurationChange = Notification.Name("NEVPNConfigurationChangeNotification")
}
open class NEVPNConnection {
    public init() {}
    open var status: NEVPNStatus { .invalid }
    open func startVPNTunnel() throws {}
    open func startVPNTunnel(options: [String: NSObject]?) throws {}
    open var connectedDate: Date? { nil }
    open func stopVPNTunnel() {}
    open func fetchLastDisconnectError(completionHandler handler: @escaping @Sendable (Error?) -> Void) {}
}
open class NETunnelProviderSession: NEVPNConnection {
    open func sendProviderMessage(_ messageData: Data, responseHandler: (@Sendable (Data?) -> Void)? = nil) throws {}
}
open class NEVPNProtocol {
    public init() {}
    open var serverAddress: String?
    open var passwordReference: Data?
    open var username: String?
    open var includeAllNetworks = false
    open var enforceRoutes = false
    open var excludeLocalNetworks = false
    open var excludeAPNs = true
    open var excludeCellularServices = true
    @available(iOS 17.4, *)
    open var excludeDeviceCommunication = true
}
open class NETunnelProviderProtocol: NEVPNProtocol {
    open var providerBundleIdentifier: String?
    open var providerConfiguration: [String: Any]?
}
public enum NEOnDemandRuleInterfaceType: Int { case any = 0, ethernet, wiFi, cellular }
open class NEOnDemandRule {
    public init() {}
    open var interfaceTypeMatch: NEOnDemandRuleInterfaceType = .any
}
open class NEOnDemandRuleConnect: NEOnDemandRule {}
open class NEOnDemandRuleDisconnect: NEOnDemandRule {}
open class NEVPNManager {
    public init() {}
    open var protocolConfiguration: NEVPNProtocol?
    open var isEnabled = false
    open var localizedDescription: String?
    open var onDemandRules: [NEOnDemandRule]?
    open var isOnDemandEnabled = false
    open var connection: NEVPNConnection { NEVPNConnection() }
    open func loadFromPreferences() async throws {}
    open func saveToPreferences() async throws {}
    open func removeFromPreferences() async throws {}
}
open class NETunnelProviderManager: NEVPNManager {
    open class func loadAllFromPreferences() async throws -> [NETunnelProviderManager] { [] }
}

open class NEProvider {
    public init() {}
    open func sleep(completionHandler: @escaping () -> Void) { completionHandler() }
    open func wake() {}
}
public enum NEProviderStopReason: Int { case none = 0, userInitiated = 1, providerFailed = 2, noNetworkAvailable = 3, unrecoverableNetworkChange = 4, providerDisabled = 5, authenticationCanceled = 6, configurationFailed = 7, idleTimeout = 8, configurationDisabled = 9, configurationRemoved = 10, superceded = 11, userLogout = 12, userSwitch = 13, connectionFailed = 14, sleep = 15, appUpdate = 16, internalError = 17 }
open class NETunnelNetworkSettings { public init(tunnelRemoteAddress: String) {} }
open class NEIPv4Route { public init() {}; open class func `default`() -> NEIPv4Route { NEIPv4Route() } }
open class NEIPv6Route { public init() {}; open class func `default`() -> NEIPv6Route { NEIPv6Route() } }
open class NEIPv4Settings {
    public init(addresses: [String], subnetMasks: [String]) {}
    open var includedRoutes: [NEIPv4Route]?
}
open class NEIPv6Settings {
    public init(addresses: [String], networkPrefixLengths: [NSNumber]) {}
    open var includedRoutes: [NEIPv6Route]?
}
open class NEDNSSettings {
    @available(iOS 26.0, *) open var allowFailover = true
    public init(servers: [String]) {}
    open var matchDomains: [String]?
    open var matchDomainsNoSearch = false
}
open class NEDNSOverHTTPSSettings: NEDNSSettings {
    open var serverURL: URL?
}
open class NEPacketTunnelNetworkSettings: NETunnelNetworkSettings {
    open var ipv4Settings: NEIPv4Settings?
    open var ipv6Settings: NEIPv6Settings?
    open var dnsSettings: NEDNSSettings?
    open var mtu: NSNumber?
}
open class NEPacketTunnelFlow {
    public init() {}
    open func readPackets(completionHandler: @escaping @Sendable ([Data], [NSNumber]) -> Void) {}
    open func writePackets(_ packets: [Data], withProtocols protocols: [NSNumber]) -> Bool { true }
}
open class NETunnelProvider: NEProvider {
    open var protocolConfiguration: NEVPNProtocol { NEVPNProtocol() }
    open var reasserting = false
    open func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {}
    open func setTunnelNetworkSettings(_ settings: NETunnelNetworkSettings?, completionHandler: (@Sendable (Error?) -> Void)? = nil) {}
}
open class NEPacketTunnelProvider: NETunnelProvider {
    open func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {}
    open func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {}
    open var packetFlow: NEPacketTunnelFlow { NEPacketTunnelFlow() }
}

// The deprecated NetworkExtension classes whose names collide with the Network framework's, so
// unqualified uses are ambiguous here as they are with the real SDKs.
open class NWEndpoint: NSObject {}
open class NWPath: NSObject {}
