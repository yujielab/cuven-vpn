// The module item constants of ios/Shared/TunnelConfiguration.swift, which imports Security and so
// is not compiled into the Linux XCTests. Same names and values; keep them in step.
extension TunnelConfiguration {
    static let moduleService = "dev.cuven.vpn.modules"
    static let moduleAccount = "active"
    static let maxModuleBlobBytes = 32 << 20
}
