import Foundation

/// Records which transport's interface addresses and DNS servers are in the installed tunnel network
/// settings, so a smart-mode transport switch knows when it must apply new settings.
///
/// The state is unknown from the moment an apply starts. Only a successful completion of the most
/// recent apply records a transport. An apply that failed, is still pending, or whose completion was
/// discarded therefore makes the next connection apply its own settings again, whichever transport
/// it uses.
struct AppliedNetworkSettings {
    /// Identifies one call to `setTunnelNetworkSettings`.
    struct Apply {
        fileprivate let generation: UInt64
    }

    private(set) var transport: VPNTransport?
    private var generation: UInt64 = 0

    /// Call immediately before handing new settings to the system.
    mutating func begin() -> Apply {
        transport = nil
        generation &+= 1
        return Apply(generation: generation)
    }

    /// Call when the system confirmed `apply` without an error. A later apply overrides it.
    mutating func succeeded(_ apply: Apply, transport: VPNTransport) {
        guard apply.generation == generation else { return }
        self.transport = transport
    }

    /// Whether a connection over `transport` can keep the installed settings.
    func isCurrent(for transport: VPNTransport) -> Bool {
        self.transport == transport
    }
}
