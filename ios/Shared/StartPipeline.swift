import Foundation

/// The extension's start order (DESIGN19 REL-5, 实验性 「提前安装隧道设置」): whether the tunnel
/// settings are installed while the carrier dials. Pure, so the Linux XCTests run it
/// (Tests/StartPipelineTests.swift).
enum StartPipeline {
    /// Where the early install of a session stands.
    enum EarlySettings: Equatable, Sendable {
        /// Not tried (switch off, or not this session's first attempt).
        case off
        /// Handed to the system; the engine that comes up first waits for it.
        case pending
        /// Installed; the engine's connection uses them.
        case done
        /// The system refused them; the engine installs its own as today.
        case failed
    }

    /// Installs early only on the first attempt of a session (no routes yet, not tried before),
    /// when the switch is on and the settings cannot change with the transport: one fixed profile,
    /// with no fallback or smart pair whose other profile could bring other addresses or DNS. The
    /// caller has resolved the server name (the extension's own lookup must not meet the tunnel's
    /// DNS).
    static func preinstalls(enabled: Bool, routesInstalled: Bool, hasAlternate: Bool, adaptive: Bool,
                            state: EarlySettings) -> Bool {
        enabled && !routesInstalled && !hasAlternate && !adaptive && state == .off
    }

    /// What a connection that just came up does about settings.
    enum Next: Equatable, Sendable {
        /// Wait for the early install's answer.
        case wait
        /// The installed settings fit: finish the connection.
        case activate
        /// Install this connection's settings (as today).
        case install
    }

    static func next(early: EarlySettings, settingsCurrent: Bool) -> Next {
        if early == .pending { return .wait }
        return settingsCurrent ? .activate : .install
    }
}
