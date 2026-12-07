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
    /// How long one connection attempt of a start may take before the extension gives up on it, in
    /// seconds; nil once routes are installed (reconnects have their own backoff). With another
    /// address or the fallback profile still to try, 8 s, as before. The last attempt gets 30 s, so
    /// a core that keeps retrying a blocked carrier ends the start with an error the app can show
    /// instead of running into iOS's own start limit, which ends the extension without one.
    static func attemptLimit(routesInstalled: Bool, hasStartupFallback: Bool, endpointsLeft: Bool) -> Int? {
        guard !routesInstalled || hasStartupFallback else { return nil }
        if hasStartupFallback || endpointsLeft { return 8 }
        return 30
    }

    static func preinstalls(enabled: Bool, routesInstalled: Bool, hasAlternate: Bool, state: EarlySettings) -> Bool {
        // A smart pair always has an alternate.
        enabled && !routesInstalled && !hasAlternate && state == .off
    }

    /// How long a connection that came up waits for a pending early install before it installs
    /// its own (as today): the same bound as an attempt.
    static let settingsWait: TimeInterval = 8

    /// What a connection that just came up does about settings.
    enum Next: Equatable, Sendable {
        /// Wait for the early install's answer.
        case wait
        /// The installed settings fit: finish the connection.
        case activate
        /// Install this connection's settings (as today).
        case install
    }

    static func next(early: EarlySettings, settingsCurrent: Bool, routesInstalled: Bool) -> Next {
        // Only the first connection waits: once routes count, the early install is history.
        if early == .pending && !routesInstalled { return .wait }
        return settingsCurrent ? .activate : .install
    }

    /// What 始终开启's fail-closed start does about settings while an early install exists.
    enum FailClosed: Equatable, Sendable {
        /// Install them as today.
        case install
        /// The early install is in place: go on with it.
        case useEarly
        /// The early install is in flight: finish on its answer, never a second install beside it.
        case awaitEarly
    }

    static func failClosed(early: EarlySettings, settingsCurrent: Bool) -> FailClosed {
        switch early {
        case .pending: .awaitEarly
        case .done where settingsCurrent: .useEarly
        default: .install
        }
    }
}

/// What the extension does with a connection on wake (DESIGN19 REL-B). It always tells the engine
/// (`Engine.Wake`, ending its idle sleep). Today's rule: a connection with no idle reading, or one whose
/// engine cannot probe (Hysteria 2) and that received nothing from the server for longer than
/// `idleLimit`, is redialled; a Cuven Solomon connection sends a probe and the core recovers if it goes
/// unanswered. 唤醒后立即重连 adds nothing here: the core owns that redial (Engine.SetWakeRedial: a
/// carrier older than a sleep that outlasted its idle timeout is replaced at once, the engine kept), and
/// the app's rule and probe stay the same with the switch on or off.
enum WakeCheck {
    /// The relay and QUIC idle timeouts have likely closed a connection that received nothing for longer.
    static let idleLimit: Int64 = 30


    /// Today's rule, after the probe (`verifies`: the engine probes and recovers by itself).
    static func redials(idle: Int64, verifies: Bool) -> Bool {
        idle < 0 || (!verifies && idle > idleLimit)
    }

    /// Seconds before the next reconnect attempt: the backoff of `attempts` earlier attempts
    /// (1, 2, 4 … 30 s).
    static func retryDelay(attempts: Int) -> Int {
        min(1 << attempts, 30)
    }
}
