import Foundation
import Observation

// 追踪器拦截's live controls (handoff/shield.md §1, §3): the remembered 放行 reach the running shield
// as `cuven.privacy.v1` controls and the saved configuration while the tunnel is down, like 例外网络's
// settings (`VPNController.syncTrackersIfNeeded`). Pause and this connection's 放行 go to the running
// shield only.

/// What the model needs from the controller (VPNController; a fake in tests).
@MainActor
protocol PrivacyShieldHost: AnyObject {
    /// The remembered 放行.
    var trackerSettings: TrackerSettings { get set }
    /// Sends a control to the running shield; its reply, or nil.
    func sendPrivacyControl(_ control: PrivacyControl) async -> PrivacyReply?
    /// Writes the remembered 放行 into the saved configuration when the tunnel is down.
    func syncTrackersIfNeeded() async
}

/// The 隐私报告's state that lives in the app: the catalogue's service names (from the extension's
/// reply), this connection's 放行 in 高安全模式, and whether the last change reached the shield.
@MainActor
@Observable
final class PrivacyShieldModel {
    static let shared = PrivacyShieldModel()

    /// The catalogue the running shield judges with, by id.
    private(set) var services: [Int: TrackerService] = [:]
    /// 高安全模式: services let through for this connection only.
    private(set) var sessionAllowed: Set<Int> = []
    /// 「未送达，下次连接生效」 after a change the shield did not confirm.
    private(set) var deliveryNote: String?
    /// The highest control revision this connection's shield has seen (sent, or reported in a
    /// reply), so a relaunched app still sends above it.
    @ObservationIgnored private var revision: Int64 = 0
    /// A reply of this connection's shield was read since launch, so `revision` is known.
    @ObservationIgnored private var knowsShield = false
    /// When the shield's pause ends, from its latest reply; controls that are not a pause keep it.
    @ObservationIgnored private var pauseEnds: Date?
    /// Where remembered 放行 are kept between launches.
    @ObservationIgnored var store = TrackerSettingsStore()
    @ObservationIgnored var now: () -> Date = Date.init

    static let undelivered = "未送达，下次连接生效"

    /// Whether a status change pushes the app's 放行 to the shield (`refresh`): when the tunnel has
    /// just become connected with 追踪器拦截 on, since the saved configuration it started from may be
    /// older than the app's copy (written only while the tunnel is down).
    nonisolated static func refreshes(becameConnected: Bool, trackerBlocking: Bool) -> Bool {
        becameConnected && trackerBlocking
    }
    static let notSaved = "未能读取追踪器列表，放行未保存，请稍后再试"

    func name(_ id: Int) -> String? { services[id]?.name }

    /// A revision above every one this connection's shield has seen.
    private func nextRevision(after settings: TrackerSettings) -> Int64 {
        revision = max(revision, settings.revision) + 1
        return revision
    }

    /// Seconds left of the shield's pause.
    private var pauseLeft: Int {
        guard let pauseEnds else { return 0 }
        return min(PrivacyControl.maxPauseSeconds, max(0, Int(pauseEnds.timeIntervalSince(now()).rounded(.up))))
    }

    private func control(_ settings: TrackerSettings, rev: Int64, pause: Int? = nil) -> PrivacyControl {
        PrivacyControl(settings: settings, rev: rev, pause: pause ?? pauseLeft, session: Array(sessionAllowed).sorted())
    }

    @discardableResult
    private func deliver(_ control: PrivacyControl, vpn: PrivacyShieldHost) async -> Bool {
        guard let reply = await vpn.sendPrivacyControl(control) else { return false }
        services = Dictionary(reply.services.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        revision = max(revision, reply.revision)
        knowsShield = true
        pauseEnds = reply.pauseSeconds > 0 ? now().addingTimeInterval(TimeInterval(reply.pauseSeconds)) : nil
        return reply.applied
    }

    /// Learns the shield's revision once per launch and connection: a control it has seen changes
    /// nothing.
    private func learnShield(vpn: PrivacyShieldHost) async {
        guard !knowsShield else { return }
        await deliver(control(vpn.trackerSettings, rev: 0), vpn: vpn)
    }

    /// Makes the running shield hold the app's state (the remembered 放行 and this connection's)
    /// and reads the catalogue's names. Called when the tunnel connects and when 监控 shows the card.
    func refresh(vpn: PrivacyShieldHost) async {
        await learnShield(vpn: vpn)
        guard knowsShield else { return }
        let settings = vpn.trackerSettings
        await deliver(control(settings, rev: nextRevision(after: settings)), vpn: vpn)
    }

    /// 「暂停 10 分钟」: the running shield only; never in 高安全模式 (the shield ignores it there).
    func pause(vpn: PrivacyShieldHost) async {
        await learnShield(vpn: vpn)
        let settings = vpn.trackerSettings
        let applied = await deliver(control(settings, rev: nextRevision(after: settings),
                                            pause: PrivacyControl.maxPauseSeconds), vpn: vpn)
        deliveryNote = applied ? nil : Self.undelivered
    }

    /// 放行 for `id` on or off. In 高安全模式 for this connection only; otherwise remembered as the
    /// service's (id, name), which the shield checks against its own catalogue.
    func setAllowed(_ id: Int, _ allowed: Bool, strict: Bool, vpn: PrivacyShieldHost) async {
        await learnShield(vpn: vpn)
        var settings = vpn.trackerSettings
        if strict {
            if allowed { sessionAllowed.insert(id) } else { sessionAllowed.remove(id) }
        } else {
            var entries = settings.allowed.filter { $0.id != id }
            if allowed {
                // Pinned to the name the running shield's catalogue gives the id; without one it
                // cannot be remembered.
                guard let name = name(id) else {
                    deliveryNote = Self.notSaved
                    return
                }
                entries.append(TrackerSettings.Allowed(id: id, name: name))
            }
            settings = TrackerSettings(revision: nextRevision(after: settings), allowed: entries)
            vpn.trackerSettings = settings
            store.save(settings)
        }
        let rev = strict ? nextRevision(after: settings) : settings.revision
        deliveryNote = await deliver(control(settings, rev: rev), vpn: vpn) ? nil : Self.undelivered
        await vpn.syncTrackersIfNeeded()
    }

    /// The tunnel went down: this connection's 放行 and revisions end with its shield.
    func reset() {
        sessionAllowed = []
        revision = 0
        knowsShield = false
        pauseEnds = nil
        deliveryNote = nil
    }
}
