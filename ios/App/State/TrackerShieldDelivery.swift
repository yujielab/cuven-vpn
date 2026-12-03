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
    /// The highest control revision sent to this connection's shield.
    @ObservationIgnored private var revision: Int64 = 0
    /// Where remembered 放行 are kept between launches.
    @ObservationIgnored var store = TrackerSettingsStore()

    static let undelivered = "未送达，下次连接生效"

    func name(_ id: Int) -> String? { services[id]?.name }

    /// A revision above every one this connection's shield has seen.
    private func nextRevision(after settings: TrackerSettings) -> Int64 {
        revision = max(revision, settings.revision) + 1
        return revision
    }

    private func deliver(_ control: PrivacyControl, vpn: PrivacyShieldHost) async -> Bool {
        guard let reply = await vpn.sendPrivacyControl(control) else { return false }
        services = Dictionary(reply.services.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return reply.applied
    }

    /// Reads the names (and the ring) without changing anything: a control the shield has seen.
    func refresh(vpn: PrivacyShieldHost) async {
        let control = PrivacyControl(settings: vpn.trackerSettings, rev: max(revision, vpn.trackerSettings.revision),
                                     session: Array(sessionAllowed))
        _ = await deliver(control, vpn: vpn)
    }

    /// 「暂停 10 分钟」: the running shield only; never in 高安全模式 (the shield ignores it there).
    func pause(vpn: PrivacyShieldHost) async {
        let control = PrivacyControl(settings: vpn.trackerSettings, rev: nextRevision(after: vpn.trackerSettings),
                                     pause: PrivacyControl.maxPauseSeconds, session: Array(sessionAllowed))
        deliveryNote = await deliver(control, vpn: vpn) ? nil : Self.undelivered
    }

    /// 放行 for `id` on or off. In 高安全模式 for this connection only; otherwise remembered as the
    /// service's (id, name), which the shield checks against its own catalogue.
    func setAllowed(_ id: Int, _ allowed: Bool, strict: Bool, vpn: PrivacyShieldHost) async {
        var settings = vpn.trackerSettings
        if strict {
            if allowed { sessionAllowed.insert(id) } else { sessionAllowed.remove(id) }
        } else {
            var entries = settings.allowed.filter { $0.id != id }
            if allowed {
                // Pinned to the name the running shield's catalogue gives the id; without one it
                // cannot be remembered.
                guard let name = name(id) else {
                    deliveryNote = Self.undelivered
                    return
                }
                entries.append(TrackerSettings.Allowed(id: id, name: name))
            }
            settings = TrackerSettings(revision: nextRevision(after: settings), allowed: entries)
            vpn.trackerSettings = settings
            store.save(settings)
        }
        let control = PrivacyControl(settings: settings, rev: strict ? nextRevision(after: settings) : settings.revision,
                                     session: Array(sessionAllowed))
        deliveryNote = await deliver(control, vpn: vpn) ? nil : Self.undelivered
        await vpn.syncTrackersIfNeeded()
    }

    /// The tunnel went down: this connection's 放行 and revisions end with its shield.
    func reset() {
        sessionAllowed = []
        revision = 0
        deliveryNote = nil
    }
}
