import NetworkExtension
import SwiftUI
import UIKit

// The 连接 hero (DESIGN-UI §2.1, amended by SPEC-UI §8.6 and GUIDELINES-UI §2.3 "Hero block").
// The state table lives in `VPNController.heroState(reassertingSince:now:)`; this file only draws
// it. Everything sits on the content keyline (K1), left-aligned, SpaceX style: the tracked
// wordmark, the self-drawing StatusGlyph with its halo (its ring is the optical circle, so it
// needs no nudge), 16, the status word, 4, its subtitle, 12, and the pill + uptime row on one
// first baseline. Metrics are design-system tokens (`HeroMetrics`, `Layout`).

/// The hero block. It is a pure view of `hero`: HomeView owns the clock (`now`), so the uptime
/// and the 8-second reconnect rule tick once a second only while the tunnel is connected or
/// reconnecting and the scene is active.
struct HeroStatus: View {
    let hero: HeroState
    let now: Date
    /// The two-column layout shows the uptime in its own tile instead.
    let showsUptime: Bool

    @EnvironmentObject private var vpn: VPNController
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @ScaledMetric(relativeTo: .largeTitle) private var glyphSize: CGFloat = 88
    @ScaledMetric(relativeTo: .footnote) private var logoSize: CGFloat = 20

    init(hero: HeroState, now: Date, showsUptime: Bool = true) {
        self.hero = hero
        self.now = now
        self.showsUptime = showsUptime
    }

    var body: some View {
        let size = min(glyphSize, HeroMetrics.glyphCap)
        VStack(alignment: .leading, spacing: 0) {
            wordmark
                .padding(.bottom, Space.xl)
            // The glyph keeps its identity across every state, so only a change of kind redraws
            // it. The halo sits behind it, centered, and never affects layout.
            StatusGlyph(hero.glyph, size: size, tint: CuvenColor.textSecondary, doneTint: CuvenColor.success)
                .background {
                    StatusGlyphHalo(isActive: showsHalo, size: size)
                }
                .padding(.bottom, Space.m)
            statusText
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .onChange(of: hero.title) { _, title in
            announce(title)
        }
    }

    // MARK: Parts

    private var wordmark: some View {
        HStack(spacing: Space.xs) {
            Image("SolomonLogo")
                .resizable()
                .interpolation(.high)
                .scaledToFit()
                .frame(width: min(logoSize, HeroMetrics.logoCap), height: min(logoSize, HeroMetrics.logoCap))
                .accessibilityHidden(true)
            Text(verbatim: "Cuven Solomon")
                .cuvenFont(.wordmark)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(Text(verbatim: "Cuven Solomon"))
    }

    private var statusText: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Old and new text overlap during the blur swap, so the block never grows mid-swap.
            // At most two lines and never truncated: the longest status word fits two lines at
            // the capped display size, and the scale factor is a safety net for Bold Text.
            ZStack(alignment: .topLeading) {
                Text(hero.title)
                    .cuvenFont(.display)
                    .foregroundStyle(CuvenColor.textPrimary)
                    .lineLimit(2)
                    .minimumScaleFactor(0.75)
                    .fixedSize(horizontal: false, vertical: true)
                    .id(hero.title)
                    .transition(Motion.swap(reduceMotion))
            }
            .accessibilityAddTraits(.isHeader)
            if let subtitle = hero.subtitle {
                ZStack(alignment: .topLeading) {
                    Text(subtitle)
                        .font(.body)
                        .foregroundStyle(CuvenColor.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .id(subtitle)
                        .transition(Motion.swap(reduceMotion))
                }
                .padding(.top, Space.xxs)
            }
            statusRow
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: hero.title)
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: hero.subtitle)
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: hero.pill)
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private var statusRow: some View {
        let uptime = uptimeSeconds
        if hero.pill != nil || uptime != nil {
            HStack(alignment: .firstTextBaseline, spacing: Space.s) {
                if let pill = hero.pill {
                    ZStack(alignment: .leading) {
                        StatusPill(pill, tone: hero.tone)
                            .id(pill)
                            .transition(Motion.swap(reduceMotion))
                    }
                }
                if let uptime {
                    Text(verbatim: "运行时间 " + HeroUptime.text(seconds: uptime))
                        .font(.subheadline)
                        .foregroundStyle(CuvenColor.textSecondary)
                        .cuvenNumeric(Double(uptime))
                        .accessibilityAddTraits(.updatesFrequently)
                }
            }
            .padding(.top, Space.s)
        }
    }

    // MARK: State

    /// The breathing halo runs only while connecting and during the first seconds of a
    /// reconnect (the controller drops `halo` once the block lasts), never while applying
    /// settings with the tunnel down (GUIDELINES-UI §5.3).
    private var showsHalo: Bool {
        hero.halo && (vpn.status == .connecting || vpn.status == .reasserting)
    }

    /// Seconds since iOS reported the session connected, while connected.
    private var uptimeSeconds: Int? {
        guard showsUptime else { return nil }
        return HeroUptime.seconds(vpn: vpn, now: now)
    }

    /// The glyph is hidden from VoiceOver, so a state change is announced once, by its title.
    private func announce(_ title: String) {
        guard UIAccessibility.isVoiceOverRunning else { return }
        UIAccessibility.post(notification: .announcement, argument: title)
    }
}

/// The uptime of the current connection: 「H:MM:SS」, or 「N 天 H:MM:SS」 past 24 hours.
enum HeroUptime {
    /// Seconds since iOS reported the session connected, or nil when not connected.
    @MainActor
    static func seconds(vpn: VPNController, now: Date) -> Int? {
        guard vpn.status == .connected, let since = vpn.connectedDate else { return nil }
        return max(0, Int(now.timeIntervalSince(since)))
    }

    static func text(seconds: Int) -> String {
        let total = max(0, seconds)
        let days = total / 86_400
        let hours = (total % 86_400) / 3_600
        let minutes = (total % 3_600) / 60
        let secs = total % 60
        let clock = "\(hours):\(twoDigits(minutes)):\(twoDigits(secs))"
        return days > 0 ? "\(days) 天 \(clock)" : clock
    }

    private static func twoDigits(_ value: Int) -> String {
        value < 10 ? "0\(value)" : "\(value)"
    }
}
