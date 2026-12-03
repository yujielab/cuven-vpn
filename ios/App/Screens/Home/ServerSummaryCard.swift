import SwiftUI

// 主屏幕's current-server card (SPEC11 §1, VISUAL11 §3.1): one IconTileRow — a 32 pt letter tile
// (no flags or favicons), the name, 「协议 · 传输方式」 and a chevron. Tapping it opens the server
// sheet (`ServerSheet`), which holds what the former 服务器 tab did.

struct ServerSummaryCard: View {
    let server: ServerDetails

    @EnvironmentObject private var vpn: VPNController
    @EnvironmentObject private var router: AppRouter
    /// A name that reads like an address is hidden while the screen is recorded (DESIGN13 H3).
    @SceneRedaction private var redaction

    var body: some View {
        let name = redaction.serverName(server.displayName)
        return Button {
            router.showServerList()
        } label: {
            HStack(alignment: .center, spacing: Space.s) {
                ServerLetterTile(name: name == server.displayName ? name : "")
                VStack(alignment: .leading, spacing: Space.hair) {
                    Text(name)
                        .font(.body)
                        .foregroundStyle(PageColor.text)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(ServerLine.summary(server, preference: preference))
                        .font(.subheadline)
                        .foregroundStyle(PageColor.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if let tag = ServerLine.stateTag(vpn, server: server) {
                    ServerTag(tag)
                }
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(PageColor.textTertiary)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, PageMetrics.cardPadding)
            .padding(.vertical, PageMetrics.rowPadding)
            .frame(minHeight: 64)
            .pageCard(padding: nil)
        }
        .buttonStyle(PageCardButtonStyle())
        .accessibilityElement(children: .combine)
        .accessibilityLabel(Text("当前服务器，\(name)，\(ServerLine.summary(server, preference: preference))"))
        .accessibilityHint("打开服务器列表")
    }

    private var preference: TransportPreference {
        vpn.configuredProfile?.transportPreference ?? vpn.transportPreference
    }
}

/// The texts of a server row.
enum ServerLine {
    /// 「Cuven Solomon · 自动」 for the HTTPS/3 carrier (with the 传输方式), else the protocol title
    /// (「Cuven Solomon · UDP（旧版）」, 「Hysteria 2」).
    static func summary(_ server: ServerDetails, preference: TransportPreference) -> String {
        guard server.transport == .cuvenWG, server.https3 else { return server.protocolTitle }
        return "\(server.transport.title) · \(preference.title)"
    }

    /// The tag a server row carries, in the former server cards' words: 待保存 for a scanned
    /// primary not saved yet; 未确认在用 while connected with fallback saved and no answer from
    /// the extension; 备用服务器 while the tunnel runs on the alternate after an automatic switch.
    @MainActor
    static func stateTag(_ vpn: VPNController, server: ServerDetails) -> ServerTag.Content? {
        if vpn.hasNewCredential && server == vpn.server {
            return ServerTag.Content(text: "待保存", tone: .warning)
        }
        if vpn.activeTransportUnknown {
            return ServerTag.Content(text: "未确认在用", tone: .warning)
        }
        if let active = vpn.activeTransport, active == server.transport,
           let saved = vpn.configuredProfile, active != saved.transport {
            return ServerTag.Content(text: "备用服务器", tone: .accent)
        }
        return nil
    }
}

/// A 32 pt tile with the server name's first letter (VISUAL11 R5): never a flag or a favicon.
struct ServerLetterTile: View {
    let name: String
    var systemImage: String?

    @ScaledMetric(relativeTo: .body) private var size: CGFloat = PageMetrics.letterTile
    @Environment(\.displayScale) private var displayScale
    @Environment(\.colorSchemeContrast) private var contrast

    var body: some View {
        let side = min(size, 48)
        let shape = RoundedRectangle(cornerRadius: PageRadius.letterTile, style: .continuous)
        ZStack {
            shape.fill(PageColor.inner)
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.subheadline.weight(.semibold))
            } else {
                Text(verbatim: Self.letter(name))
                    .font(.subheadline.weight(.semibold))
            }
        }
        .foregroundStyle(PageColor.textSecondary)
        .frame(width: side, height: side)
        .overlay {
            shape.strokeBorder(PageColor.hairline,
                               lineWidth: HairlineMetrics.width(displayScale: displayScale, contrast: contrast))
        }
        .accessibilityHidden(true)
    }

    /// The first letter or digit, uppercased; 「·」 when there is none.
    static func letter(_ name: String) -> String {
        guard let first = name.first(where: { $0.isLetter || $0.isNumber }) else { return "·" }
        return String(first).uppercased()
    }
}

/// A 22 pt tag (radius 7): amber tint for attention, blue tint for information (VISUAL11 R3).
struct ServerTag: View {
    struct Content: Equatable {
        enum Tone: Equatable {
            case warning, accent, success
        }

        let text: String
        let tone: Tone
    }

    let content: Content

    init(_ content: Content) {
        self.content = content
    }

    var body: some View {
        Text(content.text)
            .font(.caption.weight(.semibold))
            .foregroundStyle(foreground)
            .padding(.horizontal, Space.xs)
            .frame(minHeight: 22)
            .background(background, in: RoundedRectangle(cornerRadius: PageRadius.tag, style: .continuous))
            .fixedSize()
    }

    private var foreground: Color {
        switch content.tone {
        case .warning: PageColor.warningText
        case .accent: PageColor.accentText
        case .success: CuvenColor.successText
        }
    }

    private var background: Color {
        switch content.tone {
        case .warning: PageColor.warningTint
        case .accent: PageColor.accent.opacity(0.12)
        case .success: CuvenColor.successBG
        }
    }
}
