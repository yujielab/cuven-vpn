import SwiftUI

/// 监控, pushed from 主屏幕's status line (APP.md). It only hosts `MonitorSection`, whose contents
/// live in Screens/Monitor; it polls while this page is on screen and 主屏幕 is the selected tab.
struct MonitorPage: View {
    @EnvironmentObject private var router: AppRouter

    @State private var contentWidth: CGFloat = 0
    @State private var titleUnderBar = false
    @State private var barBottom: CGFloat = 0

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.xl) {
                PanelPageHeader("连接详情", level: .sub)
                    .panelTracksHeader(barBottom: barBottom, $titleUnderBar)
                MonitorSection(availableWidth: contentWidth, visible: router.selection == .home)
            }
            .padding(.top, Space.xs)
            .padding(.bottom, Layout.pageBottom)
            .frame(maxWidth: Layout.dashboardWidth, alignment: .leading)
            .cuvenReadWidth($contentWidth)
            .frame(maxWidth: .infinity)
        }
        .cuvenScreenMargins()
        .panelReportsBarBottom($barBottom)
        .background(PageColor.canvas.ignoresSafeArea())
        .cuvenSoftScrollEdges()
        .modifier(PanelInlineTitle(title: "连接详情", shown: titleUnderBar))
    }
}
