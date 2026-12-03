import SwiftUI
struct QRScannerView: View {
    let role: ScanRole
    let onCode: @MainActor (String) async -> String?
    var body: some View { EmptyView() }
}
