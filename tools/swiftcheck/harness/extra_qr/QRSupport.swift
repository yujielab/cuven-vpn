import SwiftUI
struct PhotosPickerItem: Equatable {
    func loadTransferable<T>(type: T.Type) async throws -> T? { nil }
}
enum PHPickerFilter { case images }
struct PhotosPicker<Label: View>: View {
    init(selection: Binding<PhotosPickerItem?>, matching filter: PHPickerFilter? = nil, @ViewBuilder label: () -> Label) {}
    var body: some View { EmptyView() }
}
enum QRImageReader { static func codes(in data: Data) throws -> [String] { [] } }
final class QRCamera: NSObject, ObservableObject {
    enum Status: Equatable { case idle, running, denied, unavailable, interrupted, failed }
    @Published private(set) var status = Status.idle
    let codes = PassthroughSubject<[String], Never>()
    func start() {}
    func stop() {}
}
struct CameraPreview: View { let camera: QRCamera; var body: some View { EmptyView() } }
