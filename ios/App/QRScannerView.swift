import AVFoundation
import Combine
import PhotosUI
import SwiftUI
import UIKit
import Vision

/// Reads a configuration QR code with the rear camera, or from a photo or screenshot.
struct QRScannerView: View {
    let role: ScanRole
    /// Imports a code. Returns nil when it was accepted, or a message to show.
    let onCode: @MainActor (String) async -> String?

    @EnvironmentObject private var vpn: VPNController
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.verticalSizeClass) private var verticalSizeClass
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var camera = QRCamera()
    @State private var photo: PhotosPickerItem?
    @State private var message: String?
    @State private var working = false
    /// Set once a code was accepted or the scanner was cancelled. The camera can still deliver
    /// frames while the sheet closes, and they must not import the code again.
    @State private var finished = false
    /// Hash of the last rejected camera code, so it is not tried again on every frame. The code
    /// itself is not kept, because it carries secrets.
    @State private var rejectedCode: Int?
    /// The multi-device code being registered, so 「重试」 can import it again. Memory only;
    /// cleared on 「返回」, on close and on success.
    @State private var pendingCode: String?
    @ScaledMetric(relativeTo: .body) private var glyphSize: CGFloat = 24
    @SceneRedaction private var redaction

    var body: some View {
        NavigationStack {
            // Side by side when the height is compact, so neither part gets too small.
            let layout = verticalSizeClass == .compact
                ? AnyLayout(HStackLayout(spacing: 0)) : AnyLayout(VStackLayout(spacing: 0))
            layout {
                viewfinder
                controls
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                // A plain system item: the system draws it (glass on iOS 26 and later).
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        close()
                    } label: {
                        Label("取消", systemImage: "xmark")
                    }
                }
            }
        }
        .onAppear {
            // An outcome left from a sheet closed during its registration.
            vpn.dismissRegistration()
            if scenePhase == .active && vpn.deviceRegistration == nil { camera.start() }
        }
        .onDisappear {
            camera.stop()
            // After the sheet has gone, so the card stays until then.
            vpn.dismissRegistration()
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active {
                if !finished && vpn.deviceRegistration == nil { camera.start() }
            } else {
                camera.stop()
            }
        }
        .onChange(of: vpn.deviceRegistration) { _, phase in
            // The camera rests while the registration card shows.
            if let phase {
                camera.stop()
                // Redacted like the card: VoiceOver is recorded with the screen.
                UIAccessibility.post(notification: .announcement, argument: phase.title(redaction))
            } else if !finished && scenePhase == .active {
                camera.start()
            }
        }
        // A registration must end through 「取消」, which cancels it, not by swiping the sheet away.
        .interactiveDismissDisabled(vpn.deviceRegistration?.isRunning == true)
        .animation(Motion.adaptive(Motion.standard, reduceMotion: reduceMotion), value: vpn.deviceRegistration)
        .onReceive(camera.codes) { codes in
            handle(codes, fromPhoto: false)
        }
        .onChange(of: photo) { _, item in
            guard let item else { return }
            photo = nil
            Task { await read(item) }
        }
    }

    private var title: String {
        role == .primary ? "扫描二维码" : "扫描备用服务器"
    }

    /// The camera with its overlay control: the 「从照片识别」 glass capsule floats over the
    /// preview's bottom edge (DESIGN-UI §2.5, BRIEF-UI addendum 2).
    private var viewfinder: some View {
        ZStack(alignment: .bottom) {
            preview
            PhotosPicker(selection: $photo, matching: .images) {
                Label("从照片识别", systemImage: "photo.on.rectangle")
            }
            .buttonStyle(CuvenGlassButtonStyle(prominent: false))
            .disabled(working || vpn.deviceRegistration != nil)
            .padding(.horizontal, Space.m)
            .padding(.bottom, Space.m)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .clipped()
    }

    private var preview: some View {
        ZStack {
            Color.black
            // Always in the hierarchy, so the preview view survives layout changes.
            CameraPreview(camera: camera)
                .opacity(camera.status == .running ? 1 : 0)
            if camera.status == .running {
                // The viewfinder is a drawing over the camera image, so it stays white in every
                // appearance.
                RoundedRectangle(cornerRadius: Radius.viewfinder, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.9), lineWidth: 2.5)
                    .aspectRatio(1, contentMode: .fit)
                    .padding(Space.x3)
            } else if let status = cameraStatus {
                Text(status)
                    .font(.subheadline)
                    .foregroundStyle(Color.white)
                    .multilineTextAlignment(.center)
                    .padding(Space.m)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(cameraStatus ?? "相机取景框")
        // Recording or mirroring never shows the camera; codes are still read (DESIGN13 H3).
        .cuvenCaptureCover("录屏或镜像时不显示相机画面")
    }

    /// The scan controls, or the registration card of a multi-device code in their place.
    @ViewBuilder private var controls: some View {
        if let phase = vpn.deviceRegistration {
            VStack(spacing: Space.s) {
                // The page's one notice (VISUAL11 M7), as over the scan controls: the camera stays
                // covered, and a name that reads like an address is hidden.
                RedactionNotice(hiding: "相机画面和服务器地址")
                DeviceRegistrationOverlay(
                    phase: phase,
                    onCancel: { vpn.cancelRegistration() },
                    onRetry: { retryRegistration() },
                    onBack: { leaveRegistration() }
                )
            }
            .padding(Space.m)
            .frame(maxWidth: controlsMaxWidth)
            .transition(Motion.swap(reduceMotion))
        } else {
            scanControls
        }
    }

    private var scanControls: some View {
        VStack(spacing: Space.s) {
            RedactionNotice(hiding: "相机画面")
            // Scanning, reading a code, or a code was rejected; the text next to it carries the
            // meaning for VoiceOver.
            StatusGlyph(scanGlyph, size: min(glyphSize, 32), tint: CuvenColor.textSecondary)
            if working {
                Text("正在读取二维码…")
                    .cuvenFont(.rowDetail)
            } else if let message {
                Callout(message, tone: .critical)
                    .multilineTextAlignment(.leading)
                    .accessibilityAddTraits(.updatesFrequently)
            } else if camera.status == .running {
                Text("将二维码放入取景框。")
                    .cuvenFont(.rowDetail)
            }
            if camera.status == .denied, let settings = URL(string: UIApplication.openSettingsURLString) {
                Link("打开“设置”", destination: settings)
                    .font(.subheadline.weight(.semibold))
                    .frame(minHeight: Layout.minTapTarget)
            } else if camera.status == .failed {
                Button("重试相机") { camera.start() }
                    .font(.subheadline.weight(.semibold))
                    .frame(minHeight: Layout.minTapTarget)
            }
            Text("二维码含有连接密钥，请像密码一样保管。")
                .font(.footnote)
                .foregroundStyle(CuvenColor.textSecondary)
        }
        .multilineTextAlignment(.center)
        .padding(Space.m)
        .frame(maxWidth: controlsMaxWidth)
    }

    /// Progress while a code is being read or imported, failed while a message is shown,
    /// otherwise the idle dashed ring.
    private var scanGlyph: GlyphState {
        if working { return .progress(nil) }
        if message != nil { return .failed }
        return .idle
    }

    /// Beside the camera the controls keep a readable width; below it they use the full width.
    private var controlsMaxWidth: CGFloat {
        verticalSizeClass == .compact ? 360 : .infinity
    }

    private var cameraStatus: String? {
        switch camera.status {
        case .idle, .running:
            return nil
        case .denied:
            return "Cuven Solomon 没有相机权限。可以在“设置”中允许，或从照片识别二维码。"
        case .unavailable:
            return "没有可用的相机。可以从照片识别二维码。"
        case .interrupted:
            return "相机已暂停。分屏或多个应用同时显示时，iOS 可能暂停相机，可以从照片识别二维码。"
        case .failed:
            return "相机出错。可以重试，或从照片识别二维码。"
        }
    }

    /// Stops the camera and closes the sheet. Codes that still arrive are ignored, and a running
    /// registration is cancelled.
    private func close() {
        finished = true
        vpn.cancelRegistration()
        camera.stop()
        pendingCode = nil
        dismiss()
    }

    /// 「重试」 on the registration card: imports the same code again. The import replaces the
    /// card's outcome. An outcome left from an earlier sheet has no code here, so it goes back to
    /// the camera instead.
    private func retryRegistration() {
        guard !working, !finished else { return }
        guard let code = pendingCode else { return leaveRegistration() }
        submit(code)
    }

    /// 「返回」 on the registration card: back to the camera, which skips this code until another
    /// one is seen.
    private func leaveRegistration() {
        if let pendingCode { rejectedCode = pendingCode.hashValue }
        pendingCode = nil
        message = nil
        vpn.dismissRegistration()
    }

    private func handle(_ codes: [String], fromPhoto: Bool) {
        guard !working, !finished else { return }
        let distinct = Set(codes)
        guard distinct.count == 1, let code = distinct.first else {
            if distinct.count > 1 {
                message = fromPhoto ? "照片中有多个二维码，请裁剪到只剩一个后重试。" : "画面中有多个二维码，请只对准一个。"
            } else if fromPhoto {
                message = "照片中没有找到二维码。"
            }
            return
        }
        guard fromPhoto || code.hashValue != rejectedCode else { return }
        submit(code)
    }

    private func submit(_ code: String) {
        working = true
        pendingCode = code
        Task {
            let problem = await onCode(code)
            // Cancelled while the import ran: the sheet is gone or closing.
            guard !finished else { return }
            if let problem {
                working = false
                // A registration card shows its own outcome (an empty message after 取消) and
                // keeps the code for 「重试」.
                guard vpn.deviceRegistration == nil else { return }
                pendingCode = nil
                rejectedCode = code.hashValue
                message = problem
            } else if case .registered? = vpn.deviceRegistration {
                // Stays working while the card shows the result briefly; Reduce Motion closes at once.
                if !reduceMotion { try? await Task.sleep(for: .milliseconds(600)) }
                guard !finished else { return }
                close()
            } else {
                // Stays working, so the controls remain disabled while the sheet closes.
                close()
            }
        }
    }

    private func read(_ item: PhotosPickerItem) async {
        guard !working, !finished else { return }
        working = true
        message = nil
        var codes: [String]?
        do {
            if let data = try await item.loadTransferable(type: Data.self) {
                codes = try await Task.detached(priority: .userInitiated) {
                    try QRImageReader.codes(in: data)
                }.value
            }
        } catch {
            codes = nil
        }
        working = false
        guard let codes else {
            message = "无法读取这张照片。"
            return
        }
        handle(codes, fromPhoto: true)
    }
}

/// Finds QR codes in an image file, such as a screenshot of a configuration code. Picking a
/// photo with PhotosPicker needs no photo library permission.
enum QRImageReader {
    static func codes(in data: Data) throws -> [String] {
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        try VNImageRequestHandler(data: data, options: [:]).perform([request])
        return (request.results ?? []).compactMap(\.payloadStringValue)
    }
}

/// The capture session behind the scanner. Capture calls run on a private serial queue;
/// published state changes on the main queue.
final class QRCamera: NSObject, ObservableObject, AVCaptureMetadataOutputObjectsDelegate {
    enum Status: Equatable {
        case idle
        case running
        case denied
        case unavailable
        /// iOS paused the camera, for example in Split View or with several apps on screen.
        case interrupted
        case failed
    }

    @Published private(set) var status = Status.idle
    /// The video device, once the session is configured.
    @Published private(set) var device: AVCaptureDevice?
    /// The QR payloads seen in one frame, on the main queue.
    let codes = PassthroughSubject<[String], Never>()
    let session = AVCaptureSession()

    private let queue = DispatchQueue(label: "dev.cuven.vpn.camera")
    private let output = AVCaptureMetadataOutput()
    /// Only used on `queue`.
    private var configured = false
    /// Whether the scanner wants the camera running. Main queue only.
    private var wanted = false
    private var observers: [NSObjectProtocol] = []

    override init() {
        super.init()
        let center = NotificationCenter.default
        observers = [
            center.addObserver(
                forName: AVCaptureSession.wasInterruptedNotification, object: session, queue: .main
            ) { [weak self] _ in
                guard let self, self.wanted else { return }
                self.status = .interrupted
            },
            center.addObserver(
                forName: AVCaptureSession.interruptionEndedNotification, object: session, queue: .main
            ) { [weak self] _ in
                guard let self, self.wanted, self.status == .interrupted else { return }
                self.status = .running
            },
            center.addObserver(
                forName: AVCaptureSession.runtimeErrorNotification, object: session, queue: .main
            ) { [weak self] _ in
                guard let self, self.wanted else { return }
                self.status = .failed
            }
        ]
    }

    deinit {
        for observer in observers {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    /// Asks for camera access the first time, then starts the session.
    func start() {
        wanted = true
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            run()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                DispatchQueue.main.async {
                    guard let self, self.wanted else { return }
                    if granted {
                        self.run()
                    } else {
                        self.status = .denied
                    }
                }
            }
        default:
            status = .denied
        }
    }

    func stop() {
        wanted = false
        queue.async { [session] in
            if session.isRunning { session.stopRunning() }
        }
    }

    /// Rotates the metadata connection with the interface, like the preview.
    func setCaptureRotation(_ angle: CGFloat) {
        queue.async { [output] in
            for connection in output.connections where connection.isVideoRotationAngleSupported(angle) {
                connection.videoRotationAngle = angle
            }
        }
    }

    private func run() {
        queue.async { [weak self] in
            guard let self else { return }
            guard self.configure() else {
                DispatchQueue.main.async {
                    if self.wanted { self.status = .unavailable }
                }
                return
            }
            if !self.session.isRunning { self.session.startRunning() }
            let running = self.session.isRunning
            let interrupted = self.session.isInterrupted
            DispatchQueue.main.async {
                guard self.wanted else { return }
                self.status = interrupted ? .interrupted : (running ? .running : .failed)
            }
        }
    }

    /// Adds the rear wide-angle camera, or any camera, and a QR metadata output. On `queue`.
    private func configure() -> Bool {
        if configured { return true }
        guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
            ?? AVCaptureDevice.default(for: .video),
            let input = try? AVCaptureDeviceInput(device: device),
            session.canAddInput(input), session.canAddOutput(output) else { return false }
        session.beginConfiguration()
        session.addInput(input)
        session.addOutput(output)
        session.commitConfiguration()
        guard output.availableMetadataObjectTypes.contains(.qr) else { return false }
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        configured = true
        DispatchQueue.main.async { self.device = device }
        return true
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput, didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        // Frames already queued when the scanner stopped the camera are dropped.
        guard wanted else { return }
        let found = metadataObjects.compactMap { ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }
        if !found.isEmpty { codes.send(found) }
    }
}

/// Shows the camera. The preview layer is the view's own layer, so its frame follows every
/// layout change: rotation, folding or unfolding, and Split View resizing.
private struct CameraPreview: UIViewRepresentable {
    @ObservedObject var camera: QRCamera

    func makeUIView(context: Context) -> PreviewView {
        let view = PreviewView()
        view.previewLayer.session = camera.session
        view.previewLayer.videoGravity = .resizeAspectFill
        let model = camera
        view.onCaptureRotation = { [weak model] angle in model?.setCaptureRotation(angle) }
        return view
    }

    func updateUIView(_ view: PreviewView, context: Context) {
        view.follow(camera.device)
    }
}

private final class PreviewView: UIView {
    override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }

    var previewLayer: AVCaptureVideoPreviewLayer {
        // layerClass makes the backing layer a preview layer.
        layer as! AVCaptureVideoPreviewLayer
    }

    var onCaptureRotation: ((CGFloat) -> Void)?
    private var coordinator: AVCaptureDevice.RotationCoordinator?
    private weak var followedDevice: AVCaptureDevice?
    private var observations: [NSKeyValueObservation] = []
    private var captureAngle: CGFloat?

    /// Keeps the preview and the metadata upright with the device's rotation coordinator, which
    /// also covers displays that do not follow the supported orientations.
    func follow(_ device: AVCaptureDevice?) {
        guard let device, device !== followedDevice else { return }
        followedDevice = device
        let coordinator = AVCaptureDevice.RotationCoordinator(device: device, previewLayer: previewLayer)
        self.coordinator = coordinator
        observations = [
            coordinator.observe(\.videoRotationAngleForHorizonLevelPreview) { [weak self] _, _ in
                Task { @MainActor in self?.applyRotation() }
            },
            coordinator.observe(\.videoRotationAngleForHorizonLevelCapture) { [weak self] _, _ in
                Task { @MainActor in self?.applyRotation() }
            }
        ]
        applyRotation()
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        applyRotation()
    }

    private func applyRotation() {
        guard let coordinator else { return }
        let preview = coordinator.videoRotationAngleForHorizonLevelPreview
        if let connection = previewLayer.connection, connection.videoRotationAngle != preview,
           connection.isVideoRotationAngleSupported(preview) {
            connection.videoRotationAngle = preview
        }
        let capture = coordinator.videoRotationAngleForHorizonLevelCapture
        if capture != captureAngle {
            captureAngle = capture
            onCaptureRotation?(capture)
        }
    }
}
