import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// The live services behind `ModuleUpdater`: the download session, the module directory and the
// keychain delivery to the tunnel extension.

/// Downloads module files over an ephemeral session (SPEC11 §3.5): no cookies, cache or credential
/// storage, a generic User-Agent, 15 s timeouts, no waiting for connectivity (the default), and a
/// size cap per file that cancels the transfer as soon as it is passed, so an oversized answer is
/// never held in memory. In the app process, so while the VPN is connected the requests go through
/// the tunnel (all-network routing).
final class URLSessionModuleTransport: NSObject, ModuleTransport, URLSessionDataDelegate, @unchecked Sendable {
    static let timeout: TimeInterval = 15

    /// One transfer: its cap, the bytes so far and the waiting caller.
    private struct Transfer {
        let maxBytes: Int
        var data = Data()
        var failure: ModuleFetchError?
        let continuation: CheckedContinuation<Data, Error>
    }

    private let lock = NSLock()
    private var transfers: [Int: Transfer] = [:]
    /// Set once in `init` (the session needs `self` as its delegate) and never changed, so the
    /// concurrent fetches of the index and its signature read it safely.
    private var session: URLSession!

    override init() {
        super.init()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpShouldSetCookies = false
        configuration.urlCredentialStorage = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        configuration.timeoutIntervalForRequest = Self.timeout
        configuration.timeoutIntervalForResource = Self.timeout * 4
        configuration.httpAdditionalHeaders = [
            // The same generic value as the speed test; nothing identifies the device or the app.
            "User-Agent": URLSessionSpeedTestClient.userAgent,
            "Accept-Language": "*",
        ]
        session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
    }

    func fetch(_ url: URL, maxBytes: Int) async throws -> Data {
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData,
                                 timeoutInterval: Self.timeout)
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        let task = session.dataTask(with: request)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                lock.lock()
                transfers[task.taskIdentifier] = Transfer(maxBytes: maxBytes, continuation: continuation)
                lock.unlock()
                task.resume()
            }
        } onCancel: {
            task.cancel()
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        var stop = false
        if var transfer = transfers[dataTask.taskIdentifier], transfer.failure == nil {
            // The first bytes: an error status or an announced size past the cap ends it at once.
            if transfer.data.isEmpty, let failure = Self.refusal(dataTask.response, cap: transfer.maxBytes) {
                transfer.failure = failure
            } else {
                transfer.data.append(data)
                if transfer.data.count > transfer.maxBytes { transfer.failure = .tooLarge }
            }
            if transfer.failure != nil {
                transfer.data = Data()
                stop = true
            }
            transfers[dataTask.taskIdentifier] = transfer
        }
        lock.unlock()
        if stop { dataTask.cancel() }
    }

    /// A status other than 200, or an announced length above `cap`.
    private static func refusal(_ response: URLResponse?, cap: Int) -> ModuleFetchError? {
        guard let http = response as? HTTPURLResponse else { return nil }
        if http.statusCode != 200 { return .status(http.statusCode) }
        if http.expectedContentLength > Int64(cap) { return .tooLarge }
        return nil
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        let transfer = transfers.removeValue(forKey: task.taskIdentifier)
        lock.unlock()
        guard let transfer else { return }
        if let failure = transfer.failure ?? Self.refusal(task.response, cap: transfer.maxBytes) {
            transfer.continuation.resume(throwing: failure)
        } else if error != nil || task.response == nil {
            transfer.continuation.resume(throwing: ModuleFetchError.unreachable)
        } else {
            transfer.continuation.resume(returning: transfer.data)
        }
    }
}

enum ModuleDirectory {
    /// Application Support/Modules, created on first use with complete data protection and
    /// excluded from backup (DESIGN13 H9): the packages can be downloaded again, and the history
    /// holds only ids, versions and times. Files made in the folder inherit its class;
    /// `ModuleUpdater` seals every file again after each write (`StorageProtection`).
    @Sendable
    static func url() throws -> URL {
        let support = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                  appropriateFor: nil, create: true)
        var directory = support.appendingPathComponent("Modules", isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.complete]
        )
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try directory.setResourceValues(values)
        return directory
    }
}

/// Writes the export into the module keychain item of the credential's access group, which the
/// extension reads at tunnel start (`ModuleKeychainItem`). Without a saved server there is no
/// group yet: the export is written once one is saved.
struct KeychainModuleDelivery: ModuleExtensionDelivery {
    /// The shared access group, read on the main actor from the controller.
    let accessGroup: @MainActor @Sendable () -> String?

    func deliver(_ blob: Data) async -> ModuleDeliveryResult {
        guard let group = await accessGroup() else { return .deferred }
        let written = await Task.detached { ModuleKeychainItem(accessGroup: group).write(blob) }.value
        return written ? .delivered : .failed
    }
}

extension ModuleUpdater {
    /// The app's one updater, on the real core, network and keychain.
    static let shared = ModuleUpdater(
        core: GoModuleCore(),
        transport: URLSessionModuleTransport(),
        delivery: KeychainModuleDelivery { VPNController.shared.credentialAccessGroup() },
        directory: ModuleDirectory.url
    )
}
