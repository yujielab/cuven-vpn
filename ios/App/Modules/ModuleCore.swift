import Foundation

/// The core's module registry (SPEC11 §3.3), as the app uses it. `GoModuleCore` is the gomobile
/// binding; tests use a fake. Every call may take a while (verification runs the models' cases),
/// so `ModuleUpdater` calls it off the main actor. Errors carry the core's short Chinese sentence.
protocol ModuleCore: Sendable {
    /// Opens the registry in `directory` (Application Support/Modules) and re-verifies every
    /// active module; one that fails falls back to built-in with a notice.
    func initialize(directory: String) throws
    /// `ModulesList()`.
    func list() -> String
    /// `ModulesCheckIndex`: verifies the signed index, returns the check JSON.
    func checkIndex(_ index: Data, signature: Data) throws -> String
    /// `ModulesStage`: verifies a package against the last accepted index and stores it.
    func stage(id: String, version: Int64, package: Data) throws
    /// `ModulesEvaluate`: the comparison JSON.
    func evaluate(id: String, version: Int64) throws -> String
    /// `ModulesActivate`.
    func activate(id: String, version: Int64) throws
    /// `ModulesRollback`.
    func rollback(id: String) throws
    /// `ModulesHistory()`.
    func history() -> String
    /// `ModulesExportForExtension()`: the opaque blob the extension re-verifies.
    func exportForExtension() throws -> Data
    /// `ModulesSourceDefault()`.
    func sourceDefault() -> String
}

/// A refusal from the core, with its own text.
struct ModuleCoreError: LocalizedError, Equatable {
    let message: String

    init(_ message: String) {
        self.message = message
    }

    var errorDescription: String? { message }
}

/// Fetches module files. `URLSessionModuleTransport` is the real one; tests use a fake.
protocol ModuleTransport: Sendable {
    /// GETs `url`. Returns the body for a 200 answer at most `maxBytes` long; throws
    /// `ModuleFetchError` otherwise.
    func fetch(_ url: URL, maxBytes: Int) async throws -> Data
}

enum ModuleFetchError: Error, Equatable {
    /// The source answered with another HTTP status (404 until the branch reaches main).
    case status(Int)
    /// The answer was larger than its cap.
    case tooLarge
    /// No answer: offline, DNS, TLS, timeout.
    case unreachable

    /// 「模块源暂不可用 · HTTP 404」 or 「模块源暂不可用」 (SPEC11 §3.5).
    var message: String {
        switch self {
        case .status(let code): "模块源暂不可用 · HTTP \(code)"
        case .tooLarge: "模块源返回的文件过大"
        case .unreachable: "模块源暂不可用"
        }
    }
}

/// Delivers the extension's copy of the active modules (SPEC11 §3.5): the app writes the export
/// into the keychain item the extension reads at tunnel start.
protocol ModuleExtensionDelivery: Sendable {
    /// Writes `blob` where the extension reads it.
    func deliver(_ blob: Data) async -> ModuleDeliveryResult
}

enum ModuleDeliveryResult: Equatable, Sendable {
    /// Written: the extension uses it from its next start.
    case delivered
    /// No saved server yet, so there is no shared keychain group to write to; delivered again
    /// once a server is saved.
    case deferred
    /// The keychain refused the write.
    case failed
}
