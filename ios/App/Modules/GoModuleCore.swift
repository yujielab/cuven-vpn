import CuvenEnroll
import Foundation

/// The core's module registry through gomobile (SPEC11 §3.3). The app binds core/mobilemodules, a
/// thin package over core/mobile's `Modules…` functions, into CuvenEnroll, so the app does not link
/// the packet engine and shares one Go runtime with the 例外网络 checks (mobileexempt). gomobile
/// spells each Go function `X` of package `mobilemodules` as `MobilemodulesX`; a trailing `error`
/// result becomes an `NSError` out-parameter. The tunnel extension imports through CuvenCore's
/// `MobileModulesImport` instead.
///
/// This is the only file of the app that calls the binding.
struct GoModuleCore: ModuleCore {
    func initialize(directory: String) throws {
        var error: NSError?
        if !MobilemodulesInit(directory, &error) || error != nil {
            throw Self.wrap(error)
        }
    }

    func list() -> String {
        MobilemodulesList()
    }

    func checkIndex(_ index: Data, signature: Data) throws -> String {
        var error: NSError?
        let json = MobilemodulesCheckIndex(index, signature, &error)
        if let error { throw Self.wrap(error) }
        return json
    }

    func stage(id: String, version: Int64, package: Data) throws {
        var error: NSError?
        if !MobilemodulesStage(id, version, package, &error) || error != nil {
            throw Self.wrap(error)
        }
    }

    func evaluate(id: String, version: Int64) throws -> String {
        var error: NSError?
        let json = MobilemodulesEvaluate(id, version, &error)
        if let error { throw Self.wrap(error) }
        return json
    }

    func activate(id: String, version: Int64) throws {
        var error: NSError?
        if !MobilemodulesActivate(id, version, &error) || error != nil {
            throw Self.wrap(error)
        }
    }

    func rollback(id: String) throws {
        var error: NSError?
        if !MobilemodulesRollback(id, &error) || error != nil {
            throw Self.wrap(error)
        }
    }

    func history() -> String {
        MobilemodulesHistory()
    }

    func exportForExtension() throws -> Data {
        var error: NSError?
        let blob = MobilemodulesExportForExtension(&error)
        if let error { throw Self.wrap(error) }
        guard let blob else { throw ModuleCoreError("无法导出模块") }
        return blob
    }

    func sourceDefault() -> String {
        MobilemodulesSourceDefault()
    }

    /// The core's errors are short Chinese sentences; gomobile puts them in the description.
    private static func wrap(_ error: NSError?) -> ModuleCoreError {
        ModuleCoreError(error?.localizedDescription ?? "模块操作失败")
    }
}
