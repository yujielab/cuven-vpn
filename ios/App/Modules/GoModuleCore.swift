import CuvenEnroll
import Foundation

/// The core's module registry through gomobile (core/mobile/modules.go, SPEC11 §3.3), with
/// gomobile's spelling: each Go function `ModulesX` of package `mobile` is `MobileModulesX`, and a
/// trailing `error` result becomes an `NSError` out-parameter.
///
/// This is the only file of the app that calls the binding, so a different binding (for example a
/// dedicated package bound into the app's framework, whose functions gomobile would prefix with
/// that package's name) changes only this file.
struct GoModuleCore: ModuleCore {
    func initialize(directory: String) throws {
        var error: NSError?
        if !MobileModulesInit(directory, &error) || error != nil {
            throw Self.wrap(error)
        }
    }

    func list() -> String {
        MobileModulesList()
    }

    func checkIndex(_ index: Data, signature: Data) throws -> String {
        var error: NSError?
        let json = MobileModulesCheckIndex(index, signature, &error)
        if let error { throw Self.wrap(error) }
        return json
    }

    func stage(id: String, version: Int64, package: Data) throws {
        var error: NSError?
        if !MobileModulesStage(id, version, package, &error) || error != nil {
            throw Self.wrap(error)
        }
    }

    func evaluate(id: String, version: Int64) throws -> String {
        var error: NSError?
        let json = MobileModulesEvaluate(id, version, &error)
        if let error { throw Self.wrap(error) }
        return json
    }

    func activate(id: String, version: Int64) throws {
        var error: NSError?
        if !MobileModulesActivate(id, version, &error) || error != nil {
            throw Self.wrap(error)
        }
    }

    func rollback(id: String) throws {
        var error: NSError?
        if !MobileModulesRollback(id, &error) || error != nil {
            throw Self.wrap(error)
        }
    }

    func history() -> String {
        MobileModulesHistory()
    }

    func exportForExtension() throws -> Data {
        var error: NSError?
        let blob = MobileModulesExportForExtension(&error)
        if let error { throw Self.wrap(error) }
        guard let blob else { throw ModuleCoreError("无法导出模块") }
        return blob
    }

    func sourceDefault() -> String {
        MobileModulesSourceDefault()
    }

    /// The core's errors are short Chinese sentences; gomobile puts them in the description.
    private static func wrap(_ error: NSError?) -> ModuleCoreError {
        ModuleCoreError(error?.localizedDescription ?? "模块操作失败")
    }
}
