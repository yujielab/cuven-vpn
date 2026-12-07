// Typecheck-only stand-in for the gomobile binding of core/mobileenroll, as gomobile spells it:
// - (nullable MobileenrollEnroller*)MobileenrollNewEnroller(void);
// - (NSString* _Nonnull)enroll:(NSString* _Nullable)request error:(NSError* _Nullable* _Nullable)error;
// - (void)cancel;
import Foundation

open class MobileenrollEnroller: NSObject {
    public override init() {}
    open func enroll(_ request: String?, error: UnsafeMutablePointer<NSError?>?) -> String { "" }
    open func cancel() {}
}

public func MobileenrollNewEnroller() -> MobileenrollEnroller? { MobileenrollEnroller() }

// gomobile binding of core/mobileexempt, bound into the same framework.
public func MobileexemptCheck(_ input: String?, _ exact: Bool, _ serverHostsJSON: String?) -> String { "" }
public func MobileexemptCanonical(_ rulesJSON: String?, _ serverHostsJSON: String?) -> String { "[]" }
public func MobileexemptMain(_ name: String?) -> String { "" }
public func MobileexemptClean(_ inputJSON: String?) -> String { "" }

// SPEC11 §3.3: core/mobilemodules (the app's binding of the module registry) as gomobile spells it: free
// functions; an `error` result becomes an NSError** out-parameter, Bool for an error-only result.
public func MobilemodulesInit(_ dir: String?, _ error: UnsafeMutablePointer<NSError?>?) -> Bool { true }
public func MobilemodulesList() -> String { "[]" }
public func MobilemodulesExperimentalList() -> String { "[]" }
public func MobilemodulesExperimentalSet(_ saved: String?, _ arm: String?, _ conditions: String?) -> String { "" }
public func MobilemodulesCheckIndex(_ index: Data?, _ signature: Data?, _ error: UnsafeMutablePointer<NSError?>?) -> String { "" }
public func MobilemodulesStage(_ id_: String?, _ version: Int64, _ pkg: Data?, _ error: UnsafeMutablePointer<NSError?>?) -> Bool { true }
public func MobilemodulesEvaluate(_ id_: String?, _ version: Int64, _ error: UnsafeMutablePointer<NSError?>?) -> String { "" }
public func MobilemodulesActivate(_ id_: String?, _ version: Int64, _ error: UnsafeMutablePointer<NSError?>?) -> Bool { true }
public func MobilemodulesRollback(_ id_: String?, _ error: UnsafeMutablePointer<NSError?>?) -> Bool { true }
public func MobilemodulesHistory() -> String { "[]" }
public func MobilemodulesExportForExtension(_ error: UnsafeMutablePointer<NSError?>?) -> Data? { nil }
public func MobilemodulesSourceDefault() -> String { "" }
public func MobilemodulesRomeLinkSummary(_ link: String?, _ error: UnsafeMutablePointer<NSError?>?) -> String { "" }

// SPEC11 §5: core/mobilespeed (the relay segment of the speed test), as gobind spells it:
// - (nullable MobilespeedRelaySpeedTest*)MobilespeedNewRelaySpeedTest(void);
// - (BOOL)start:(NSString* _Nullable)paramsJSON error:(NSError* _Nullable* _Nullable)error;
// - (NSString* _Nonnull)snapshot; - (void)stop;
open class MobilespeedRelaySpeedTest: NSObject {
    public override init() {}
    open func start(_ paramsJSON: String?) throws {}
    open func snapshot() -> String { "" }
    open func stop() {}
}
public func MobilespeedNewRelaySpeedTest() -> MobilespeedRelaySpeedTest? { MobilespeedRelaySpeedTest() }
