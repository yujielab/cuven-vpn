import Foundation
open class MobileEngine {
    public init() {}
    open func startRome(_ link: String?, mtu: Int64, blockLAN: Bool, highSecurity: Bool) throws {}
    open func setSolomonParams(_ endpoint: String?, privateKey: String?, peerPublicKey: String?, presharedKey: String?, transportKey: String?, mtu: Int64, blockLAN: Bool, highSecurity: Bool, https3: Bool, serverName: String?, certificatePin: String?, shaping: Int64) throws {}
    open func setRomeLink(_ link: String?, highSecurity: Bool) throws {}
    open func switchProtocol(_ to: String?) throws {}
    open func protocolState() -> String { "" }
    open func startWireGuard(_ endpoint: String?, privateKey: String?, peerPublicKey: String?, presharedKey: String?, transportKey: String?, mtu: Int64, blockLAN: Bool, highSecurity: Bool, https3: Bool, serverName: String?, certificatePin: String?, shaping: Int64) throws {}
    open func writeBatch(_ batch: Data?) throws {}
    open func readBatch() throws -> Data { Data() }
    open func stop() {}
    open func idleSeconds() -> Int64 { -1 }
    open func networkChanged(_ available: Bool, interfaceName: String?, interfaceIndex: Int64, interfaceType: Int64, flags: Int64) -> Bool { false }
    open func checkConnection() -> Bool { false }
    open func pathAtRisk() -> Bool { false }
    open func setObfuscationLevel(_ level: Int64) throws {}
    open func relayGrantedSpeculative() -> Bool { false }
    // Non-optional NSString* plus NSError**: Swift imports it as non-throwing, the error through the pointer.
    open func learnedAlternateEndpoints(_ error: UnsafeMutablePointer<NSError?>?) -> String { "" }
    open func setAlternateEndpoints(_ endpoints: String?) throws {}
    open func setTransportPreference(_ preference: Int64) throws {}
    open func setTunnelCC(_ mode: Int64) throws {}
    open func setDialFirst(_ on: Bool) {}
    open func setWakeRedial(_ on: Bool) {}
    open func sleep() -> Bool { false }
    open func wake() -> Bool { false }
    open func setSessionTickets(_ data: Data?) {}
    open func sessionTickets() -> Data? { nil }
    open func setRomeTickets(_ data: Data?) {}
    open func romeTickets() -> Data? { nil }
    open func setShield(_ s: MobileShield?) {}
    open func relayCoverLevel() -> Int64 { -1 }
}
public func MobileNewEngine() -> MobileEngine? { MobileEngine() }
public func MobileSetNetworkIdentity(_ identity: String?) {}
public func MobileLastPanic() -> String { "" }
public func MobileRomeLinkSummary(_ link: String?, _ error: UnsafeMutablePointer<NSError?>?) -> String { "" }
open class MobileStats {
    public init() {}
    open var payloadBytesSent: Int64 = 0
    open var payloadBytesReceived: Int64 = 0
    open var payloadPacketsSent: Int64 = 0
    open var payloadPacketsReceived: Int64 = 0
    open var wireBytesSent: Int64 = 0
    open var wireBytesReceived: Int64 = 0
    open var smoothedRTTMillis: Int64 = -1
    open var minRTTMillis: Int64 = -1
    open var carrier: String = ""
    open var keyExchange: String = ""
    open var paddingBytesSent: Int64 = -1
    open var paddingBytesReceived: Int64 = -1
    open var coverBytesSent: Int64 = -1
    open var coverBytesReceived: Int64 = -1
    open var carrierReconnects: Int64 = -1
    open var serverIPLikelyBlocked: Bool = false
    open var pathMigrations: Int64 = -1
    open var carrierFallbacks: Int64 = -1
    open var tunnelCCUpload: String = ""
    open var tunnelCCDownload: String = ""
    open var tunnelCCAutoSwitches: Int64 = -1
    open var tunnelCCFallbacks: Int64 = -1
    open var romeCarrier: String = ""
    open var romeEarly: Bool = false
    open var romeResumed: Int64 = 0
    open var romeFlowsResumed: Int64 = 0
    open var romeFlowsLost: Int64 = 0
    open var tunnelCCBBR3Unavailable: Bool = false
    open var tunnelCCRequested: String = ""
    open var datagramsSent: Int64 = -1
    open var capsulesSent: Int64 = -1
    open var capsuleDrops: Int64 = -1
    open var idlePacketsSent: Int64 = -1
    open var splitPiecesSent: Int64 = -1
    open var splitPiecesReceived: Int64 = -1
    open var splitIncomplete: Int64 = -1
}
extension MobileEngine {
    public func stats() -> MobileStats? { MobileStats() }
}

// gomobile binding of core/mobile.Bypass (exemptions), as gobind spells it.
open class MobileBypass {
    public init() {}
    open func setRules(_ settingsJSON: String?) throws {}
    open func ruleCount() -> Int64 { 0 }
    open func revision() -> Int64 { 0 }
    open func hasRules() -> Bool { false }
    open func attach(_ e: MobileEngine?) {}
    open func detach() {}
    open func networkChanged(_ available: Bool, interfaceName: String?, interfaceIndex: Int64, interfaceType: Int64, flags: Int64) {}
    open func writeBatch(_ batch: Data?) throws {}
    open func readBatch() throws -> Data { Data() }
    open func statsJSON() -> String { "" }
    open func capture(_ requestJSON: String?) -> String { "" }
    open func setShield(_ s: MobileShield?) {}
    open func close() {}
}
public func MobileNewBypass(_ configJSON: String?, _ error: UnsafeMutablePointer<NSError?>?) -> MobileBypass? { nil }

// SPEC11 §3.3 (core/mobile/modules.go), as gomobile spells it. The extension calls ModulesImport.
public func MobileModulesInit(_ dir: String?, _ error: UnsafeMutablePointer<NSError?>?) -> Bool { true }
public func MobileModulesList() -> String { "[]" }
public func MobileModulesImport(_ blob: Data?, _ error: UnsafeMutablePointer<NSError?>?) -> Bool { true }
public func MobileModulesImportWithFloor(_ blob: Data?, _ floor: Int64, _ ret0_: UnsafeMutablePointer<Int64>?, _ error: UnsafeMutablePointer<NSError?>?) -> Bool { true }
public func MobileSetRelayGrantedSpeculative(_ granted: Bool) {}
public func MobileSetSpeculativeFirstFlight(_ on: Bool) {}
public func MobileSetSolomonMode(_ mode: String?, _ error: UnsafeMutablePointer<NSError?>?) -> Bool { true }
public func MobileExperimentalSet(_ saved: String?, _ arm: String?, _ conditions: String?) -> String { "" }
public func MobileModulesExportForExtension(_ error: UnsafeMutablePointer<NSError?>?) -> Data? { nil }
public func MobileModulesSourceDefault() -> String { "" }

// W1 EXT (core/mobile/stats.go): the Go runtime's memory figures, as gomobile spells them.
open class MobileMemory {
    public init() {}
    open var goHeapLive: Int64 = 0
    open var gcCycles: Int64 = 0
}
public func MobileReadMemory() -> MobileMemory? { MobileMemory() }

// gomobile binding of core/mobile.Shield (追踪器拦截, handoff/shield.md §1), as gobind spells it.
open class MobileShield {
    public init() {}
    open func control(_ controlJSON: String?, ret0_: UnsafeMutablePointer<ObjCBool>?) throws {}
    open func statsJSON() -> String { "" }
    open func recentJSON() -> String { "[]" }
    open func servicesJSON() -> String { "[]" }
    open func readBatch() throws -> Data { Data() }
    open func close() {}
}
public func MobileNewShield(_ configJSON: String?, _ error: UnsafeMutablePointer<NSError?>?) -> MobileShield? { MobileShield() }
