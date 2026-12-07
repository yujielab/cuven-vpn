import CuvenCore
import Foundation

/// The counters of one tunnel session for `cuven.stats.v1`: totals of the engines it retired, its
/// phase clock and its reconnects. Lives in `Session`, so it is touched only on the state queue,
/// and is gone when the session ends. Nothing here is logged or stored.
struct SessionStatistics {
    private(set) var retired = CoreTotals()
    private(set) var clock = SessionClock(startedAt: Date())
    private(set) var reconnects: Int64 = 0
    var transportSwitches: Int64 = 0
    /// Wakes while the session ran Cuven Solomon with a usable path (the redials are the core's to count).
    var solomonWakes: Int64 = 0

    /// Adds the counters of an engine the session no longer uses.
    mutating func retire(_ stats: MobileStats?) {
        guard let stats else { return }
        retired.add(CoreStatsValues(stats))
    }

    mutating func connected() {
        clock.connected(at: Date())
    }

    mutating func connectionLost(wasReady: Bool) {
        if clock.connectionLost(wasReady: wasReady, at: Date()) {
            reconnects += 1
        }
    }

    func snapshot(facts: TunnelStatsFacts, live: MobileStats?,
                  memory: TunnelStatsSnapshot.Memory?, privacy: PrivacyReport? = nil) -> TunnelStatsSnapshot {
        TunnelStatsSnapshot.make(
            facts: facts,
            retired: retired,
            live: live.map { CoreStatsValues($0) },
            uptimeMillis: Int64(clamping: DispatchTime.now().uptimeNanoseconds / 1_000_000),
            memory: memory,
            privacy: privacy
        )
    }
}

extension CoreStatsValues {
    init(_ stats: MobileStats) {
        self.init(
            payloadBytesSent: stats.payloadBytesSent,
            payloadBytesReceived: stats.payloadBytesReceived,
            payloadPacketsSent: stats.payloadPacketsSent,
            payloadPacketsReceived: stats.payloadPacketsReceived,
            wireBytesSent: stats.wireBytesSent,
            wireBytesReceived: stats.wireBytesReceived,
            smoothedRTTMillis: stats.smoothedRTTMillis,
            minRTTMillis: stats.minRTTMillis,
            carrier: stats.carrier,
            keyExchange: stats.keyExchange,
            paddingBytesSent: stats.paddingBytesSent,
            paddingBytesReceived: stats.paddingBytesReceived,
            coverBytesSent: stats.coverBytesSent,
            coverBytesReceived: stats.coverBytesReceived,
            carrierReconnects: stats.carrierReconnects,
            pathMigrations: stats.pathMigrations,
            carrierFallbacks: stats.carrierFallbacks,
            tunnelCCUpload: stats.tunnelCCUpload,
            tunnelCCDownload: stats.tunnelCCDownload,
            tunnelCCAutoSwitches: stats.tunnelCCAutoSwitches,
            tunnelCCFallbacks: stats.tunnelCCFallbacks,
            tunnelCCBBR3Unavailable: stats.tunnelCCBBR3Unavailable,
            tunnelCCRequested: stats.tunnelCCRequested,
            datagramsSent: stats.datagramsSent,
            capsulesSent: stats.capsulesSent,
            capsuleDrops: stats.capsuleDrops,
            splitPiecesSent: stats.splitPiecesSent,
            splitPiecesReceived: stats.splitPiecesReceived,
            splitIncomplete: stats.splitIncomplete,
            serverIPLikelyBlocked: stats.serverIPLikelyBlocked,
            romeCarrier: stats.romeCarrier,
            romeEarly: stats.romeEarly,
            romeResumed: stats.romeResumed,
            romeFlowsResumed: stats.romeFlowsResumed,
            romeFlowsLost: stats.romeFlowsLost
        )
    }
}
