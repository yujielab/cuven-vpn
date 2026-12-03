import Foundation

/// One turn of the shield's reader loop (PacketTunnelProvider.readFromShield), as a pure decision so
/// the Linux XCTests run it (Tests/TrackerShieldTests.swift). The loop ends only when the shield is
/// closed (`readBatch` threw) or the session changed; a batch that does not decode is dropped and the
/// loop goes on, so later resets and answers still reach the device. The shield hands its whole
/// device queue at once, so up to `PacketBatch.maxShieldPackets` packets decode.
enum ShieldReading {
    enum Step: Equatable {
        /// The shield is closed or another session runs: stop reading.
        case stop
        /// Nothing to deliver this turn; read again.
        case skip
        /// Write these packets to the device, then read again.
        case deliver(packets: [Data], protocols: [NSNumber])
    }

    /// `read` is `readBatch`'s outcome; `current` whether the session and its shield are still the
    /// ones the loop started with.
    static func step(_ read: Result<Data, any Error>, current: Bool, mtu: Int) -> Step {
        guard current, case .success(let batch) = read else { return .stop }
        guard let decoded = PacketBatch.decode(batch, mtu: mtu, maxPackets: PacketBatch.maxShieldPackets) else {
            return .skip
        }
        return .deliver(packets: decoded.packets, protocols: decoded.protocols)
    }
}
