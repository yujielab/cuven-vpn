import Foundation

/// One turn of a reader loop that hands the core's packets to the device: the shield's
/// (PacketTunnelProvider.readFromShield, up to `PacketBatch.maxShieldPackets`, its whole device
/// queue) and the 例外网络 layer's (readFromBypass, up to `PacketBatch.maxPackets`), as a pure
/// decision so the Linux XCTests run it (Tests/TrackerShieldTests.swift). The loop ends only when
/// the reader is closed (`readBatch` threw) or the session changed. A batch that does not decode as a
/// whole is salvaged: the packets that decode on their own are delivered, the others (length 0,
/// longer than the MTU, an unknown IP version) are dropped, and the loop goes on, so later DNS
/// answers, direct flows, resets and answers still reach the device.
enum ShieldReading {
    enum Step: Equatable {
        /// The reader is closed or another session runs: stop reading.
        case stop
        /// Nothing to deliver this turn; read again.
        case skip
        /// Write these packets to the device, then read again.
        case deliver(packets: [Data], protocols: [NSNumber])
    }

    /// `read` is `readBatch`'s outcome; `current` whether the session and its reader are still the
    /// ones the loop started with.
    static func step(_ read: Result<Data, any Error>, current: Bool, mtu: Int,
                     maxPackets: Int = PacketBatch.maxShieldPackets) -> Step {
        guard current, case .success(let batch) = read else { return .stop }
        if let decoded = PacketBatch.decode(batch, mtu: mtu, maxPackets: maxPackets) {
            return .deliver(packets: decoded.packets, protocols: decoded.protocols)
        }
        let salvaged = salvage(batch, mtu: mtu, maxPackets: maxPackets)
        return salvaged.packets.isEmpty ? .skip : .deliver(packets: salvaged.packets, protocols: salvaged.protocols)
    }

    /// The packets of `batch` that decode on their own, at most `maxPackets`, up to the first frame
    /// whose length runs past the end.
    static func salvage(_ batch: Data, mtu: Int, maxPackets: Int) -> (packets: [Data], protocols: [NSNumber]) {
        var packets: [Data] = []
        var protocols: [NSNumber] = []
        var offset = batch.startIndex
        while batch.endIndex - offset >= 2, packets.count < maxPackets {
            let length = Int(batch[offset]) << 8 | Int(batch[offset + 1])
            let end = offset + 2 + length
            guard end <= batch.endIndex else { break }
            if length > 0, let one = PacketBatch.decode(Data(batch[offset..<end]), mtu: mtu, maxPackets: 1) {
                packets += one.packets
                protocols += one.protocols
            }
            offset = end
        }
        return (packets, protocols)
    }
}
