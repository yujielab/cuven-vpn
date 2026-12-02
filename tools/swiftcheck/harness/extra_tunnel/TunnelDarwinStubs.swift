import Foundation
enum TunnelEndpoint {
    static func resolve(host: String, port: Int) -> [String] { [] }
}
enum PacketBatch {
    static let maxPackets = 64
    static func encode(_ packets: ArraySlice<Data>, mtu: Int, allowIPv4: Bool = true, allowIPv6: Bool = true) -> Data { Data() }
    static func decode(_ batch: Data, mtu: Int) -> (packets: [Data], protocols: [NSNumber])? { nil }
}
