import Foundation
public struct NWInterface {
    public enum InterfaceType { case other, wifi, cellular, wiredEthernet, loopback }
    public let type: InterfaceType
    public let name: String
    public let index: Int
}
public struct NWPath {
    public enum Status { case satisfied, unsatisfied, requiresConnection }
    public let status: Status
    public let availableInterfaces: [NWInterface]
    public var isExpensive: Bool { false }
    public var isConstrained: Bool { false }
    public var supportsIPv4: Bool { false }
    public var supportsIPv6: Bool { false }
    public var gateways: [NWEndpoint] { [] }
    public func usesInterfaceType(_ type: NWInterface.InterfaceType) -> Bool { false }
}
public final class NWPathMonitor {
    public init() {}
    public init(requiredInterfaceType: NWInterface.InterfaceType) {}
    public init(prohibitedInterfaceTypes: [NWInterface.InterfaceType]) {}
    public var pathUpdateHandler: (@Sendable (NWPath) -> Void)?
    public var currentPath: NWPath { NWPath(status: .satisfied, availableInterfaces: []) }
    public func start(queue: DispatchQueue) {}
    public func cancel() {}
}
public struct IPv4Address: Hashable, CustomDebugStringConvertible {
    public var debugDescription: String { "" }
}
public struct IPv6Address: Hashable, CustomDebugStringConvertible {
    public var debugDescription: String { "" }
}
public enum NWEndpoint: CustomDebugStringConvertible {
    public enum Host: CustomDebugStringConvertible, ExpressibleByStringLiteral {
        case name(String, NWInterface?)
        case ipv4(IPv4Address)
        case ipv6(IPv6Address)
        public init(_ string: String) { self = .name(string, nil) }
        public init(stringLiteral value: String) { self = .name(value, nil) }
        public var debugDescription: String { "" }
    }
    public struct Port: Hashable, ExpressibleByIntegerLiteral {
        public let rawValue: UInt16
        public init?(rawValue: UInt16) { self.rawValue = rawValue }
        public init(integerLiteral value: UInt16) { rawValue = value }
    }
    case hostPort(host: NWEndpoint.Host, port: NWEndpoint.Port)
    case service(name: String, type: String, domain: String, interface: NWInterface?)
    case unix(path: String)
    case url(URL)
    public var debugDescription: String { "" }
}

// SPEC10 speed test: the UDP NWConnection API it uses.
public enum NWError: Error, Equatable, Sendable {
    case posix(POSIXErrorCode)
    case dns(Int32)
    case tls(Int32)
}
public final class NWParameters: @unchecked Sendable {
    public init() {}
    public static var udp: NWParameters { NWParameters() }
    public static var tcp: NWParameters { NWParameters() }
}
public final class NWConnection: @unchecked Sendable {
    public enum State: Equatable, Sendable {
        case setup
        case waiting(NWError)
        case preparing
        case ready
        case failed(NWError)
        case cancelled
    }
    public final class ContentContext: @unchecked Sendable {
        public static let defaultMessage = ContentContext()
    }
    public enum SendCompletion: Sendable {
        case contentProcessed(@Sendable (_ error: NWError?) -> Void)
        case idempotent
    }
    public init(host: NWEndpoint.Host, port: NWEndpoint.Port, using: NWParameters) {}
    public init(to: NWEndpoint, using: NWParameters) {}
    public var stateUpdateHandler: (@Sendable (_ state: NWConnection.State) -> Void)?
    public var state: NWConnection.State { .setup }
    public func start(queue: DispatchQueue) {}
    public func cancel() {}
    public func receiveMessage(completion: @escaping @Sendable (_ completeContent: Data?, _ contentContext: NWConnection.ContentContext?, _ isComplete: Bool, _ error: NWError?) -> Void) {}
    public func send(content: Data?, contentContext: NWConnection.ContentContext = .defaultMessage, isComplete: Bool = true, completion: NWConnection.SendCompletion) {}
}
