import Foundation
// iOS 14.0+: `public struct UTType : Hashable, Sendable`, `public var identifier: String { get }`,
// `extension UTType { public static var utf8PlainText: UTType { get } }`.
public struct UTType: Hashable, Sendable {
    public var identifier: String { _identifier }
    private let _identifier: String
    public init?(_ identifier: String) { _identifier = identifier }
    private init(known: String) { _identifier = known }
    public static var utf8PlainText: UTType { UTType(known: "public.utf8-plain-text") }
    public static var plainText: UTType { UTType(known: "public.plain-text") }
}
