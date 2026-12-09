import CryptoKit
import CuvenEnroll
import Foundation
import Security
import UIKit

// Registering this device with a multi-device code (SPEC5 §4, §11.3, §12.3). The device makes its
// own X25519 key, which never leaves CryptoKit and the keychain. The HTTPS/3 call runs in Go
// (CuvenEnroll), which gets only public values and the derived session keys.

/// The keys a registration derives, exactly as the Go package `core/cuvenenroll` derives them.
/// `core/cuvenenroll/testdata/vectors.json` checks both implementations.
enum RegistrationKeys {
    struct Code: Sendable {
        /// Routes and authorizes requests at the relay. The Go client gets it.
        let relayKey: SymmetricKey
        /// Only this device and the server's root helper hold it.
        let enrollKey: SymmetricKey
        /// 32 lowercase hex digits: the keychain account of this code's device key.
        let identityID: String
    }

    struct Session: Sendable {
        let proofKey: SymmetricKey
        let sealKey: SymmetricKey
    }

    private static let salt = Data("cuven/enroll/v1".utf8)

    static func derive(codeSecret: Data) -> Code {
        let secret = SymmetricKey(data: codeSecret)
        func key(_ info: String, _ count: Int) -> SymmetricKey {
            HKDF<SHA256>.deriveKey(
                inputKeyMaterial: secret, salt: salt, info: Data(info.utf8), outputByteCount: count
            )
        }
        let identity = key("device identity", 16).withUnsafeBytes { hex($0) }
        return Code(relayKey: key("relay key", 32), enrollKey: key("enroll key", 32), identityID: identity)
    }

    /// Throws CuvenPayloadError.field(.peerPublicKey) for a low-order or invalid server key.
    static func session(identity: Curve25519.KeyAgreement.PrivateKey, serverPublicKey: Data,
                        enrollKey: SymmetricKey) throws -> Session {
        let shared: SharedSecret
        do {
            let server = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverPublicKey)
            shared = try identity.sharedSecretFromKeyAgreement(with: server)
        } catch {
            throw CuvenPayloadError.field(.peerPublicKey)
        }
        // A low-order server key gives an all-zero secret, which anyone can compute.
        guard shared.withUnsafeBytes({ $0.contains { $0 != 0 } }) else {
            throw CuvenPayloadError.field(.peerPublicKey)
        }
        let salt = enrollKey.withUnsafeBytes { Data($0) }
        func key(_ info: String) -> SymmetricKey {
            shared.hkdfDerivedSymmetricKey(
                using: SHA256.self, salt: salt, sharedInfo: Data(info.utf8), outputByteCount: 32
            )
        }
        return Session(proofKey: key("cuven/enroll/v1 proof"), sealKey: key("cuven/enroll/v1 seal"))
    }

    /// 32 random bytes (SymmetricKey(size: .bits256)), clamped: b[0] &= 248; b[31] = (b[31] & 127) | 64.
    /// The clamped bytes are also the WireGuard private key.
    static func newPrivateKey() -> Curve25519.KeyAgreement.PrivateKey {
        var bytes = SymmetricKey(size: .bits256).withUnsafeBytes { Array($0) }
        bytes[0] &= 248
        bytes[31] = (bytes[31] & 127) | 64
        // CryptoKit refuses only a raw key that is not 32 bytes long.
        guard let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bytes) else {
            preconditionFailure("CryptoKit refused a 32-byte X25519 private key.")
        }
        return key
    }

    static func base64(_ key: SymmetricKey) -> String {
        key.withUnsafeBytes { Data($0).base64EncodedString() }
    }

    private static func hex(_ bytes: UnsafeRawBufferPointer) -> String {
        let digits = Array("0123456789abcdef")
        var text = ""
        text.reserveCapacity(bytes.count * 2)
        for byte in bytes {
            text.append(digits[Int(byte >> 4)])
            text.append(digits[Int(byte & 0x0F)])
        }
        return text
    }
}

/// One X25519 key per (device, code). Generic password, service "dev.cuven.vpn.device-identity",
/// account = identityID, value = canonical base64 of the clamped key (also the WireGuard private
/// key), kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, not synchronizable, the app's default
/// access group. Errors are CredentialError.keychain(status).
///
/// Launch-time cleanup does not remove these keys: a key alone connects nothing, and keeping it
/// lets a rescan after reinstalling the app reuse the same device slot.
enum DeviceIdentityStore {
    static let service = "dev.cuven.vpn.device-identity"

    /// SecItemAdd; on errSecDuplicateItem reads the existing item, so two concurrent scans never
    /// make two keys. `service` exists for tests only.
    static func loadOrCreate(
        id: String, service: String = DeviceIdentityStore.service
    ) throws -> Curve25519.KeyAgreement.PrivateKey {
        if let key = try load(id: id, service: service) { return key }
        let key = RegistrationKeys.newPrivateKey()
        let item: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: id,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecAttrSynchronizable as String: false,
            kSecValueData as String: Data(key.rawRepresentation.base64EncodedString().utf8)
        ]
        let status = SecItemAdd(item as CFDictionary, nil)
        switch status {
        case errSecSuccess:
            return key
        case errSecDuplicateItem:
            // Another registration stored its key first; both use that one.
            guard let existing = try load(id: id, service: service) else {
                throw CredentialError.keychain(errSecItemNotFound)
            }
            return existing
        default:
            throw CredentialError.keychain(status)
        }
    }

    /// Deletes every device key of `service` in all access groups this process can reach.
    static func removeAll(service: String = DeviceIdentityStore.service) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw CredentialError.keychain(status)
        }
    }

    private static func load(id: String, service: String) throws -> Curve25519.KeyAgreement.PrivateKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: id,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw CredentialError.keychain(status) }
        guard let data = result as? Data, let text = String(data: data, encoding: .utf8),
              CuvenPayload.isKey(text), let raw = Data(base64Encoded: text),
              let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw) else {
            throw CredentialError.keychain(errSecDecode)
        }
        return key
    }
}

enum DeviceRegistrationError: LocalizedError, Equatable {
    /// A wire or client code of SPEC5 §5.3.
    case server(code: String)
    /// The Go result failed validation.
    case invalidResult

    static let cancelled = DeviceRegistrationError.server(code: "cancelled")

    var message: String {
        switch self {
        case .server(let code): Self.messages[code] ?? Self.updateMessage
        case .invalidResult: Self.updateMessage
        }
    }

    var errorDescription: String? { message }

    /// For `bad_proof`, `bad_request`, `protocol`, an unknown code, an invalid result and a
    /// request Go refused.
    private static let updateMessage = "服务器无法验证此设备，请更新 Cuven Solomon 后重新扫描。"

    private static let messages: [String: String] = [
        "network": "无法连接服务器，请检查网络后重试。如果 VPN 正在重新连接，请等连接恢复后再扫描。",
        "timeout": "登记超时，请重试。重试不会占用新的名额。",
        "tls": "无法与服务器建立安全连接，请稍后重试。",
        "pin_mismatch": "服务器证书与二维码不符，已停止登记。",
        "not_found": "服务器不认识这个二维码：它可能已被删除，或服务器已重新安装。请向管理员索取新的二维码。",
        "revoked": "这个二维码已被吊销，不能再登记设备。请向管理员索取新的二维码。",
        "full": "这个二维码可登记的设备已满，请联系服务器管理员增加名额。",
        "expired": "这个二维码的登记期限已过，已登记的设备不受影响。请联系服务器管理员延长期限或生成新的二维码。",
        "closed": "这个二维码已停止登记新设备，已登记的设备不受影响。",
        "device_revoked": "此设备已被服务器管理员移除，不能再用这个二维码登记。",
        "pool_full": "服务器可分配的设备数量已达上限，请联系服务器管理员。",
        "conflict": "此设备的密钥已被服务器上的其他配置使用，请联系服务器管理员。",
        "rate_limited": "登记请求过于频繁，请稍后再试。",
        "busy": "服务器暂时无法完成登记，请稍后重试。",
        "server_error": "服务器暂时无法完成登记，请稍后重试。"
    ]
}

/// Runs one registration through CuvenEnroll. register may be called once per instance.
final class DeviceRegistrar: @unchecked Sendable {
    private let lock = NSLock()
    private var enroller: MobileenrollEnroller?
    private var cancelled = false
    private var started = false

    /// Derives the keys, loads or makes this device's key for the code, and registers it. A
    /// low-order server key throws before anything is sent. Cancelling throws
    /// `DeviceRegistrationError.cancelled`, even when the server answered meanwhile.
    func register(_ code: MultiDeviceCode, model: String) async throws -> (configuration: ScannedConfiguration, isNew: Bool) {
        guard start() else { throw DeviceRegistrationError.invalidResult }

        let keys = RegistrationKeys.derive(codeSecret: code.codeSecret)
        let identity = try DeviceIdentityStore.loadOrCreate(id: keys.identityID)
        guard let serverKey = Data(base64Encoded: code.peerPublicKey) else {
            throw CuvenPayloadError.field(.peerPublicKey)
        }
        let session = try RegistrationKeys.session(
            identity: identity, serverPublicKey: serverKey, enrollKey: keys.enrollKey
        )
        let request = try RegistrationRequest.json(
            code: code, relayKey: keys.relayKey, devicePublicKey: identity.publicKey.rawRepresentation,
            session: session, model: model
        )
        let reply = try await withTaskCancellationHandler {
            try await enroll(request)
        } onCancel: {
            cancel()
        }
        if isCancelled { throw DeviceRegistrationError.cancelled }
        return try RegistrationResult.configuration(
            json: reply, code: code, privateKey: identity.rawRepresentation.base64EncodedString()
        )
    }

    func cancel() {
        lock.lock()
        cancelled = true
        let enroller = self.enroller
        lock.unlock()
        enroller?.cancel()
    }

    /// The model of SPEC5 §4.2.
    @MainActor static func deviceModel() -> String {
        if ProcessInfo.processInfo.isiOSAppOnMac { return "Mac" }
        switch UIDevice.current.userInterfaceIdiom {
        case .phone: return "iPhone"
        case .pad: return "iPad"
        case .mac: return "Mac"
        case .vision: return "Vision"
        default: return "other"
        }
    }

    private var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    /// True for the first call only.
    private func start() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let first = !started
        started = true
        return first
    }

    /// Runs the blocking Go call on a global queue, off the main actor.
    private func enroll(_ request: String) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(with: self.runEnroller(request))
            }
        }
    }

    private func runEnroller(_ request: String) -> Result<Data, Error> {
        guard let enroller = MobileenrollNewEnroller() else {
            return .failure(DeviceRegistrationError.invalidResult)
        }
        lock.lock()
        self.enroller = enroller
        let cancelled = self.cancelled
        lock.unlock()
        defer {
            lock.lock()
            self.enroller = nil
            lock.unlock()
        }
        // A cancelled Enroller answers "cancelled" at once.
        if cancelled { enroller.cancel() }
        // gobind declares the string result _Nonnull, so Swift keeps the NSError
        // out-parameter instead of importing the method as throwing.
        var failure: NSError?
        let answer = enroller.enroll(request, error: &failure)
        guard failure == nil else {
            // Go refuses only a request that fails its validation.
            return .failure(DeviceRegistrationError.server(code: "protocol"))
        }
        return .success(Data(answer.utf8))
    }
}

/// The request of SPEC5 §11.3: public values and the derived keys, never the device private key.
enum RegistrationRequest {
    private struct Body: Encodable {
        let v = 1
        let host: String
        let port: Int
        let sni: String?
        let pin: String?
        let codeRelayKey: String
        let devicePublicKey: String
        let proofKey: String
        let sealKey: String
        let model: String?
    }

    static func json(code: MultiDeviceCode, relayKey: SymmetricKey, devicePublicKey: Data,
                     session: RegistrationKeys.Session, model: String) throws -> String {
        let body = Body(
            host: code.host, port: code.port, sni: code.serverName, pin: code.certificatePin,
            codeRelayKey: RegistrationKeys.base64(relayKey), devicePublicKey: devicePublicKey.base64EncodedString(),
            proofKey: RegistrationKeys.base64(session.proofKey), sealKey: RegistrationKeys.base64(session.sealKey),
            model: model.isEmpty ? nil : model
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return String(decoding: try encoder.encode(body), as: UTF8.self)
    }
}

/// Pure, tested: validates the Go result and builds what a scanned wg code builds.
enum RegistrationResult {
    private struct Wire: Decodable {
        let v: Int
        let ok: Bool
        let new: Bool?
        let name: String?
        let addresses: [String]?
        let presharedKey: String?
        let relayKey: String?
        let error: String?
    }

    /// `{"ok":false}` throws `.server(code:)`; anything malformed throws `.invalidResult`.
    static func configuration(json: Data, code: MultiDeviceCode, privateKey: String,
                              summarize: (String) throws -> String = RomeLink.coreSummary) throws
        -> (configuration: ScannedConfiguration, isNew: Bool) {
        // A 2-in-1 code: the same server's Rome link, read straight from the scanned code.
        let rome = try code.romeLink.map { try RomeLink.decode($0, summarize: summarize).summary }
        guard let result = try? JSONDecoder().decode(Wire.self, from: json), result.v == 1 else {
            throw DeviceRegistrationError.invalidResult
        }
        guard result.ok else {
            guard let failure = result.error, !failure.isEmpty else { throw DeviceRegistrationError.invalidResult }
            throw DeviceRegistrationError.server(code: failure)
        }
        guard let isNew = result.new, let name = result.name, VPNProfile.isName(name),
              let addresses = result.addresses, (1...2).contains(addresses.count),
              addresses.allSatisfy(CuvenPayload.isTunnelAddress),
              let presharedKey = result.presharedKey, CuvenPayload.isKey(presharedKey),
              let relayKey = result.relayKey, CuvenPayload.isKey(relayKey) else {
            throw DeviceRegistrationError.invalidResult
        }
        do {
            let wireGuard = try WireGuardProfile(
                tunnelAddresses: addresses, peerPublicKey: code.peerPublicKey
            ).validated()
            let server = ServerDetails(
                transport: .cuvenWG, name: name, host: code.host, altHosts: code.altHosts, port: code.port,
                serverName: code.serverName, certificatePin: code.certificatePin,
                wireGuard: wireGuard, https3: true, rome: rome
            )
            let credential = try WireGuardCredential(
                privateKey: privateKey, relayKey: relayKey, presharedKey: presharedKey, romeLink: code.romeLink
            ).encoded()
            _ = try server.defaultProfile()
            return (ScannedConfiguration(server: server, credential: credential), isNew)
        } catch {
            throw DeviceRegistrationError.invalidResult
        }
    }
}
