import CryptoKit
import Foundation
import XCTest
@testable import Cuven

/// Registering this device with a multi-device code: the keys against the Go package's vector
/// (core/cuvenenroll/testdata/vectors.json), the request, the Go result, the messages and the
/// device key store.
final class DeviceRegistrationTests: XCTestCase {
    private static let devicePrivateKey = "QEJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2A="
    private static let presharedKey = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+f4A="
    private static let relayKey = "gYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6A="
    private static let updateMessage = "服务器无法验证此设备，请更新 Cuven Solomon 后重新扫描。"

    private func vectors() throws -> [String: String] {
        let url = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "vectors", withExtension: "json"))
        let object = try JSONSerialization.jsonObject(with: Data(contentsOf: url))
        return try XCTUnwrap(object as? [String: String])
    }

    private func bytes(_ vectors: [String: String], _ key: String) throws -> Data {
        try XCTUnwrap(vectors[key].flatMap { Data(base64Encoded: $0) }, key)
    }

    /// The enroll golden code: its secret and server key are the vector's.
    private func goldenCode() throws -> MultiDeviceCode {
        guard case .multiDevice(let code) = try CuvenPayload.decodeAny(CuvenPayloadTests.enrollGolden) else {
            XCTFail("The enroll golden is not a multi-device code.")
            throw CuvenPayloadError.unsupportedKind
        }
        return code
    }

    func testKeysMatchTheGoVector() throws {
        let vector = try vectors()
        let code = RegistrationKeys.derive(codeSecret: try bytes(vector, "codeSecret"))
        XCTAssertEqual(RegistrationKeys.base64(code.relayKey), vector["codeRelayKey"])
        XCTAssertEqual(RegistrationKeys.base64(code.enrollKey), vector["enrollKey"])
        XCTAssertEqual(code.identityID, vector["identityID"])

        let device = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bytes(vector, "devicePrivateKey"))
        XCTAssertEqual(device.publicKey.rawRepresentation.base64EncodedString(), vector["devicePublicKey"])
        let serverKey = try bytes(vector, "serverPublicKey")
        let server = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverKey)
        let dh = try device.sharedSecretFromKeyAgreement(with: server).withUnsafeBytes { Data($0) }
        XCTAssertEqual(dh.base64EncodedString(), vector["dh"])

        let session = try RegistrationKeys.session(identity: device, serverPublicKey: serverKey, enrollKey: code.enrollKey)
        XCTAssertEqual(RegistrationKeys.base64(session.proofKey), vector["proofKey"])
        XCTAssertEqual(RegistrationKeys.base64(session.sealKey), vector["sealKey"])
    }

    func testRequestCarriesOnlyPublicValuesAndSessionKeys() throws {
        let vector = try vectors()
        let code = try goldenCode()
        XCTAssertEqual(code.codeSecret, try bytes(vector, "codeSecret"))
        XCTAssertEqual(code.peerPublicKey, vector["serverPublicKey"])
        let keys = RegistrationKeys.derive(codeSecret: code.codeSecret)
        let device = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bytes(vector, "devicePrivateKey"))
        let session = try RegistrationKeys.session(
            identity: device, serverPublicKey: bytes(vector, "serverPublicKey"), enrollKey: keys.enrollKey
        )
        let json = try RegistrationRequest.json(
            code: code, relayKey: keys.relayKey, devicePublicKey: device.publicKey.rawRepresentation,
            session: session, model: "iPhone"
        )
        // The request of SPEC5 §11.3, key for key.
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? NSDictionary)
        let expected: NSDictionary = [
            "v": 1, "host": "203.0.113.10", "port": 443, "sni": "relay.example.com", "pin": CuvenPayloadTests.pin,
            "codeRelayKey": "/LyLs7S/brSaCuDReokqjn89a8yNoyzhwvEokkuusNk=",
            "devicePublicKey": "ZLEBsdC+WocEvQePmJUAH8A+jp+VIvGI3RKNmEbUhGY=",
            "proofKey": "CincNzOGopAMh2Eogkcwc1fU7LqarF3NKGA03lsTeoc=",
            "sealKey": "Elr+4xUDqKrizpiv3FTa0jJPwNOH+D/LXSYifpivpZ8=", "model": "iPhone"
        ]
        XCTAssertEqual(object, expected)
        for secret in ["codeSecret", "devicePrivateKey", "enrollKey", "dh"] {
            XCTAssertFalse(json.contains(try XCTUnwrap(vector[secret])), secret)
        }
    }

    func testNewPrivateKeysAreClamped() {
        var seen = Set<Data>()
        for _ in 0..<64 {
            let raw = RegistrationKeys.newPrivateKey().rawRepresentation
            XCTAssertEqual(raw.count, 32)
            guard raw.count == 32 else { continue }
            XCTAssertEqual(raw[raw.startIndex] & 7, 0)
            XCTAssertEqual(raw[raw.startIndex + 31] & 0xC0, 0x40)
            seen.insert(raw)
        }
        XCTAssertEqual(seen.count, 64)
    }

    func testLowOrderOrInvalidServerKeyIsRefused() throws {
        let keys = RegistrationKeys.derive(codeSecret: try bytes(vectors(), "codeSecret"))
        let device = RegistrationKeys.newPrivateKey()
        // u = 0, u = 1 and a key of the wrong length.
        for server in [Data(count: 32), Data([1] + [UInt8](repeating: 0, count: 31)), Data(count: 31)] {
            XCTAssertThrowsError(
                try RegistrationKeys.session(identity: device, serverPublicKey: server, enrollKey: keys.enrollKey)
            ) { error in
                XCTAssertEqual(error as? CuvenPayloadError, .field(.peerPublicKey))
            }
        }
    }

    // MARK: The Go result

    private func result(name: String = "home.1", addresses: String = #"["10.66.66.3/32","fd66:66::3/128"]"#,
                        presharedKey: String = presharedKey, relayKey: String = relayKey) -> Data {
        Data((#"{"v":1,"ok":true,"new":true,"name":"\#(name)","addresses":\#(addresses),"#
            + #""presharedKey":"\#(presharedKey)","relayKey":"\#(relayKey)"}"#).utf8)
    }

    func testResultBuildsTheProfileOfAScannedCode() throws {
        let code = try goldenCode()
        let (configuration, isNew) = try RegistrationResult.configuration(
            json: result(), code: code, privateKey: Self.devicePrivateKey
        )
        XCTAssertTrue(isNew)
        let expected = ServerDetails(
            transport: .cuvenWG, name: "home.1", host: "203.0.113.10", port: 443, serverName: "relay.example.com",
            certificatePin: CuvenPayloadTests.pin,
            wireGuard: WireGuardProfile(
                tunnelAddresses: ["10.66.66.3/32", "fd66:66::3/128"], peerPublicKey: code.peerPublicKey
            ),
            https3: true
        )
        XCTAssertEqual(configuration.server, expected)
        XCTAssertEqual(configuration.server.title, "home.1")
        let credential = try WireGuardCredential.decode(configuration.credential)
        XCTAssertEqual(credential.privateKey, Self.devicePrivateKey)
        XCTAssertEqual(credential.relayKey, Self.relayKey)
        XCTAssertEqual(credential.presharedKey, Self.presharedKey)
        // An ordinary Cuven Solomon profile, as from a scanned wg code.
        let profile = try configuration.server.defaultProfile()
        XCTAssertTrue(profile.smartMode)
        XCTAssertTrue(configuration.server.matches(profile))

        let again = Data(String(decoding: result(), as: UTF8.self)
            .replacingOccurrences(of: #""new":true"#, with: #""new":false"#).utf8)
        XCTAssertFalse(try RegistrationResult.configuration(json: again, code: code, privateKey: Self.devicePrivateKey).isNew)
    }

    func testInvalidResultsAreRejected() throws {
        let code = try goldenCode()
        let invalid: [(String, Data)] = [
            ("one family twice", result(addresses: #"["10.66.66.3/32","10.66.66.4/32"]"#)),
            ("prefix 24", result(addresses: #"["10.66.66.3/24"]"#)),
            ("three addresses", result(addresses: #"["10.66.66.3/32","fd66:66::3/128","10.66.66.4/32"]"#)),
            ("no address", result(addresses: "[]")),
            ("non-canonical IPv6", result(addresses: #"["fd66:66:0:0::3/128"]"#)),
            ("non-canonical key", result(presharedKey: "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+f4B=")),
            ("zero key", result(relayKey: Data(count: 32).base64EncodedString())),
            ("bad name", result(name: "home 1")),
            ("empty name", result(name: "")),
            ("version 2", Data(#"{"v":2,"ok":true}"#.utf8)),
            ("not JSON", Data("ok".utf8)),
            ("failure without a code", Data(#"{"v":1,"ok":false}"#.utf8))
        ]
        for (label, json) in invalid {
            XCTAssertThrowsError(
                try RegistrationResult.configuration(json: json, code: code, privateKey: Self.devicePrivateKey), label
            ) { error in
                XCTAssertEqual(error as? DeviceRegistrationError, .invalidResult, label)
            }
        }
        let full = Data(#"{"v":1,"ok":false,"error":"full","retryAfter":0}"#.utf8)
        XCTAssertThrowsError(try RegistrationResult.configuration(json: full, code: code, privateKey: Self.devicePrivateKey)) {
            XCTAssertEqual($0 as? DeviceRegistrationError, .server(code: "full"))
        }
    }

    func testEveryCodeHasItsMessage() {
        let messages = [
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
            "server_error": "服务器暂时无法完成登记，请稍后重试。",
            "bad_proof": Self.updateMessage,
            "bad_request": Self.updateMessage,
            "protocol": Self.updateMessage,
            "unknown_code": Self.updateMessage
        ]
        for (code, message) in messages {
            XCTAssertEqual(DeviceRegistrationError.server(code: code).message, message, code)
            XCTAssertEqual(DeviceRegistrationError.server(code: code).localizedDescription, message, code)
        }
        XCTAssertEqual(DeviceRegistrationError.invalidResult.message, Self.updateMessage)
    }

    func testPhaseReportsWhetherItRuns() {
        XCTAssertTrue(DeviceRegistrationPhase.registering(codeName: nil).isRunning)
        XCTAssertTrue(DeviceRegistrationPhase.registering(codeName: "home").isRunning)
        XCTAssertFalse(DeviceRegistrationPhase.registered(device: "home.1", unchanged: false).isRunning)
        XCTAssertFalse(DeviceRegistrationPhase.failed(message: "x").isRunning)
        XCTAssertFalse(DeviceRegistrationPhase.cancelled.isRunning)
        let shown = RedactionPolicy(captured: false)
        XCTAssertEqual(DeviceRegistrationPhase.registering(codeName: "home").title(shown), "正在登记到 home…")
        XCTAssertEqual(DeviceRegistrationPhase.registered(device: "home.1", unchanged: true).title(shown),
                       "此设备已登记为 home.1")
    }

    func testIdentityStoreKeepsOneKeyPerCode() throws {
        // The tests run inside the Cuven app, so they use their own service and never touch this
        // device's real keys.
        let service = "dev.cuven.vpn.tests.\(UUID().uuidString)"
        let id = "000f91a9efc970214819ce277d99ffd7"
        defer { try? DeviceIdentityStore.removeAll(service: service) }
        let first: Curve25519.KeyAgreement.PrivateKey
        do {
            first = try DeviceIdentityStore.loadOrCreate(id: id, service: service)
        } catch CredentialError.keychain(let status) {
            throw XCTSkip("The test host has no keychain access (\(status)).")
        }
        XCTAssertEqual(try DeviceIdentityStore.loadOrCreate(id: id, service: service).rawRepresentation, first.rawRepresentation)
        let other = try DeviceIdentityStore.loadOrCreate(id: "another-code", service: service)
        XCTAssertNotEqual(other.rawRepresentation, first.rawRepresentation)

        try DeviceIdentityStore.removeAll(service: service)
        let fresh = try DeviceIdentityStore.loadOrCreate(id: id, service: service)
        XCTAssertNotEqual(fresh.rawRepresentation, first.rawRepresentation)
    }
}
