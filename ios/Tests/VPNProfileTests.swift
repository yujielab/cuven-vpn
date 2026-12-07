import Foundation
import NetworkExtension
import XCTest
@testable import Cuven

final class VPNProfileTests: XCTestCase {
    func testHY2ImportPreservesPercentEncodedCredentialsAndIPv6() throws {
        let result = try VPNProfile.importURI("hy2://alice:pa%40ss%3Aword@[2001:db8::1]:8443/?sni=edge.example.com")
        XCTAssertEqual(result.profile.transport, .hy2)
        XCTAssertEqual(result.profile.endpoint, "[2001:db8::1]:8443")
        XCTAssertEqual(result.profile.serverName, "edge.example.com")
        XCTAssertEqual(result.credential, "alice:pa@ss:word")
    }

    func testHY2ImportRejectsUnsupportedSecuritySettings() {
        XCTAssertThrowsError(try VPNProfile.importURI("hy2://key@edge.example.com?insecure=1"))
        XCTAssertThrowsError(try VPNProfile.importURI("hy2://key@edge.example.com?obfs=salamander"))
        XCTAssertThrowsError(try VPNProfile.importURI("hy2://a%0Ab@edge.example.com"))
    }

    func testHighSecurityRequiresAnIPButAllowsASeparateTLSName() throws {
        XCTAssertThrowsError(try VPNProfile(host: "edge.example.com", highSecurity: true))
        let profile = try VPNProfile(
            host: "2001:db8::1", serverName: "edge.example.com", highSecurity: true
        )
        let decoded = try VPNProfile.decode(JSONEncoder().encode(profile))
        XCTAssertTrue(decoded.highSecurity)
        XCTAssertEqual(decoded.serverName, "edge.example.com")
    }

    func testLegacyProfileLoadsWithHighSecurityOff() throws {
        let profile = try VPNProfile(host: "edge.example.com")
        let data = try JSONEncoder().encode(profile)
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        fields.removeValue(forKey: "highSecurity")
        fields.removeValue(forKey: "https3Camouflage")
        fields.removeValue(forKey: "encryptedDNS")
        let previous = try JSONSerialization.data(withJSONObject: fields)
        XCTAssertEqual(try VPNProfile.decode(previous), profile)
    }

    func testEncryptedDNSRequiresHTTPSAndLiteralBootstrap() throws {
        let url = try XCTUnwrap(URL(string: "https://resolver.example.com/dns-query"))
        let dns = try EncryptedDNSProfile(url: url, bootstrapServers: ["203.0.113.1"]).validated()
        let profile = try VPNProfile(host: "203.0.113.2", highSecurity: true, encryptedDNS: dns)
        XCTAssertEqual(try VPNProfile.decode(JSONEncoder().encode(profile)).encryptedDNS, dns)
        XCTAssertThrowsError(try EncryptedDNSProfile(url: url, bootstrapServers: ["resolver.example.com"]).validated())
        let http = try XCTUnwrap(URL(string: "http://resolver.example.com/dns-query"))
        XCTAssertThrowsError(try EncryptedDNSProfile(url: http, bootstrapServers: ["203.0.113.1"]).validated())
    }

    func testHTTPS3CarrierIsCuvenWGOnlyAndStaysInEveryMode() throws {
        let key = Data(repeating: 1, count: 32).base64EncodedString()
        let peer = try WireGuardProfile(tunnelAddresses: ["10.66.0.2/32"], peerPublicKey: key).validated()
        // A Cuven WG code requires the carrier, so it no longer depends on high-security mode.
        let plain = try VPNProfile(host: "203.0.113.2", transport: .cuvenWG, wireGuard: peer, https3Camouflage: true)
        let raw = try VPNProfile(host: "203.0.113.2", transport: .cuvenWG, wireGuard: peer)
        let high = try VPNProfile(
            host: "203.0.113.2", transport: .cuvenWG, wireGuard: peer,
            serverName: "edge.example.com", highSecurity: true, https3Camouflage: true
        )
        let hy2 = try VPNProfile(host: "203.0.113.2", highSecurity: true, https3Camouflage: true)
        XCTAssertTrue(plain.https3Camouflage)
        XCTAssertFalse(plain.strict)
        XCTAssertEqual(try VPNProfile.decode(JSONEncoder().encode(plain)), plain)
        XCTAssertFalse(raw.https3Camouflage)
        XCTAssertFalse(hy2.https3Camouflage)
        let decoded = try VPNProfile.decode(JSONEncoder().encode(high))
        XCTAssertTrue(decoded.https3Camouflage)
        XCTAssertEqual(decoded.serverName, "edge.example.com")
    }

    func testProfileNameIsOptionalAndValidated() throws {
        let named = try VPNProfile(host: "203.0.113.2", name: "home-1.vpn_A")
        XCTAssertEqual(try VPNProfile.decode(JSONEncoder().encode(named)).name, "home-1.vpn_A")
        for bad in ["", "my vpn", String(repeating: "a", count: 33), "名称"] {
            XCTAssertThrowsError(try VPNProfile(host: "203.0.113.2", name: bad), bad)
        }
        // Profiles without a name, including those saved before names existed, have no key.
        let data = try JSONEncoder().encode(VPNProfile(host: "203.0.113.2"))
        let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertNil(fields["name"])
        XCTAssertNil(try VPNProfile.decode(data).name)
    }

    func testWireGuardProfileAndCredentialValidation() throws {
        let publicKey = Data(repeating: 1, count: 32).base64EncodedString()
        let relayKey = Data(repeating: 2, count: 32).base64EncodedString()
        let wireGuard = try WireGuardProfile(
            tunnelAddresses: ["10.66.0.2/32", "fd00::2/128"], peerPublicKey: publicKey
        ).validated()
        let profile = try VPNProfile(
            host: "edge.example.com", transport: .cuvenWG, wireGuard: wireGuard,
            port: 51821, customDNSServers: ["9.9.9.9"], useCustomDNS: true,
            autoConnect: .wifi, requirePostQuantum: true, blockLAN: true, preventBypass: true
        )
        let roundTrip = try VPNProfile.decode(JSONEncoder().encode(profile))
        XCTAssertEqual(profile, roundTrip)
        XCTAssertFalse(roundTrip.requirePostQuantum)
        XCTAssertEqual(roundTrip.dnsServers, ["9.9.9.9"])

        let credentials = WireGuardCredential(privateKey: publicKey, relayKey: relayKey, presharedKey: nil)
        XCTAssertEqual(try WireGuardCredential.decode(credentials.encoded()).relayKey, relayKey)
        XCTAssertThrowsError(try WireGuardProfile(
            tunnelAddresses: ["10.66.0.2/32", "10.66.0.3/32"], peerPublicKey: publicKey
        ).validated())
    }

    /// TunnelCrack LocalNet: the saved routing follows LocalNetworkGuard's verdict, local traffic
    /// through the tunnel on a routable LAN.
    func testRoutingFollowsTheVerdict() throws {
        // The opt-in path: the user allowed the local network.
        let profile = try VPNProfile(host: "203.0.113.2", transport: .hy2, blockLAN: false)
        XCTAssertTrue(TunnelRoutingPolicy(profiles: [profile]).excludeLocalNetworks)
        let guarded = TunnelRoutingPolicy(profiles: [profile], localNetwork: .block)
        XCTAssertTrue(guarded.includeAllNetworks)
        XCTAssertFalse(guarded.excludeLocalNetworks)
        XCTAssertTrue(guarded.satisfies(profile))
        XCTAssertTrue(TunnelRoutingPolicy(profiles: [profile], localNetwork: .unknown).excludeLocalNetworks)
    }

    /// A profile saved under the old default that allowed the local network moves to the new one; a
    /// profile saved under the new default keeps the user's choice; one that blocked keeps blocking.
    func testLocalNetworkDefaultMigration() throws {
        let old = try VPNProfile(host: "203.0.113.2", transport: .hy2, blockLAN: false, localNetworkDefault: 1)
        var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(old)) as? [String: Any] ?? [:]
        json.removeValue(forKey: "localNetworkDefault")
        let saved = try VPNProfile.decode(JSONSerialization.data(withJSONObject: json))
        XCTAssertEqual(saved.localNetworkDefault, 1, "a profile without the key was saved under the old default")
        let migrated = try XCTUnwrap(try saved.migratingLocalNetworkDefault())
        XCTAssertTrue(migrated.blockLAN)
        XCTAssertEqual(migrated.localNetworkDefault, VPNProfile.currentLocalNetworkDefault)
        XCTAssertFalse(TunnelRoutingPolicy(profiles: [migrated]).excludeLocalNetworks)
        XCTAssertNil(try migrated.migratingLocalNetworkDefault())
        let chosen = try VPNProfile(host: "203.0.113.2", transport: .hy2, blockLAN: false)
        XCTAssertNil(try chosen.migratingLocalNetworkDefault(), "allowed under the new default: the user's choice")
        XCTAssertEqual(try VPNProfile.decode(JSONEncoder().encode(chosen)).localNetworkDefault, 2)
        let blocking = try VPNProfile(host: "203.0.113.2", transport: .hy2, blockLAN: true, localNetworkDefault: 1)
        XCTAssertNil(try blocking.migratingLocalNetworkDefault())
    }

    /// Intended default change (TunnelCrack LocalNet): new profiles block the local network, so
    /// excludeLocalNetworks is off; LAN access is the user's opt-in.
    func testNewProfilesPreventBypassByDefault() throws {
        let profile = try VPNProfile(host: "203.0.113.2", transport: .hy2)
        XCTAssertTrue(profile.preventBypass)
        XCTAssertTrue(profile.blockLAN)
        XCTAssertEqual(profile.localNetworkDefault, VPNProfile.currentLocalNetworkDefault)
        XCTAssertFalse(profile.smartMode)
        XCTAssertFalse(profile.strict)
        let routing = TunnelRoutingPolicy(profiles: [profile])
        XCTAssertTrue(routing.includeAllNetworks)
        XCTAssertFalse(routing.enforceRoutes)
        XCTAssertFalse(routing.excludeLocalNetworks)
        XCTAssertFalse(routing.includeSystemServices)
        XCTAssertFalse(routing.includeDeviceCommunication)
        XCTAssertTrue(routing.satisfies(profile))
    }

    func testAlwaysOnIsSavedAndOffInOlderProfiles() throws {
        XCTAssertFalse(try VPNProfile(host: "203.0.113.2").alwaysOn)
        let profile = try VPNProfile(host: "203.0.113.2", alwaysOn: true)
        let data = try JSONEncoder().encode(profile)
        let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(fields["alwaysOn"] as? Bool, true)
        let decoded = try VPNProfile.decode(data)
        XCTAssertTrue(decoded.alwaysOn)
        XCTAssertEqual(decoded, profile)

        // Profiles saved before the switch existed have no key and keep their behaviour.
        var older = fields
        older.removeValue(forKey: "alwaysOn")
        let legacy = try VPNProfile.decode(JSONSerialization.data(withJSONObject: older))
        XCTAssertFalse(legacy.alwaysOn)
        XCTAssertEqual(legacy, try profile.withAlwaysOn(false))
    }

    func testAlwaysOnForcesAllNetworkRoutingAndKeepsTheOtherSwitches() throws {
        let profile = try VPNProfile(
            host: "203.0.113.2", autoConnect: .wifi, blockLAN: true, preventBypass: false, alwaysOn: true
        )
        XCTAssertFalse(profile.preventBypass)
        XCTAssertTrue(profile.preventsBypass)
        XCTAssertTrue(profile.connectsOnDemand)
        let routing = TunnelRoutingPolicy(profiles: [profile])
        XCTAssertTrue(routing.includeAllNetworks)
        XCTAssertTrue(routing.satisfies(profile))
        // The extension refuses an always-on profile saved without all-network routing.
        let enforcedRoutesOnly = TunnelRoutingPolicy(
            includeAllNetworks: false, enforceRoutes: true, excludeLocalNetworks: false, includeSystemServices: false
        )
        XCTAssertFalse(enforcedRoutesOnly.satisfies(profile))

        let off = try profile.withAlwaysOn(false)
        XCTAssertFalse(off.alwaysOn)
        XCTAssertFalse(off.preventsBypass)
        XCTAssertEqual(off.autoConnect, .wifi)
        XCTAssertTrue(off.blockLAN)
        XCTAssertFalse(TunnelRoutingPolicy(profiles: [off]).includeAllNetworks)
        XCTAssertEqual(try off.withAlwaysOn(true), profile)
    }

    func testOnDemandRulesFollowAlwaysOnThenAutoConnect() throws {
        func rules(_ autoConnect: AutoConnect, alwaysOn: Bool) throws -> [NEOnDemandRule] {
            try VPNProfile(host: "203.0.113.2", autoConnect: autoConnect, alwaysOn: alwaysOn).onDemandRules
        }
        // Always-on connects on every network, whatever auto-connect is set to.
        for mode in AutoConnect.allCases {
            let always = try rules(mode, alwaysOn: true)
            XCTAssertEqual(always.count, 1, mode.rawValue)
            let connect = try XCTUnwrap(always.first as? NEOnDemandRuleConnect, mode.rawValue)
            XCTAssertEqual(connect.interfaceTypeMatch, NEOnDemandRuleInterfaceType.any, mode.rawValue)
        }

        XCTAssertFalse(try VPNProfile(host: "203.0.113.2").connectsOnDemand)
        XCTAssertTrue(try rules(.off, alwaysOn: false).isEmpty)

        let all = try rules(.all, alwaysOn: false)
        XCTAssertEqual(all.count, 1)
        XCTAssertEqual((all.first as? NEOnDemandRuleConnect)?.interfaceTypeMatch, NEOnDemandRuleInterfaceType.any)

        for (mode, interface) in [
            (AutoConnect.wifi, NEOnDemandRuleInterfaceType.wiFi), (AutoConnect.cellular, NEOnDemandRuleInterfaceType.cellular)
        ] {
            let selected = try rules(mode, alwaysOn: false)
            XCTAssertEqual(selected.count, 2, mode.rawValue)
            XCTAssertEqual((selected.first as? NEOnDemandRuleConnect)?.interfaceTypeMatch, interface, mode.rawValue)
            let disconnect = try XCTUnwrap(selected.last as? NEOnDemandRuleDisconnect, mode.rawValue)
            XCTAssertEqual(disconnect.interfaceTypeMatch, NEOnDemandRuleInterfaceType.any, mode.rawValue)
        }
    }

    func testScannedProfilesStartAlwaysOnAndAlternatesFollowThePrimary() throws {
        let scanned = try ScannedConfiguration.parse("hy2://secret@203.0.113.2:443/?sni=edge.example.com")
        let fresh = try scanned.server.defaultProfile()
        XCTAssertTrue(fresh.alwaysOn)
        XCTAssertTrue(fresh.preventsBypass)

        let primary = try VPNProfile(host: "203.0.113.3", transport: .cuvenWG, wireGuard: Self.peer(), port: 443)
        XCTAssertFalse(try fresh.withSwitches(of: primary).alwaysOn)
        XCTAssertTrue(try fresh.withSwitches(of: primary.withAlwaysOn(true)).alwaysOn)
    }

    // MARK: Obfuscation level (SPEC4 §8.1)

    func testObfuscationLevelDefaultsToBalancedAndRoundTrips() throws {
        let fresh = try VPNProfile(host: "203.0.113.2")
        XCTAssertEqual(fresh.obfuscationLevel, .balanced)
        // Smart mode does not force a level.
        let smart = try VPNProfile(host: "203.0.113.2", smartMode: true, obfuscationLevel: .off)
        XCTAssertEqual(smart.obfuscationLevel, .off)

        for level in ObfuscationLevel.allCases {
            let profile = try VPNProfile(host: "203.0.113.2", alwaysOn: true, obfuscationLevel: level)
            let data = try JSONEncoder().encode(profile)
            let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual(fields["obfuscationLevel"] as? String, level.rawValue)
            XCTAssertEqual(try VPNProfile.decode(data), profile)
            // 始终开启 keeps the level.
            XCTAssertEqual(try profile.withAlwaysOn(false).obfuscationLevel, level)
        }
        XCTAssertEqual(ObfuscationLevel.allCases.map(\.coreValue), [0, 1, 2])
        XCTAssertEqual(ObfuscationLevel.allCases.map(\.title), ["关闭", "平衡", "强"])
    }

    func testObfuscationLevelMissingOrUnknownLoadsAsBalanced() throws {
        let profile = try VPNProfile(host: "203.0.113.2", obfuscationLevel: .strong)
        var fields = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(profile)) as? [String: Any]
        )
        fields.removeValue(forKey: "obfuscationLevel")
        let older = try VPNProfile.decode(JSONSerialization.data(withJSONObject: fields))
        XCTAssertEqual(older.obfuscationLevel, .balanced)

        for value: Any in ["paranoid", 2, NSNull()] {
            fields["obfuscationLevel"] = value
            let unknown = try VPNProfile.decode(JSONSerialization.data(withJSONObject: fields))
            XCTAssertEqual(unknown.obfuscationLevel, .balanced, "\(value)")
        }
    }

    func testAlternateInheritsTheObfuscationLevel() throws {
        let alternate = try VPNProfile(host: "203.0.113.2", obfuscationLevel: .balanced)
        let primary = try VPNProfile(
            host: "203.0.113.3", transport: .cuvenWG, wireGuard: Self.peer(), port: 443, obfuscationLevel: .strong
        )
        XCTAssertEqual(try alternate.withSwitches(of: primary).obfuscationLevel, .strong)
        let off = try VPNProfile(
            host: "203.0.113.3", transport: .cuvenWG, wireGuard: Self.peer(), port: 443, obfuscationLevel: .off
        )
        XCTAssertEqual(try alternate.withSwitches(of: off).obfuscationLevel, .off)
    }

    // MARK: Transport preference (SPEC8-transport §3)

    func testTransportPreferenceDefaultsToAutoAndRoundTrips() throws {
        let fresh = try Self.cuvenHTTPS3()
        XCTAssertEqual(fresh.transportPreference, .auto)
        XCTAssertEqual(try VPNProfile(host: "203.0.113.2").transportPreference, .auto)
        // Smart mode does not force a preference.
        let smart = try Self.cuvenHTTPS3(smartMode: true, transportPreference: .https3Only)
        XCTAssertEqual(smart.transportPreference, .https3Only)

        for preference in TransportPreference.allCases {
            let profile = try Self.cuvenHTTPS3(alwaysOn: true, transportPreference: preference)
            let data = try JSONEncoder().encode(profile)
            let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual(fields["transportPreference"] as? String, preference.rawValue)
            XCTAssertEqual(try VPNProfile.decode(data), profile)
            // 始终开启 keeps the preference.
            XCTAssertEqual(try profile.withAlwaysOn(false).transportPreference, preference)
        }
        XCTAssertEqual(TransportPreference.allCases.map(\.rawValue), ["auto", "preferTCP", "https3Only"])
        XCTAssertEqual(TransportPreference.allCases.map(\.coreValue), [0, 1, 2])
        XCTAssertEqual(TransportPreference.allCases.map(\.title), ["自动", "优先 TCP", "仅 HTTPS/3"])
        XCTAssertEqual(TransportPreference.allCases.map(\.detail), [
            "先用 HTTPS/3；检测到运营商限速或阻断时自动测速，TCP 明显更快才切换。",
            "先用 TCP 443，TCP 不通时才用 HTTPS/3。",
            "从不改用 TCP。",
        ])
    }

    func testTransportPreferenceMissingOrUnknownLoadsAsAuto() throws {
        let profile = try Self.cuvenHTTPS3(transportPreference: .preferTCP)
        var fields = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(profile)) as? [String: Any]
        )
        fields.removeValue(forKey: "transportPreference")
        let older = try VPNProfile.decode(JSONSerialization.data(withJSONObject: fields))
        XCTAssertEqual(older.transportPreference, .auto)
        XCTAssertEqual(older.obfuscationLevel, profile.obfuscationLevel)

        for value: Any in ["tcp", 1, NSNull()] {
            fields["transportPreference"] = value
            let unknown = try VPNProfile.decode(JSONSerialization.data(withJSONObject: fields))
            XCTAssertEqual(unknown.transportPreference, .auto, "\(value)")
        }
    }

    func testTransportPreferenceFollowsOnlyTheSameProtocol() throws {
        // A Hysteria 2 alternate keeps its own value, and so does a Cuven Solomon alternate of a
        // Hysteria 2 primary: only Cuven Solomon over HTTPS/3 has the setting.
        let hy2 = try VPNProfile(host: "203.0.113.2")
        let cuven = try Self.cuvenHTTPS3(transportPreference: .preferTCP)
        XCTAssertEqual(try hy2.withSwitches(of: cuven).transportPreference, .auto)
        XCTAssertEqual(try cuven.withSwitches(of: hy2).transportPreference, .preferTCP)
        // Settings of the same protocol carry it.
        let other = try Self.cuvenHTTPS3(transportPreference: .https3Only)
        XCTAssertEqual(try cuven.withSwitches(of: other).transportPreference, .https3Only)
    }

    func testOnlyPreferTCPMakesTCPTheExpectedCarrier() throws {
        // The TCP carrier notice is for a fallback; under 优先 TCP the user chose TCP.
        XCTAssertEqual(try TransportPreference.allCases.map { try Self.cuvenHTTPS3(transportPreference: $0).prefersTCPCarrier },
                       [false, true, false])
        XCTAssertFalse(try VPNProfile(host: "203.0.113.2").prefersTCPCarrier)
    }

    func testSmartModeForcesTheStrictestSettings() throws {
        XCTAssertThrowsError(try VPNProfile(host: "edge.example.com", smartMode: true))
        let hy2 = try VPNProfile(
            host: "203.0.113.2", serverName: "edge.example.com", preventBypass: false,
            smartMode: true, experimentalShaping: true
        )
        XCTAssertTrue(hy2.strict)
        XCTAssertTrue(hy2.requirePostQuantum)
        XCTAssertTrue(hy2.blocksLAN)
        XCTAssertTrue(hy2.preventsBypass)
        XCTAssertFalse(hy2.https3Camouflage)
        XCTAssertFalse(hy2.experimentalShaping)

        let wg = try VPNProfile(
            host: "203.0.113.3", transport: .cuvenWG, wireGuard: Self.peer(), port: 443,
            serverName: "relay.example.com", smartMode: true, experimentalShaping: true
        )
        XCTAssertTrue(wg.https3Camouflage)
        XCTAssertTrue(wg.experimentalShaping)
        XCTAssertFalse(wg.requirePostQuantum)
        XCTAssertEqual(try VPNProfile.decode(JSONEncoder().encode(wg)), wg)

        let plainWG = try VPNProfile(
            host: "203.0.113.3", transport: .cuvenWG, wireGuard: Self.peer(), experimentalShaping: true
        )
        XCTAssertFalse(plainWG.experimentalShaping)
        XCTAssertFalse(plainWG.https3Camouflage)

        let routing = TunnelRoutingPolicy(profiles: [wg])
        XCTAssertTrue(routing.includeAllNetworks)
        XCTAssertFalse(routing.excludeLocalNetworks)
        XCTAssertTrue(routing.includeSystemServices)
        XCTAssertTrue(routing.includeDeviceCommunication, "AirPlay, CarPlay and device traffic too (F7)")
        XCTAssertTrue(routing.satisfies(wg))
    }

    func testCertificatePinIsNormalisedAndValidated() throws {
        let pin = Array(repeating: "AB", count: 32).joined(separator: ":")
        let normalised = String(repeating: "ab", count: 32)
        XCTAssertEqual(try VPNProfile(host: "203.0.113.2", certificatePin: pin).certificatePin, normalised)
        XCTAssertNil(try VPNProfile(host: "203.0.113.2", certificatePin: " ").certificatePin)
        XCTAssertThrowsError(try VPNProfile(host: "203.0.113.2", certificatePin: String(repeating: "a", count: 62)))
        XCTAssertThrowsError(try VPNProfile(host: "203.0.113.2", certificatePin: String(repeating: "g", count: 64)))

        // Cuven WG uses the pin only with the HTTPS/3 carrier.
        let raw = try VPNProfile(host: "203.0.113.3", transport: .cuvenWG, wireGuard: Self.peer(), certificatePin: pin)
        XCTAssertNil(raw.certificatePin)
        let https3 = try VPNProfile(
            host: "203.0.113.3", transport: .cuvenWG, wireGuard: Self.peer(), serverName: "relay.example.com",
            highSecurity: true, https3Camouflage: true, certificatePin: pin
        )
        XCTAssertEqual(https3.certificatePin, normalised)
        XCTAssertEqual(try VPNProfile.decode(JSONEncoder().encode(https3)), https3)
    }

    func testHY2ImportAcceptsCertificatePin() throws {
        let pin = Array(repeating: "0F", count: 32).joined(separator: ":")
        let result = try VPNProfile.importURI(
            "hysteria2://secret@203.0.113.2:8443/?sni=edge.example.com&pinSHA256=\(pin)"
        )
        XCTAssertEqual(result.profile.certificatePin, String(repeating: "0f", count: 32))
        XCTAssertEqual(result.profile.serverName, "edge.example.com")
        XCTAssertEqual(result.credential, "secret")
        XCTAssertThrowsError(try VPNProfile.importURI("hy2://secret@203.0.113.2/?pinSHA256=abcd"))
        XCTAssertThrowsError(try VPNProfile.importURI("hy2://secret@203.0.113.2/?pinSHA256="))
        XCTAssertThrowsError(try VPNProfile.importURI("hy2://secret@203.0.113.2/?pinSHA256=\(pin)&pinSHA256=\(pin)"))
        XCTAssertThrowsError(try VPNProfile.importURI("hy2://secret@203.0.113.2/?pinSHA256=\(pin)&insecure=1"))
    }

    func testProfilesSavedBeforeSmartModeLoad() throws {
        let profile = try VPNProfile(host: "203.0.113.2", certificatePin: String(repeating: "1", count: 64))
        let data = try JSONEncoder().encode(profile)
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        fields.removeValue(forKey: "smartMode")
        fields.removeValue(forKey: "certificatePin")
        fields.removeValue(forKey: "experimentalShaping")
        let decoded = try VPNProfile.decode(JSONSerialization.data(withJSONObject: fields))
        XCTAssertFalse(decoded.smartMode)
        XCTAssertNil(decoded.certificatePin)
        XCTAssertFalse(decoded.experimentalShaping)
        XCTAssertEqual(decoded.host, profile.host)
        XCTAssertEqual(decoded.preventBypass, profile.preventBypass)
    }

    func testRemovedSettingsAreDetected() throws {
        let profile = try VPNProfile(host: "203.0.113.2")
        let current = try JSONEncoder().encode(profile)
        XCTAssertFalse(VPNProfile.containsRemovedSettings(current))
        var fields = try XCTUnwrap(JSONSerialization.jsonObject(with: current) as? [String: Any])
        fields["blockAppUDP"] = true
        let legacy = try JSONSerialization.data(withJSONObject: fields)
        XCTAssertTrue(VPNProfile.containsRemovedSettings(legacy))
        XCTAssertEqual(try VPNProfile.decode(legacy), profile)
        XCTAssertFalse(VPNProfile.containsRemovedSettings(Data("not json".utf8)))
    }

    func testFallbackPairsSmartModeOnlyWithSmartMode() throws {
        let normalHY2 = try VPNProfile(host: "203.0.113.2")
        let normalWG = try VPNProfile(host: "203.0.113.3", transport: .cuvenWG, wireGuard: Self.peer(), port: 51821)
        let smartHY2 = try VPNProfile(host: "203.0.113.2", smartMode: true)
        let smartWG = try VPNProfile(
            host: "203.0.113.3", transport: .cuvenWG, wireGuard: Self.peer(), port: 443, smartMode: true
        )
        let highHY2 = try VPNProfile(host: "203.0.113.2", highSecurity: true)
        let strictPQ = try VPNProfile(host: "203.0.113.2", requirePostQuantum: true)
        XCTAssertTrue(normalHY2.allowsFallback(to: normalWG))
        XCTAssertTrue(normalWG.allowsFallback(to: normalHY2))
        XCTAssertTrue(smartHY2.allowsFallback(to: smartWG))
        XCTAssertTrue(smartWG.allowsFallback(to: smartHY2))
        XCTAssertFalse(smartHY2.allowsFallback(to: normalWG))
        XCTAssertFalse(normalHY2.allowsFallback(to: smartWG))
        XCTAssertFalse(highHY2.allowsFallback(to: normalWG))
        XCTAssertFalse(normalWG.allowsFallback(to: highHY2))
        XCTAssertFalse(strictPQ.allowsFallback(to: normalWG))
        XCTAssertFalse(normalHY2.allowsFallback(to: normalHY2))
    }

    func testRoutingPolicyUsesTheStricterOfBothProfiles() throws {
        let open = try VPNProfile(host: "203.0.113.2", blockLAN: false, preventBypass: false)
        let blocking = try VPNProfile(
            host: "203.0.113.3", transport: .cuvenWG, wireGuard: Self.peer(), port: 51821,
            blockLAN: true, preventBypass: false
        )
        let openOnly = TunnelRoutingPolicy(profiles: [open])
        XCTAssertFalse(openOnly.includeAllNetworks)
        XCTAssertFalse(openOnly.enforceRoutes)
        XCTAssertFalse(openOnly.satisfies(blocking))

        let combined = TunnelRoutingPolicy(profiles: [open, blocking])
        XCTAssertFalse(combined.includeAllNetworks)
        XCTAssertTrue(combined.enforceRoutes)
        XCTAssertFalse(combined.excludeLocalNetworks)
        XCTAssertTrue(combined.satisfies(open))
        XCTAssertTrue(combined.satisfies(blocking))

        let bypass = try VPNProfile(host: "203.0.113.4", blockLAN: false)
        let all = TunnelRoutingPolicy(profiles: [open, bypass, blocking])
        XCTAssertTrue(all.includeAllNetworks)
        XCTAssertFalse(all.enforceRoutes)
        XCTAssertFalse(all.excludeLocalNetworks)
        XCTAssertFalse(all.includeSystemServices)
        XCTAssertTrue(all.satisfies(blocking))
        XCTAssertFalse(TunnelRoutingPolicy(profiles: [open]).satisfies(bypass))

        let smart = try VPNProfile(host: "203.0.113.2", smartMode: true)
        XCTAssertFalse(all.satisfies(smart))
        XCTAssertTrue(TunnelRoutingPolicy(profiles: [open, smart]).satisfies(smart))
    }

    func testStrictProfilesUseHTTPSDNS() throws {
        let smart = try TunnelNetworkPlan(profile: VPNProfile(host: "203.0.113.2", smartMode: true))
        XCTAssertEqual(smart.dnsOverHTTPSURL?.absoluteString, TunnelNetworkPlan.cloudflareDNSOverHTTPS)
        XCTAssertEqual(smart.dnsServers, TunnelNetworkPlan.cloudflareDNSServers)

        let url = try XCTUnwrap(URL(string: "https://resolver.example.com/dns-query"))
        let resolver = try EncryptedDNSProfile(url: url, bootstrapServers: ["203.0.113.53"]).validated()
        let custom = try TunnelNetworkPlan(
            profile: VPNProfile(host: "203.0.113.2", encryptedDNS: resolver, smartMode: true)
        )
        XCTAssertEqual(custom.dnsOverHTTPSURL, url)
        XCTAssertEqual(custom.dnsServers, ["203.0.113.53"])

        let high = try TunnelNetworkPlan(profile: VPNProfile(host: "203.0.113.2", highSecurity: true))
        XCTAssertNotNil(high.dnsOverHTTPSURL)

        let normal = try TunnelNetworkPlan(profile: VPNProfile(host: "203.0.113.2"))
        XCTAssertNil(normal.dnsOverHTTPSURL)
        XCTAssertEqual(normal.dnsServers, VPNProfile.defaultDNSServers)
    }

    func testPlaceholderAddressesAreRandomPerPlan() throws {
        let profile = try VPNProfile(host: "203.0.113.2")
        var generator = SplitMix64(seed: 1)
        let first = try TunnelNetworkPlan(profile: profile, using: &generator)
        let second = try TunnelNetworkPlan(profile: profile, using: &generator)
        XCTAssertNotEqual(first.interfaceIPv6, second.interfaceIPv6)
        for plan in [first, second] {
            let octets = plan.interfaceIPv4.host.split(separator: ".").compactMap { UInt8($0) }
            XCTAssertEqual(octets.count, 4)
            XCTAssertEqual(octets.first, 198)
            XCTAssertTrue((18...19).contains(octets[1]))
            XCTAssertTrue((1...254).contains(octets[3]))
            XCTAssertEqual(plan.interfaceIPv4.prefix, 32)
            XCTAssertTrue(VPNProfile.isIP(plan.interfaceIPv6.host))
            XCTAssertTrue(plan.interfaceIPv6.host.hasPrefix("fd"))
            XCTAssertEqual(plan.interfaceIPv6.prefix, 128)
            XCTAssertEqual(plan.ipv4, plan.interfaceIPv4)
            XCTAssertEqual(plan.ipv6, plan.interfaceIPv6)
        }

        var hosts = Set<String>()
        for _ in 0..<8 {
            hosts.insert(try TunnelNetworkPlan(profile: profile).interfaceIPv4.host)
        }
        XCTAssertGreaterThan(hosts.count, 1)

        // A single-stack Cuven WG tunnel still routes the other family to a placeholder.
        let wg = try VPNProfile(host: "203.0.113.3", transport: .cuvenWG, wireGuard: Self.peer(), port: 51821)
        let plan = try TunnelNetworkPlan(profile: wg, using: &generator)
        XCTAssertEqual(plan.ipv4?.host, "10.66.0.2")
        XCTAssertEqual(plan.interfaceIPv4.host, "10.66.0.2")
        XCTAssertNil(plan.ipv6)
        XCTAssertTrue(plan.interfaceIPv6.host.hasPrefix("fd"))
        XCTAssertEqual(plan.dnsServers, ["1.1.1.1"])
    }

    func testAdaptiveSelectorStoresDecayedCountsOnly() throws {
        let suite = "dev.cuven.vpn.tests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let selector = AdaptiveTransportSelector(defaults: defaults)
        selector.record(success: true, for: .hy2)
        selector.record(success: true, for: .hy2)
        selector.record(success: false, for: .cuvenWG)

        let reloaded = AdaptiveTransportSelector(defaults: defaults)
        let hy2 = reloaded.outcomes(for: .hy2)
        XCTAssertEqual(hy2.successes, (0.9 + 1) * 0.9, accuracy: 1e-9)
        XCTAssertEqual(hy2.failures, 0, accuracy: 1e-9)
        let wg = reloaded.outcomes(for: .cuvenWG)
        XCTAssertEqual(wg.successes, 0, accuracy: 1e-9)
        XCTAssertEqual(wg.failures, 1, accuracy: 1e-9)

        let stored = try XCTUnwrap(defaults.dictionary(forKey: AdaptiveTransportSelector.storageKey))
        XCTAssertEqual(Set(stored.keys), Set(VPNTransport.allCases.map(\.rawValue)))
        for value in stored.values {
            XCTAssertEqual((value as? [Double])?.count, 2)
        }

        for _ in 0..<100 { selector.record(success: true, for: .hy2) }
        XCTAssertLessThanOrEqual(selector.outcomes(for: .hy2).successes, AdaptiveTransportSelector.maximumCount)
        XCTAssertLessThan(selector.outcomes(for: .cuvenWG).failures, 0.01)
    }

    func testAdaptiveSelectorPrefersTheTransportThatWorks() throws {
        let suite = "dev.cuven.vpn.tests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let selector = AdaptiveTransportSelector(defaults: defaults)
        var generator = SplitMix64(seed: 7)
        XCTAssertNil(selector.choose(from: [], using: &generator))
        XCTAssertEqual(selector.choose(from: [.hy2], using: &generator), .hy2)

        for _ in 0..<20 {
            selector.record(success: true, for: .cuvenWG)
            selector.record(success: false, for: .hy2)
        }
        var wins = 0
        for _ in 0..<200 {
            if selector.choose(from: [.hy2, .cuvenWG], using: &generator) == .cuvenWG { wins += 1 }
        }
        XCTAssertGreaterThan(wins, 190)

        // Without evidence both transports are explored.
        let fresh = AdaptiveTransportSelector(defaults: try XCTUnwrap(UserDefaults(suiteName: suite + ".empty")))
        defer { UserDefaults().removePersistentDomain(forName: suite + ".empty") }
        var picks = Set<VPNTransport>()
        for _ in 0..<50 {
            if let pick = fresh.choose(from: [.hy2, .cuvenWG], using: &generator) { picks.insert(pick) }
        }
        XCTAssertEqual(picks.count, 2)
    }

    func testBetaSamplesStayInRangeAndMatchTheMean() {
        var generator = SplitMix64(seed: 3)
        var total = 0.0
        let count = 4000
        for _ in 0..<count {
            let sample = AdaptiveTransportSelector.sampleBeta(alpha: 3, beta: 1, using: &generator)
            XCTAssertTrue((0...1).contains(sample))
            total += sample
        }
        XCTAssertEqual(total / Double(count), 0.75, accuracy: 0.02)
    }

    func testRemoveAllDeletesStoredCredentials() throws {
        // The tests run inside the Cuven app, so they use their own services and never delete the
        // credentials of a configuration saved on the test device.
        let service = "dev.cuven.vpn.tests.\(UUID().uuidString)"
        let otherService = "dev.cuven.vpn.tests.\(UUID().uuidString)"
        defer {
            try? KeychainCredential.removeAll(service: service)
            try? KeychainCredential.removeAll(service: otherService)
        }
        let reference: Data
        let other: Data
        do {
            reference = try KeychainCredential.store("cuven-test-credential", service: service)
            other = try KeychainCredential.store("cuven-other-credential", service: otherService)
        } catch CredentialError.keychain(let status) {
            throw XCTSkip("The test host has no keychain access (\(status)).")
        } catch CredentialError.keychainSharingUnavailable {
            throw XCTSkip("The test host is not signed with a shared keychain access group.")
        }
        try KeychainCredential.removeAll(service: service)
        XCTAssertThrowsError(try KeychainCredential.load(reference: reference))
        // Items of any other service stay.
        XCTAssertEqual(try KeychainCredential.load(reference: other), "cuven-other-credential")
    }

    func testStoredCredentialsCarryThisAppsTag() throws {
        // The cleanup at launch removes only items with this app's tag, so a copy of Cuven Solomon
        // under another bundle identifier never deletes the credentials of this one.
        let service = "dev.cuven.vpn.tests.\(UUID().uuidString)"
        defer { try? KeychainCredential.removeAll(service: service) }
        let reference: Data
        do {
            reference = try KeychainCredential.store("cuven-test-credential", service: service)
        } catch CredentialError.keychain(let status) {
            throw XCTSkip("The test host has no keychain access (\(status)).")
        } catch CredentialError.keychainSharingUnavailable {
            throw XCTSkip("The test host is not signed with a shared keychain access group.")
        }
        let own = try XCTUnwrap(KeychainCredential.ownerTag)
        try KeychainCredential.removeItems(service: service) { $0 == "com.example.renamed-copy" }
        XCTAssertEqual(try KeychainCredential.load(reference: reference), "cuven-test-credential")
        try KeychainCredential.removeItems(service: service) { $0 == own }
        XCTAssertThrowsError(try KeychainCredential.load(reference: reference))
    }

    func testKeychainGroupFollowsTheSigningTeam() {
        func candidates(_ group: String, _ bundle: String? = "com.example.vpn") -> [String] {
            KeychainCredential.accessGroupCandidates(defaultGroup: group, bundleIdentifier: bundle)
        }
        // Built from project.yml, under any team.
        XCTAssertEqual(candidates("ABCDE12345.dev.cuven.vpn.shared"), ["ABCDE12345.dev.cuven.vpn.shared"])
        // A profile's wildcard copied into the signature is a literal group name, not a pattern:
        // it works when the extension carries the same literal entitlement.
        XCTAssertEqual(candidates("NEWTEAM123.*"), ["NEWTEAM123.dev.cuven.vpn.shared", "NEWTEAM123.*"])
        XCTAssertEqual(
            candidates("NEWTEAM123.com.example.*"),
            ["NEWTEAM123.dev.cuven.vpn.shared", "NEWTEAM123.com.example.*"]
        )
        // A re-signing tool renamed the declared group: try ours, then the renamed one.
        XCTAssertEqual(
            candidates("NEWTEAM123.com.example.vpn.shared"),
            ["NEWTEAM123.dev.cuven.vpn.shared", "NEWTEAM123.com.example.vpn.shared"]
        )
        // Without keychain-access-groups the default is the app's own identifier, which the
        // extension cannot read, so it is never used.
        XCTAssertEqual(candidates("NEWTEAM123.com.example.vpn"), ["NEWTEAM123.dev.cuven.vpn.shared"])
        XCTAssertEqual(candidates("NEWTEAM123.com.example.vpn", nil), [
            "NEWTEAM123.dev.cuven.vpn.shared", "NEWTEAM123.com.example.vpn"
        ])
        // Unsigned simulator builds can report a group without a team prefix.
        XCTAssertEqual(candidates("test"), ["test"])
        XCTAssertEqual(candidates(""), [])
        // Only a bare "*" is never a group.
        XCTAssertEqual(candidates("*"), [])
    }

    func testPacketTunnelExtensionIsFoundInTheAppBundle() throws {
        // The tests run inside the Cuven app, which embeds the tunnel extension. The expected
        // identifier follows the host app, so other identifiers in project.yml keep this passing.
        let app = try XCTUnwrap(Bundle.main.bundleIdentifier)
        let tunnel = try XCTUnwrap(TunnelConfiguration.packetTunnelIdentifier(in: .main))
        XCTAssertTrue(tunnel.hasPrefix(app + "."), tunnel)
        XCTAssertEqual(TunnelConfiguration.providerBundleIdentifier, tunnel)
        XCTAssertEqual(TunnelConfiguration.discoveredProviderBundleIdentifier, tunnel)
        // 诊断 reads the extension's executable and Info.plist from the same bundle.
        let appex = try XCTUnwrap(TunnelConfiguration.packetTunnelBundle(in: .main))
        XCTAssertNotNil(appex.executableURL)
        XCTAssertEqual(appex.bundleIdentifier, tunnel)
        // The test bundle has no plug-ins.
        XCTAssertNil(TunnelConfiguration.packetTunnelIdentifier(in: Bundle(for: VPNProfileTests.self)))
    }

    func testInterruptedSettingsApplyIsRepeated() {
        var settings = AppliedNetworkSettings()
        XCTAssertNil(settings.transport)
        XCTAssertFalse(settings.isCurrent(for: .cuvenWG))

        let first = settings.begin()
        XCTAssertFalse(settings.isCurrent(for: .cuvenWG))
        settings.succeeded(first, transport: .cuvenWG)
        XCTAssertTrue(settings.isCurrent(for: .cuvenWG))
        XCTAssertFalse(settings.isCurrent(for: .hy2))

        // A switch to HY2 whose completion is discarded may still have installed HY2's addresses
        // and DNS, so switching back to Cuven WG must apply its settings again.
        _ = settings.begin()
        XCTAssertNil(settings.transport)
        XCTAssertFalse(settings.isCurrent(for: .cuvenWG))
        XCTAssertFalse(settings.isCurrent(for: .hy2))

        // Only the most recent apply records its transport.
        let stale = settings.begin()
        let latest = settings.begin()
        settings.succeeded(stale, transport: .hy2)
        XCTAssertNil(settings.transport)
        settings.succeeded(latest, transport: .cuvenWG)
        XCTAssertTrue(settings.isCurrent(for: .cuvenWG))
        settings.succeeded(stale, transport: .hy2)
        XCTAssertEqual(settings.transport, .cuvenWG)
    }

    private static func cuvenHTTPS3(
        smartMode: Bool = false, alwaysOn: Bool = false, transportPreference: TransportPreference = .auto
    ) throws -> VPNProfile {
        try VPNProfile(
            host: "203.0.113.3", transport: .cuvenWG, wireGuard: peer(), port: 443, https3Camouflage: true,
            smartMode: smartMode, alwaysOn: alwaysOn, transportPreference: transportPreference
        )
    }

    private static func peer() throws -> WireGuardProfile {
        let key = Data(repeating: 1, count: 32).base64EncodedString()
        return try WireGuardProfile(tunnelAddresses: ["10.66.0.2/32"], peerPublicKey: key).validated()
    }
}

/// Deterministic generator for reproducible tests.
private struct SplitMix64: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) {
        state = seed
    }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }

    /// F7: 连接 saves a strict configuration from before the device communication flag again (iOS
    /// 17.4 or later); nothing else, and nothing below 17.4 (nil).
    func testAnOlderStrictConfigurationIsSavedAgainForDeviceCommunication() {
        XCTAssertTrue(TunnelRoutingPolicy.needsDeviceCommunicationSave(includesSystemServices: true,
                                                                       excludesDeviceCommunication: true))
        XCTAssertFalse(TunnelRoutingPolicy.needsDeviceCommunicationSave(includesSystemServices: true,
                                                                        excludesDeviceCommunication: false))
        XCTAssertFalse(TunnelRoutingPolicy.needsDeviceCommunicationSave(includesSystemServices: false,
                                                                        excludesDeviceCommunication: true))
        XCTAssertFalse(TunnelRoutingPolicy.needsDeviceCommunicationSave(includesSystemServices: true,
                                                                        excludesDeviceCommunication: nil),
                       "below iOS 17.4 the flag does not exist")
    }
}
