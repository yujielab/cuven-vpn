# TunnelCrack on iOS: what applies to Cuven

Source: Xue, Kolli, Vanhoef et al., "Bypassing Tunnels: Leaking VPN Client Traffic by Abusing Routing
Tables", USENIX Security 2023 (https://www.usenix.org/conference/usenixsecurity23/presentation/xue).

## ServerIP: not exposed

- **The attack.** A spoofed DNS answer for the VPN server's name makes the client add a route that sends
  traffic to the attacker-chosen "server" IP outside the tunnel. Every app's traffic to that IP then
  leaks.
- **What the paper found.** §5.6.2: on iOS the leak comes from the OS adding that route (the built-in
  NEVPNProtocolIKEv2). §6.2.1: the complete defense is policy-based routing, where everything except
  the VPN client's own traffic goes through the tunnel.
- **What Cuven does.** The packet tunnel provider sets `tunnelRemoteAddress` to `127.0.0.1`, uses the
  default `includedRoutes`, and sets no `excludedRoutes` (`ios/Tunnel/PacketTunnelProvider.swift`,
  `networkSettings`). No route exists for the relay's address, so only the provider's own sockets reach
  it outside the tunnel.
- **Effect of a spoofed relay address.** The extension's own connection fails authentication: WireGuard
  keys, plus the TLS name or certificate pin on the HTTPS/3 and TCP carriers. That is a denial of
  service, not a leak.
- **Further hardening (not needed for leaks).** Resolve relay names over DoH, or keep the enrolled IP.
  A relay given as an IP (always the case in 智能模式, 高安全模式 and Cuven Rome) is never looked up.

## LocalNet: fixed

- **The attack.** A rogue access point hands out a public prefix as its "LAN". With both
  `includeAllNetworks` and `excludeLocalNetworks` set, iOS sends traffic to the local network outside
  the tunnel, so traffic to those public addresses leaks.
- **What the paper found.** §5.4.2: every tested iOS app setting both flags leaked (iOS 14.2 and later).
  `includeAllNetworks` alone was secure. §6.1.2: exclude only non-routable prefixes.
- **Cuven's previous default** set both flags (LAN access allowed).
- **Default now.** 阻止局域网访问 is on for new profiles, so `excludeLocalNetworks` is off.
  - A profile saved under the old default that allowed the local network moves to the new default once,
    and the user is told.
  - A profile saved under the new default keeps the user's choice.
- **Users who allow the local network** are covered by `LocalNetworkGuard`
  (`ios/Shared/LocalNetworkGuard.swift`):
  - It judges the Wi-Fi and wired on-link prefixes. Only 10/8, 172.16/12, 192.168/16, 169.254/16,
    fc00::/7 and fe80::/10 are treated as local.
  - On any other prefix the app saves `excludeLocalNetworks` off and reconnects once.
  - It does this at launch, when the app comes to the foreground, and on path changes while the app runs.
  - Until the app runs, the extension posts 「局域网流量可能绕过 VPN」 and 诊断 shows ⚠ 局域网.
- **Device check (owner).**
  1. Set up an AP (hostapd or create_ap) that hands out 142.250.0.0/24, with a web server on
     142.250.0.10.
  2. Turn 阻止局域网访问 off in Cuven and connect. Before opening the app on that Wi-Fi,
     http://142.250.0.10 loads and the notice and 诊断 ⚠ appear.
  3. After opening the app it no longer loads.
  4. With 阻止局域网访问 on (the default), it never loads.
