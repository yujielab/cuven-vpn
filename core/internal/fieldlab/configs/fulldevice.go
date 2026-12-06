//go:build fieldlab

package configs

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrNoFullDevice: the protocol's client has no full-device mode in the build the lab runs (VLESS+REALITY with Xray's
// SOCKS client, NaiveProxy): its leak and fail-closed rows are documented, not run.
var ErrNoFullDevice = errors.New("configs: this client has no full-device mode in the lab build")

// fullDevice turns a rendered client into its documented full-device mode, for the leak and fail-closed rows:
// every route (IPv4 and IPv6) and DNS into the tunnel, as each project documents it. The SOCKS proxy stays.
func fullDevice(s *Setup, lab Lab) error {
	if lab.NoIPv6 {
		s.Notes = append(s.Notes, "IPv6 left out of the full-device routes and addresses: the lab kernel has none (ipv6.disable=1)")
	}
	switch s.Protocol {
	case WireGuard, AmneziaWG:
		return wgQuickRoutes(s, lab)
	case TUIC, Trojan, Shadowsocks2022:
		return singBoxTUN(s, lab)
	case Hysteria2Brutal, Hysteria2BBR:
		return hysteriaTUN(s, lab)
	}
	return ErrNoFullDevice
}

// wgQuickRoutes gives the client wg-quick's full-tunnel routing for AllowedIPs 0.0.0.0/0, ::/0: the peer takes
// every address, the interface's packets carry fwmark 51820, and two rules send everything else to a table whose
// default route is the interface (wg-quick(8); its add_default).
func wgQuickRoutes(s *Setup, lab Lab) error {
	conf := s.Client.Setup[0].Args[2]
	data, err := os.ReadFile(conf)
	if err != nil {
		return err
	}
	text := string(data)
	i := strings.Index(text, "AllowedIPs = ")
	j := strings.Index(text[i:], "\n")
	allowed, families := "0.0.0.0/0, ::/0", []string{"-4", "-6"}
	if lab.NoIPv6 {
		allowed, families = "0.0.0.0/0", []string{"-4"}
	}
	text = text[:i] + "AllowedIPs = " + allowed + text[i+j:]
	if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
		return err
	}
	tool, iface := s.Client.Setup[0].Binary, s.Client.Daemon.Args[1]
	add := []Command{{Binary: tool, Args: []string{"set", iface, "fwmark", "51820"}}}
	if !lab.NoIPv6 {
		add = append(add, Command{Binary: "ip", Args: []string{"-6", "address", "add", "fd66::2/64", "dev", iface}})
	}
	for _, family := range families {
		def := map[string]string{"-4": "0.0.0.0/0", "-6": "::/0"}[family]
		add = append(add,
			Command{Binary: "ip", Args: []string{family, "route", "add", def, "dev", iface, "table", "51820"}},
			Command{Binary: "ip", Args: []string{family, "rule", "add", "not", "fwmark", "51820", "table", "51820"}},
			Command{Binary: "ip", Args: []string{family, "rule", "add", "table", "main", "suppress_prefixlength", "0"}})
	}
	s.Client.Setup = append(s.Client.Setup, add...)
	s.Label += "; full device: AllowedIPs 0.0.0.0/0, ::/0 with wg-quick's fwmark routing"
	s.Docs = append(s.Docs, Doc{URL: "https://git.zx2c4.com/wireguard-tools/about/src/man/wg-quick.8", Version: "wireguard-tools 1.0.20210914",
		Recommends: "AllowedIPs 0.0.0.0/0 (and ::/0) routes everything through the interface with a fwmark and policy rules; " +
			"no kill switch unless added with PostUp/PreDown."})
	return nil
}

// singBoxTUN adds sing-box's TUN inbound to a client: auto_route and strict_route (on Linux: 'Let unsupported network
// unreachable'), DNS hijacked to sing-box's DNS (the default dns_mode with auto_route), resolved through the proxy.
func singBoxTUN(s *Setup, lab Lab) error {
	conf := s.Client.Daemon.Args[2]
	data, err := os.ReadFile(conf)
	if err != nil {
		return err
	}
	var c map[string]any
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	address := []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"}
	if lab.NoIPv6 {
		address = address[:1]
	}
	c["inbounds"] = append(c["inbounds"].([]any), map[string]any{
		"type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
		"address": address, "auto_route": true, "strict_route": true,
	})
	outbound := c["outbounds"].([]any)[0].(map[string]any)
	outbound["tag"] = "proxy"
	c["dns"] = map[string]any{"servers": []any{map[string]any{"type": "udp", "tag": "lab-dns", "server": lab.LeakResolver, "detour": "proxy"}}}
	c["route"] = map[string]any{"auto_detect_interface": true, "final": "proxy",
		"rules": []any{map[string]any{"action": "sniff"}, map[string]any{"protocol": "dns", "action": "hijack-dns"}}}
	data, err = json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(conf, append(data, '\n'), 0o600); err != nil {
		return err
	}
	s.Label += "; full device: TUN with auto_route, strict_route, DNS hijacked"
	s.Docs = append(s.Docs, Doc{URL: "https://sing-box.sagernet.org/configuration/inbound/tun/", Version: versionSingBox,
		Recommends: "auto_route with strict_route ('Let unsupported network unreachable' on Linux); dns_mode hijack is the " +
			"default with auto_route."})
	return nil
}

// hysteriaTUN adds Hysteria's TUN mode to a client: every IPv4 and IPv6 route, the server's address excluded
// ('Add your Hysteria server address here to avoid a routing loop').
func hysteriaTUN(s *Setup, lab Lab) error {
	conf := s.Client.Daemon.Args[2]
	data, err := os.ReadFile(conf)
	if err != nil {
		return err
	}
	v6addr, v6route := "\n    ipv6: 2001::ffff:ffff:ffff:fff1/126", "\n    ipv6: [\"::/0\"]"
	if lab.NoIPv6 {
		v6addr, v6route = "", ""
	}
	text := string(data) + fmt.Sprintf(`tun:
  name: hytun0
  mtu: 1500
  timeout: 5m
  address:
    ipv4: 100.100.100.101/30%s
  route:
    ipv4: [0.0.0.0/0]%s
    ipv4Exclude: [%s/32]
`, v6addr, v6route, lab.ServerIP)
	if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
		return err
	}
	s.Label += "; full device: TUN, all routes, the server excluded"
	s.Docs = append(s.Docs, Doc{URL: "https://v2.hysteria.network/docs/advanced/Full-Client-Config/#tun", Version: versionHysteria,
		Recommends: "TUN mode with the server's address in ipv4Exclude; it handles TCP and UDP only."})
	return nil
}
