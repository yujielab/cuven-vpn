//go:build fieldlab

package configs

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"os"
)

// Versions the documentation below was read at (the binaries are pinned in fieldlab's versions.txt).
const (
	versionWireGuardGo = "wireguard-go v0.0.0-20261024220952-b3bc704ef0ee; wg(8) from wireguard-tools 1.0.20210914"
	versionAmneziaWG   = "amneziawg-go v0.2.19 (1cc9427); amneziawg-tools ee0f0a9"
	versionHysteria    = "hysteria app/v2.14.0; docs apernet/hysteria-website c900dd3"
	versionSingBox     = "sing-box v1.14.7 (36c518d), docs/ at the same tag"
	versionXray        = "Xray-core v1.260327.0 (Xray 26.3.27); XTLS/Xray-examples 167cded"
	versionNaive       = "naiveproxy README at 6acbded5; caddy v2.11.9 with klzgrad/forwardproxy e747854 (naive branch)"
)

func renderWireGuard(lab Lab) (*Setup, error) {
	serverPriv, serverPub, err := wgKeys()
	if err != nil {
		return nil, err
	}
	clientPriv, clientPub, err := wgKeys()
	if err != nil {
		return nil, err
	}
	server, err := lab.write("wg-server.conf", fmt.Sprintf(
		"[Interface]\nPrivateKey = %s\nListenPort = %d\n\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n",
		serverPriv, lab.ServerPort, clientPub, lab.TunnelClientIP))
	if err != nil {
		return nil, err
	}
	client, err := lab.write("wg-client.conf", fmt.Sprintf(
		"[Interface]\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s/32\nPersistentKeepalive = 25\n",
		clientPriv, serverPub, lab.serverAddr(), lab.TunnelServerIP))
	if err != nil {
		return nil, err
	}
	return &Setup{
		Protocol: WireGuard,
		Label:    "WireGuard (wireguard-go, userspace; kernel module unavailable in the lab)",
		Server:   wgSide("wireguard", "wg", "wireguard", "wgs0", server, lab.TunnelServerIP, lab),
		Client:   wgSide("wireguard", "wg", "wireguard", "wgc0", client, lab.TunnelClientIP, lab),
		Access:   Access{Target: net.JoinHostPort(lab.TunnelServerIP, fmt.Sprint(lab.TargetPort))},
		Docs: []Doc{{URL: "https://www.wireguard.com/quickstart/", Version: versionWireGuardGo,
			Recommends: "wg setconf with a [Peer] per side; PersistentKeepalive = 25 for a peer behind NAT (quickstart, " +
				"'NAT and Firewall Traversal Persistence')."}},
		Notes: []string{
			"Kernel WireGuard is not available in the lab container (no module); this row is wireguard-go, the userspace " +
				"implementation, which the kernel row will replace on a host that has the module.",
			"MTU 1420, wg-quick's default for an IPv4 underlay.",
		},
	}, nil
}

// wgSide is a WireGuard-family side: the userspace daemon in the foreground creates iface and its control socket
// under /var/run/<sockDir>, then the tool loads conf, the tunnel address is assigned and the link brought up with
// wg-quick's default MTU. The two sides use different interface names: namespaces share /var/run, so the sockets of
// two same-named interfaces would collide.
func wgSide(daemon, tool, sockDir, iface, conf, addr string, lab Lab) Side {
	var env []string
	if lab.LogLevel == "debug" {
		env = []string{"LOG_LEVEL=verbose"} // wireguard-go's default is error
	}
	sock := "/var/run/" + sockDir + "/" + iface + ".sock"
	return Side{
		// A socket left by a killed daemon would satisfy Ready before the new one listens.
		Pre:    []Command{{Binary: "rm", Args: []string{"-f", sock}}},
		Daemon: Command{Binary: daemon, Args: []string{"-f", iface}, Env: env},
		Setup: []Command{
			{Binary: tool, Args: []string{"setconf", iface, conf}},
			{Binary: "ip", Args: []string{"address", "add", addr + "/24", "dev", iface}},
			{Binary: "ip", Args: []string{"link", "set", "mtu", "1420", "up", "dev", iface}},
		},
		Ready: "file:" + sock,
	}
}

func renderAmneziaWG(lab Lab) (*Setup, error) {
	serverPriv, serverPub, err := wgKeys()
	if err != nil {
		return nil, err
	}
	clientPriv, clientPub, err := wgKeys()
	if err != nil {
		return nil, err
	}
	// The parameters both sides must share: paddings of the three handshake messages and of transport messages, and
	// the four message-type headers (distinct, and not WireGuard's own 1–4).
	s1, s2 := 15+mrand.IntN(136), 15+mrand.IntN(136)
	for s1+56 == s2 { // an initiation padded by S1 must not have the response's padded length
		s2 = 15 + mrand.IntN(136)
	}
	h := map[uint32]bool{}
	var headers []uint32
	for len(headers) < 4 {
		v := 5 + mrand.Uint32N(0x7fffffff-5)
		if !h[v] {
			h[v] = true
			headers = append(headers, v)
		}
	}
	shared := fmt.Sprintf("S1 = %d\nS2 = %d\nH1 = %d\nH2 = %d\nH3 = %d\nH4 = %d\n", s1, s2, headers[0], headers[1], headers[2], headers[3])
	// Junk packets: client side only, Jc in the recommended 4–12, Jmax well under the path MTU.
	junk := fmt.Sprintf("Jc = %d\nJmin = 40\nJmax = 70\n", 4+mrand.IntN(9))
	if lab.AmneziaNoJunk {
		junk = ""
	}
	server, err := lab.write("awg-server.conf", fmt.Sprintf(
		"[Interface]\nPrivateKey = %s\nListenPort = %d\n%s\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n",
		serverPriv, lab.ServerPort, shared, clientPub, lab.TunnelClientIP))
	if err != nil {
		return nil, err
	}
	client, err := lab.write("awg-client.conf", fmt.Sprintf(
		"[Interface]\nPrivateKey = %s\n%s%s\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s/32\nPersistentKeepalive = 25\n",
		clientPriv, junk, shared, serverPub, lab.serverAddr(), lab.TunnelServerIP))
	if err != nil {
		return nil, err
	}
	return &Setup{
		Protocol: AmneziaWG,
		Label:    amneziaLabel(lab),
		Server:   wgSide("amneziawg-go", "awg", "amneziawg", "awgs0", server, lab.TunnelServerIP, lab),
		Client:   wgSide("amneziawg-go", "awg", "amneziawg", "awgc0", client, lab.TunnelClientIP, lab),
		Access:   Access{Target: net.JoinHostPort(lab.TunnelServerIP, fmt.Sprint(lab.TargetPort))},
		Docs: []Doc{{URL: "https://github.com/amnezia-vpn/amneziawg-go/blob/v0.2.19/README.md#configuration", Version: versionAmneziaWG,
			Recommends: "Jc 'recommended range is 4-12', junk 'on the client side only', Jmax below the MTU; S1–S4 and " +
				"H1–H4 set on both sides. I1–I5 (custom signature packets) are optional and left unset."}},
		Notes: []string{"S3/S4 (cookie and transport padding) and I1–I5 are unset: the README's 'If there is no value " +
			"specified (for any param), AWG treats it as 0'."},
	}, nil
}

func renderHysteria(lab Lab, brutal bool) (*Setup, error) {
	if brutal && (lab.UpMbps <= 0 || lab.DownMbps <= 0) {
		return nil, errors.New("configs: Hysteria 2 with Brutal needs Lab.UpMbps and Lab.DownMbps (the cell's path rate)")
	}
	ca, cert, key, err := certs(lab)
	if err != nil {
		return nil, err
	}
	password := randomHex(16)
	auth := fmt.Sprintf("auth:\n  type: password\n  password: %s\n", password)
	clientAuth := password
	if lab.HysteriaUsers > 0 {
		auth = "auth:\n  type: userpass\n  userpass:\n"
		for i := 1; i <= lab.HysteriaUsers; i++ {
			auth += fmt.Sprintf("    user%d: %s%d\n", i, password, i)
		}
		clientAuth = "user1:" + password + "1"
	}
	extra := ""
	if lab.HysteriaServerUpMbps > 0 {
		extra += fmt.Sprintf("bandwidth:\n  up: %d mbps\n  down: 1 gbps\n", lab.HysteriaServerUpMbps)
	}
	if lab.HysteriaStatsPort > 0 {
		extra += fmt.Sprintf("trafficStats:\n  listen: 127.0.0.1:%d\n  secret: %s\n", lab.HysteriaStatsPort, lab.HysteriaStatsSecret)
	}
	server, err := lab.write("hy-server.yaml", fmt.Sprintf(`listen: %s
tls:
  cert: %s
  key: %s
%s%smasquerade:
  type: proxy
  proxy:
    url: https://%s/
    rewriteHost: true
    insecure: true
`, lab.serverAddr(), cert, key, auth, extra, net.JoinHostPort(lab.ServerIP, fmt.Sprint(lab.SitePort))))
	if err != nil {
		return nil, err
	}
	bandwidth := ""
	if brutal {
		bandwidth = fmt.Sprintf("bandwidth:\n  up: %d mbps\n  down: %d mbps\n", lab.UpMbps, lab.DownMbps)
	}
	client, err := lab.write("hy-client.yaml", fmt.Sprintf(`server: %s
auth: %s
tls:
  sni: %s
  ca: %s
%ssocks5:
  listen: %s
`, lab.serverAddr(), clientAuth, lab.ServerName, ca, bandwidth, lab.socks()))
	if err != nil {
		return nil, err
	}
	p, cc := Hysteria2BBR, "BBR (the client states no bandwidth, so both directions use the default non-Brutal controller, bbr)"
	if brutal {
		p, cc = Hysteria2Brutal, "Brutal (the client states the path's real up and down rates)"
	}
	var env []string
	if lab.LogLevel == "debug" {
		env = []string{"HYSTERIA_LOG_LEVEL=debug"} // the default is info
	}
	label := "Hysteria 2, BBR (no bandwidth stated); masquerade, no obfs"
	if brutal {
		label = fmt.Sprintf("Hysteria 2, Brutal at %d/%d Mbit/s = the emulated path rate (best case for Brutal); masquerade, no obfs",
			lab.UpMbps, lab.DownMbps)
	}
	return &Setup{
		Protocol: p,
		Label:    label,
		Server:   Side{Daemon: Command{Binary: "hysteria", Args: []string{"server", "-c", server}, Env: env}, Ready: fmt.Sprintf("udp:%d", lab.ServerPort)},
		Client:   Side{Daemon: Command{Binary: "hysteria", Args: []string{"client", "-c", client}, Env: env}, Ready: fmt.Sprintf("tcp:%d", lab.SOCKSPort)},
		Access:   Access{SOCKS: lab.socks(), Target: lab.proxyTarget()},
		Docs: []Doc{
			{URL: "https://v2.hysteria.network/docs/getting-started/Server/", Version: versionHysteria,
				Recommends: "masquerade: 'One of the keys to Hysteria's censorship resistance is its ability to masquerade as " +
					"standard HTTP/3 traffic' — the server proxies unauthenticated requests to a real site."},
			{URL: "https://v2.hysteria.network/docs/advanced/Full-Server-Config/#bandwidth", Version: versionHysteria,
				Recommends: "personal use: no bandwidth or ignoreClientBandwidth on the server, the bandwidth only in the client. " +
					"Congestion here: " + cc + "."},
		},
		Notes: []string{testCANote,
			"obfs (Salamander) is off: the docs keep it for networks that block QUIC outright, and it replaces the HTTP/3 " +
				"masquerade. A separate cell can add it.",
			"The masquerade upstream is the lab site; insecure: true because it is reached by address with the test certificate."},
	}, nil
}

// singBoxConfig writes a sing-box configuration with one inbound and one outbound. The log section is sing-box's
// default (level info, to the console) unless lab.LogLevel asks for debug.
func singBoxConfig(lab Lab, name string, inbound, outbound map[string]any) (string, error) {
	conf := map[string]any{"inbounds": []any{inbound}, "outbounds": []any{outbound}}
	if lab.LogLevel == "debug" {
		conf["log"] = map[string]any{"level": "debug"}
	}
	data, err := json.MarshalIndent(conf, "", "  ")
	if err != nil {
		return "", err
	}
	return lab.write(name, string(data)+"\n")
}

func socksInbound(lab Lab) map[string]any {
	return map[string]any{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": lab.SOCKSPort}
}

func directOutbound() map[string]any { return map[string]any{"type": "direct", "tag": "direct"} }

func singBoxSides(lab Lab, server, client string, network string) (Side, Side) {
	return Side{Daemon: Command{Binary: "sing-box", Args: []string{"run", "-c", server}}, Ready: fmt.Sprintf("%s:%d", network, lab.ServerPort)},
		Side{Daemon: Command{Binary: "sing-box", Args: []string{"run", "-c", client}}, Ready: fmt.Sprintf("tcp:%d", lab.SOCKSPort)}
}

func renderTUIC(lab Lab) (*Setup, error) {
	ca, cert, key, err := certs(lab)
	if err != nil {
		return nil, err
	}
	id, password := uuid(), randomHex(16)
	tlsServer := map[string]any{"enabled": true, "server_name": lab.ServerName, "alpn": []string{"h3"}, "certificate_path": cert, "key_path": key}
	tlsClient := map[string]any{"enabled": true, "server_name": lab.ServerName, "alpn": []string{"h3"}, "certificate_path": ca}
	server, err := singBoxConfig(lab, "tuic-server.json",
		map[string]any{"type": "tuic", "listen": lab.ServerIP, "listen_port": lab.ServerPort,
			"users": []any{map[string]any{"uuid": id, "password": password}}, "congestion_control": "bbr", "tls": tlsServer},
		directOutbound())
	if err != nil {
		return nil, err
	}
	client, err := singBoxConfig(lab, "tuic-client.json", socksInbound(lab),
		map[string]any{"type": "tuic", "server": lab.ServerIP, "server_port": lab.ServerPort, "uuid": id, "password": password,
			"congestion_control": "bbr", "udp_relay_mode": "native", "tls": tlsClient})
	if err != nil {
		return nil, err
	}
	s, c := singBoxSides(lab, server, client, "udp")
	return &Setup{
		Protocol: TUIC, Label: "TUIC v5 (sing-box), congestion bbr (not sing-box's default cubic), 0-RTT off",
		Server: s, Client: c, Access: Access{SOCKS: lab.socks(), Target: lab.proxyTarget()},
		Docs: []Doc{{URL: "https://sing-box.sagernet.org/configuration/inbound/tuic/", Version: versionSingBox,
			Recommends: "TLS with ALPN h3; zero_rtt_handshake left false ('Disabling this is highly recommended, as it is " +
				"vulnerable to replay attacks'); congestion_control one of cubic, new_reno, bbr."}},
		Notes: []string{testCANote,
			"congestion_control bbr on both sides, as DESIGN18 §1 lists TUIC (sing-box's default is cubic; a cubic arm is one field away)."},
	}, nil
}

func renderTrojan(lab Lab) (*Setup, error) {
	ca, cert, key, err := certs(lab)
	if err != nil {
		return nil, err
	}
	password := randomHex(16)
	server, err := singBoxConfig(lab, "trojan-server.json",
		map[string]any{"type": "trojan", "listen": lab.ServerIP, "listen_port": lab.ServerPort,
			"users":    []any{map[string]any{"name": "lab", "password": password}},
			"tls":      map[string]any{"enabled": true, "server_name": lab.ServerName, "alpn": []string{"h2", "http/1.1"}, "certificate_path": cert, "key_path": key},
			"fallback": map[string]any{"server": lab.ServerIP, "server_port": lab.TargetPort}},
		directOutbound())
	if err != nil {
		return nil, err
	}
	client, err := singBoxConfig(lab, "trojan-client.json", socksInbound(lab),
		map[string]any{"type": "trojan", "server": lab.ServerIP, "server_port": lab.ServerPort, "password": password,
			"tls": map[string]any{"enabled": true, "server_name": lab.ServerName, "alpn": []string{"h2", "http/1.1"}, "certificate_path": ca}})
	if err != nil {
		return nil, err
	}
	s, c := singBoxSides(lab, server, client, "tcp")
	return &Setup{
		Protocol: Trojan, Label: "Trojan (sing-box), fallback to the site, no uTLS", Server: s, Client: c, Access: Access{SOCKS: lab.socks(), Target: lab.proxyTarget()},
		Docs: []Doc{
			{URL: "https://trojan-gfw.github.io/trojan/protocol", Version: "Trojan protocol document (trojan-gfw)",
				Recommends: "a request that is not a valid Trojan request is handed to a fallback HTTP server, so the port " +
					"looks like an ordinary HTTPS site."},
			{URL: "https://sing-box.sagernet.org/configuration/inbound/trojan/", Version: versionSingBox,
				Recommends: "fallback configured; uTLS left off on the client (shared TLS docs: 'Not Recommended … repeated " +
					"fingerprinting vulnerabilities')."},
		},
		Notes: []string{testCANote,
			"sing-box's own note doubts that the GFW probes Trojan by HTTP response; the fallback is kept because the Trojan " +
				"protocol document makes it part of the design and the probe cells test it."},
	}, nil
}

func renderShadowsocks(lab Lab) (*Setup, error) {
	key := randomBase64(16)
	const method = "2022-blake3-aes-128-gcm"
	server, err := singBoxConfig(lab, "ss-server.json",
		map[string]any{"type": "shadowsocks", "listen": lab.ServerIP, "listen_port": lab.ServerPort, "method": method, "password": key},
		directOutbound())
	if err != nil {
		return nil, err
	}
	client, err := singBoxConfig(lab, "ss-client.json", socksInbound(lab),
		map[string]any{"type": "shadowsocks", "server": lab.ServerIP, "server_port": lab.ServerPort, "method": method, "password": key})
	if err != nil {
		return nil, err
	}
	s, c := singBoxSides(lab, server, client, "tcp")
	return &Setup{
		Protocol: Shadowsocks2022, Label: "Shadowsocks 2022 (sing-box), 2022-blake3-aes-128-gcm", Server: s, Client: c, Access: Access{SOCKS: lab.socks(), Target: lab.proxyTarget()},
		Docs: []Doc{{URL: "https://sing-box.sagernet.org/configuration/inbound/shadowsocks/", Version: versionSingBox,
			Recommends: "method 2022-blake3-aes-128-gcm with a 16-byte key from 'sing-box generate rand --base64 16' " +
				"(SIP022, https://shadowsocks.org/doc/sip022.html)."}},
	}, nil
}

func renderReality(lab Lab) (*Setup, error) {
	priv, pub, err := x25519()
	if err != nil {
		return nil, err
	}
	id, shortID := uuid(), randomHex(8)
	enc := base64.RawURLEncoding
	server := map[string]any{
		"inbounds": []any{map[string]any{
			"listen": lab.ServerIP, "port": lab.ServerPort, "protocol": "vless",
			"settings": map[string]any{"clients": []any{map[string]any{"id": id, "flow": "xtls-rprx-vision"}}, "decryption": "none"},
			"streamSettings": map[string]any{"network": "tcp", "security": "reality", "realitySettings": map[string]any{
				"dest": net.JoinHostPort(lab.ServerIP, fmt.Sprint(lab.SitePort)), "serverNames": []string{lab.ServerName},
				"privateKey": enc.EncodeToString(priv), "shortIds": []string{"", shortID}}},
			"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true},
		}},
		"outbounds": []any{map[string]any{"protocol": "freedom", "tag": "direct"}},
	}
	client := map[string]any{
		"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": lab.SOCKSPort, "protocol": "socks", "settings": map[string]any{"udp": true}}},
		"outbounds": []any{map[string]any{
			"protocol": "vless", "tag": "proxy",
			"settings": map[string]any{"vnext": []any{map[string]any{"address": lab.ServerIP, "port": lab.ServerPort,
				"users": []any{map[string]any{"id": id, "encryption": "none", "flow": "xtls-rprx-vision"}}}}},
			"streamSettings": map[string]any{"network": "tcp", "security": "reality", "realitySettings": map[string]any{
				"fingerprint": "chrome", "serverName": lab.ServerName, "publicKey": enc.EncodeToString(pub), "shortId": shortID, "spiderX": ""}},
		}},
	}
	// R18 tcp-stripe's rival-honesty row: FIELDLAB_VLESS_SERVER_CC=bbr puts the Xray server's sockets on that
	// congestion control (sockopt.tcpcongestion), as a common VLESS deployment on a BBR host does. Unset: the
	// namespace default, as before.
	if cc := os.Getenv("FIELDLAB_VLESS_SERVER_CC"); cc != "" {
		stream := server["inbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)
		stream["sockopt"] = map[string]any{"tcpcongestion": cc}
	}
	// FIELDLAB_VLESS_CLIENT_CC does the same for the Xray client's sockets (cubic: a phone's kernel).
	if cc := os.Getenv("FIELDLAB_VLESS_CLIENT_CC"); cc != "" {
		stream := client["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)
		stream["sockopt"] = map[string]any{"tcpcongestion": cc}
	}
	if lab.LogLevel == "debug" { // the examples' level; Xray's default is warning
		server["log"] = map[string]any{"loglevel": "debug"}
		client["log"] = map[string]any{"loglevel": "debug"}
	}
	write := func(name string, v any) (string, error) {
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return "", err
		}
		return lab.write(name, string(data)+"\n")
	}
	sp, err := write("reality-server.json", server)
	if err != nil {
		return nil, err
	}
	cp, err := write("reality-client.json", client)
	if err != nil {
		return nil, err
	}
	return &Setup{
		Protocol: VLESSReality,
		Label:    "VLESS + REALITY, Vision (Xray-core), fingerprint chrome, dest = the lab site",
		Server:   Side{Daemon: Command{Binary: "xray", Args: []string{"run", "-c", sp}}, Ready: fmt.Sprintf("tcp:%d", lab.ServerPort)},
		Client:   Side{Daemon: Command{Binary: "xray", Args: []string{"run", "-c", cp}}, Ready: fmt.Sprintf("tcp:%d", lab.SOCKSPort)},
		Access:   Access{SOCKS: lab.socks(), Target: lab.proxyTarget()},
		Docs: []Doc{{URL: "https://github.com/XTLS/Xray-examples/tree/167cded/VLESS-TCP-XTLS-Vision-REALITY", Version: versionXray,
			Recommends: "flow xtls-rprx-vision; dest 'A website that support TLS1.3 and h2'; client fingerprint chrome; " +
				"shortIds include an empty one and a hex one."}},
		Notes: []string{
			"dest is the lab site (TLS 1.3 and h2, test certificate) in place of a real website; REALITY needs no certificate of its own.",
			"The examples set loglevel debug; the speed cells run at Xray's default (warning), the privacy rows at both."},
	}, nil
}

func renderNaive(lab Lab) (*Setup, error) {
	ca, cert, key, err := certs(lab)
	if err != nil {
		return nil, err
	}
	user, pass := "lab", randomHex(16)
	root := lab.path("naive-site")
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(lab.path("naive-site/index.html"), []byte(sitePage), 0o644); err != nil {
		return nil, err
	}
	caddyfile, err := lab.write("Caddyfile", fmt.Sprintf(`{
	order forward_proxy before file_server
	admin off
	log {
		exclude http.log.error
	}
}
:%d, %s {
	bind %s
	tls %s %s
	encode
	forward_proxy {
		basic_auth %s %s
		hide_ip
		hide_via
		probe_resistance
	}
	file_server {
		root %s
	}
}
`, lab.ServerPort, lab.ServerName, lab.ServerIP, cert, key, user, pass, root))
	if err != nil {
		return nil, err
	}
	home := lab.path("naive-home")
	if err := os.MkdirAll(home+"/.pki/nssdb", 0o700); err != nil {
		return nil, err
	}
	clientConf, err := json.MarshalIndent(map[string]any{
		"listen":              "socks://" + lab.socks(),
		"proxy":               fmt.Sprintf("https://%s:%s@%s:%d", user, pass, lab.ServerName, lab.ServerPort),
		"host-resolver-rules": fmt.Sprintf("MAP %s %s", lab.ServerName, lab.ServerIP),
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	client, err := lab.write("naive.json", string(clientConf)+"\n")
	if err != nil {
		return nil, err
	}
	homeEnv := []string{"HOME=" + home}
	return &Setup{
		Protocol: Naive,
		Label:    "NaiveProxy (naive + Caddy forward_proxy, probe_resistance)",
		Server: Side{Daemon: Command{Binary: "caddy-naive", Args: []string{"run", "--config", caddyfile, "--adapter", "caddyfile"}},
			Ready: fmt.Sprintf("tcp:%d", lab.ServerPort)},
		Client: Side{
			Pre: []Command{
				{Binary: "certutil", Args: []string{"-d", "sql:" + home + "/.pki/nssdb", "-N", "--empty-password"}, Env: homeEnv},
				{Binary: "certutil", Args: []string{"-d", "sql:" + home + "/.pki/nssdb", "-A", "-t", "C,,", "-n", "fieldlab", "-i", ca}, Env: homeEnv},
			},
			Daemon: Command{Binary: "naive", Args: []string{client}, Env: homeEnv},
			Ready:  fmt.Sprintf("tcp:%d", lab.SOCKSPort),
		},
		Access: Access{SOCKS: lab.socks(), Target: lab.proxyTarget()},
		Docs: []Doc{{URL: "https://github.com/klzgrad/naiveproxy/blob/6acbded5/README.md", Version: versionNaive,
			Recommends: "Caddy with forward_proxy {basic_auth, hide_ip, hide_via, probe_resistance} in front of a file_server, " +
				"log excluding http.log.error ('Avoid logging user activity'); client 'listen socks://127.0.0.1:1080' and " +
				"'proxy https://user:pass@example.com'."}},
		Notes: []string{testCANote,
			"naive verifies through Chromium's verifier (NSS on Linux): the test CA is added to an NSS database in the " +
				"client's own HOME; host-resolver-rules maps the .test name to the lab address.",
			"admin off in Caddy, so the lab opens no admin port."},
	}, nil
}

// sitePage is the lab site's page: a small, ordinary HTML page.
const sitePage = "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Field lab</title></head>" +
	"<body><h1>Field lab</h1><p>" + "An ordinary page served for the field lab." + "</p></body></html>\n"

func amneziaLabel(lab Lab) string {
	if lab.AmneziaNoJunk {
		return "AmneziaWG (amneziawg-go; no junk packets; S1, S2, H1–H4 random)"
	}
	return "AmneziaWG (amneziawg-go; Jc 4–12, Jmin 40, Jmax 70 on the client; S1, S2, H1–H4 random)"
}
