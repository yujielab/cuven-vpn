//go:build fieldlab && advlab && linux

package privacy

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
)

// Cuven Solomon's rows: the app's engine (mobile.Engine, run by dns's "solomon" role of the speed package) against
// cuven-wg-relay -https3 in front of a WireGuard server (dns's "wg" role: wireguard-go, silent, standing in for the
// VPS's kernel WireGuard), both built from this checkout. The test binary re-executes itself for the roles
// (speed.RunRole in TestMain).
const (
	SolomonHTTPS3 configs.Protocol = "solomon-https3"
	SolomonTCP    configs.Protocol = "solomon-tcp"
)

// SolomonSetup renders Solomon with transport preference carrier ("https3": 仅 HTTPS/3, "tcp": 优先 TCP) for lab,
// with relay the built cuven-wg-relay. The returned Before starts the WireGuard server behind the relay.
func SolomonSetup(carrier, relay string, lab configs.Lab) (*configs.Setup, func(*configs.Net) error, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	cert, key, keys := filepath.Join(lab.Dir, "cert.pem"), filepath.Join(lab.Dir, "key.pem"), filepath.Join(lab.Dir, "keys")
	out, err := exec.Command(relay, "-generate-cert", "-tls-cert", cert, "-tls-key", key, "-cert-ip", lab.ServerIP).Output()
	if err != nil {
		return nil, nil, fmt.Errorf("generate cert: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	pin := strings.TrimSpace(lines[len(lines)-1])
	relayKey, psk := random(32), random(32)
	if err := os.WriteFile(keys, []byte(base64.StdEncoding.EncodeToString(relayKey)+"\n"), 0o600); err != nil {
		return nil, nil, err
	}
	client, server := x25519(), x25519()
	// The roles' specs are speed's wgConfig and solomonConfig (field names as there).
	wgSpec, _ := json.Marshal(map[string]any{"TUN": "wgs", "MTU": 1420, "Addr": lab.TunnelServerIP, "Peer": lab.TunnelClientIP,
		"Private": hex.EncodeToString(server.Bytes()), "PeerKey": hex.EncodeToString(client.PublicKey().Bytes()),
		"PSK": hex.EncodeToString(psk), "Listen": 51820})
	b64 := base64.StdEncoding.EncodeToString
	transport := map[string]int64{"https3": 2, "tcp": 1}[carrier]
	endpoint := fmt.Sprintf("%s:%d", lab.ServerIP, lab.ServerPort)
	appSpec, _ := json.Marshal(map[string]any{"TUN": "slc", "MTU": 1280, "Addr": lab.TunnelClientIP, "Peer": lab.TunnelServerIP,
		"Endpoint": endpoint, "ServerName": lab.ServerIP, "Pin": pin,
		"Private": b64(client.Bytes()), "PeerKey": b64(server.PublicKey().Bytes()), "PSK": b64(psk), "RelayKey": b64(relayKey),
		"Obfuscation": 1, "Transport": transport})
	role := func(name, spec string) []string {
		return []string{"FIELDLAB_SPEED_ROLE=" + name, "FIELDLAB_SPEED_SPEC=" + spec}
	}
	before := func(n *configs.Net) error {
		if err := n.Start("server", "wg-behind-relay", configs.Command{Binary: self, Env: role("wg", string(wgSpec))},
			filepath.Join(lab.Dir, "wg")); err != nil {
			return err
		}
		if !n.Ready("server", "log:wg-behind-relay:ready") {
			return fmt.Errorf("the WireGuard server behind the relay did not start")
		}
		return nil
	}
	pref := map[string]string{"https3": "仅 HTTPS/3", "tcp": "优先 TCP"}[carrier]
	return &configs.Setup{
		Protocol: configs.Protocol("solomon-" + carrier),
		Label:    "Cuven Solomon, app defaults (标准, 流量混淆 平衡, MTU 1280), 传输方式 " + pref + "; relay: cuven-wg-relay -https3 at installer defaults",
		Server: configs.Side{
			Daemon: configs.Command{Binary: relay, Args: []string{"-https3", "-listen", endpoint, "-upstream", "127.0.0.1:51820",
				"-tls-cert", cert, "-tls-key", key, "-key-file", keys}},
			Ready: fmt.Sprintf("udp:%d", lab.ServerPort),
		},
		Client: configs.Side{
			Daemon: configs.Command{Binary: self, Env: role("solomon", string(appSpec))},
			Ready:  "log:ready",
		},
		Access: configs.Access{Target: fmt.Sprintf("%s:%d", lab.TunnelServerIP, lab.TargetPort)},
		Notes: []string{"relay at installer defaults: traffic obfuscation (cover) up to level 2, at most 32 Mbit/s of cover in total; the app at 流量混淆 平衡 (level 1)",
			"the relay is addressed by IP with a pinned self-signed certificate, as dns's speed rows do",
			"cuven-wg-relay has no debug log level: default only"},
	}, before, nil
}

func x25519() *ecdh.PrivateKey {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}
