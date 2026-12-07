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
// SolomonProtocol is the row name of a Solomon mode.
func SolomonProtocol(carrier string, domain bool) configs.Protocol {
	if domain {
		return configs.Protocol("solomon-" + carrier + "-domain")
	}
	return configs.Protocol("solomon-" + carrier)
}

// SolomonSetup renders Solomon with transport preference carrier ("https3": 仅 HTTPS/3, "tcp": 优先 TCP) for lab,
// with relay the built cuven-wg-relay. domain false is the installer's default self-signed mode: the app dials the
// relay's IP and pins the certificate's fingerprint, so its ClientHello has no SNI. domain true is the installer's
// recommended --domain mode (with --decoy-dir): the relay holds a CA-issued certificate for lab.ServerName, the app
// is given the name and no pin and verifies the chain against the system's trust store (here the lab's test CA,
// through SSL_CERT_FILE), so its ClientHello carries the name in clear. The returned Before starts the WireGuard
// server behind the relay.
func SolomonSetup(carrier string, domain bool, relay string, lab configs.Lab) (*configs.Setup, func(*configs.Net) error, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	keys := filepath.Join(lab.Dir, "keys")
	var cert, key, pin, ca, serverName string
	if domain {
		if ca, cert, key, err = configs.TestCerts(lab); err != nil {
			return nil, nil, err
		}
		serverName = lab.ServerName
	} else {
		cert, key = filepath.Join(lab.Dir, "cert.pem"), filepath.Join(lab.Dir, "key.pem")
		out, err := exec.Command(relay, "-generate-cert", "-tls-cert", cert, "-tls-key", key, "-cert-ip", lab.ServerIP).Output()
		if err != nil {
			return nil, nil, fmt.Errorf("generate cert: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		pin, serverName = strings.TrimSpace(lines[len(lines)-1]), lab.ServerIP
	}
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
		"Endpoint": endpoint, "ServerName": serverName, "Pin": pin,
		"Private": b64(client.Bytes()), "PeerKey": b64(server.PublicKey().Bytes()), "PSK": b64(psk), "RelayKey": b64(relayKey),
		"Obfuscation": 1, "Transport": transport})
	role := func(name, spec string) []string {
		return []string{"FIELDLAB_SPEED_ROLE=" + name, "FIELDLAB_SPEED_SPEC=" + spec}
	}
	appEnv := role("solomon", string(appSpec))
	relayArgs := []string{"-https3", "-listen", endpoint, "-upstream", "127.0.0.1:51820", "-tls-cert", cert, "-tls-key", key, "-key-file", keys}
	mode := "IP 模式（安装脚本默认：自签名证书，二维码携带指纹）"
	if domain {
		appEnv = append(appEnv, "SSL_CERT_FILE="+ca) // the lab's test CA stands in for the system's trust store
		decoy := filepath.Join(lab.Dir, "decoy")
		if err := os.MkdirAll(decoy, 0o755); err != nil {
			return nil, nil, err
		}
		if err := os.WriteFile(filepath.Join(decoy, "index.html"), []byte("<!doctype html><title>fieldlab</title><p>lab decoy page</p>\n"), 0o644); err != nil {
			return nil, nil, err
		}
		relayArgs = append(relayArgs, "-decoy-dir", decoy)
		mode = "--domain 模式（推荐安装：CA 证书 + --decoy-dir，二维码携带域名）"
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
		Protocol: SolomonProtocol(carrier, domain),
		Label:    "Cuven Solomon, app defaults (标准, 流量混淆 平衡, MTU 1280), 传输方式 " + pref + "; relay: cuven-wg-relay -https3 at installer defaults; " + mode,
		Server: configs.Side{
			Daemon: configs.Command{Binary: relay, Args: relayArgs},
			Ready:  fmt.Sprintf("udp:%d", lab.ServerPort),
		},
		Client: configs.Side{
			Daemon: configs.Command{Binary: self, Env: appEnv},
			Ready:  "log:ready",
		},
		Access: configs.Access{Target: fmt.Sprintf("%s:%d", lab.TunnelServerIP, lab.TargetPort)},
		Notes: []string{mode,
			"客户端日志和写入磁盘两栏仅引擎（iOS 应用的日志和存储不在此测量）：the client here is the Go engine (mobile.Engine) " +
				"in dns's test role, not the iOS app and its extension; what the app stores is stated in README 隐私说明 and " +
				"PrivacyView, and enforced by StorageManifest and the privacy gate",
			"relay at installer defaults: traffic obfuscation (cover) up to level 2, at most 32 Mbit/s of cover in total; the app at 流量混淆 平衡 (level 1)",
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
