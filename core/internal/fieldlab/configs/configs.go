//go:build fieldlab

package configs

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Protocol names one competitor configuration (DESIGN18 §1).
type Protocol string

// The field. Hysteria 2 appears twice: with Brutal (the client states its bandwidth) and with BBR (it does not).
const (
	WireGuard       Protocol = "wireguard"
	AmneziaWG       Protocol = "amneziawg"
	Hysteria2Brutal Protocol = "hysteria2-brutal"
	Hysteria2BBR    Protocol = "hysteria2-bbr"
	TUIC            Protocol = "tuic-v5"
	VLESSReality    Protocol = "vless-reality-vision"
	Trojan          Protocol = "trojan"
	Shadowsocks2022 Protocol = "shadowsocks-2022"
	Naive           Protocol = "naive"
)

// All is every protocol, in DESIGN18 §1's order.
var All = []Protocol{WireGuard, AmneziaWG, Hysteria2Brutal, Hysteria2BBR, TUIC, VLESSReality, Trojan, Shadowsocks2022, Naive}

// Lab is the lab topology a configuration is rendered for. The defaults (DefaultLab) are a server namespace at
// 10.200.0.1 and a client namespace at 10.200.0.2 on one veth pair.
type Lab struct {
	// Dir receives every file a configuration needs (configs, keys, certificates). It must exist.
	Dir string
	// ServerIP is the server's address on the lab link; ServerPort the port the competitor listens on (UDP or TCP).
	// ClientIP is the client's address on the lab link (Net uses it; the configurations do not depend on it).
	ServerIP   string
	ClientIP   string
	ServerPort int
	// SitePort is the local HTTPS site on the server (TLS 1.3, h2): REALITY's borrowed site, Trojan's fallback,
	// Hysteria's masquerade and Naive's probe-resistance page. TargetPort is the plain HTTP target the cells fetch
	// through the tunnel. Both are served by configs/site in the server namespace.
	SitePort   int
	TargetPort int
	// SOCKSPort is the client's local SOCKS5 port for the proxy protocols (127.0.0.1 in the client namespace).
	SOCKSPort int
	// TunnelServerIP and TunnelClientIP are the tunnel addresses of the WireGuard-family protocols (/24).
	TunnelServerIP, TunnelClientIP string
	// UpMbps and DownMbps are the client's stated bandwidth for Hysteria 2 with Brutal. They have no default: the
	// runner sets them from the cell's emulated path rate (Brutal sends at the stated rate whatever the loss, so a
	// rate above the path's would measure the configuration, not Hysteria), and Render refuses Brutal without them.
	UpMbps, DownMbps int
	// ServerName is the TLS name every certificate and client uses (a .test name; DNS never resolves it).
	ServerName string
	// AmneziaNoJunk drops AmneziaWG's junk packets (Jc, Jmin, Jmax) from the client, for the cells that compare
	// AmneziaWG with and without them; everything else stays as recommended.
	AmneziaNoJunk bool
	// FullDevice renders the client in its documented full-device mode (all routes and DNS into the tunnel) for the
	// leak and fail-closed rows; Render returns ErrNoFullDevice for a client that has none in the lab build.
	FullDevice bool
	// DialPort, when set, is the port the Hysteria 2 and TUIC clients dial instead of ServerPort (fieldlab's UDP
	// proxy in front of the server, on loopback).
	DialPort int
	// NoIPv6 leaves IPv6 out of the full-device modes, for a kernel without IPv6 (a departure stated in Notes).
	NoIPv6 bool
	// LeakResolver is the DNS server the client namespace's system resolver and the full-device clients use: a lab
	// address in the server namespace, off the link (reached by the default route), so a query that leaves outside
	// the tunnel is seen on the link.
	LeakResolver string
	// LogLevel is "" for each implementation's default logging, or "debug" for its most verbose level (the privacy
	// rows run both).
	LogLevel string
	// Hysteria 2's own per-user controls, for the limits cells; every other cell leaves them zero.
	// HysteriaServerUpMbps is the server's bandwidth up (its rate to each client, the client's download), the
	// per-connection limit its documentation offers; 0: none. HysteriaUsers switches the server to userpass auth
	// with that many users (user1, user2, …; the client is user1). HysteriaStatsPort turns on the traffic
	// statistics API on 127.0.0.1 in the server namespace, with HysteriaStatsSecret; its /kick disconnects users.
	HysteriaServerUpMbps int
	HysteriaUsers        int
	HysteriaStatsPort    int
	HysteriaStatsSecret  string
}

// DefaultLab returns the lab defaults in dir.
func DefaultLab(dir string) Lab {
	return Lab{Dir: dir, ServerIP: "10.200.0.1", ClientIP: "10.200.0.2", ServerPort: 443, SitePort: 8443, TargetPort: 8080,
		SOCKSPort: 1080, TunnelServerIP: "10.66.0.1", TunnelClientIP: "10.66.0.2", ServerName: "www.fieldlab.test",
		LeakResolver: "198.18.0.53"}
}

// Command is one process: a binary named as in fieldlab's versions.txt (or a system tool such as ip), its arguments
// and extra environment. Files in Args are absolute paths under Lab.Dir.
type Command struct {
	Binary string
	Args   []string
	Env    []string
}

// Side is what runs in one namespace: Pre in order (one-shot preparation), Daemon, a long-running process, then
// Setup in order once the daemon is up (for the WireGuard family: configure the interface the daemon created).
type Side struct {
	Pre    []Command
	Daemon Command
	Setup  []Command
	// Ready says how to tell the daemon is up: "udp:PORT", "tcp:PORT" (listening in the namespace), "file:PATH"
	// (exists; a userspace WireGuard's control socket) or "log:TEXT" (the daemon printed TEXT; configs.Net only).
	Ready string
}

// Access is how a cell sends traffic through the tunnel from the client namespace: through a local SOCKS5 proxy
// (proxy protocols) or straight to the server's tunnel address (WireGuard family).
type Access struct {
	SOCKS string // "127.0.0.1:1080", or empty
	// Target is the address of the plain HTTP target as seen through the tunnel.
	Target string
}

// Doc is where a configuration comes from: the documentation it follows, the version that documentation describes,
// and a short quote of the recommendation applied.
type Doc struct {
	URL, Version, Recommends string
}

// Setup is a rendered configuration.
type Setup struct {
	Protocol Protocol
	// Label is the row's name in a table, with every departure from the implementation's defaults in it.
	Label  string
	Server Side
	Client Side
	Access Access
	Docs   []Doc
	// Notes are deviations from the documentation forced by the lab (for example a test CA in place of a public
	// certificate), so a reviewer can judge whether the comparison is fair.
	Notes []string
}

// Render writes the files of protocol p for lab and returns how to run it. Each call generates fresh keys, IDs and
// certificates.
func Render(p Protocol, lab Lab) (*Setup, error) {
	s, err := render(p, lab)
	if err != nil || !lab.FullDevice {
		return s, err
	}
	if err := fullDevice(s, lab); err != nil {
		return nil, err
	}
	return s, nil
}

func render(p Protocol, lab Lab) (*Setup, error) {
	if lab.Dir == "" || lab.ServerIP == "" {
		return nil, errors.New("configs: lab needs a directory and a server address")
	}
	if fi, err := os.Stat(lab.Dir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("configs: %s is not a directory", lab.Dir)
	}
	switch p {
	case WireGuard:
		return renderWireGuard(lab)
	case AmneziaWG:
		return renderAmneziaWG(lab)
	case Hysteria2Brutal:
		return renderHysteria(lab, true)
	case Hysteria2BBR:
		return renderHysteria(lab, false)
	case TUIC:
		return renderTUIC(lab)
	case VLESSReality:
		return renderReality(lab)
	case Trojan:
		return renderTrojan(lab)
	case Shadowsocks2022:
		return renderShadowsocks(lab)
	case Naive:
		return renderNaive(lab)
	}
	return nil, fmt.Errorf("configs: unknown protocol %q", p)
}

func (l Lab) path(name string) string { return filepath.Join(l.Dir, name) }

func (l Lab) serverAddr() string { return net.JoinHostPort(l.ServerIP, fmt.Sprint(l.ServerPort)) }

// dialPort is the port clients dial: DialPort when set (a path emulator in front of the server), else ServerPort.
func (l Lab) dialPort() int {
	if l.DialPort != 0 {
		return l.DialPort
	}
	return l.ServerPort
}

func (l Lab) dialAddr() string { return net.JoinHostPort(l.ServerIP, fmt.Sprint(l.dialPort())) }

func (l Lab) socks() string { return net.JoinHostPort("127.0.0.1", fmt.Sprint(l.SOCKSPort)) }

func (l Lab) proxyTarget() string { return net.JoinHostPort(l.ServerIP, fmt.Sprint(l.TargetPort)) }

func (l Lab) write(name, content string) (string, error) {
	p := l.path(name)
	return p, os.WriteFile(p, []byte(content), 0o600)
}

// x25519 returns a fresh X25519 key pair as raw 32-byte keys.
func x25519() (private, public []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return k.Bytes(), k.PublicKey().Bytes(), nil
}

// wgKeys returns a WireGuard key pair, base64 (standard) as wg(8) writes them.
func wgKeys() (private, public string, err error) {
	priv, pub, err := x25519()
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub), nil
}

// randomBase64 returns n random bytes, base64 (standard).
func randomBase64(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// randomHex returns n random bytes, hex.
func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// uuid returns a random version 4 UUID.
func uuid() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// certs writes a fresh test CA (ca.pem) and a server certificate for lab.ServerName and lab.ServerIP signed by it
// (cert.pem, key.pem), once per directory, and returns their paths.
func certs(lab Lab) (ca, cert, key string, err error) {
	ca, cert, key = lab.path("ca.pem"), lab.path("cert.pem"), lab.path("key.pem")
	if _, err := os.Stat(key); err == nil {
		return ca, cert, key, nil
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	now := time.Now()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Cuven field lab test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return "", "", "", err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: lab.ServerName},
		DNSNames: []string{lab.ServerName}, IPAddresses: []net.IP{net.ParseIP(lab.ServerIP)},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return "", "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return "", "", "", err
	}
	for _, f := range []struct {
		path, kind string
		der        []byte
	}{{ca, "CERTIFICATE", caDER}, {cert, "CERTIFICATE", leafDER}, {key, "EC PRIVATE KEY", keyDER}} {
		if err := os.WriteFile(f.path, pem.EncodeToMemory(&pem.Block{Type: f.kind, Bytes: f.der}), 0o600); err != nil {
			return "", "", "", err
		}
	}
	return ca, cert, key, nil
}

// testCANote is the deviation every TLS-based configuration shares.
const testCANote = "The certificate comes from a per-run test CA (no public CA serves a .test name); the client trusts that CA " +
	"explicitly, as it would trust a public CA, and never skips verification."

// TestCerts returns the lab's per-run test CA and the leaf certificate and key for lab.ServerName (and lab.ServerIP),
// creating them on first use; for rows built outside this package (Cuven Solomon's --domain mode).
func TestCerts(lab Lab) (ca, cert, key string, err error) { return certs(lab) }
