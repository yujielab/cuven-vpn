package wg

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

const testServerName = "cuven-relay.test"

func TestTunnelThroughCuvenRelay(t *testing.T) {
	t.Run("v3", func(t *testing.T) {
		testTunnelThroughCuvenRelay(t, false)
	})
	t.Run("HTTPS3", func(t *testing.T) {
		testTunnelThroughCuvenRelay(t, true)
	})
}

func testTunnelThroughCuvenRelay(t *testing.T, https3 bool) {
	const mtu = 1280
	env := newTestEnv(t, https3, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client, err := Open(ctx, env.cfg, mtu)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	t.Run("IPv4", func(t *testing.T) {
		assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	})
	t.Run("IPv6", func(t *testing.T) {
		assertPacketRoundTrip(t, ctx, client, env.server.tun, "2001:db8::2", "2001:db8:1::8", 1280)
	})
	t.Run("handshake time", func(t *testing.T) {
		handshake, err := lastHandshake(client.device)
		if err != nil {
			t.Fatal(err)
		}
		if age := time.Since(time.Unix(0, handshake)); handshake == 0 || age < -time.Second || age > 30*time.Second {
			t.Fatalf("unexpected WireGuard handshake time %d", handshake)
		}
	})
	t.Run("wrong relay key", func(t *testing.T) {
		bad := env.cfg
		bad.TransportKey = base64.StdEncoding.EncodeToString(randomSharedKey(t))
		short, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		invalid, err := Open(short, bad, mtu)
		if err == nil {
			invalid.Close()
			t.Fatal("relay accepted an incorrect transport key")
		}
		if https3 {
			// The path is derived from the key, so the decoy answers.
			if !strings.Contains(err.Error(), "rejected CONNECT-UDP") {
				t.Fatalf("wanted HTTP/3 authorization rejection, got %v", err)
			}
		} else if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "Cuven relay probe") {
			t.Fatalf("wanted missing authenticated probe, got %v", err)
		}
	})
	if https3 {
		t.Run("untrusted certificate", func(t *testing.T) {
			bad := env.cfg
			bad.RootCAs = x509.NewCertPool()
			invalid, err := Open(ctx, bad, mtu)
			if err == nil {
				invalid.Close()
				t.Fatal("accepted an untrusted HTTPS/3 certificate")
			}
			if !strings.Contains(err.Error(), "certificate") {
				t.Fatalf("wanted a certificate rejection, got %v", err)
			}
		})
		t.Run("right certificate pin", func(t *testing.T) {
			spaceOpens() // past the WireGuard server's 50 ms flood protection (the shared tunnel's handshake)
			pinned := env.cfg
			digest := sha256.Sum256(env.leaf)
			pinned.CertificatePin = digest[:]
			tunnel, err := Open(ctx, pinned, mtu)
			if err != nil {
				t.Fatal(err)
			}
			defer tunnel.Close()
			assertPacketRoundTrip(t, ctx, tunnel, env.server.tun, "192.0.2.2", "198.51.100.9", 1280)
		})
		t.Run("wrong certificate pin", func(t *testing.T) {
			bad := env.cfg
			bad.CertificatePin = randomSharedKey(t)
			invalid, err := Open(ctx, bad, mtu)
			if err == nil {
				invalid.Close()
				t.Fatal("accepted a certificate that does not match the pin")
			}
			if !strings.Contains(err.Error(), "pinned SHA-256 fingerprint") {
				t.Fatalf("wanted a certificate pin rejection, got %v", err)
			}
		})
		t.Run("wrong host name", func(t *testing.T) {
			bad := env.cfg
			bad.ServerName = "other.test"
			invalid, err := Open(ctx, bad, mtu)
			if err == nil {
				invalid.Close()
				t.Fatal("accepted a certificate for another host name")
			}
			if !strings.Contains(err.Error(), "certificate") {
				t.Fatalf("wanted a host name verification error, got %v", err)
			}
		})
		// A pin replaces chain and host name verification.
		t.Run("pin with untrusted chain", func(t *testing.T) {
			spaceOpens() // past the WireGuard server's 50 ms flood protection (right certificate pin's handshake)
			pinned := env.cfg
			digest := sha256.Sum256(env.leaf)
			pinned.CertificatePin = digest[:]
			pinned.RootCAs = x509.NewCertPool()
			tunnel, err := Open(ctx, pinned, mtu)
			if err != nil {
				t.Fatal(err)
			}
			tunnel.Close()
		})
		t.Run("pin with other host name", func(t *testing.T) {
			// The previous subtest's handshake was moments ago: wait out the WireGuard server's 50 ms flood
			// protection, which drops another initiation from the same peer.
			spaceOpens()
			pinned := env.cfg
			digest := sha256.Sum256(env.leaf)
			pinned.CertificatePin = digest[:]
			pinned.ServerName = "other.test"
			tunnel, err := Open(ctx, pinned, mtu)
			if err != nil {
				t.Fatal(err)
			}
			tunnel.Close()
		})
	}
	t.Run("wrong WireGuard PSK", func(t *testing.T) {
		bad := env.cfg
		bad.PresharedKey = base64.StdEncoding.EncodeToString(randomSharedKey(t))
		short, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		invalid, err := Open(short, bad, mtu)
		if err == nil {
			invalid.Close()
			t.Fatal("WireGuard accepted an incorrect peer PSK")
		}
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "WireGuard peer handshake") {
			t.Fatalf("wanted incomplete WireGuard handshake, got %v", err)
		}
	})
}

// The client always sends version 3, so a relay started with a legacy
// envelope never answers its probes.
func TestLegacyRelayRejected(t *testing.T) {
	for _, version := range []cuventransport.Version{cuventransport.Version1, cuventransport.Version2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			env := newTestEnv(t, false, version)
			short, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			invalid, err := Open(short, env.cfg, 1280)
			if err == nil {
				invalid.Close()
				t.Fatal("version 3 client connected to a legacy relay")
			}
			if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "Cuven relay probe") {
				t.Fatalf("wanted missing authenticated probe, got %v", err)
			}
		})
	}
}

func TestConfigValidation(t *testing.T) {
	base := Config{
		Endpoint:      "127.0.0.1:9",
		PrivateKey:    base64.StdEncoding.EncodeToString(randomSharedKey(t)),
		PeerPublicKey: base64.StdEncoding.EncodeToString(randomSharedKey(t)),
		TransportKey:  base64.StdEncoding.EncodeToString(randomSharedKey(t)),
	}
	for _, test := range []struct {
		name   string
		mutate func(*Config)
		mtu    int
		want   string
	}{
		{"pin without HTTPS/3", func(c *Config) { c.CertificatePin = make([]byte, 32) }, 1280, "requires Cuven HTTPS/3"},
		{"short pin", func(c *Config) { c.HTTPS3 = true; c.CertificatePin = make([]byte, 31) }, 1280, "32-byte SHA-256"},
		{"long pin", func(c *Config) { c.HTTPS3 = true; c.CertificatePin = make([]byte, 33) }, 1280, "32-byte SHA-256"},
		{"MTU too small", func(*Config) {}, 1279, "MTU"},
		{"MTU too large", func(*Config) {}, wireGuardMTU + 1, "MTU"},
		{"zero private key", func(c *Config) { c.PrivateKey = base64.StdEncoding.EncodeToString(make([]byte, 32)) }, 1280, "private key"},
		{"short relay key", func(c *Config) { c.TransportKey = base64.StdEncoding.EncodeToString(make([]byte, 16)) }, 1280, "relay key"},
		{"bad PSK", func(c *Config) { c.PresharedKey = "not base64" }, 1280, "preshared key"},
		{"TCP without HTTPS/3", func(c *Config) { c.Carriers = []Carrier{CarrierTCP} }, 1280, "require Cuven HTTPS/3"},
		{"UDP with HTTPS/3", func(c *Config) { c.HTTPS3 = true; c.Carriers = []Carrier{CarrierUDP} }, 1280, "UDP carrier"},
		{"no carriers", func(c *Config) { c.Carriers = []Carrier{} }, 1280, "at least one"},
		{"unknown carrier", func(c *Config) { c.Carriers = []Carrier{CarrierNone} }, 1280, "unknown Cuven carrier"},
		{"duplicate carrier", func(c *Config) { c.HTTPS3 = true; c.Carriers = []Carrier{CarrierTCP, CarrierHTTPS3, CarrierTCP} }, 1280, "listed twice"},
		{"duplicate UDP carrier", func(c *Config) { c.Carriers = []Carrier{CarrierUDP, CarrierUDP} }, 1280, "listed twice"},
		{"obfuscation level", func(c *Config) { c.Obfuscation = 3 }, 1280, "obfuscation"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := base
			test.mutate(&cfg)
			tunnel, err := Open(t.Context(), cfg, test.mtu)
			if err == nil {
				tunnel.Close()
				t.Fatal("accepted an invalid configuration")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("wanted an error about %q, got %v", test.want, err)
			}
		})
	}
	if wireGuardMTU < 1280 {
		t.Fatalf("version 3 envelopes leave room for an MTU of only %d", wireGuardMTU)
	}
}

type testServer struct {
	dev  *device.Device
	tun  *memoryTUN
	addr netip.AddrPort
}

type testEnv struct {
	server    *testServer
	relayKey  []byte
	relayAddr netip.AddrPort
	version   cuventransport.Version
	https3    bool
	tlsConfig *tls.Config
	leaf      []byte
	cfg       Config
	stopRelay func()
}

// newTestEnv starts a WireGuard server and a relay in front of it and returns
// a client configuration for them. A zero version selects the relay default.
func newTestEnv(t *testing.T, https3 bool, version cuventransport.Version) *testEnv {
	t.Helper()
	return newTestEnvWithName(t, https3, version, testServerName)
}

// newTestEnvWithName is newTestEnv with certName as the only DNS name of the
// HTTPS/3 relay's self-signed certificate. An empty certName leaves the
// certificate without names, like cuven-wg-relay -generate-cert does.
func newTestEnvWithName(t *testing.T, https3 bool, version cuventransport.Version, certName string) *testEnv {
	t.Helper()
	clientKey := newWireGuardKey(t)
	serverKey := newWireGuardKey(t)
	psk := randomSharedKey(t)
	env := &testEnv{
		server:   startWireGuardServer(t, serverKey, clientKey.PublicKey(), psk),
		relayKey: randomSharedKey(t),
		version:  version,
		https3:   https3,
	}
	var roots *x509.CertPool
	if https3 {
		env.tlsConfig, roots, env.leaf = newTLSConfig(t, certName)
	}
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	env.relayAddr = listener.LocalAddr().(*net.UDPAddr).AddrPort()
	env.startRelay(t, listener)
	env.cfg = Config{
		Endpoint:      env.relayAddr.String(),
		PrivateKey:    base64.StdEncoding.EncodeToString(clientKey.Bytes()),
		PeerPublicKey: base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
		PresharedKey:  base64.StdEncoding.EncodeToString(psk),
		TransportKey:  base64.RawStdEncoding.EncodeToString(env.relayKey),
		HTTPS3:        https3,
		ServerName:    testServerName,
		RootCAs:       roots,
	}
	return env
}

// startRelay serves the relay on listener until stopRelay or the end of the test.
// testHTTPS3Options are the options of the test relay's HTTPS/3 listener (zero: the defaults); a test that changes
// them restores them.
var testHTTPS3Options cuventransport.HTTPS3Options

// testRelayNegotiation is the test relay's WP-NEG offer (zero: none); a test that changes it restores it.
var testRelayNegotiation cuventransport.Negotiation

func (env *testEnv) startRelay(t *testing.T, listener *net.UDPConn) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	relayErr := make(chan error, 1)
	cfg := cuventransport.RelayConfig{
		Key: env.relayKey, Upstream: env.server.addr, Version: env.version, MaxPeersPerIP: 64,
		Negotiation: testRelayNegotiation,
	}
	go func() {
		if env.https3 {
			relayErr <- cuventransport.ServeHTTPS3Relay(ctx, listener, env.tlsConfig, cfg, testHTTPS3Options)
		} else {
			relayErr <- cuventransport.ServeRelay(ctx, listener, cfg)
		}
	}()
	var once sync.Once
	env.stopRelay = func() {
		once.Do(func() {
			cancel()
			if err := <-relayErr; err != nil {
				t.Errorf("relay stopped with error: %v", err)
			}
		})
	}
	t.Cleanup(env.stopRelay)
}

// startWireGuardServer binds an explicit port: wireguard-go leaves
// listen_port out of its UAPI dump when it was asked for port zero.
func startWireGuardServer(t *testing.T, serverKey *ecdh.PrivateKey, clientKey *ecdh.PublicKey, psk []byte) *testServer {
	t.Helper()
	for attempt := 0; ; attempt++ {
		port := freeUDPPort(t)
		tun := newMemoryTUN(1280)
		dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\npreshared_key=%s\nallowed_ip=192.0.2.2/32\nallowed_ip=2001:db8::2/128\n",
			hex.EncodeToString(serverKey.Bytes()), port, hex.EncodeToString(clientKey.Bytes()), hex.EncodeToString(psk)))
		if err == nil {
			err = dev.Up()
		}
		if err == nil {
			t.Cleanup(dev.Close)
			return &testServer{dev: dev, tun: tun, addr: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}
		}
		dev.Close()
		if attempt == 4 {
			t.Fatalf("start WireGuard server: %v", err)
		}
	}
}

func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	return uint16(socket.LocalAddr().(*net.UDPAddr).Port)
}

// newTLSConfig returns a server configuration with a self-signed
// certificate, a pool that trusts it and the certificate's DER encoding. An
// empty serverName leaves the certificate without names.
func newTLSConfig(t *testing.T, serverName string) (*tls.Config, *x509.CertPool, []byte) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if serverName != "" {
		certificate.DNSNames = []string{serverName}
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return &tls.Config{Certificates: []tls.Certificate{
		{Certificate: [][]byte{der}, PrivateKey: privateKey},
	}}, roots, der
}

func assertPacketRoundTrip(t *testing.T, ctx context.Context, client *Tunnel, server *memoryTUN, source, destination string, size int) {
	t.Helper()
	up := makeTestPacket(source, destination, size)
	if err := client.WritePacket(up); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-server.egress:
		if !bytes.Equal(got, up) {
			t.Fatal("WireGuard server received different packet bytes")
		}
	case <-ctx.Done():
		t.Fatalf("server did not receive packet: %v", ctx.Err())
	}
	down := makeTestPacket(destination, source, size)
	if err := server.inject(down); err != nil {
		t.Fatal(err)
	}
	got, err := client.ReadPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, down) {
		t.Fatal("Cuven client received different packet bytes")
	}
}

// eventuallyRoundTrip retries a round trip, for paths that may drop the
// first packets while they recover. Other packets are skipped.
func eventuallyRoundTrip(t *testing.T, ctx context.Context, client *Tunnel, server *memoryTUN, size int) {
	t.Helper()
	for attempt := byte(0); attempt < 10; attempt++ {
		up := makeTestPacket("192.0.2.2", "198.51.100.8", size)
		up[len(up)-1] = attempt
		if err := client.WritePacket(up); err != nil {
			t.Fatal(err)
		}
		if !receiveMatching(ctx, server.egress, up, 500*time.Millisecond) {
			continue
		}
		down := makeTestPacket("198.51.100.8", "192.0.2.2", size)
		down[len(down)-1] = attempt
		if err := server.inject(down); err != nil {
			t.Fatal(err)
		}
		if receiveMatching(ctx, client.tun.egress, down, 500*time.Millisecond) {
			return
		}
	}
	t.Fatal("no packet round trip completed")
}

func receiveMatching(ctx context.Context, packets <-chan []byte, want []byte, wait time.Duration) bool {
	timeout := time.NewTimer(wait)
	defer timeout.Stop()
	for {
		select {
		case got := <-packets:
			if bytes.Equal(got, want) {
				return true
			}
		case <-timeout.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

func makeTestPacket(source, destination string, size int) []byte {
	src := netip.MustParseAddr(source)
	dst := netip.MustParseAddr(destination)
	packet := bytes.Repeat([]byte{0x42}, size)
	if src.Is4() {
		clear(packet[:20])
		packet[0] = 0x45
		packet[8], packet[9] = 64, 17
		binary.BigEndian.PutUint16(packet[2:4], uint16(size))
		copy(packet[12:16], src.AsSlice())
		copy(packet[16:20], dst.AsSlice())
	} else {
		clear(packet[:40])
		packet[0] = 0x60
		packet[6], packet[7] = 17, 64
		binary.BigEndian.PutUint16(packet[4:6], uint16(size-40))
		copy(packet[8:24], src.AsSlice())
		copy(packet[24:40], dst.AsSlice())
	}
	return packet
}

func newWireGuardKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func randomSharedKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func TestPeerKeysCleared(t *testing.T) {
	serverKey := newWireGuardKey(t)
	keys := peerKeys{hasPSK: true}
	copy(keys.private[:], newWireGuardKey(t).Bytes())
	copy(keys.public[:], serverKey.PublicKey().Bytes())
	copy(keys.preshared[:], randomSharedKey(t))
	dev := device.NewDevice(newMemoryTUN(1280), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	endpoint := netip.MustParseAddrPort("127.0.0.1:9")
	if err := configurePeer(dev, endpoint, &keys, 25); err != nil {
		t.Fatal(err)
	}
	state, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	// wireguard-go stores the private key clamped, so only its presence is checked.
	if !strings.Contains(state, "private_key=") {
		t.Fatal("WireGuard configuration lacks the private key")
	}
	for _, want := range []string{
		"public_key=" + hex.EncodeToString(keys.public[:]),
		"preshared_key=" + hex.EncodeToString(keys.preshared[:]),
		"endpoint=127.0.0.1:9", "persistent_keepalive_interval=25", "allowed_ip=0.0.0.0/0", "allowed_ip=::/0",
	} {
		if !strings.Contains(state, want+"\n") {
			t.Fatalf("WireGuard configuration lacks %q", strings.SplitN(want, "=", 2)[0])
		}
	}
	// With the obfuscation's own keepalives, WireGuard sends none.
	if err := configurePeer(dev, endpoint, &keys, 0); err != nil {
		t.Fatal(err)
	}
	if state, err = dev.IpcGet(); err != nil || !strings.Contains(state, "persistent_keepalive_interval=0\n") {
		t.Fatalf("keepalive not disabled: %v", err)
	}
	keys.clear()
	if keys.private != [32]byte{} || keys.preshared != [32]byte{} {
		t.Fatal("secret key arrays were not cleared")
	}
}
