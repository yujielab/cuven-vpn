package speedtest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// testRelay is an in-process Cuven relay serving HTTP/3 and the TCP carrier
// on the same port number, as on a server.
type testRelay struct {
	endpoint string
	pin      []byte
	roots    *x509.CertPool
}

func startTestRelay(t *testing.T, opts cuventransport.HTTPS3Options, keys ...[]byte) *testRelay {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"relay.test"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:   time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	server := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}}
	var udp *net.UDPConn
	var tcp net.Listener
	for range 20 {
		udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		tcp, err = net.Listen("tcp4", udp.LocalAddr().String())
		if err == nil {
			break
		}
		udp.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	cfg := cuventransport.RelayConfig{Key: keys[0], Keys: keys[1:], Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort()}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, server, server, cfg, opts) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the relay did not stop")
		}
	})
	digest := sha256.Sum256(der)
	return &testRelay{endpoint: udp.LocalAddr().String(), pin: digest[:], roots: roots}
}

func relayKey(b byte) []byte { return bytes.Repeat([]byte{b}, cuventransport.KeySize) }

// runRelayTest runs one test with plan and returns its last snapshot and
// its dialer, whose key the end of the test cleared.
func runRelayTest(t *testing.T, p Params, plan Plan) (Snapshot, *relayDialer) {
	t.Helper()
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	dialer := newRelayDialer(p)
	test := New()
	if err := test.start(plan.Limited(p.Limited), p.Carrier, dialer.dial, dialer.clear); err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{})
	go func() {
		test.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(30 * time.Second):
		test.Stop()
		t.Fatal("the test did not end")
	}
	return test.Snapshot(), dialer
}

// Against the relay, over both carriers: every phase is measured, and the
// key is cleared afterwards.
func TestRelaySpeedTest(t *testing.T) {
	relay := startTestRelay(t, cuventransport.HTTPS3Options{SpeedTest: true}, relayKey(7), relayKey(9))
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP} {
		s, dialer := runRelayTest(t, Params{Endpoint: relay.endpoint, Pin: relay.pin, RelayKey: relayKey(9), Carrier: carrier}, quickPlan())
		if s.Phase != PhaseFinished || s.Carrier != carrier || s.Progress != 1 {
			t.Fatalf("%s: phase %s, error %q", carrier, s.Phase, s.Error)
		}
		if s.LatencyMs == nil || s.JitterMs == nil || *s.LatencyMs < 0 || *s.LatencyMs > 1000 {
			t.Fatalf("%s: latency %v, jitter %v", carrier, s.LatencyMs, s.JitterMs)
		}
		for name, d := range map[string]DirectionResult{"download": s.Download, "upload": s.Upload} {
			if d.Reading == nil || *d.Reading <= 0 || len(d.Samples) == 0 || d.LoadedLatencyMs == nil {
				t.Fatalf("%s %s: reading %v, %d samples, loaded latency %v", carrier, name, d.Reading, len(d.Samples), d.LoadedLatencyMs)
			}
		}
		if s.BytesUsed < 1_000_000 {
			t.Fatalf("%s: %d bytes used", carrier, s.BytesUsed)
		}
		if dialer.key != nil {
			t.Fatalf("%s: the relay key was not cleared", carrier)
		}
		t.Logf("%s: latency %.2f ms, download %.0f Mbit/s, upload %.0f Mbit/s, %d bytes",
			carrier, *s.LatencyMs, *s.Download.Reading, *s.Upload.Reading, s.BytesUsed)
	}
}

// Low Data Mode lowers the caps.
func TestRelaySpeedTestLimited(t *testing.T) {
	relay := startTestRelay(t, cuventransport.HTTPS3Options{SpeedTest: true}, relayKey(7))
	plan := quickPlan()
	plan.PhaseDuration = 5 * time.Second
	plan.DownloadCap, plan.UploadCap = 3_000_000, 2_000_000
	s, _ := runRelayTest(t, Params{Endpoint: relay.endpoint, Pin: relay.pin, RelayKey: relayKey(7), Carrier: CarrierTCP, Limited: true}, plan)
	if s.Phase != PhaseFinished || !s.LimitedByDataMode || s.BytesUsed != 5_000_000 {
		t.Fatalf("phase %s, limited %v, %d bytes", s.Phase, s.LimitedByDataMode, s.BytesUsed)
	}
}

// A relay without the routes (older, or with them off) answers with its
// decoy, and so does a relay that does not hold the key: unsupported, over
// both carriers. So is a relay with the TCP carrier off, over TCP.
func TestRelayWithoutSpeedTest(t *testing.T) {
	old := startTestRelay(t, cuventransport.HTTPS3Options{}, relayKey(7))
	current := startTestRelay(t, cuventransport.HTTPS3Options{SpeedTest: true}, relayKey(7))
	noTCP := startTestRelay(t, cuventransport.HTTPS3Options{DisableTCPCarrier: true, SpeedTest: true}, relayKey(7))
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP} {
		for name, p := range map[string]Params{
			"older relay": {Endpoint: old.endpoint, Pin: old.pin, RelayKey: relayKey(7), Carrier: carrier},
			"unknown key": {Endpoint: current.endpoint, Pin: current.pin, RelayKey: relayKey(8), Carrier: carrier},
		} {
			s, _ := runRelayTest(t, p, quickPlan())
			if s.Phase != PhaseFailed || s.Error != ErrUnsupported || s.LatencyMs != nil {
				t.Fatalf("%s over %s: phase %s, error %q", name, carrier, s.Phase, s.Error)
			}
		}
	}
	s, _ := runRelayTest(t, Params{Endpoint: noTCP.endpoint, Pin: noTCP.pin, RelayKey: relayKey(7), Carrier: CarrierTCP}, quickPlan())
	if s.Phase != PhaseFailed || s.Error != ErrUnsupported {
		t.Fatalf("no TCP carrier: phase %s, error %q", s.Phase, s.Error)
	}
	s, _ = runRelayTest(t, Params{Endpoint: noTCP.endpoint, Pin: noTCP.pin, RelayKey: relayKey(7), Carrier: CarrierHTTPS3}, quickPlan())
	if s.Phase != PhaseFinished {
		t.Fatalf("no TCP carrier, over HTTP/3: phase %s, error %q", s.Phase, s.Error)
	}
}

func TestRelayAuthentication(t *testing.T) {
	relay := startTestRelay(t, cuventransport.HTTPS3Options{SpeedTest: true}, relayKey(7))
	other := sha256.Sum256([]byte("another certificate"))
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP} {
		s, _ := runRelayTest(t, Params{Endpoint: relay.endpoint, Pin: other[:], RelayKey: relayKey(7), Carrier: carrier}, quickPlan())
		if s.Phase != PhaseFailed || s.Error != ErrPinMismatch {
			t.Fatalf("wrong pin over %s: phase %s, error %q", carrier, s.Phase, s.Error)
		}
		// Without a pin the certificate must be valid for the server name.
		testRoots = relay.roots
		s, _ = runRelayTest(t, Params{Endpoint: relay.endpoint, ServerName: "relay.test", RelayKey: relayKey(7), Carrier: carrier}, quickPlan())
		if s.Phase != PhaseFinished {
			t.Fatalf("CA-verified over %s: phase %s, error %q", carrier, s.Phase, s.Error)
		}
		s, _ = runRelayTest(t, Params{Endpoint: relay.endpoint, ServerName: "other.test", RelayKey: relayKey(7), Carrier: carrier}, quickPlan())
		testRoots = nil
		if s.Phase != PhaseFailed || s.Error != ErrTLS {
			t.Fatalf("wrong server name over %s: phase %s, error %q", carrier, s.Phase, s.Error)
		}
	}
}

// Nothing listens: unreachable within the request timeout.
func TestRelayUnreachable(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	endpoint := socket.LocalAddr().String()
	socket.Close()
	plan := quickPlan()
	plan.RequestTimeout = 500 * time.Millisecond
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP} {
		start := time.Now()
		s, _ := runRelayTest(t, Params{Endpoint: endpoint, Pin: make([]byte, 32), RelayKey: relayKey(7), Carrier: carrier}, plan)
		if s.Phase != PhaseFailed || s.Error != ErrUnreachable || time.Since(start) > 5*time.Second {
			t.Fatalf("over %s: phase %s, error %q after %v", carrier, s.Phase, s.Error, time.Since(start))
		}
	}
}

// Another test of the same key holds the relay's two requests: busy.
func TestRelayBusy(t *testing.T) {
	relay := startTestRelay(t, cuventransport.HTTPS3Options{SpeedTest: true}, relayKey(7))
	p := Params{Endpoint: relay.endpoint, Pin: relay.pin, RelayKey: relayKey(7), Carrier: CarrierHTTPS3}
	holder := newRelayDialer(p)
	defer holder.clear()
	release := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	held := make(chan struct{}, 2)
	for range 2 {
		conn, err := holder.dial(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		go conn.Download(ctx, 50_000_000, func(int64) {
			select {
			case held <- struct{}{}:
			default:
			}
			<-release
		})
	}
	<-held
	<-held
	s, _ := runRelayTest(t, p, quickPlan())
	if s.Phase != PhaseFailed || s.Error != ErrBusy {
		t.Fatalf("phase %s, error %q", s.Phase, s.Error)
	}
	close(release)
}

// The public API, with the standard plan: Start, then Stop during the
// download.
func TestRelayStartStop(t *testing.T) {
	relay := startTestRelay(t, cuventransport.HTTPS3Options{SpeedTest: true}, relayKey(7))
	key := relayKey(7)
	test := New()
	if err := test.Start(Params{Endpoint: relay.endpoint, Pin: relay.pin, RelayKey: key, Carrier: CarrierHTTPS3}); err != nil {
		t.Fatal(err)
	}
	clear(key) // Start copied it.
	deadline := time.Now().Add(20 * time.Second)
	for {
		s := test.Snapshot()
		if s.Phase == PhaseDownload && len(s.Download.Samples) > 0 {
			break
		}
		if s.Phase == PhaseFailed || time.Now().After(deadline) {
			t.Fatalf("phase %s, error %q", s.Phase, s.Error)
		}
		time.Sleep(10 * time.Millisecond)
	}
	test.Stop()
	test.Wait()
	s := test.Snapshot()
	if s.Phase != PhaseStopped || s.LatencyMs == nil || s.Download.Reading == nil || s.Upload.Reading != nil {
		t.Fatalf("stopped: %+v", s)
	}
}

func TestParamsValidation(t *testing.T) {
	good := Params{Endpoint: "203.0.113.7:443", RelayKey: relayKey(7), Carrier: CarrierHTTPS3}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"[2001:db8::1]:443", "relay.example:8443", "Relay.Example:443"} {
		p := good
		p.Endpoint = endpoint
		if err := p.validate(); err != nil {
			t.Fatalf("%s: %v", endpoint, err)
		}
	}
	for name, change := range map[string]func(*Params){
		"no port":         func(p *Params) { p.Endpoint = "203.0.113.7" },
		"port 0":          func(p *Params) { p.Endpoint = "203.0.113.7:0" },
		"port 65536":      func(p *Params) { p.Endpoint = "203.0.113.7:65536" },
		"leading zero":    func(p *Params) { p.Endpoint = "203.0.113.7:0443" },
		"zone":            func(p *Params) { p.Endpoint = "[fe80::1%en0]:443" },
		"bad host":        func(p *Params) { p.Endpoint = "a_b:443" },
		"empty host":      func(p *Params) { p.Endpoint = ":443" },
		"bad server name": func(p *Params) { p.ServerName = "a b" },
		"short pin":       func(p *Params) { p.Pin = make([]byte, 31) },
		"short key":       func(p *Params) { p.RelayKey = make([]byte, 31) },
		"zero key":        func(p *Params) { p.RelayKey = make([]byte, 32) },
		"carrier":         func(p *Params) { p.Carrier = "udp" },
	} {
		p := good
		change(&p)
		if err := p.validate(); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if err := New().Start(Params{}); err == nil {
		t.Fatal("Start accepted empty params")
	}
	// The dialer's address of an IP endpoint needs no lookup.
	d := newRelayDialer(good)
	if addr, err := d.address(context.Background()); err != nil || addr != netip.MustParseAddrPort("203.0.113.7:443") {
		t.Fatalf("address %v %v", addr, err)
	}
	d.clear()
	if _, err := d.dial(context.Background()); !errors.Is(err, errEnded) {
		t.Fatalf("dial after clear: %v", err)
	}
}
