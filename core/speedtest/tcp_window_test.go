package speedtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// The speed test's TCP connection announces cuventransport.SpeedTestTCPWindow (8 MiB) per stream and per
// connection, not the carrier's TCPCarrierWindow: its own window must not limit what it measures.
func TestRelayTCPWindow(t *testing.T) {
	if cuventransport.SpeedTestTCPWindow != 8<<20 || cuventransport.SpeedTestTCPWindow <= cuventransport.TCPCarrierWindow {
		t.Fatalf("SpeedTestTCPWindow %d", cuventransport.SpeedTestTCPWindow)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay.test"},
		DNSNames: []string{"relay.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	type announced struct {
		stream, conn uint32
	}
	seen := make(chan announced, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(conn, preface); err != nil {
			return
		}
		framer := http2.NewFramer(conn, conn)
		var got announced
		for {
			frame, err := framer.ReadFrame()
			if err != nil {
				return
			}
			switch f := frame.(type) {
			case *http2.SettingsFrame:
				if v, ok := f.Value(http2.SettingInitialWindowSize); ok {
					got.stream = v
				}
			case *http2.WindowUpdateFrame:
				if f.StreamID == 0 {
					got.conn = f.Increment
					seen <- got
					return
				}
			}
		}
	}()
	testRoots = roots
	defer func() { testRoots = nil }()
	d := &relayDialer{serverName: "relay.test", carrier: CarrierTCP}
	conn, err := d.dialTCP(t.Context(), netip.MustParseAddrPort(listener.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.close()
	select {
	case got := <-seen:
		// As chrometls' TestHTTP2ClientWindow: INITIAL_WINDOW_SIZE and the connection's WINDOW_UPDATE are the window.
		if got.stream != cuventransport.SpeedTestTCPWindow || got.conn != cuventransport.SpeedTestTCPWindow {
			t.Fatalf("announced stream window %d, connection increment %d; want %d each", got.stream, got.conn,
				cuventransport.SpeedTestTCPWindow)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no SETTINGS and WINDOW_UPDATE from the speed test's connection")
	}
}
