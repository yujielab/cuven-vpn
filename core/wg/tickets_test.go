package wg

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	utls "github.com/refraction-networking/utls"
)

func http3Usable() *http3.Settings {
	return &http3.Settings{EnableExtendedConnect: true, EnableDatagrams: true}
}

func ticketServer(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay.test"}, DNSNames: []string{"relay.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13}, roots
}

// handshake runs one TLS 1.3 connection with the client cache and reports whether it resumed. The client reads
// once so the server's ticket arrives.
func handshake(t *testing.T, server *tls.Config, roots *x509.CertPool, quicCache tls.ClientSessionCache, tcpCache utls.ClientSessionCache) bool {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		b, err := listener.Accept()
		if err != nil {
			return
		}
		defer b.Close()
		s := tls.Server(b, server)
		if s.Handshake() == nil {
			s.Write([]byte{1})
			s.Read(make([]byte, 1)) // until the client closes
		}
	}()
	a, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	one := make([]byte, 1)
	if quicCache != nil {
		c := tls.Client(a, &tls.Config{ServerName: "relay.test", RootCAs: roots, ClientSessionCache: quicCache})
		if _, err := c.Read(one); err != nil {
			t.Fatal(err)
		}
		return c.ConnectionState().DidResume
	}
	c := utls.Client(a, &utls.Config{ServerName: "relay.test", RootCAs: roots, ClientSessionCache: tcpCache})
	if _, err := c.Read(one); err != nil {
		t.Fatal(err)
	}
	return c.ConnectionState().DidResume
}

// TestTicketsSurviveExportAndImport: a fresh process's caches, given the export, resume with the relay on the first
// handshake, on both the HTTPS/3 (crypto/tls) and the TCP (uTLS) caches; the 快速恢复连接 relays come back without
// any RTT sample.
func TestTicketsSurviveExportAndImport(t *testing.T) {
	server, roots := ticketServer(t)
	old := NewSessionCaches()
	if old.ExportTickets() != nil {
		t.Fatal("empty caches export nothing")
	}
	if handshake(t, server, roots, old.quicTLS, nil) || handshake(t, server, roots, nil, old.utls) {
		t.Fatal("first handshakes cannot resume")
	}
	old.persona.early.put("relay\x00relay.test", "wifi-key", nil, 0) // forgets: nothing remembered
	old.persona.early.put("relay\x00relay.test", "net", http3Usable(), 20*time.Millisecond)
	data := old.ExportTickets()
	if len(data) == 0 || len(data) > MaxTicketExport {
		t.Fatalf("export of %d bytes", len(data))
	}
	if bytes.Contains(data, []byte("net")) {
		t.Fatal("no network key is exported")
	}

	fresh := NewSessionCaches()
	if err := fresh.ImportTickets(data); err != nil {
		t.Fatal(err)
	}
	if !handshake(t, server, roots, fresh.quicTLS, nil) {
		t.Fatal("HTTPS/3 cache: no resumption after import")
	}
	if !handshake(t, server, roots, nil, fresh.utls) {
		t.Fatal("TCP cache: no resumption after import")
	}
	if fresh.persona.early.get("relay\x00relay.test") == nil {
		t.Fatal("快速恢复连接 relay not restored")
	}
	if _, ok := fresh.persona.early.liveness("relay\x00relay.test", "net"); ok {
		t.Fatal("an imported relay has no RTT sample")
	}
	if len(fresh.ExportTickets()) == 0 {
		t.Fatal("imported sessions export again")
	}
}

func TestTicketImportRefusesMalformedInput(t *testing.T) {
	server, roots := ticketServer(t)
	old := NewSessionCaches()
	handshake(t, server, roots, old.quicTLS, nil)
	data := old.ExportTickets()
	for name, bad := range map[string][]byte{
		"version":   append([]byte{9}, data[1:]...),
		"truncated": data[:len(data)-1],
		"kind":      append(append([]byte{}, data...), 7, 0, 0, 0, 0, 0, 0),
		"oversized": append(append([]byte{}, data...), make([]byte, MaxTicketExport)...),
	} {
		fresh := NewSessionCaches()
		if fresh.ImportTickets(bad) == nil {
			t.Errorf("%s: accepted", name)
		}
		if fresh.ExportTickets() != nil {
			t.Errorf("%s: imported something", name)
		}
	}
	// A session TLS cannot parse is skipped, not fatal.
	garbled := append([]byte{}, data...)
	garbled[len(garbled)-3] ^= 0xff
	fresh := NewSessionCaches()
	_ = fresh.ImportTickets(garbled)
	if fresh.ImportTickets(nil) != nil {
		t.Fatal("nothing to import is fine")
	}
}

func TestTicketImportKeepsAFresherSession(t *testing.T) {
	server, roots := ticketServer(t)
	old := NewSessionCaches()
	handshake(t, server, roots, old.quicTLS, nil)
	data := old.ExportTickets()

	live := NewSessionCaches()
	handshake(t, server, roots, live.quicTLS, nil)
	before, _ := live.quicTLS.Get(tlsKeyOf(t, live))
	if err := live.ImportTickets(data); err != nil {
		t.Fatal(err)
	}
	after, _ := live.quicTLS.Get(tlsKeyOf(t, live))
	if before != after {
		t.Fatal("an import replaced the session the process already had")
	}
}

func tlsKeyOf(t *testing.T, c *SessionCaches) string {
	t.Helper()
	keys, _ := c.quicTLS.(*tlsTicketCache).latest.snapshot()
	if len(keys) != 1 {
		t.Fatalf("%d keys", len(keys))
	}
	return keys[0]
}
