// Package dohtest runs a DNS-over-HTTPS server (net/http, the Go team's HTTP/2: a reference implementation, not ours)
// and a plain DNS server on a tunneltest peer, for tests of the core's resolver path. Tests only.
package dohtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// Name is the DoH server's certificate name.
const Name = "dns.test"

var (
	once sync.Once
	pool *x509.CertPool
	cert tls.Certificate
)

// Cert returns the test CA (holding the server's certificate for Name and the given addresses' family literals) and
// the server certificate.
func Cert(t testing.TB) (*x509.CertPool, tls.Certificate) {
	once.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: Name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			DNSNames: []string{Name}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")},
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true, IsCA: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(der)
		pool = x509.NewCertPool()
		pool.AddCert(leaf)
		cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	})
	return pool, cert
}

// Server is a DoH server on a peer.
type Server struct {
	srv      *http.Server
	answer   atomic.Pointer[func(query []byte) []byte]
	Requests atomic.Int64
}

// Serve starts a DoH server at addr:443 on peer; answer turns a query into an answer (nil: no answer, HTTP 502).
func Serve(t testing.TB, peer *tunneltest.Peer, addr netip.Addr, answer func(query []byte) []byte) *Server {
	t.Helper()
	_, c := Cert(t)
	s := &Server{}
	s.answer.Store(&answer)
	s.srv = &http.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{c}, NextProtos: []string{"h2"}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.Requests.Add(1)
			body, _ := io.ReadAll(r.Body)
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			a := (*s.answer.Load())(body)
			if a == nil {
				http.Error(w, "upstream", http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(a)
		}),
	}
	l := peer.ListenTCP(t, netip.AddrPortFrom(addr, 443))
	go func() { _ = s.srv.ServeTLS(l, "", "") }()
	t.Cleanup(func() { _ = s.srv.Close() })
	return s
}

// SetAnswer replaces the answer function.
func (s *Server) SetAnswer(answer func(query []byte) []byte) { s.answer.Store(&answer) }

// Close stops the server and every connection (DoH down).
func (s *Server) Close() { _ = s.srv.Close() }

// ServePlain answers plain DNS over UDP at addr:53 on peer.
func ServePlain(t testing.TB, peer *tunneltest.Peer, addr netip.Addr, answer func(query []byte) []byte) *atomic.Int64 {
	t.Helper()
	conn := peer.ListenUDP(t, netip.AddrPortFrom(addr, 53))
	var count atomic.Int64
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			count.Add(1)
			if a := answer(append([]byte(nil), buf[:n]...)); a != nil {
				_, _ = conn.WriteTo(a, from)
			}
		}
	}()
	return &count
}
