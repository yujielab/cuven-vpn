package hy2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

func TestStrictPostQuantumAuthentication(t *testing.T) {
	for _, test := range []struct {
		name    string
		curve   tls.CurveID
		require bool
		ok      bool
	}{
		{name: "hybrid required and available", curve: tls.X25519MLKEM768, require: true, ok: true},
		{name: "hybrid required and unavailable", curve: tls.X25519, require: true},
		{name: "default permits classic fallback", curve: tls.X25519, ok: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, roots := startAuthServer(t, test.curve, "secret")
			client, err := Dial(t.Context(), Config{
				Address: server.String(), Auth: "secret", RootCAs: roots, RequirePostQuantum: test.require,
			})
			if !test.ok {
				if err == nil {
					_ = client.Close()
					t.Fatal("client accepted a classical-only server with hybrid required")
				}
				if !strings.Contains(err.Error(), "connect QUIC") {
					t.Fatalf("expected a QUIC TLS failure, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if got := client.connection.ConnectionState().TLS.CurveID; got != test.curve {
				t.Fatalf("negotiated curve = %v, want %v", got, test.curve)
			}
		})
	}
}

func TestAuthenticationRejectionDoesNotExposeCredential(t *testing.T) {
	server, roots := startAuthServer(t, tls.X25519, "secret")
	const credential = "wrong-test-credential"
	client, err := Dial(t.Context(), Config{Address: server.String(), Auth: credential, RootCAs: roots})
	if client != nil {
		_ = client.Close()
		t.Fatal("client was returned after authentication rejection")
	}
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") || strings.Contains(err.Error(), credential) {
		t.Fatalf("unexpected authentication error %v", err)
	}
}

func TestDialFallsBackWhenFirstAddressIsUnreachable(t *testing.T) {
	server, roots := startAuthServer(t, tls.X25519, "secret")
	_, port, err := net.SplitHostPort(server.String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	path, err := raceQUIC(ctx, []netip.Addr{
		netip.IPv6Loopback(), netip.MustParseAddr("127.0.0.1"),
	}, port, netpath.Hint{}, &tls.Config{
		ServerName: "127.0.0.1", RootCAs: roots,
		NextProtos: []string{http3.NextProtoH3}, MinVersion: tls.VersionTLS13,
	}, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer path.close(noError)
	if remote := path.conn.RemoteAddr().String(); remote != server.String() {
		t.Fatalf("remote = %s, want IPv4 fallback %s", remote, server)
	}
}

func startAuthServer(t *testing.T, curve tls.CurveID, credential string) (net.Addr, *x509.CertPool) {
	t.Helper()
	server := startAuthServerWith(t, curve, credential)
	return server.addr, server.roots
}

type authServer struct {
	addr     net.Addr
	roots    *x509.CertPool
	leaf     *x509.Certificate
	requests *atomic.Int32 // HTTP/3 requests that reached the handler
}

func startAuthServerWith(t *testing.T, curve tls.CurveID, credential string) authServer {
	t.Helper()
	fixture := httptest.NewTLSServer(nil)
	certificate := fixture.TLS.Certificates[0]
	leaf := fixture.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	fixture.Close()

	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{certificate}, NextProtos: []string{http3.NextProtoH3},
		MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{curve},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	requests := new(atomic.Int32)
	srv := &http3.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Host != "hysteria" || r.URL.Path != "/auth" || r.Method != http.MethodPost ||
			r.Header.Get("Hysteria-Auth") != credential || r.Header.Get("Hysteria-CC-RX") != "0" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Hysteria-UDP", "false")
		w.Header().Set("Hysteria-CC-RX", "auto")
		w.WriteHeader(233)
	})}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		_ = srv.ServeListener(listener)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = listener.Close()
		<-finished
	})
	return authServer{addr: listener.Addr(), roots: roots, leaf: leaf, requests: requests}
}

func TestCertificatePin(t *testing.T) {
	server := startAuthServerWith(t, tls.X25519, "secret")
	pin := sha256.Sum256(server.leaf.Raw)
	wrong := pin
	wrong[len(wrong)-1] ^= 1

	// A pin alone authenticates the server: the chain and the host name
	// are not checked.
	for _, test := range []struct {
		name       string
		roots      *x509.CertPool
		serverName string
	}{
		{name: "matching pin with trusted chain", roots: server.roots},
		{name: "matching pin with untrusted chain", roots: x509.NewCertPool()},
		{name: "matching pin with platform roots", roots: nil},
		{name: "matching pin with other host name", roots: x509.NewCertPool(), serverName: "other.test"},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, err := Dial(t.Context(), Config{
				Address: server.addr.String(), Auth: "secret", RootCAs: test.roots, ServerName: test.serverName,
				CertificatePin: pin[:],
			})
			if err != nil {
				t.Fatal(err)
			}
			_ = client.Close()
		})
	}

	for _, test := range []struct {
		name       string
		roots      *x509.CertPool
		serverName string
		pin        []byte
		want       string
	}{
		// A valid chain is not enough when the leaf differs from the pin.
		{name: "mismatching pin", roots: server.roots, pin: wrong[:], want: errCertificatePin.Error()},
		{name: "mismatching pin with untrusted chain", roots: x509.NewCertPool(), pin: wrong[:], want: errCertificatePin.Error()},
		// Without a pin the chain and the host name are verified as before.
		{name: "untrusted chain without pin", roots: x509.NewCertPool(), want: "unknown authority"},
		{name: "other host name without pin", roots: server.roots, serverName: "other.test", want: "certificate"},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := server.requests.Load()
			client, err := Dial(t.Context(), Config{
				Address: server.addr.String(), Auth: "secret", RootCAs: test.roots, ServerName: test.serverName,
				CertificatePin: test.pin,
			})
			if err == nil {
				_ = client.Close()
				t.Fatal("handshake succeeded")
			}
			if !strings.Contains(err.Error(), "connect QUIC") || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected a TLS failure mentioning %q, got %v", test.want, err)
			}
			if strings.Contains(err.Error(), "secret") {
				t.Fatalf("error exposes the credential: %v", err)
			}
			message := strings.ToLower(err.Error())
			for _, digest := range [][]byte{pin[:], wrong[:], pin[:8], wrong[:8]} {
				if strings.Contains(message, hex.EncodeToString(digest)) {
					t.Fatalf("error exposes a certificate digest: %v", err)
				}
			}
			if server.requests.Load() != before {
				t.Fatal("the credential was sent to an unverified server")
			}
		})
	}

	t.Run("invalid pin length", func(t *testing.T) {
		for _, length := range []int{1, sha256.Size - 1, sha256.Size + 1, 64} {
			client, err := Dial(t.Context(), Config{
				Address: server.addr.String(), Auth: "secret", RootCAs: server.roots, CertificatePin: make([]byte, length),
			})
			if err == nil {
				_ = client.Close()
				t.Fatalf("accepted a %d-byte pin", length)
			}
			if strings.Contains(err.Error(), "connect QUIC") {
				t.Fatalf("a %d-byte pin should be rejected before dialing: %v", length, err)
			}
		}
	})

	t.Run("no peer certificate", func(t *testing.T) {
		verify := verifyCertificatePin(pin[:])
		if err := verify(tls.ConnectionState{}); err != errCertificatePin {
			t.Fatalf("missing peer certificate: %v", err)
		}
		if err := verify(tls.ConnectionState{PeerCertificates: []*x509.Certificate{server.leaf}}); err != nil {
			t.Fatal(err)
		}
	})
}

// A server that advertises SETTINGS_H3_DATAGRAM must not make quic-go's HTTP/3
// layer consume DATAGRAM frames that carry Hysteria UDP messages. Each echo
// waits for the previous one, so a single lost datagram fails the test.
func TestServerHTTPDatagramSettingDoesNotConsumeDatagrams(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	certificate := fixture.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	fixture.Close()

	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{certificate}, NextProtos: []string{http3.NextProtoH3},
		MinVersion: tls.VersionTLS13,
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http3.Server{EnableDatagrams: true, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Hysteria-UDP", "true")
		w.WriteHeader(233)
	})}
	var served sync.WaitGroup
	t.Cleanup(func() {
		_ = srv.Close()
		_ = listener.Close()
		served.Wait()
	})
	served.Go(func() {
		connection, err := listener.Accept(context.Background())
		if err != nil {
			return
		}
		// Echo Hysteria UDP messages. The HTTP/3 server sees the same QUIC
		// connection and sends SETTINGS with H3_DATAGRAM enabled.
		served.Go(func() {
			for {
				datagram, err := connection.ReceiveDatagram(connection.Context())
				if err != nil {
					return
				}
				message, err := decodeUDP(datagram)
				if err != nil {
					continue
				}
				_ = connection.SendDatagram(message.encode(nil))
			}
		})
		_ = srv.ServeQUICConn(connection)
	})

	client, err := Dial(t.Context(), Config{Address: listener.Addr().String(), Auth: "secret", RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if !client.UDPEnabled() {
		t.Fatal("server UDP relay was not enabled")
	}
	session, err := client.OpenUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	const rounds = 64
	for round := range rounds {
		want := []byte{'d', 'g', byte(round)}
		if err := session.Send(want, "192.0.2.1:443"); err != nil {
			t.Fatal(err)
		}
		wait, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		got, source, err := session.Receive(wait)
		cancel()
		if err != nil {
			t.Fatalf("datagram %d of %d was not delivered: %v", round+1, rounds, err)
		}
		if !bytes.Equal(got, want) || source != "192.0.2.1:443" {
			t.Fatalf("datagram %d = %q from %q", round+1, got, source)
		}
	}
}

func TestTCPResponsePreservesPayload(t *testing.T) {
	stream := bytes.NewReader([]byte{0, 2, 'O', 'K', 2, '.', '.', 'd', 'a', 't', 'a'})
	if err := readTCPResponse(stream); err != nil {
		t.Fatal(err)
	}
	payload, err := io.ReadAll(stream)
	if err != nil || string(payload) != "data" {
		t.Fatalf("remaining payload = %q, error = %v", payload, err)
	}
}

func TestUDPFragmentsCompleteOutOfOrder(t *testing.T) {
	fragments := make(fragmentBuffer)
	now := time.Now()
	for _, index := range []uint8{2, 2, 0, 1} {
		original := udpMessage{sessionID: 42, packetID: 14, fragmentIndex: index,
			fragmentCount: 3, address: "[::1]:53", payload: []byte{'a' + index}}
		message, err := decodeUDP(original.encode(nil))
		if err != nil {
			t.Fatal(err)
		}
		complete, ready := fragments.complete(now, message)
		if ready != (index == 1) {
			t.Fatalf("ready = %t after fragment %d", ready, index)
		}
		if ready && string(complete.payload) != "abc" {
			t.Fatalf("assembled payload = %q", complete.payload)
		}
	}
}

func TestUDPSessionCloseUnblocksReceive(t *testing.T) {
	client := &Client{sessions: make(map[uint32]*UDPSession)}
	session := &UDPSession{client: client, id: 1, incoming: make(chan udpMessage, 1), closed: make(chan struct{})}
	client.sessions[session.id] = session
	client.enqueueDatagram(session, udpMessage{payload: []byte("a")})
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	_, _, err := session.Receive(context.Background())
	if err != net.ErrClosed || client.queuedBytes.Load() != 0 {
		t.Fatalf("Receive error = %v, queued payload bytes = %d", err, client.queuedBytes.Load())
	}
}
