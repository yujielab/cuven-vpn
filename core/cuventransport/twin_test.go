package cuventransport

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// startOrigin runs the owner's origin web server over TLS with cert (a certificate for relay.test).
func startOrigin(t *testing.T, cert testCertificate) string {
	t.Helper()
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "the origin's own page")
	}))
	origin.TLS = cert.server.Clone()
	origin.StartTLS()
	t.Cleanup(origin.Close)
	return origin.Listener.Addr().String()
}

func twinOptions(t *testing.T, cert testCertificate, origin string, roots *x509.CertPool) *TwinOptions {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return &TwinOptions{Listener: listener, Origin: origin, Domain: "relay.test", TLS: cert.server, Roots: roots}
}

func TestTwinRoutesByToken(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	twin := twinOptions(t, cert, startOrigin(t, cert), cert.roots)
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key}, HTTPS3Options{Twin: twin})
	addr := twin.Listener.Addr().String()

	// A device with a token reaches the relay's carrier.
	if status := mirageCarrier(t, mirageDial(t, addr, f.cert, key), key); status != http.StatusOK {
		t.Fatalf("a device with a token got HTTP %d", status)
	}
	// Anyone else gets the origin itself.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cert.client()}}
	response, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if string(body) != "the origin's own page" {
		t.Fatalf("an unauthenticated visitor got %q", body)
	}
	// Even a holder of the key without a token reaches the origin, not the relay: the session it gets is the
	// origin's (no h2 here, so no carrier authorization can even be computed on it).
	if conn := mirageDial(t, addr, f.cert, nil); conn.ConnectionState().NegotiatedProtocol == "h2" {
		t.Fatal("a connection without a token negotiated the relay's h2")
	}
}

func TestTwinRefusesAnOriginWithoutTheDomain(t *testing.T) {
	cert := newTestCertificate(t) // names relay.test
	twin := twinOptions(t, cert, startOrigin(t, cert), cert.roots)
	twin.Domain = "other.test"
	udp := localSocket(t)
	tcp, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer tcp.Close()
	_, err := newHTTPSRelay(udp, tcp, cert.server, cert.server, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize), Upstream: socketAddr(localSocket(t))},
		HTTPS3Options{Twin: twin})
	if err == nil || !strings.Contains(err.Error(), "does not cover") {
		t.Fatalf("an origin without the relay's domain was accepted: %v", err)
	}
}

var _ = tls.VersionTLS13
