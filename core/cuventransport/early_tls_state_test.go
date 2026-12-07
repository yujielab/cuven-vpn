package cuventransport

import (
	"context"
	"crypto/tls"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// A request that arrived in 0-RTT data and waited for the handshake (awaitHandshake) carries the connection's state
// as it is now: the decoy proxy then does not mark it as early data to the origin (RFC 8470 §5.1).
func TestAwaitHandshakeRefreshesTLSState(t *testing.T) {
	cert := newTestCertificate(t)
	server := cert.server.Clone()
	server.NextProtos = []string{"test"}
	ln, err := quic.ListenAddr("127.0.0.1:0", server, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := quic.DialAddr(ctx, ln.Addr().String(), cert.client("test"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.CloseWithError(0, "") })
	conn, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	slot := &https3Slot{earlyConn: conn}
	r := httptest.NewRequestWithContext(context.WithValue(ctx, https3SlotKey{}, slot), "GET", "https://example.com/", nil)
	r.TLS = &tls.ConnectionState{} // as http3 copied it from a 0-RTT request: HandshakeComplete false
	if !(&https3Relay{allow0RTT: true}).awaitHandshake(r) {
		t.Fatal("awaitHandshake refused a request whose handshake completed")
	}
	if !r.TLS.HandshakeComplete {
		t.Fatal("the request's TLS state still says the handshake is not complete")
	}
}
