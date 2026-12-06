package cuventransport

import (
	"crypto/x509"
	"io"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Hooks for tests in package cuventransport_test, which may import chrometls (chrometls imports this package).

// RomeTestRelay is a relay serving Cuven Rome to one key user, on loopback.
type RomeTestRelay struct {
	f *romeFixture
	u romeUserKey
}

// StartRomeTestRelay starts a RomeTestRelay for the test's life.
func StartRomeTestRelay(t *testing.T) *RomeTestRelay {
	u := newRomeUserKey(t)
	return &RomeTestRelay{f: startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line("")), u: u}
}

// UDPAddr is the relay's QUIC address.
func (r *RomeTestRelay) UDPAddr() string { return r.f.udp.String() }

// RootCAs trusts the relay's certificate, issued for ServerName.
func (r *RomeTestRelay) RootCAs() *x509.CertPool { return r.f.cert.roots }

// ServerName is the name in the relay's certificate.
const ServerName = "relay.test"

// SessionAndEcho opens a Rome session with a type 1 authorization over conn, an established carrier Q connection,
// and carries "hello over rome" through a TCP flow to an echo server and back.
func (r *RomeTestRelay) SessionAndEcho(t *testing.T, conn *quic.Conn) {
	t.Helper()
	client := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
	select {
	case <-client.ReceivedSettings():
	case <-time.After(5 * time.Second):
		t.Fatal("no SETTINGS")
	}
	c := &romeQClient{conn: conn, client: client}
	_, _, auth, _, _ := openSessionQ(t, c, r.u)
	flow, rsp := c.request(t, flowRequest(echoTCP(t), auth))
	if rsp.StatusCode != 200 {
		t.Fatalf("flow status %d", rsp.StatusCode)
	}
	if _, err := flow.Write([]byte("hello over rome")); err != nil {
		t.Fatal(err)
	}
	if err := flow.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(flow); err != nil || string(got) != "hello over rome" {
		t.Fatalf("echo %q %v", got, err)
	}
}
