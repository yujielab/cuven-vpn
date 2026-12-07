package chrometls

import (
	"bytes"
	"crypto/tls"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	utls "github.com/refraction-networking/utls"
)

type grabCache struct{ got []*utls.ClientSessionState }

func (g *grabCache) Get(string) (*utls.ClientSessionState, bool) { return nil, false }
func (g *grabCache) Put(_ string, s *utls.ClientSessionState) {
	if s != nil {
		g.got = append(g.got, s)
	}
}

// TestUTLSSessionConvertsToCryptoTLS: a session uTLS stores after a driver handshake re-encodes as crypto/tls's SessionState
// byte for byte (groundwork for handing driver tickets to crypto/tls's cache, Mirage + 快速恢复连接).
func TestUTLSSessionConvertsToCryptoTLS(t *testing.T) {
	config, _, pin := newServerTLS(t)
	addr := quicServer(t, config)
	g := &grabCache{}
	qc := &quic.Config{HandshakeIdleTimeout: 3 * time.Second, ClientTLSDriver: QUICDriver(QUICOptions{Pin: pin, SessionCache: g})}
	conn, err := quic.DialAddr(t.Context(), addr.String(), &tls.Config{ServerName: "relay.test", NextProtos: []string{"h3"}}, qc)
	if err != nil {
		t.Fatal(err)
	}
	exporterMatches(t, conn)
	time.Sleep(100 * time.Millisecond)
	conn.CloseWithError(0, "")
	if len(g.got) == 0 {
		t.Fatal("no session")
	}
	ticket, st, err := g.got[0].ResumptionState()
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	ss, err := tls.ParseSessionState(b)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	b2, _ := ss.Bytes()
	if !bytes.Equal(b, b2) {
		t.Fatal("SessionState does not round-trip")
	}
	t.Logf("ticket %d B, state %d B, roundtrip equal %v, earlyData %v", len(ticket), len(b), bytes.Equal(b, b2), ss.EarlyData)
}
