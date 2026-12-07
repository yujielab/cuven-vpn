package chrometls

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// TestStockDriverSeedsZeroRTT: a cold dial through StockQUICDriver (token in client_random) leaves the relay's ticket
// in crypto/tls's cache, and the next dial without a driver resumes from it with 0-RTT (快速恢复连接 after a marked
// first contact).
func TestStockDriverSeedsZeroRTT(t *testing.T) {
	config, _, pin := newServerTLS(t)
	config = config.Clone()
	config.NextProtos = []string{"h3"}
	config.MinVersion = tls.VersionTLS13
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", config, &quic.Config{Allow0RTT: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				s, err := c.AcceptStream(context.Background())
				if err == nil {
					s.Write([]byte{1})
					s.Close()
				}
			}()
		}
	}()
	cache := tls.NewLRUClientSessionCache(4)
	clientTLS := &tls.Config{ServerName: "relay.test", NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13,
		ClientSessionCache: cache, InsecureSkipVerify: true}
	random := func([]byte) ([]byte, error) { return make([]byte, 32), nil }
	qc := &quic.Config{HandshakeIdleTimeout: 3 * time.Second,
		ClientTLSDriver: StockQUICDriver(QUICOptions{Pin: pin, ClientRandom: random})}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, ln.Addr().String(), clientTLS, qc)
	if err != nil {
		t.Fatal(err)
	}
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.Write([]byte{0})
	buf := make([]byte, 1)
	s.Read(buf)
	time.Sleep(100 * time.Millisecond) // the ticket
	conn.CloseWithError(0, "")
	if cs, ok := cache.Get("relay.test"); !ok || cs == nil {
		t.Fatal("no ticket in crypto/tls's cache after the driver's dial")
	}
	again, err := quic.DialAddrEarly(ctx, ln.Addr().String(), clientTLS, &quic.Config{HandshakeIdleTimeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer again.CloseWithError(0, "")
	select {
	case <-again.HandshakeComplete():
	case <-ctx.Done():
		t.Fatal("handshake")
	}
	st := again.ConnectionState()
	if !st.TLS.DidResume || !st.Used0RTT {
		t.Fatalf("second dial: resumed %v, 0-RTT %v", st.TLS.DidResume, st.Used0RTT)
	}
}
