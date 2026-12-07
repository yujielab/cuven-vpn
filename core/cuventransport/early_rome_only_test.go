package cuventransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// Review item 1: a relay whose listener takes 0-RTT only for Rome (-rome-0rtt without -early-data) answers a Solomon
// client's verified early CONNECT-UDP with 425, so 快速恢复连接 redoes it in 1-RTT instead of failing on the
// website's answer; the 1-RTT redo is served.
func TestEarlyFormWithRome0RTTOnly(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	upstream := localSocket(t)
	listener := localSocket(t)
	relayAddr := listener.LocalAddr()
	users := filepath.Join(t.TempDir(), "rome-users")
	if err := os.WriteFile(users, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rome, err := NewRomeServer(RomeOptions{UsersFile: users, EarlyData: true, AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	counters := &RelayCounters{}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- ServeHTTPS3Relay(ctx, listener, cert.server, RelayConfig{Key: key, Upstream: socketAddr(upstream)},
			HTTPS3Options{Rome: rome, Counters: counters})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("relay did not stop")
		}
	})
	cache := tls.NewLRUClientSessionCache(4)
	{
		transport := &quic.Transport{Conn: localSocket(t)}
		t.Cleanup(func() { transport.Close() })
		dctx, dcancel := context.WithTimeout(t.Context(), 3*time.Second)
		conn, err := transport.Dial(dctx, relayAddr, earlyClientTLS(cert, cache), &quic.Config{EnableDatagrams: true})
		dcancel()
		if err != nil {
			t.Fatal(err)
		}
		stream, codec := authorize(t, newH3Client(t, conn), key)
		exchangeProbe(t, stream, codec)
		awaitClientTicket(t, cache, nil)
		conn.CloseWithError(0, "")
	}
	conn, h3 := dialEarly(t, localSocket(t), relayAddr, earlyClientTLS(cert, cache))
	defer conn.CloseWithError(0, "")
	var nonce [EarlyNonceSize]byte
	rand.Read(nonce[:])
	_, status, _ := earlyRequest(t, conn, h3, key, nonce)
	if !conn.ConnectionState().Used0RTT {
		t.Fatal("the relay did not accept 0-RTT (the test needs a listener that takes it)")
	}
	if status != http.StatusTooEarly {
		t.Fatalf("early CONNECT-UDP on a Rome-0-RTT-only relay: HTTP %d, want 425", status)
	}
	if counters.CarrierTooEarly.Load() != 1 || counters.CarrierRefused.Load() != 0 {
		t.Fatalf("carrier_too_early %d (want 1), carrier_refused %d (want 0)",
			counters.CarrierTooEarly.Load(), counters.CarrierRefused.Load())
	}
	stream, codec := authorize(t, &h3Client{conn: conn, http: h3}, key)
	exchangeProbe(t, stream, codec)
}
