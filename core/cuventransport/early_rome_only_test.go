package cuventransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// rome0RTTOnlyRelay starts a relay whose listener takes 0-RTT only for Rome (-rome-0rtt, no -early-data) and returns
// its address, counters and a client session cache holding one of its tickets.
func rome0RTTOnlyRelay(t *testing.T, cert testCertificate, key []byte) (net.Addr, *RelayCounters, tls.ClientSessionCache) {
	t.Helper()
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
	return relayAddr, counters, cache
}

// Review item 1: a relay whose listener takes 0-RTT only for Rome (-rome-0rtt without -early-data) answers a Solomon
// client's verified early CONNECT-UDP with 425, so 快速恢复连接 redoes it in 1-RTT instead of failing on the
// website's answer; the 1-RTT redo is served.
func TestEarlyFormWithRome0RTTOnly(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	relayAddr, counters, cache := rome0RTTOnlyRelay(t, cert, key)
	conn, h3 := dialEarly(t, localSocket(t), relayAddr, earlyClientTLS(cert, cache))
	defer conn.CloseWithError(0, "")
	var nonce [EarlyNonceSize]byte
	rand.Read(nonce[:])
	// No probe capsule: the 425's STOP_SENDING can race its write (fix-check flake, ~1/1900 under load).
	_, status, _ := earlyRequestProbe(t, conn, h3, key, nonce, false)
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

// Fix-check IMPORTANT 1: on a Rome-0-RTT-only relay the 425 waits for the handshake, so a captured verified early
// flight, replayed from another address, gets no answer and no carrier_too_early count; without the wait it got the
// 425 in a short-header datagram before the handshake, a keyless replay oracle.
// maxHalfRTTSettings bounds the short-header datagram carrying only the relay's 0.5-RTT SETTINGS.
const maxHalfRTTSettings = 64

func TestEarlyFormReplayRome0RTTOnly(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	relayAddr, counters, cache := rome0RTTOnlyRelay(t, cert, key)
	recorder := &flightRecorder{PacketConn: localSocket(t), held: make(chan struct{})}
	conn, h3 := dialEarly(t, recorder, relayAddr, earlyClientTLS(cert, cache))
	var nonce [EarlyNonceSize]byte
	rand.Read(nonce[:])
	_, status, _ := earlyRequestWritten(t, conn, h3, key, nonce, false, recorder.release)
	flight := recorder.flight()
	zeroRTT := 0
	for _, d := range flight {
		zeroRTT += countZeroRTT(d)
	}
	if zeroRTT == 0 || !conn.ConnectionState().Used0RTT {
		t.Fatal("the recorded flight carries no accepted 0-RTT request")
	}
	if status != http.StatusTooEarly || counters.CarrierTooEarly.Load() != 1 {
		t.Fatalf("honest early request: HTTP %d (want 425), carrier_too_early %d (want 1)", status, counters.CarrierTooEarly.Load())
	}
	conn.CloseWithError(0, "")
	time.Sleep(1500 * time.Millisecond) // the relay forgets the closed connection's IDs

	other := localSocket(t)
	for range 3 {
		replayFlight(t, other, relayAddr.(*net.UDPAddr), flight)
	}
	deadline := time.Now().Add(time.Second)
	buf := make([]byte, 2048)
	for {
		if err := other.SetReadDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		n, _, err := other.ReadFromUDP(buf)
		if err != nil {
			break
		}
		// Every connection, a replayed one too, gets the relay's HTTP/3 SETTINGS at 0.5-RTT (41 B here); the 425
		// coalesced with them made 97 B.
		if buf[0]&0x80 == 0 && n > maxHalfRTTSettings {
			t.Fatalf("a replayed flight got a %d-byte short-header datagram: more than the 0.5-RTT SETTINGS", n)
		}
	}
	if got := counters.CarrierTooEarly.Load(); got != 1 {
		t.Fatalf("replays moved carrier_too_early to %d", got)
	}
}
