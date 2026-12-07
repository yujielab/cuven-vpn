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

// A relay whose listener takes 0-RTT only for Rome (-rome-0rtt without -early-data) serves a Solomon client's verified
// early CONNECT-UDP once the handshake completes (fix-check 2, item 4: no extra round trip for 快速恢复连接). Its nonce
// is single-use: the same early form on another connection gets 425, and the 1-RTT redo there is served.
func TestEarlyFormWithRome0RTTOnly(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	relayAddr, counters, cache := rome0RTTOnlyRelay(t, cert, key)
	var nonce [EarlyNonceSize]byte
	rand.Read(nonce[:])

	conn, h3 := dialEarly(t, localSocket(t), relayAddr, earlyClientTLS(cert, cache))
	defer conn.CloseWithError(0, "")
	stream, status, codec := earlyRequest(t, conn, h3, key, nonce)
	if !conn.ConnectionState().Used0RTT {
		t.Fatal("the relay did not accept 0-RTT (the test needs a listener that takes it)")
	}
	if status != http.StatusOK {
		t.Fatalf("early CONNECT-UDP on a Rome-0-RTT-only relay: HTTP %d, want 200", status)
	}
	if kind, _ := receiveEnvelope(t, stream, codec); kind != ProbeAck {
		t.Fatalf("relay answered the early probe with kind %v", kind)
	}
	if counters.CarrierTooEarly.Load() != 0 || counters.CarrierRefused.Load() != 0 {
		t.Fatalf("carrier_too_early %d, carrier_refused %d (want 0, 0)", counters.CarrierTooEarly.Load(),
			counters.CarrierRefused.Load())
	}

	again, h3again := dialEarly(t, localSocket(t), relayAddr, earlyClientTLS(cert, cache))
	defer again.CloseWithError(0, "")
	// No probe capsule: the 425's STOP_SENDING can race its write.
	if _, status, _ := earlyRequestProbe(t, again, h3again, key, nonce, false); status != http.StatusTooEarly {
		t.Fatalf("the same nonce on another connection: HTTP %d, want 425", status)
	}
	if counters.CarrierTooEarly.Load() != 1 || counters.CarrierRefused.Load() != 0 {
		t.Fatalf("carrier_too_early %d (want 1), carrier_refused %d (want 0)",
			counters.CarrierTooEarly.Load(), counters.CarrierRefused.Load())
	}
	redo, redoCodec := authorize(t, &h3Client{conn: again, http: h3again}, key)
	exchangeProbe(t, redo, redoCodec)
}

// Fix-check IMPORTANT 1: on a Rome-0-RTT-only relay a verified early form is answered only after the handshake, so a
// captured verified early flight, replayed from another address, gets no answer, starts no session and counts
// nothing; before the wait it got a 425 before the handshake, a keyless replay oracle.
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
	if status != http.StatusOK || counters.CarrierTooEarly.Load() != 0 {
		t.Fatalf("honest early request: HTTP %d (want 200), carrier_too_early %d (want 0)", status, counters.CarrierTooEarly.Load())
	}
	conn.CloseWithError(0, "")
	time.Sleep(1500 * time.Millisecond) // the relay forgets the closed connection's IDs

	sessions := earlySessions.Load()
	other := localSocket(t)
	for range 3 {
		replayFlight(t, other, relayAddr.(*net.UDPAddr), flight)
	}
	// The relay's answers to the replay are drained for a second. Their sizes say nothing: the relay pads its
	// 0.5-RTT flight to a random size for every connection, a replay of an unverified early request included. A 425
	// or a session is written only on the paths that count carrier_too_early or earlySessions, so the counters are
	// the oracle's signal.
	deadline := time.Now().Add(time.Second)
	buf := make([]byte, 2048)
	for {
		if err := other.SetReadDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if _, _, err := other.ReadFromUDP(buf); err != nil {
			break
		}
	}
	if got := counters.CarrierTooEarly.Load(); got != 0 {
		t.Fatalf("replays moved carrier_too_early to %d", got)
	}
	if n := earlySessions.Load() - sessions; n != 0 {
		t.Fatalf("replays started %d early sessions", n)
	}
}
