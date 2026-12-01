package mobile

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/hy2"
)

func TestReceiveClock(t *testing.T) {
	start := time.Now()
	at := func(d time.Duration) time.Time { return start.Add(d) }
	var clock receiveClock
	clock.reset(start, 5)
	if idle := clock.idle(at(2500 * time.Millisecond)); idle != 2500*time.Millisecond {
		t.Fatalf("idle %v after start, want 2.5s", idle)
	}
	// An unchanged count is no packet.
	clock.observe(at(5*time.Second), 5)
	if idle := clock.idle(at(6 * time.Second)); idle != 6*time.Second {
		t.Fatalf("idle %v without new packets, want 6s", idle)
	}
	// New packets arrived after the previous sample, at 5 s at the earliest.
	clock.observe(at(10*time.Second), 7)
	if idle := clock.idle(at(10 * time.Second)); idle != 5*time.Second {
		t.Fatalf("idle %v after new packets, want 5s", idle)
	}
	// A stale, smaller count is no packet either.
	clock.observe(at(11*time.Second), 6)
	clock.observe(at(12*time.Second), 7)
	if idle := clock.idle(at(12 * time.Second)); idle != 7*time.Second {
		t.Fatalf("idle %v after a smaller count, want 7s", idle)
	}
	// A sample taken long after the previous one, as after the device
	// slept, dates new packets at the previous sample: the silent period
	// is not hidden.
	clock.observe(at(10*time.Minute), 8)
	if idle := clock.idle(at(10 * time.Minute)); idle != 10*time.Minute-12*time.Second {
		t.Fatalf("idle %v after a long gap, want the gap", idle)
	}
	// A time before the estimate, for example from a wall clock set back,
	// is measured on the monotonic clock and never negative.
	if idle := clock.idle(at(time.Second)); idle != 0 {
		t.Fatalf("idle %v before the last packet, want 0", idle)
	}
}

// countingTunnel is a packet tunnel that reports liveness like *wg.Tunnel.
type countingTunnel struct {
	*queueTunnel
	packets atomic.Uint64
	closed  chan struct{}
	once    sync.Once
}

func newCountingTunnel() *countingTunnel {
	return &countingTunnel{queueTunnel: newQueueTunnel(), closed: make(chan struct{})}
}

func (c *countingTunnel) PacketsReceived() uint64 { return c.packets.Load() }
func (c *countingTunnel) Done() <-chan struct{}   { return c.closed }
func (c *countingTunnel) fail()                   { c.once.Do(func() { close(c.closed) }) }

func shortenReceiveSampling(t *testing.T, interval time.Duration) {
	t.Helper()
	restore := receiveSampleInterval
	receiveSampleInterval = interval
	t.Cleanup(func() { receiveSampleInterval = restore })
}

func TestIdleSecondsLifecycle(t *testing.T) {
	shortenReceiveSampling(t, 20*time.Millisecond)
	engine, tun := NewEngine(), newCountingTunnel()
	defer engine.Stop()
	if idle := engine.IdleSeconds(); idle != -1 {
		t.Fatalf("IdleSeconds before Start = %d, want -1", idle)
	}
	open := func(context.Context) (packetTunnel, io.Closer, error) { return tun, nil, nil }
	if err := engine.start(1280, packetPolicy{}, open); err != nil {
		t.Fatal(err)
	}
	if idle := engine.IdleSeconds(); idle != 0 {
		t.Fatalf("IdleSeconds right after Start = %d, want 0", idle)
	}

	// Packets arriving every 100 ms keep the idle time below one second.
	for range 15 {
		tun.packets.Add(1)
		time.Sleep(100 * time.Millisecond)
		if idle := engine.IdleSeconds(); idle != 0 {
			t.Fatalf("IdleSeconds = %d while packets arrive", idle)
		}
	}
	// Without packets the idle time grows in whole seconds.
	time.Sleep(1100 * time.Millisecond)
	if idle := engine.IdleSeconds(); idle < 1 || idle > 3 {
		t.Fatalf("IdleSeconds = %d after 1.1 s without packets, want 1", idle)
	}
	tun.packets.Add(1)
	time.Sleep(100 * time.Millisecond)
	if idle := engine.IdleSeconds(); idle != 0 {
		t.Fatalf("IdleSeconds = %d after a new packet, want 0", idle)
	}

	// A failed connection is not running, before and after Stop.
	tun.fail()
	if idle := engine.IdleSeconds(); idle != -1 {
		t.Fatalf("IdleSeconds after the connection closed = %d, want -1", idle)
	}
	engine.Stop()
	if idle := engine.IdleSeconds(); idle != -1 {
		t.Fatalf("IdleSeconds after Stop = %d, want -1", idle)
	}
}

// hy2TestServer is a minimal Hysteria 2 server that authenticates any client
// and allows UDP. kill closes its socket without telling the client, like a
// server that crashed or a path that died.
type hy2TestServer struct {
	addr string
	pin  string
	kill func()
}

func startHY2TestServer(t *testing.T) hy2TestServer {
	t.Helper()
	fixture := httptest.NewTLSServer(nil)
	certificate := fixture.TLS.Certificates[0]
	leaf := fixture.Certificate()
	fixture.Close()

	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	transport := &quic.Transport{Conn: socket}
	listener, err := transport.Listen(&tls.Config{
		Certificates: []tls.Certificate{certificate}, NextProtos: []string{http3.NextProtoH3},
		MinVersion: tls.VersionTLS13,
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Hysteria-UDP", "true")
		w.WriteHeader(233)
	})}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.ServeListener(listener)
	}()
	t.Cleanup(func() {
		_ = server.Close()
		_ = listener.Close()
		_ = transport.Close()
		_ = socket.Close()
		<-served
	})
	digest := sha256.Sum256(leaf.Raw)
	return hy2TestServer{
		addr: socket.LocalAddr().String(),
		pin:  hex.EncodeToString(digest[:]),
		kill: func() { _ = socket.Close() },
	}
}

// A HY2 server that disappears without closing the QUIC connection ends the
// connection within the QUIC idle timeout. The session then reconnects, and
// when that fails for the outage budget (20 s while a network is usable)
// ReadBatch fails, the signal the tunnel provider reconnects on. Until then,
// keep-alive acknowledgments keep IdleSeconds near zero on an idle tunnel.
func TestHY2DeadServerFailsReadBatch(t *testing.T) {
	const idleTimeout = time.Second
	const outage = 20 * time.Second
	server := startHY2TestServer(t)
	restore := dialHY2Session
	dialHY2Session = func(ctx context.Context, cfg hy2.Config) (*hy2.Session, error) {
		cfg.MaxIdleTimeout, cfg.KeepAlivePeriod = idleTimeout, 200*time.Millisecond
		cfg.Obfuscation = 0
		return hy2.DialSession(ctx, cfg)
	}
	t.Cleanup(func() { dialHY2Session = restore })
	shortenReceiveSampling(t, 50*time.Millisecond)

	engine := NewEngine()
	defer engine.Stop()
	if err := engine.Start(server.addr, "secret", "", server.pin, 0, 1280, false, false, false); err != nil {
		t.Fatal(err)
	}
	// Idle for several timeouts: only keep-alives reach the server.
	time.Sleep(3 * idleTimeout)
	if idle := engine.IdleSeconds(); idle != 0 {
		t.Fatalf("IdleSeconds = %d on an idle tunnel with keep-alives, want 0", idle)
	}

	read := make(chan error, 1)
	go func() {
		_, err := engine.ReadBatch()
		read <- err
	}()
	server.kill()
	died := time.Now()
	select {
	case err := <-read:
		elapsed := time.Since(died)
		if err == nil {
			t.Fatal("ReadBatch returned a batch from a dead server")
		}
		if elapsed > 3*idleTimeout+outage {
			t.Fatalf("ReadBatch failed %v after the server died, want about %v", elapsed, idleTimeout+outage)
		}
		t.Logf("ReadBatch failed %v after the server died: %v", elapsed.Round(time.Millisecond), err)
	case <-time.After(2*outage + 15*time.Second):
		t.Fatal("ReadBatch stayed blocked after the server died")
	}
	if idle := engine.IdleSeconds(); idle != -1 {
		t.Fatalf("IdleSeconds = %d after the connection failed, want -1", idle)
	}
	packet := testIPv4("198.18.0.7", "1.1.1.1", protocolUDP, testUDP(50000, 443, []byte("x")))
	if err := engine.WriteBatch(encodeTestBatch(packet)); err == nil {
		t.Fatal("WriteBatch succeeded after the connection failed")
	}
	engine.Stop()
	if idle := engine.IdleSeconds(); idle != -1 {
		t.Fatalf("IdleSeconds after Stop = %d, want -1", idle)
	}
	if _, err := engine.ReadBatch(); !errors.Is(err, errEngineInactive) {
		t.Fatalf("ReadBatch after Stop returned %v", err)
	}
}
