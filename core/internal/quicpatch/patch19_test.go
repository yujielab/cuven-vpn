package quicpatch

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
)

// countingController is a fixed-window Controller that does not pace itself,
// and counts what it is told.
type countingController struct {
	starts, sent, acked atomic.Int64
	panicOnAck          atomic.Bool
}

func (c *countingController) Start(congestion.State)             { c.starts.Add(1) }
func (c *countingController) OnPacketSent(congestion.SentPacket) { c.sent.Add(1) }
func (c *countingController) OnRTTUpdated()                      {}
func (c *countingController) OnCongestionEvent(int64, bool)      {}
func (c *countingController) OnAckEvent(congestion.AckEvent)     {}
func (c *countingController) OnSpuriousLoss(int64)               {}
func (c *countingController) OnPTO(time.Time)                    {}
func (c *countingController) SetMaxDatagramSize(int)             {}
func (c *countingController) Window() int                        { return 64 << 10 }
func (c *countingController) CanSend(inFlight int) bool          { return inFlight < 64<<10 }
func (c *countingController) PacingRate() float64                { return 50e6 / 8 }
func (c *countingController) OnPacketAcked(pn int64, priorInFlight int) {
	c.acked.Add(1)
	if c.panicOnAck.Load() {
		panic("controller bug")
	}
}

func dialPatch19(t *testing.T, server net.Addr) *quic.Conn {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	delay := &delayConn{PacketConn: udp, delay: 10 * time.Millisecond}
	tr := &quic.Transport{Conn: delay}
	t.Cleanup(func() { tr.Close(); delay.Close() })
	conn, err := tr.Dial(t.Context(), server, clientTLS(), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	time.Sleep(100 * time.Millisecond) // the handshake is confirmed (the echo server serves one stream: the test's)
	return conn
}

// TestSetCongestionControl (patch 19): a controller installed after the
// handshake is confirmed carries the connection's traffic; a second call
// within CongestionControlInterval is refused, a later one allowed; NewReno
// switches back.
func TestSetCongestionControl(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn := dialPatch19(t, server)
	c := &countingController{}
	if err := conn.SetCongestionControl(c); err != nil {
		t.Fatal(err)
	}
	exchange(t, conn, 256<<10, 0, 0)
	if c.starts.Load() != 1 || c.sent.Load() == 0 || c.acked.Load() == 0 {
		t.Fatalf("controller: %d starts, %d sent, %d acked", c.starts.Load(), c.sent.Load(), c.acked.Load())
	}
	if err := conn.SetCongestionControl(congestion.NewReno()); !errors.Is(err, quic.ErrCongestionControlTooSoon) {
		t.Fatalf("a second controller within the interval: %v", err)
	}
	interval := quic.CongestionControlInterval
	quic.CongestionControlInterval = 50 * time.Millisecond
	t.Cleanup(func() { quic.CongestionControlInterval = interval })
	time.Sleep(60 * time.Millisecond)
	if err := conn.SetCongestionControl(congestion.NewReno()); err != nil {
		t.Fatal(err)
	}
	sent := c.sent.Load()
	exchange(t, conn, 0, 20, 1000)
	if c.sent.Load() != sent {
		t.Fatal("the replaced controller still hears of sent packets")
	}
	if s := conn.ConnectionStats(); s.CCFallbacks != 0 {
		t.Fatalf("%d fallbacks", s.CCFallbacks)
	}
}

// TestSetInitialCongestionControl (patch 19): a connection's first controller,
// installed with SetInitialCongestionControl, does not spend the interval: a
// SetCongestionControl follows at once, and the interval applies from then
// on. A second initial installation is refused.
func TestSetInitialCongestionControl(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn := dialPatch19(t, server)
	first := &countingController{}
	if err := conn.SetInitialCongestionControl(first); err != nil {
		t.Fatal(err)
	}
	exchange(t, conn, 64<<10, 0, 0)
	if first.starts.Load() != 1 || first.sent.Load() == 0 {
		t.Fatalf("initial controller: %d starts, %d sent", first.starts.Load(), first.sent.Load())
	}
	if err := conn.SetInitialCongestionControl(congestion.NewReno()); !errors.Is(err, quic.ErrCongestionControlTooSoon) {
		t.Fatalf("a second initial controller: %v", err)
	}
	second := &countingController{}
	if err := conn.SetCongestionControl(second); err != nil {
		t.Fatalf("a controller right after the initial one: %v", err)
	}
	exchange(t, conn, 0, 20, 1000) // datagrams: the echo server serves one stream
	if second.starts.Load() != 1 || second.sent.Load() == 0 {
		t.Fatalf("second controller: %d starts, %d sent", second.starts.Load(), second.sent.Load())
	}
	if err := conn.SetCongestionControl(congestion.NewReno()); !errors.Is(err, quic.ErrCongestionControlTooSoon) {
		t.Fatalf("a third controller within the interval: %v", err)
	}
	if err := conn.SetInitialCongestionControl(congestion.NewReno()); !errors.Is(err, quic.ErrCongestionControlTooSoon) {
		t.Fatalf("an initial controller after others: %v", err)
	}
}

// TestSetCongestionControlGuard: a controller that panics on the live
// connection is replaced by NewReno; the transfer completes and
// CCFallbacks counts it.
func TestSetCongestionControlGuard(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn := dialPatch19(t, server)
	c := &countingController{}
	c.panicOnAck.Store(true)
	if err := conn.SetCongestionControl(c); err != nil {
		t.Fatal(err)
	}
	exchange(t, conn, 256<<10, 0, 0)
	if s := conn.ConnectionStats(); s.CCFallbacks != 1 {
		t.Fatalf("%d fallbacks", s.CCFallbacks)
	}
}

// TestMaxDatagramPayload (patch 20): SendDatagram accepts exactly
// MaxDatagramPayload bytes and refuses one more.
func TestMaxDatagramPayload(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn := dialPatch19(t, server)
	n := conn.MaxDatagramPayload()
	if n < 1000 {
		t.Fatalf("MaxDatagramPayload %d", n)
	}
	if err := conn.SendDatagram(make([]byte, n)); err != nil {
		t.Fatalf("%d bytes: %v", n, err)
	}
	var tooLarge *quic.DatagramTooLargeError
	if err := conn.SendDatagram(make([]byte, n+1)); !errors.As(err, &tooLarge) || tooLarge.MaxDatagramPayloadSize != int64(n) {
		t.Fatalf("%d bytes: %v", n+1, err)
	}
}

// TestSetCongestionControlMigration: the installed controller stays across a
// path migration and is started again there, forgetting the old path.
func TestSetCongestionControlMigration(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn := dialPatch19(t, server)
	c := &countingController{}
	if err := conn.SetCongestionControl(c); err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: udp}
	t.Cleanup(func() { tr.Close() })
	path, err := conn.AddPath(tr)
	if err != nil {
		t.Fatal(err)
	}
	if err := path.Probe(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := path.Switch(); err != nil {
		t.Fatal(err)
	}
	exchange(t, conn, 64<<10, 0, 0)
	if c.starts.Load() != 2 {
		t.Fatalf("%d starts", c.starts.Load())
	}
	sent := c.sent.Load()
	exchange(t, conn, 0, 10, 1000)
	if c.sent.Load() == sent {
		t.Fatal("the controller was dropped at the migration")
	}
}

// dropShortIn drops every short-header datagram the client receives while
// armed: HANDSHAKE_DONE and every ACK of 1-RTT data, so the client completes
// the handshake but cannot confirm it.
type dropShortIn struct {
	net.PacketConn
	armed atomic.Bool
}

func (c *dropShortIn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(b)
		if err != nil || n == 0 || b[0]&0x80 != 0 || !c.armed.Load() {
			return n, addr, err
		}
	}
}

// TestSetCongestionControlBeforeConfirmation: before the client has
// confirmed the handshake SetCongestionControl is refused with
// ErrHandshakeNotConfirmed; once HANDSHAKE_DONE gets through it is allowed.
func TestSetCongestionControlBeforeConfirmation(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	drop := &dropShortIn{PacketConn: udp}
	drop.armed.Store(true)
	tr := &quic.Transport{Conn: drop}
	t.Cleanup(func() { tr.Close() })
	conn, err := tr.Dial(t.Context(), server, clientTLS(), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	if err := conn.SetCongestionControl(congestion.NewReno()); !errors.Is(err, quic.ErrHandshakeNotConfirmed) {
		t.Fatalf("before confirmation: %v", err)
	}
	drop.armed.Store(false)
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := conn.SetCongestionControl(congestion.NewReno())
		if err == nil {
			break
		}
		if !errors.Is(err, quic.ErrHandshakeNotConfirmed) || time.Now().After(deadline) {
			t.Fatalf("after HANDSHAKE_DONE can arrive: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type startPanics struct{ countingController }

func (*startPanics) Start(congestion.State) { panic("start") }

// TestSetCongestionControlAllOrNothing (edge's relay hook): a controller that
// fails its Start is not installed: ErrCongestionControlStart, the
// connection keeps its controller, no fallback is counted, and the 10 s
// interval is not spent (the next call goes through at once).
func TestSetCongestionControlAllOrNothing(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn := dialPatch19(t, server)
	if err := conn.SetCongestionControl(&startPanics{}); !errors.Is(err, quic.ErrCongestionControlStart) {
		t.Fatalf("a controller that panics in Start: %v", err)
	}
	if s := conn.ConnectionStats(); s.CCFallbacks != 0 {
		t.Fatalf("%d fallbacks", s.CCFallbacks)
	}
	c := &countingController{}
	if err := conn.SetCongestionControl(c); err != nil {
		t.Fatalf("the next controller: %v", err)
	}
	exchange(t, conn, 64<<10, 0, 0)
	if c.sent.Load() == 0 {
		t.Fatal("the next controller does not send")
	}
}

type bypassPanics struct{ countingController }

func (*bypassPanics) ExcludesBypass() bool { panic("excludes") }

// R5's probe 1: a controller whose optional ExcludesBypass panics never
// crashes the process: the install is refused and the connection carries on.
func TestSetCongestionControlOptionalPanic(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn := dialPatch19(t, server)
	if err := conn.SetCongestionControl(&bypassPanics{}); !errors.Is(err, quic.ErrCongestionControlStart) {
		t.Fatal(err)
	}
	exchange(t, conn, 64<<10, 0, 0)
}

// stuckPacer is a self-pacing controller that never has budget and always
// names "now" as its deadline.
type stuckPacer struct {
	countingController
	checks atomic.Int64
}

func (*stuckPacer) TimeUntilSend() time.Time { return time.Time{} }
func (p *stuckPacer) HasPacingBudget(time.Time) bool {
	p.checks.Add(1)
	return false
}

// R5's probe 2: such a controller makes the connection wait at least 1 ms
// between tries instead of spinning (894,210 checks a second before).
func TestSetCongestionControlSelfPacingNoSpin(t *testing.T) {
	server := echoServer(t, &quic.Config{EnableDatagrams: true})
	conn := dialPatch19(t, server)
	p := &stuckPacer{}
	if err := conn.SetCongestionControl(p); err != nil {
		t.Fatal(err)
	}
	stream, err := conn.OpenStreamSync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	go stream.Write(make([]byte, 64<<10)) // data waits on the pacer
	time.Sleep(100 * time.Millisecond)
	before := p.checks.Load()
	time.Sleep(time.Second)
	checks := p.checks.Load() - before
	t.Logf("%d pacing checks in a second", checks)
	if checks > 20000 {
		t.Fatalf("%d pacing checks in a second: the run loop spins", checks)
	}
}

// appLimitedController is a fixed window and pacing rate that records the app-limited signal
// (congestion.AppLimitedAware).
type appLimitedController struct {
	countingController
	window     int
	rate       float64 // bytes per second; 0: countingController's
	calls      atomic.Int64
	violations atomic.Int64 // calls while the window blocked sending
	armed      atomic.Bool  // the bulk phase was asked for
	bulkFrom   atomic.Int64 // sent count at the bulk phase's first full-size packet; 0: not yet
	bulkEarly  atomic.Int64 // calls in the bulk phase's first packets, when data was certainly queued
}

func (c *appLimitedController) Window() int               { return c.window }
func (c *appLimitedController) CanSend(inFlight int) bool { return inFlight < c.window }
func (c *appLimitedController) PacingRate() float64 {
	if c.rate != 0 {
		return c.rate
	}
	return c.countingController.PacingRate()
}
func (c *appLimitedController) OnPacketSent(p congestion.SentPacket) {
	c.countingController.OnPacketSent(p)
	// The bulk phase starts at its first full-size packet: from then on the upload's data is certainly queued.
	if c.armed.Load() && p.Bytes >= 1200 {
		c.bulkFrom.CompareAndSwap(0, c.sent.Load())
	}
}
func (c *appLimitedController) OnAppLimited(bytesInFlight int) {
	c.calls.Add(1)
	if bytesInFlight >= c.window {
		c.violations.Add(1)
	}
	if from := c.bulkFrom.Load(); from != 0 && c.sent.Load()-from < 60 {
		c.bulkEarly.Add(1)
	}
}

var _ congestion.AppLimitedAware = (*appLimitedController)(nil)

// patch19Dialers are the two send loops: the plain one (delayConn hides the socket's GSO) and the GSO one (an
// unwrapped UDP socket), which is the relay's downlink path; the GSO one runs only where the kernel offers it.
func patch19Dialers(t *testing.T) map[string]func(*testing.T, net.Addr) *quic.Conn {
	return map[string]func(*testing.T, net.Addr) *quic.Conn{
		"plain": dialPatch19,
		"gso": func(t *testing.T, server net.Addr) *quic.Conn {
			if runtime.GOOS != "linux" || os.Getenv("QUIC_GO_DISABLE_GSO") != "" {
				t.Skip("GSO only on Linux, and not with QUIC_GO_DISABLE_GSO")
			}
			udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			tr := &quic.Transport{Conn: udp}
			t.Cleanup(func() { tr.Close(); udp.Close() })
			conn, err := tr.Dial(t.Context(), server, clientTLS(), &quic.Config{EnableDatagrams: true})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { conn.CloseWithError(0, "") })
			if !conn.ConnectionState().GSO {
				t.Skip("this kernel offers no GSO on the socket")
			}
			time.Sleep(100 * time.Millisecond) // the handshake is confirmed
			return conn
		},
	}
}

// TestSetCongestionControlAppLimited (patch 19, congestion.AppLimitedAware), on both send loops: a controller is
// told when the connection had nothing to send while it could (an application sending little), never while its
// window blocks sending, and not while a queued upload is being sent under a small window, nor while the pacer
// limits it.
func TestSetCongestionControlAppLimited(t *testing.T) {
	for name, dial := range patch19Dialers(t) {
		for _, limit := range []struct {
			name   string
			window int
			rate   float64
		}{
			{"window", 8 * 1200, 0},               // an 8-packet window
			{"pacing", 4 << 20, float64(1 << 20)}, // a 4 MiB window, paced at 1 MiB/s
		} {
			t.Run(name+"/"+limit.name, func(t *testing.T) {
				server := echoServer(t, &quic.Config{EnableDatagrams: true})
				conn := dial(t, server)
				c := &appLimitedController{window: limit.window, rate: limit.rate}
				if err := conn.SetCongestionControl(c); err != nil {
					t.Fatal(err)
				}
				// Little to send: a few datagrams, each answered.
				for range 10 {
					echoDatagram(t, conn)
					time.Sleep(10 * time.Millisecond)
				}
				if c.calls.Load() == 0 {
					t.Fatal("no app-limited signal while the application sent little")
				}
				// A queued 256 KiB upload (below the stream's flow-control window, so only the controller limits it).
				// The check starts at the upload's first full-size packet, when all of it is queued.
				c.armed.Store(true)
				exchange(t, conn, 256<<10, 0, 0)
				if c.bulkFrom.Load() == 0 {
					t.Fatal("the upload sent no full-size packet")
				}
				if n := c.bulkEarly.Load(); n != 0 {
					t.Fatalf("%d app-limited signals while the queued upload was limited by the %s", n, limit.name)
				}
				if n := c.violations.Load(); n != 0 {
					t.Fatalf("%d app-limited signals while the window blocked sending", n)
				}
				if s := conn.ConnectionStats(); s.CCFallbacks != 0 {
					t.Fatalf("%d fallbacks", s.CCFallbacks)
				}
			})
		}
	}
}

type appLimitedPanics struct{ countingController }

func (*appLimitedPanics) OnAppLimited(int) { panic("app-limited") }

// TestSetCongestionControlAppLimitedPanic, on both send loops: a panic in OnAppLimited is contained like any
// controller call: NewReno takes over and CCFallbacks counts it.
func TestSetCongestionControlAppLimitedPanic(t *testing.T) {
	for name, dial := range patch19Dialers(t) {
		t.Run(name, func(t *testing.T) {
			server := echoServer(t, &quic.Config{EnableDatagrams: true})
			conn := dial(t, server)
			if err := conn.SetCongestionControl(&appLimitedPanics{}); err != nil {
				t.Fatal(err)
			}
			for range 5 {
				echoDatagram(t, conn)
			}
			exchange(t, conn, 64<<10, 0, 0)
			if s := conn.ConnectionStats(); s.CCFallbacks != 1 {
				t.Fatalf("%d fallbacks", s.CCFallbacks)
			}
		})
	}
}

// echoDatagram sends one datagram and waits for its echo (no stream: the echo server serves one).
func echoDatagram(t *testing.T, conn *quic.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := conn.SendDatagram(make([]byte, 200)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ReceiveDatagram(ctx); err != nil {
		t.Fatal(err)
	}
}
