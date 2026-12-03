package quicpatch

import (
	"errors"
	"net"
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
