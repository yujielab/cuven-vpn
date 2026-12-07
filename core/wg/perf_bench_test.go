package wg

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"golang.zx2c4.com/wireguard/device"
)

// Per-packet CPU and allocations of the client's hot paths (BENCH7), without
// sockets, quic-go or wireguard-go. Run with
//
//	CUVEN_PERF=1 go test ./wg -run '^$' -bench '^BenchmarkPerf' -benchmem -count=3
//
// and see TestPerfAllocs for the same paths as testing.AllocsPerRun.

// perfMessage is a WireGuard transport message carrying an inner packet of
// size bytes: header, encrypted packet and tag.
func perfMessage(size int) []byte {
	message := make([]byte, device.MessageTransportHeaderSize+size+16)
	binary.LittleEndian.PutUint32(message, device.MessageTransportType)
	return message
}

func perfCodec(tb testing.TB) *cuventransport.Codec {
	tb.Helper()
	codec, err := cuventransport.NewCodec(bytes.Repeat([]byte{7}, cuventransport.KeySize))
	if err != nil {
		tb.Fatal(err)
	}
	return codec
}

// perfDiscard is a carrierConn that drops what it is given.
type perfDiscard struct {
	written atomic.Uint64
	closed  chan struct{}
}

func newPerfDiscard() *perfDiscard { return &perfDiscard{closed: make(chan struct{})} }

func (c *perfDiscard) kind() Carrier               { return CarrierHTTPS3 }
func (c *perfDiscard) readPacket() ([]byte, error) { <-c.closed; return nil, io.EOF }
func (c *perfDiscard) writePacket([]byte) error    { c.written.Add(1); return nil }
func (c *perfDiscard) writeCover([]byte) bool      { return true }
func (c *perfDiscard) maxEnvelope() int            { return cuventransport.MaxDatagramSize }
func (c *perfDiscard) stats() carrierStats         { return carrierStats{} }
func (c *perfDiscard) packetsReceived() uint64     { return 0 }
func (c *perfDiscard) relayFeatures() cuventransport.RelayFeatures {
	return cuventransport.RelayFeatures{}
}
func (c *perfDiscard) migrate(context.Context, netpath.Hint) error {
	return netpath.ErrMigrationUnsupported
}
func (c *perfDiscard) done() <-chan struct{} { return c.closed }
func (c *perfDiscard) Close() error          { return nil }

// perfDatagramSink is a DatagramWriter that keeps nothing: it stands in for
// quic-go's SendDatagram, which copies the datagram into a frame.
type perfDatagramSink struct{ datagrams atomic.Uint64 }

func (s *perfDatagramSink) SendDatagram([]byte) error { s.datagrams.Add(1); return nil }

// SendDatagramOwned stands in for quic-go patch 31 (hot path H1).
func (s *perfDatagramSink) SendDatagramOwned([]byte, bool) error { s.datagrams.Add(1); return nil }
func (s *perfDatagramSink) TryWriteAll([]byte) error             { return nil }

func perfManager(tb testing.TB, conn carrierConn) (*carrierManager, *activeCarrier) {
	tb.Helper()
	m := newCarrierManager("127.0.0.1:443", []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:443")},
		netpath.Hint{}, NewSessionCaches(), defaultHealth)
	tb.Cleanup(m.watchdog.Stop)
	ac := &activeCarrier{conn: conn, codec: perfCodec(tb)}
	m.current.Store(ac)
	return m, ac
}

// perfQueued is a carrierConn whose writes go to an HTTPS/3 carrier's send
// queue; the rest is perfDiscard, since the carrier has no QUIC connection.
type perfQueued struct {
	*perfDiscard
	carrier *https3Carrier
}

func (c perfQueued) writePacket(envelope []byte) error { return c.carrier.writePacket(envelope) }
func (c perfQueued) maxEnvelope() int                  { return c.carrier.maxEnvelope() }
func (c perfQueued) sealHeadroom() int                 { return c.carrier.sealHeadroom() }
func (c perfQueued) writeSealed(buf []byte, headroom int, eligible bool, tag sendq.Tag) error {
	return c.carrier.writeSealed(buf, headroom, eligible, tag)
}

// perfHTTPS3Writer is the HTTPS/3 carrier's send queue and writer goroutine
// in front of a perfDatagramSink.
func perfHTTPS3Writer(tb testing.TB) (perfQueued, *perfDatagramSink) {
	return perfHTTPS3WriterSealed(tb, false)
}

// perfHTTPS3WriterSealed is perfHTTPS3Writer with hot path H1 (sealed buffers to SendDatagramOwned) on or off.
func perfHTTPS3WriterSealed(tb testing.TB, sealed bool) (perfQueued, *perfDatagramSink) {
	tb.Helper()
	sink := &perfDatagramSink{}
	ctx, cancel := context.WithCancel(context.Background())
	carrier := &https3Carrier{
		writer: newDatagramLimiter(sink, 0),
		queue:  sendq.New(quicDataQueue, quicCoverQueue),
		ctx:    ctx, cancel: cancel,
		srtt: func() time.Duration { return 20 * time.Millisecond }, // no QUIC connection here
	}
	if sealed {
		carrier.sealed, carrier.owned = true, sink
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		carrier.writeLoop()
	}()
	tb.Cleanup(func() {
		cancel()
		<-done
	})
	return perfQueued{newPerfDiscard(), carrier}, sink
}

func BenchmarkPerfEnvelopeSeal(b *testing.B) {
	perfRequire(b)
	for _, size := range []int{0, 64, 1280} {
		b.Run(perfSizeName(size), func(b *testing.B) {
			codec, message := perfCodec(b), perfMessage(size)
			b.SetBytes(int64(len(message)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := codec.SealLimit(cuventransport.ClientToServer, cuventransport.Data, message, cuventransport.MaxDatagramSize); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkPerfEnvelopeOpen(b *testing.B) {
	perfRequire(b)
	for _, size := range []int{0, 64, 1280} {
		b.Run(perfSizeName(size), func(b *testing.B) {
			codec, message := perfCodec(b), perfMessage(size)
			envelope, err := codec.SealLimit(cuventransport.ServerToClient, cuventransport.Data, message, cuventransport.MaxDatagramSize)
			if err != nil {
				b.Fatal(err)
			}
			dst := make([]byte, 0, cuventransport.MaxPayloadSize)
			b.SetBytes(int64(len(message)))
			b.ReportAllocs()
			for b.Loop() {
				if _, _, err := codec.OpenTo(cuventransport.ServerToClient, dst, envelope); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func perfSizeName(size int) string {
	switch size {
	case 0:
		return "keepalive"
	case 64:
		return "inner64"
	default:
		return "inner1280"
	}
}

// BenchmarkPerfManagerSend is the bind's send path for one 1280-byte inner
// packet: sendWireGuard, the obfuscation check, the seal and the carrier's
// writePacket. "discard" stops there; "https3-queue" adds the HTTPS/3
// carrier's send queue and writer goroutine down to the CONNECT-UDP framing.
func BenchmarkPerfManagerSend(b *testing.B) {
	perfRequire(b)
	message := perfMessage(1280)
	b.Run("discard", func(b *testing.B) {
		m, _ := perfManager(b, newPerfDiscard())
		b.SetBytes(int64(len(message)))
		b.ReportAllocs()
		for b.Loop() {
			m.sendWireGuard([][]byte{message})
		}
	})
	b.Run("https3-queue", func(b *testing.B) {
		carrier, sink := perfHTTPS3Writer(b)
		m, _ := perfManager(b, carrier)
		b.SetBytes(int64(len(message)))
		b.ReportAllocs()
		for b.Loop() {
			m.sendWireGuard([][]byte{message})
		}
		b.ReportMetric(float64(sink.datagrams.Load())/float64(b.N), "written/op")
	})
	b.Run("https3-sealed", func(b *testing.B) {
		carrier, sink := perfHTTPS3WriterSealed(b, true)
		m, _ := perfManager(b, carrier)
		b.SetBytes(int64(len(message)))
		b.ReportAllocs()
		for b.Loop() {
			m.sendWireGuard([][]byte{message})
		}
		b.ReportMetric(float64(sink.datagrams.Load())/float64(b.N), "written/op")
	})
	b.Run("tcp-capsule", func(b *testing.B) {
		b.ReportAllocs()
		envelope := make([]byte, 1343)
		for b.Loop() {
			_ = appendTCPCapsule(envelope)
		}
	})
}

// BenchmarkPerfManagerReceive is the receive path for one envelope from the
// carrier: the pump's copy into a pooled buffer and the bind's open.
func BenchmarkPerfManagerReceive(b *testing.B) {
	perfRequire(b)
	m, ac := perfManager(b, newPerfDiscard())
	message := perfMessage(1280)
	envelope, err := ac.codec.SealLimit(cuventransport.ServerToClient, cuventransport.Data, message, cuventransport.MaxDatagramSize)
	if err != nil {
		b.Fatal(err)
	}
	dst := make([]byte, cuventransport.MaxPayloadSize)
	b.SetBytes(int64(len(message)))
	b.ReportAllocs()
	for b.Loop() {
		buf := envelopeBuffers.Get().(*[cuventransport.MaxDatagramSize]byte)
		n := copy(buf[:], envelope)
		if _, ok := m.open(inboundItem{buf: buf, n: n, from: ac}, dst); !ok {
			b.Fatal("envelope not opened")
		}
	}
}

// TestPerfAllocs records the allocations per packet of the same paths.
func TestPerfAllocs(t *testing.T) {
	perfRequire(t)
	codec, message := perfCodec(t), perfMessage(1280)
	r := perfResult{"workload": "allocs"}
	r["envelope_seal"] = testing.AllocsPerRun(1000, func() {
		_, _ = codec.SealLimit(cuventransport.ClientToServer, cuventransport.Data, message, cuventransport.MaxDatagramSize)
	})
	envelope, _ := codec.SealLimit(cuventransport.ServerToClient, cuventransport.Data, message, cuventransport.MaxDatagramSize)
	dst := make([]byte, 0, cuventransport.MaxPayloadSize)
	r["envelope_open"] = testing.AllocsPerRun(1000, func() {
		_, _, _ = codec.OpenTo(cuventransport.ServerToClient, dst, envelope)
	})
	m, ac := perfManager(t, newPerfDiscard())
	r["manager_send_discard"] = testing.AllocsPerRun(1000, func() { m.sendWireGuard([][]byte{message}) })
	received, _ := ac.codec.SealLimit(cuventransport.ServerToClient, cuventransport.Data, message, cuventransport.MaxDatagramSize)
	out := make([]byte, cuventransport.MaxPayloadSize)
	r["manager_receive"] = testing.AllocsPerRun(1000, func() {
		buf := envelopeBuffers.Get().(*[cuventransport.MaxDatagramSize]byte)
		n := copy(buf[:], received)
		m.open(inboundItem{buf: buf, n: n, from: ac}, out)
	})
	// The writer goroutine allocates too, so this one counts the whole
	// process (AllocsPerRun reads the global counter). AllocsPerRun runs on
	// one P, hence the yield while the writer works.
	carrier, _ := perfHTTPS3Writer(t)
	m3, _ := perfManager(t, carrier)
	r["manager_send_https3_queue"] = testing.AllocsPerRun(1000, func() {
		m3.sendWireGuard([][]byte{message})
		for carrier.carrier.queue.Waiting() {
			runtime.Gosched()
		}
	})
	sealedCarrier, _ := perfHTTPS3WriterSealed(t, true)
	ms, _ := perfManager(t, sealedCarrier)
	r["manager_send_https3_sealed"] = testing.AllocsPerRun(1000, func() {
		ms.sendWireGuard([][]byte{message})
		for sealedCarrier.carrier.queue.Waiting() {
			runtime.Gosched()
		}
	})
	r["tcp_capsule"] = testing.AllocsPerRun(1000, func() { _ = appendTCPCapsule(envelope) })
	perfRecord(t, r)
}
