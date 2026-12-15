package wg

import (
	"slices"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// backlogCarrier is a carrier in reliable carriage whose stream backlog the test sets.
type backlogCarrier struct {
	fixedLimitCarrier
	backlogged bool
	stream     []int
}

func (c *backlogCarrier) streamBacklogged() bool { return c.backlogged }
func (c *backlogCarrier) writeReliable(envelope []byte, _ sendq.Tag) bool {
	c.stream = append(c.stream, len(envelope))
	return true
}

// R21 loss-8 (held, off by default), the client's half, which acts only on a carrier that sends its upload as
// capsules (the lab's reliable-carriage switch): with the switch on a Data envelope bound for the reliable stream is
// sealed at its own size only while the stream is backlogged. With the stream idle its sizes are the size policy's, as before; a message short enough
// to stay a DATAGRAM keeps its padding; off, the default, nothing changes.
func TestClientSealsUnpaddedOnlyWhenBacklogged(t *testing.T) {
	if cuventransport.ReliableUnpadded() {
		t.Fatal("rc-unpadded is on by default: it is held until its tell is measured")
	}
	cuventransport.SetReliableUnpadded(true)
	t.Cleanup(func() { cuventransport.SetReliableUnpadded(false) })
	codec, err := cuventransport.NewHTTPS3CodecV4Session(bytesOf(7, cuventransport.KeySize),
		cuventransport.TLSSession{HandshakeComplete: true, Version: 0x0304, NegotiatedProtocol: "h3",
			ExportKeyingMaterial: func(string, []byte, int) ([]byte, error) { return bytesOf(1, 32), nil }}, 4, false)
	if err != nil {
		t.Fatal(err)
	}
	const inner = 1280
	bare := inner + codec.Overhead()
	bucket := func(size int) bool { return slices.Contains(cuventransport.WireBuckets(), size) }
	send := func(backlogged bool, n int) *backlogCarrier {
		t.Helper()
		carrier := &backlogCarrier{fixedLimitCarrier: fixedLimitCarrier{limit: 1360}, backlogged: backlogged}
		m := newTestManager()
		m.current.Store(&activeCarrier{conn: carrier, codec: codec})
		for range 200 {
			m.sendData(make([]byte, n))
		}
		return carrier
	}

	idle := send(false, inner)
	if len(idle.stream) != 200 || len(idle.sent) != 0 {
		t.Fatalf("idle: %d on the stream, %d as datagrams", len(idle.stream), len(idle.sent))
	}
	for _, size := range idle.stream {
		if size == bare || !bucket(size) {
			t.Fatalf("idle stream: an envelope of %d bytes (bare %d); the size policy's buckets are unchanged", size, bare)
		}
	}

	busy := send(true, inner)
	if len(busy.stream) != 200 || len(busy.sent) != 0 {
		t.Fatalf("backlogged: %d on the stream, %d as datagrams", len(busy.stream), len(busy.sent))
	}
	for _, size := range busy.stream {
		if size != bare {
			t.Fatalf("backlogged stream: an envelope of %d bytes, want the bare %d", size, bare)
		}
	}

	small := send(true, cuventransport.ReliableMin())
	if len(small.stream) != 0 || len(small.sent) != 200 {
		t.Fatalf("small: %d on the stream, %d as datagrams", len(small.stream), len(small.sent))
	}
	for _, size := range small.sent {
		if !bucket(size) {
			t.Fatalf("small message under backlog: an envelope of %d bytes, not a bucket", size)
		}
	}

	cuventransport.SetReliableUnpadded(false) // the default: held
	for _, size := range send(true, inner).stream {
		if size == bare || !bucket(size) {
			t.Fatalf("the default (off): an envelope of %d bytes under backlog", size)
		}
	}
}
