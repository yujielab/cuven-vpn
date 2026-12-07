package cuventransport

import (
	"bytes"
	"context"
	"encoding/binary"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
	"os"
	"sync/atomic"
	"testing"
)

// Per-packet CPU and allocations of the relay's forward path (BENCH7), without
// sockets and quic-go. Run with
//
//	CUVEN_PERF=1 go test ./cuventransport -run '^$' -bench '^BenchmarkPerf' -benchmem -count=3

func perfRelayRequire(tb testing.TB) {
	tb.Helper()
	if os.Getenv("CUVEN_PERF") != "1" {
		tb.Skip("set CUVEN_PERF=1 to run the performance harness")
	}
}

// perfRelayMessage is a WireGuard transport message carrying a 1280-byte
// inner packet.
func perfRelayMessage() []byte {
	message := make([]byte, 16+1280+16)
	binary.LittleEndian.PutUint32(message, 4)
	return message
}

// perfSink stands in for quic-go's stream: SendDatagram copies into a frame
// there; here it keeps nothing.
type perfSink struct{ datagrams atomic.Uint64 }

func (s *perfSink) SendDatagram([]byte) error { s.datagrams.Add(1); return nil }
func (s *perfSink) TryWriteAll([]byte) error  { return nil }

// perfH3Conn is an envelopeConn whose send is the HTTP/3 carrier's:
// SendConnectUDP on the stream.
type perfH3Conn struct{ sink *perfSink }

func (c perfH3Conn) serve(context.Context, chan<- inbound) {}
func (c perfH3Conn) send(envelope []byte) error            { return SendConnectUDP(c.sink, envelope) }
func (c perfH3Conn) sendCover([]byte) bool                 { return true }
func (c perfH3Conn) maxEnvelope() int                      { return MaxDatagramSize }
func (c perfH3Conn) busy() bool                            { return false }
func (c perfH3Conn) close()                                {}

// BenchmarkPerfRelayDownstream is the relay's path for one WireGuard message
// from the server to the client: hubSession.send (seal) and the CONNECT-UDP
// framing ("h3"), or the HTTP/2 carrier's capsule queue ("h2").
func BenchmarkPerfRelayDownstream(b *testing.B) {
	perfRelayRequire(b)
	codec, err := NewCodec(bytes.Repeat([]byte{7}, KeySize))
	if err != nil {
		b.Fatal(err)
	}
	message := perfRelayMessage()
	b.Run("h3", func(b *testing.B) {
		session := &hubSession{conn: perfH3Conn{&perfSink{}}, codec: codec}
		b.SetBytes(int64(len(message)))
		b.ReportAllocs()
		for b.Loop() {
			if err := session.sendData(message); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("h2", func(b *testing.B) {
		conn := &h2EnvelopeConn{queue: sendq.New(h2DataQueue, h2CoverQueue), done: make(chan struct{})}
		session := &hubSession{conn: conn, codec: codec}
		buf := make([]byte, 0, h2WriteBuffer)
		b.SetBytes(int64(len(message)))
		b.ReportAllocs()
		for b.Loop() {
			if err := session.sendData(message); err != nil {
				b.Fatal(err)
			}
			// What the writer goroutine takes off the queue.
			buf, _ = conn.queue.Next(buf[:0], h2WriteBuffer, conn.done)
			conn.queue.Written()
		}
	})
}

// BenchmarkPerfRelayUpstream is the relay's path for one envelope from the
// client: the session loop's open and the WireGuard frame check, before the
// write to the WireGuard server. "capsule" adds the clone the capsule and
// HTTP/2 readers make.
func BenchmarkPerfRelayUpstream(b *testing.B) {
	perfRelayRequire(b)
	codec, err := NewCodec(bytes.Repeat([]byte{7}, KeySize))
	if err != nil {
		b.Fatal(err)
	}
	envelope, err := codec.SealLimit(ClientToServer, Data, perfRelayMessage(), MaxDatagramSize)
	if err != nil {
		b.Fatal(err)
	}
	for _, clone := range []bool{false, true} {
		name := map[bool]string{false: "datagram", true: "capsule"}[clone]
		b.Run(name, func(b *testing.B) {
			var cleartext [MaxDatagramSize]byte
			b.SetBytes(int64(len(envelope)))
			b.ReportAllocs()
			for b.Loop() {
				packet := envelope
				if clone {
					packet = bytes.Clone(envelope)
				}
				kind, payload, err := codec.OpenTo(ClientToServer, cleartext[:0], packet)
				if err != nil || kind != Data || !isWireGuardFrame(payload) {
					b.Fatal("envelope not opened")
				}
			}
		})
	}
}

// TestPerfRelayAllocs records the allocations per packet of the same paths.
func TestPerfRelayAllocs(t *testing.T) {
	perfRelayRequire(t)
	codec, err := NewCodec(bytes.Repeat([]byte{7}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	message := perfRelayMessage()
	session := &hubSession{conn: perfH3Conn{&perfSink{}}, codec: codec}
	down := testing.AllocsPerRun(1000, func() { _ = session.sendData(message) })
	conn := &h2EnvelopeConn{queue: sendq.New(h2DataQueue, h2CoverQueue), done: make(chan struct{})}
	h2 := &hubSession{conn: conn, codec: codec}
	buf := make([]byte, 0, h2WriteBuffer)
	downH2 := testing.AllocsPerRun(1000, func() {
		_ = h2.sendData(message)
		buf, _ = conn.queue.Next(buf[:0], h2WriteBuffer, conn.done)
		conn.queue.Written()
	})
	envelope, _ := codec.SealLimit(ClientToServer, Data, message, MaxDatagramSize)
	var cleartext [MaxDatagramSize]byte
	up := testing.AllocsPerRun(1000, func() { _, _, _ = codec.OpenTo(ClientToServer, cleartext[:0], envelope) })
	t.Logf("PERF {\"workload\":\"relay-allocs\",\"relay_down_h3\":%g,\"relay_down_h2\":%g,\"relay_up_open\":%g}", down, downH2, up)
}
