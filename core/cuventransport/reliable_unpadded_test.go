package cuventransport

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// backlogConn is a relay carrier in reliable carriage whose stream backlog the test sets.
type backlogConn struct {
	perfH3Conn
	backlogged     bool
	stream, direct []int
}

func (c *backlogConn) maxEnvelope() int       { return 1360 }
func (c *backlogConn) streamBacklogged() bool { return c.backlogged }
func (c *backlogConn) sendStream(envelope []byte) bool {
	c.stream = append(c.stream, len(envelope))
	return true
}
func (c *backlogConn) send(envelope []byte) error {
	c.direct = append(c.direct, len(envelope))
	return nil
}

// R21 loss-8 (held, off by default): with the switch on the relay seals a stream-borne Data envelope at its own size only while the reliable stream is
// backlogged. With the stream idle the sizes are the size policy's, as before; a message short enough to stay a
// DATAGRAM keeps its padding whatever the backlog. The switch is off by default (held): then nothing changes.
func TestRelaySealsUnpaddedOnlyWhenBacklogged(t *testing.T) {
	if ReliableUnpadded() {
		t.Fatal("rc-unpadded is on by default: it is held until its tell is measured")
	}
	SetReliableUnpadded(true)
	t.Cleanup(func() { SetReliableUnpadded(false) })
	codec := v4Pair(t, false)
	const inner = 1280
	bare := inner + codec.Overhead()
	bucket := func(size int) bool { return slices.Contains(wireBuckets[:], size) }
	send := func(conn *backlogConn, n int) {
		t.Helper()
		session := &hubSession{conn: conn, codec: codec}
		for range 200 {
			if err := session.sendData(make([]byte, n)); err != nil {
				t.Fatal(err)
			}
		}
	}

	idle := &backlogConn{}
	send(idle, inner)
	if len(idle.stream) != 200 || len(idle.direct) != 0 {
		t.Fatalf("idle: %d on the stream, %d as datagrams", len(idle.stream), len(idle.direct))
	}
	for _, size := range idle.stream {
		if size == bare || !bucket(size) {
			t.Fatalf("idle stream: an envelope of %d bytes (bare %d); the size policy's buckets are unchanged", size, bare)
		}
	}

	busy := &backlogConn{backlogged: true}
	send(busy, inner)
	if len(busy.stream) != 200 || len(busy.direct) != 0 {
		t.Fatalf("backlogged: %d on the stream, %d as datagrams", len(busy.stream), len(busy.direct))
	}
	for _, size := range busy.stream {
		if size != bare {
			t.Fatalf("backlogged stream: an envelope of %d bytes, want the bare %d", size, bare)
		}
	}

	// A message that stays a DATAGRAM (ReliableMin) is its own packet: padded whatever the stream holds.
	small := &backlogConn{backlogged: true}
	send(small, ReliableMin())
	if len(small.stream) != 0 || len(small.direct) != 200 {
		t.Fatalf("small: %d on the stream, %d as datagrams", len(small.stream), len(small.direct))
	}
	for _, size := range small.direct {
		if !bucket(size) {
			t.Fatalf("small message under backlog: an envelope of %d bytes, not a bucket", size)
		}
	}

	// A session without reliable carriage has no backlog to ask about (roomConn): unchanged.
	plain := &roomConn{room: 1360}
	session := &hubSession{conn: plain, codec: codec}
	for range 50 {
		if err := session.sendData(make([]byte, inner)); err != nil {
			t.Fatal(err)
		}
	}
	for _, size := range plain.sent {
		if !bucket(size) {
			t.Fatalf("datagram session: an envelope of %d bytes, not a bucket", size)
		}
	}

	SetReliableUnpadded(false) // the default: held
	off := &backlogConn{backlogged: true}
	send(off, inner)
	for _, size := range off.stream {
		if size == bare || !bucket(size) {
			t.Fatalf("the default (off): an envelope of %d bytes under backlog", size)
		}
	}
}

func TestStreamBacklogged(t *testing.T) {
	s := &fakeReliableStream{unsent: 1359}
	if StreamBacklogged(s, 1360) {
		t.Fatal("less than a packet unsent counts as a backlog")
	}
	s.unsent = 1360
	if !StreamBacklogged(s, 1360) {
		t.Fatal("a packet unsent is not a backlog")
	}
	if StreamBacklogged(s, 0) || StreamBacklogged(nil, 1360) {
		t.Fatal("no packet size or no stream counts as a backlog")
	}
	if (&h3EnvelopeConn{}).streamBacklogged() {
		t.Fatal("a session without reliable carriage reports a backlog")
	}
}

// The premise, on a real QUIC connection: while the stream is backlogged its packets are full whether the envelopes
// in it are padded to their bucket or bare, so an observer of packet lengths sees the same full packets either way.
// Each envelope is written as the reliable sender writes it (a capsule, TryWriteAll, only once a packet or more is
// unsent after the first).
func TestBackloggedStreamPacketsAreFullEitherWay(t *testing.T) {
	const count = 300
	run := func(envelope int) (full, short, largest int) {
		cert := newTestCertificate(t)
		server := cert.server.Clone()
		server.NextProtos = []string{"wire"}
		ln, err := quic.ListenAddr("127.0.0.1:0", server, &quic.Config{DisablePathMTUDiscovery: true})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		received := make(chan int64, 1)
		go func() {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			s, err := c.AcceptStream(context.Background())
			if err != nil {
				return
			}
			n, _ := io.Copy(io.Discard, s)
			received <- n
		}()
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer udp.Close()
		rec := &recordConn{PacketConn: udp}
		tr := &quic.Transport{Conn: rec}
		defer tr.Close()
		conn, err := tr.Dial(t.Context(), ln.Addr(), cert.client("wire"), &quic.Config{DisablePathMTUDiscovery: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.CloseWithError(0, "")
		stream, err := conn.OpenStreamSync(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond) // the handshake's own packets are done
		// Hold the connection's send loop off the stream until a backlog stands: the first write is large.
		var capsule []byte
		var total int64
		write := func(b []byte) {
			t.Helper()
			deadline := time.Now().Add(20 * time.Second)
			for {
				err := stream.TryWriteAll(b)
				if err == nil {
					total += int64(len(b))
					return
				}
				if !errors.Is(err, quic.ErrWouldBlock) || time.Now().After(deadline) {
					t.Fatal(err)
				}
				time.Sleep(time.Millisecond)
			}
		}
		rec.mu.Lock()
		rec.sizes = nil
		rec.mu.Unlock()
		write(make([]byte, 64<<10))
		backlogged := 0
		for range count {
			deadline := time.Now().Add(20 * time.Second)
			for !StreamBacklogged(stream, 1360) { // the sender caught up: wait for nothing, refill
				if time.Now().After(deadline) {
					t.Fatal("no backlog")
				}
				write(make([]byte, 16<<10))
			}
			backlogged++
			capsule = AppendDatagramCapsule(capsule[:0], make([]byte, envelope))
			write(capsule)
		}
		write(make([]byte, 4<<10)) // the tail: whatever ends the burst is not the envelopes' own last packet
		stream.Close()
		select {
		case n := <-received:
			if n != total {
				t.Fatalf("received %d of %d bytes", n, total)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("the stream never ended")
		}
		rec.mu.Lock()
		defer rec.mu.Unlock()
		for _, size := range rec.sizes {
			largest = max(largest, size)
		}
		for _, size := range rec.sizes {
			if size == largest {
				full++
			} else if size > 100 { // not an acknowledgement or a control packet
				short++
			}
		}
		return full, short, largest
	}
	const inner = 1280
	bare := inner + v4Overhead
	for _, envelope := range []int{bare, 1360} {
		full, short, largest := run(envelope)
		t.Logf("envelopes of %d bytes: %d full packets of %d bytes, %d shorter data packets", envelope, full, largest, short)
		// Everything but the end of the stream leaves in full packets: the envelope size is not in the lengths.
		if full < count || short > 3 {
			t.Fatalf("envelopes of %d bytes: %d full packets, %d shorter data packets", envelope, full, short)
		}
	}
}
