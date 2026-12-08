package quicpatch

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// raiseServer accepts one stream per connection, raises its receive window
// with RaiseReceiveWindow(stream, conn) unless both are 0, and never reads,
// so the client can write exactly the credit it was granted.
func raiseServer(t *testing.T, conf *quic.Config, stream, conn uint64) (*quic.Listener, <-chan struct{}) {
	return raiseServerAfter(t, conf, stream, conn, 1)
}

// raiseServerAfter is raiseServer reading the stream's first read bytes before
// it raises.
func raiseServerAfter(t *testing.T, conf *quic.Config, stream, conn uint64, read int) (*quic.Listener, <-chan struct{}) {
	return raiseServerThen(t, conf, stream, conn, read, 0)
}

// raiseServerThen is raiseServerAfter reading then more bytes after the raise.
func raiseServerThen(t *testing.T, conf *quic.Config, stream, conn uint64, read, then int) (*quic.Listener, <-chan struct{}) {
	t.Helper()
	ln, err := quic.ListenAddr("127.0.0.1:0", serverTLS(t), conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	raised := make(chan struct{}, 1)
	go func() {
		c, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		str, err := c.AcceptStream(context.Background())
		if err != nil {
			return
		}
		if _, err := io.ReadFull(str, make([]byte, read)); err != nil {
			return
		}
		if stream != 0 || conn != 0 {
			str.RaiseReceiveWindow(stream, conn)
		}
		if then > 0 {
			if _, err := io.ReadFull(str, make([]byte, then)); err != nil {
				return
			}
		}
		raised <- struct{}{}
		<-c.Context().Done()
	}()
	return ln, raised
}

// credit writes 1 KiB chunks with TryWriteAll until flow control refuses for
// 300 ms, and returns the bytes accepted, the stream's first byte included.
func credit(t *testing.T, ln *quic.Listener, raised <-chan struct{}) int {
	return creditAfter(t, ln, raised, 1)
}

// creditAfter is credit with first bytes written before the server raises.
func creditAfter(t *testing.T, ln *quic.Listener, raised <-chan struct{}, first int) int {
	t.Helper()
	conn, _ := dial(t, ln.Addr(), &quic.Config{})
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	str, err := conn.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := str.Write(make([]byte, first)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-raised:
	case <-time.After(5 * time.Second):
		t.Fatal("the server never accepted the stream")
	}
	total, chunk := first, make([]byte, 1<<10)
	last := time.Now()
	for time.Since(last) < 300*time.Millisecond {
		switch err := str.TryWriteAll(chunk); {
		case err == nil:
			total += len(chunk)
			last = time.Now()
		case errors.Is(err, quic.ErrWouldBlock):
			time.Sleep(2 * time.Millisecond)
		default:
			t.Fatal(err)
		}
	}
	return total
}

func smallWindows() *quic.Config {
	return &quic.Config{
		InitialStreamReceiveWindow: 64 << 10, MaxStreamReceiveWindow: 4 << 20,
		InitialConnectionReceiveWindow: 128 << 10, MaxConnectionReceiveWindow: 5 << 20,
	}
}

// Patch 22: a receiver that advertised small initial windows grants a stream
// (and the connection) more at once with RaiseReceiveWindow, bounded by the
// configured maximums and by the window-increase callbacks.
func TestRaiseReceiveWindow(t *testing.T) {
	within := func(t *testing.T, got, want int) {
		t.Helper()
		if got > want || got < want-(1<<10) {
			t.Fatalf("credit %d bytes, want %d (to the chunk)", got, want)
		}
	}
	t.Run("not raised", func(t *testing.T) {
		ln, raised := raiseServer(t, smallWindows(), 0, 0)
		within(t, credit(t, ln, raised), 64<<10)
	})
	t.Run("raised", func(t *testing.T) {
		conf := smallWindows()
		var connDelta, streamSize atomic.Uint64
		conf.AllowConnectionWindowIncrease = func(_ *quic.Conn, delta uint64) bool { connDelta.Add(delta); return true }
		conf.AllowStreamWindowIncrease = func(_ *quic.Conn, size uint64) bool { streamSize.Store(size); return true }
		ln, raised := raiseServer(t, conf, 2<<20, 5<<19)
		within(t, credit(t, ln, raised), 1+2<<20) // the byte read plus the window
		if connDelta.Load() != 5<<19-128<<10 || streamSize.Load() != 2<<20 {
			t.Fatalf("callbacks saw a connection increase of %d and a stream size of %d", connDelta.Load(), streamSize.Load())
		}
	})
	t.Run("bounded by the maximums", func(t *testing.T) {
		ln, raised := raiseServer(t, smallWindows(), 64<<20, 64<<20)
		within(t, credit(t, ln, raised), 1+4<<20)
	})
	t.Run("connection increase refused", func(t *testing.T) {
		conf := smallWindows()
		conf.AllowConnectionWindowIncrease = func(*quic.Conn, uint64) bool { return false }
		ln, raised := raiseServer(t, conf, 2<<20, 5<<19)
		within(t, credit(t, ln, raised), 128<<10)
	})
	t.Run("stream increase refused", func(t *testing.T) {
		conf := smallWindows()
		conf.AllowStreamWindowIncrease = func(*quic.Conn, uint64) bool { return false }
		ln, raised := raiseServer(t, conf, 2<<20, 5<<19)
		within(t, credit(t, ln, raised), 64<<10)
	})
	t.Run("raised mid-stream: bytes read plus the new size", func(t *testing.T) {
		ln, raised := raiseServerAfter(t, smallWindows(), 2<<20, 5<<19, 48<<10)
		within(t, creditAfter(t, ln, raised, 48<<10), 48<<10+2<<20)
	})
	// R3: a raise just above the current size, with most of the window's credit still unused (no window update
	// would be due), still grants it at once.
	t.Run("raised slightly, credit unused", func(t *testing.T) {
		const size = 64<<10 + 64<<10/10
		ln, raised := raiseServer(t, smallWindows(), size, 5<<19)
		within(t, credit(t, ln, raised), 1+size)
	})
	// R3: a raise below the current size changes nothing: once a full window is read, the updates still grant
	// the earlier size. quic-go computes MAX_STREAM_DATA when it packs the frame and advertises again only once a
	// quarter of the window has been read since, so after a full window is read the credit is more than that
	// window plus three quarters of the 64 KiB size (all of it when the last update is packed after the read;
	// which one depends on how the reads and the packing interleave, so asking for all of it was flaky). The
	// size guard itself is pinned by the fork's cuven_raise_test.go: auto-tuning regrows a shrunk size end to end.
	t.Run("a smaller raise keeps the size", func(t *testing.T) {
		const window, kept = 64 << 10, 64<<10 - 64<<10/4
		ln, raised := raiseServerThen(t, smallWindows(), 16<<10, 16<<10, 1, window-1)
		if got, want := creditAfter(t, ln, raised, window), window+kept-(1<<10); got < want {
			t.Fatalf("credit %d bytes after a full window was read, want at least %d", got, want)
		}
	})
	t.Run("never shrinks", func(t *testing.T) {
		ln, raised := raiseServer(t, smallWindows(), 16<<10, 16<<10)
		within(t, credit(t, ln, raised), 64<<10)
	})
}

// blackholeConn drops every datagram written while blocked is set.
type blackholeConn struct {
	net.PacketConn
	blocked atomic.Bool
}

func (c *blackholeConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.blocked.Load() {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, addr)
}

// Patch 22: UnsentBytes counts what a sender has queued and not sent (behind
// the congestion window, or lost and waiting for retransmission), and falls
// to zero once the path delivers it.
func TestUnsentBytes(t *testing.T) {
	server := echoServer(t, &quic.Config{InitialStreamReceiveWindow: 1 << 20, InitialConnectionReceiveWindow: 1 << 20})
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hole := &blackholeConn{PacketConn: udp}
	tr := &quic.Transport{Conn: hole}
	t.Cleanup(func() { tr.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx, server, clientTLS(), &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	str, err := conn.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if n := str.UnsentBytes(); n != 0 {
		t.Fatalf("%d bytes unsent on a new stream", n)
	}
	hole.blocked.Store(true)
	const written = 512 << 10
	if err := str.TryWriteAll(make([]byte, written)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the first window leaves, into the hole
	if n := str.UnsentBytes(); n < written/2 || n > written {
		t.Fatalf("%d of %d bytes unsent behind a blackholed path", n, written)
	}
	hole.blocked.Store(false)
	deadline := time.Now().Add(10 * time.Second)
	for str.UnsentBytes() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d bytes still unsent after the path recovered", str.UnsentBytes())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
