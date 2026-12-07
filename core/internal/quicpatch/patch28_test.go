package quicpatch

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// countingConn counts the datagrams a socket sends.
type countingConn struct {
	net.PacketConn
	sent atomic.Int64
}

func (c *countingConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.sent.Add(1)
	return c.PacketConn.WriteTo(b, addr)
}

// downloadServer answers each stream's first byte with n bytes, then closes the stream.
func downloadServer(t *testing.T, n int) net.Addr {
	t.Helper()
	ln, err := quic.ListenAddr("127.0.0.1:0", serverTLS(t), &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				str, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				var b [1]byte
				if _, err := str.Read(b[:]); err != nil {
					return
				}
				_, _ = str.Write(make([]byte, n))
				_ = str.Close()
			}()
		}
	}()
	return ln.Addr()
}

// sentFor downloads n bytes and returns the datagrams the client sent meanwhile.
func sentFor(t *testing.T, server net.Addr, n int, decimate bool) int64 {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	delayed := &delayConn{PacketConn: udp, delay: 10 * time.Millisecond} // a path RTT, so the server paces
	cc := &countingConn{PacketConn: delayed}
	tr := &quic.Transport{Conn: cc}
	defer func() { tr.Close(); delayed.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx, server, clientTLS(), &quic.Config{AckDecimation: decimate})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	before := cc.sent.Load()
	str, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := str.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	got, err := io.Copy(io.Discard, str)
	if err != nil || got != int64(n) {
		t.Fatalf("downloaded %d of %d: %v", got, n, err)
	}
	return cc.sent.Load() - before
}

// TestAckDecimationTransfer (patch 28): a download with AckDecimation completes and costs the client no more
// datagrams, within the run-to-run spread of two loopback transfers (10 %: strictly, about one run in 30 sent a few
// more). On loopback packets arrive in batches and quic-go acknowledges once per batch either way; the rule itself is
// tested deterministically in internal/ackhandler (received_packet_decimation_test.go), its effect on a paced path in
// the field lab.
func TestAckDecimationTransfer(t *testing.T) {
	const n = 8 << 20
	server := downloadServer(t, n)
	plain := sentFor(t, server, n, false)
	decimated := sentFor(t, server, n, true)
	t.Logf("client datagrams while downloading %d bytes: %d plain, %d decimated", n, plain, decimated)
	if raceEnabled {
		// Under the race detector the batches and their timing vary so much that the counts do not compare (about
		// half the runs sent more either way); the transfers completed, which is what this test can say there.
		return
	}
	if decimated > plain+plain/10 {
		t.Fatalf("decimation sent more: %d datagrams against %d", decimated, plain)
	}
}
