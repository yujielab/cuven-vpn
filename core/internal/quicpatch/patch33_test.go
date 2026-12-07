package quicpatch

import (
	"bytes"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// sizeRecorder records the sizes of the datagrams a client socket receives.
type sizeRecorder struct {
	net.PacketConn
	mu    sync.Mutex
	sizes []int
}

func (r *sizeRecorder) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := r.PacketConn.ReadFrom(b)
	if err == nil {
		r.mu.Lock()
		r.sizes = append(r.sizes, n)
		r.mu.Unlock()
	}
	return n, a, err
}

// TestTapInitialPacketSize checks patch 33: the ClientHello tap's InitialPacketSize sets the server's first flight
// for that connection only. On a listener configured for 1200, a hello the tap gives 1280 gets 1280-byte server
// datagrams (quic-go's default, an ordinary HTTP/3 site) and another keeps 1200 (the relay's own clients, whose
// handshake must cross a 1280-byte path MTU).
func TestTapInitialPacketSize(t *testing.T) {
	tap := func(_ *quic.ClientInfo, hello []byte) (quic.ServerHelloDecision, error) {
		if bytes.Contains(hello, []byte("site.test")) {
			return quic.ServerHelloDecision{InitialPacketSize: 1280}, nil
		}
		return quic.ServerHelloDecision{}, nil
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", serverTLS(t), &quic.Config{InitialPacketSize: 1200, ServerHelloTap: tap})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { <-c.Context().Done() }()
		}
	}()
	for name, want := range map[string]int{"site.test": 1280, "own.test": 1200} {
		udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		rec := &sizeRecorder{PacketConn: udp}
		tr := &quic.Transport{Conn: rec}
		conf := clientTLS()
		conf.ServerName = name
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		c, err := tr.Dial(ctx, ln.Addr(), conf, &quic.Config{InitialPacketSize: 1200})
		cancel()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		c.CloseWithError(0, "")
		tr.Close()
		rec.mu.Lock()
		// The first flight's datagrams (an ACK may come first): the largest of the first three is its size.
		first := 0
		for _, n := range rec.sizes[:min(3, len(rec.sizes))] {
			first = max(first, n)
		}
		rec.mu.Unlock()
		if first != want {
			t.Errorf("%s: the server's first flight uses %d-byte datagrams, want %d (all: %v)", name, first, want, rec.sizes)
		}
	}
}
