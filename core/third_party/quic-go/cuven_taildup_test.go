package quic

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/ackhandler"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

type dupSender struct {
	streamSender
	retrans, completed int
}

func (d *dupSender) onHasStreamRetransmission(protocol.StreamID, *SendStream) { d.retrans++ }
func (d *dupSender) onStreamCompleted(protocol.StreamID)                      { d.completed++ }

// Cuven: patch 40. DuplicateStreamFrame queues a copy once per byte range, notifies the sender, and the copy is
// counted as an outstanding frame only when it is popped, so acknowledging both copies leaves the count at zero.
func TestCuvenDuplicateStreamFrame(t *testing.T) {
	ds := &dupSender{}
	s := &SendStream{streamID: 4, sender: ds}
	h := (*sendStreamAckHandler)(s)
	var _ ackhandler.StreamFrameDuplicator = h
	orig := &wire.StreamFrame{StreamID: 4, Offset: 0, Data: []byte("hello"), Fin: true}
	s.numOutstandingFrames = 1 // orig is in flight
	if n := h.DuplicateStreamFrame(orig); n != 5 {
		t.Fatalf("queued %d, want 5", n)
	}
	if n := h.DuplicateStreamFrame(orig); n != 0 {
		t.Fatalf("a range was duplicated twice (%d)", n)
	}
	if ds.retrans != 1 || len(s.retransmissionQueue) != 1 {
		t.Fatalf("notifications %d, queue %d", ds.retrans, len(s.retransmissionQueue))
	}
	cp := s.retransmissionQueue[0]
	if !bytes.Equal(cp.Data, orig.Data) || cp.Offset != 0 || !cp.Fin || cp == orig {
		t.Fatalf("copy %+v", cp)
	}
	f, _ := s.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
	if f.Frame == nil || s.numOutstandingFrames != 2 {
		t.Fatalf("popped %v, outstanding %d", f.Frame, s.numOutstandingFrames)
	}
	h.OnAcked(orig)
	h.OnAcked(f.Frame)
	if s.numOutstandingFrames != 0 {
		t.Fatalf("outstanding %d after both acknowledgements", s.numOutstandingFrames)
	}
	// A partly duplicated range: only the rest is copied.
	part := &wire.StreamFrame{StreamID: 4, Offset: 3, Data: []byte("lo world")}
	if n := h.DuplicateStreamFrame(part); n != 6 || s.retransmissionQueue[0].Offset != 5 || string(s.retransmissionQueue[0].Data) != " world" {
		t.Fatalf("partial copy %d %+v", n, s.retransmissionQueue)
	}
	// A reset stream copies nothing.
	s.resetErr = &StreamError{}
	if n := h.DuplicateStreamFrame(&wire.StreamFrame{Offset: 100, Data: []byte("x")}); n != 0 {
		t.Fatal("a reset stream duplicated")
	}
}

// delayedConn delays the packets it sends, so a loopback connection has a round trip to fill.
type delayedConn struct {
	c *net.UDPConn
	d time.Duration
}

func (c delayedConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	b = bytes.Clone(b)
	time.AfterFunc(c.d, func() { _, _ = c.c.WriteTo(b, addr) })
	return len(b), nil
}
func (c delayedConn) ReadFrom(b []byte) (int, net.Addr, error) { return c.c.ReadFrom(b) }
func (c delayedConn) Close() error                             { return c.c.Close() }
func (c delayedConn) LocalAddr() net.Addr                      { return c.c.LocalAddr() }
func (c delayedConn) SetDeadline(t time.Time) error            { return c.c.SetDeadline(t) }
func (c delayedConn) SetReadDeadline(t time.Time) error        { return c.c.SetReadDeadline(t) }
func (c delayedConn) SetWriteDeadline(t time.Time) error       { return c.c.SetWriteDeadline(t) }

// Cuven: patch 40 live: a short response on a loopback connection with tail duplication sends its stream data about
// twice, arrives intact, completes its stream (a second stream still works), and without it is sent once.
func TestCuvenTailDuplicationLive(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"t"}}
	client := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"t"}}
	payload := make([]byte, 30_000)
	_, _ = rand.Read(payload)
	sent := func(dup bool) uint64 {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		tr := &Transport{Conn: delayedConn{udp, 20 * time.Millisecond}}
		defer tr.Close()
		ln, err := tr.Listen(server, &Config{})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		stats := make(chan uint64, 1)
		go func() {
			c, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			if dup {
				c.SetTailDuplication(1, 1<<20)
			}
			for range 2 {
				str, err := c.AcceptStream(ctx)
				if err != nil {
					return
				}
				if _, err := io.ReadAll(str); err != nil {
					return
				}
				_, _ = str.Write(payload)
				_ = str.Close()
			}
			<-ctx.Done()
			stats <- c.ConnectionStats().BytesSent
		}()
		c, err := DialAddr(ctx, ln.Addr().(*net.UDPAddr).String(), client, &Config{})
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseWithError(0, "")
		for i := range 2 {
			str, err := c.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = str.Write([]byte("GET"))
			_ = str.Close()
			got, err := io.ReadAll(str)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("stream %d: %d bytes, %v", i, len(got), err)
			}
			time.Sleep(50 * time.Millisecond)
		}
		cancel()
		return <-stats
	}
	off, on := sent(false), sent(true)
	t.Logf("server bytes sent: %d without, %d with tail duplication", off, on)
	if off > 2*uint64(len(payload))+20_000 {
		t.Fatalf("without tail duplication: %d bytes sent", off)
	}
	if on < off+uint64(len(payload)) {
		t.Fatalf("with tail duplication only %d bytes sent (%d without)", on, off)
	}
}
