package cuventransport

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
)

// TestMirageQUICSplice: in strict mode a QUIC client without a token reaches the origin's UDP port, datagram for
// datagram, and the origin's answer comes back from the relay's port.
func TestMirageQUICSplice(t *testing.T) {
	origin, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	relaySock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ring, err := NewKeyRing([][]byte{bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	router := newMirageRouter(MirageStrict, ring, newTokenCache())
	c := newMirageQUICConn(ctx, relaySock, MirageStrict, router, origin.LocalAddr().String(), nil, true, nil)
	defer c.Close()
	got := make(chan int, 1)
	go func() {
		ms := make([]ipv4.Message, 8)
		for i := range ms {
			ms[i].Buffers = [][]byte{make([]byte, 2048)}
			ms[i].OOB = make([]byte, 128)
		}
		n, _ := c.ReadBatch(ms, 0)
		got <- n
	}()
	go func() {
		dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
		defer dcancel()
		_, _ = quic.DialAddr(dctx, relaySock.LocalAddr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
	}()
	buf := make([]byte, 4096)
	_ = origin.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, from, err := origin.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("origin got nothing: %v", err)
	}
	if n < 1200 || buf[0]&0xf0 != 0xc0 {
		t.Fatalf("origin got %d bytes, first %#x: not an Initial", n, buf[0])
	}
	if _, err := origin.WriteToUDP([]byte("answer"), from); err != nil {
		t.Fatal(err)
	}
	select {
	case n := <-got:
		t.Fatalf("quic-go was handed %d datagrams of an untokened client", n)
	case <-time.After(200 * time.Millisecond):
	}
}
