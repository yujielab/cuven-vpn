package doh

import (
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// TestPlain: plain DNS inside the tunnel, with a random ID on the wire, a stray datagram ignored, and a truncated
// answer asked again over TCP.
func TestPlain(t *testing.T) {
	stack, peer := tunneltest.Pair(t, server4)
	at := netip.AddrPortFrom(server4, 53)
	udp := peer.ListenUDP(t, at)
	var truncate atomic.Bool
	truncate.Store(true)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			stray := append([]byte(nil), q...)
			stray[0] ^= 0xff
			stray[2] |= 0x80
			_, _ = udp.WriteTo(stray, from)
			a := answer(q)
			if truncate.Load() {
				a[2] |= 0x02
			}
			_, _ = udp.WriteTo(a, from)
		}
	}()
	l := peer.ListenTCP(t, at)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			var length [2]byte
			if _, err := io.ReadFull(conn, length[:]); err != nil {
				return
			}
			q := make([]byte, binary.BigEndian.Uint16(length[:]))
			_, _ = io.ReadFull(conn, q)
			a := append(answer(q), make([]byte, 3000)...)
			_, _ = conn.Write(binary.BigEndian.AppendUint16(nil, uint16(len(a))))
			_, _ = conn.Write(a)
			conn.Close()
		}
	}()
	p, err := NewPlain(netip.AddrPortFrom(server4, 0), stack)
	if err != nil {
		t.Fatal(err)
	}
	q := query(0, 40)
	a, err := p.Exchange(context.Background(), q, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 40+3000 || binary.BigEndian.Uint16(a) != 0 || a[2]&0x80 == 0 {
		t.Fatalf("TCP retry: %d bytes, id %d", len(a), binary.BigEndian.Uint16(a))
	}
	truncate.Store(false)
	a, err = p.Exchange(context.Background(), query(0, 40), make([]byte, 0, 10))
	if err != nil || len(a) != 40 || binary.BigEndian.Uint16(a) != 0 {
		t.Fatalf("UDP: %d bytes, %v", len(a), err)
	}
	if peer.ToDevice.Load() != 0 {
		t.Errorf("%d packets reached the device", peer.ToDevice.Load())
	}
}
