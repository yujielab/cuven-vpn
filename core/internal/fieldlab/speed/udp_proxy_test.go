//go:build fieldlab && advlab && linux

package speed

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// TestH3DownloadCrossesProxy is the regression test of the h3-down bypass: socksUDP embeds *net.UDPConn, so a
// quic.Transport given the socksUDP itself sent with WriteMsgUDP on the socket and the inner QUIC packets reached the
// origin directly, without the SOCKS5 header and without crossing the proxy. Through quicConn every packet of a dial
// must arrive at the SOCKS5 relay with the RFC 1928 §7 header naming the origin, and none at the origin itself.
// It needs no lab: three loopback sockets.
func TestH3DownloadCrossesProxy(t *testing.T) {
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	relay, origin, local := listen(), listen(), listen()
	ctrl, peer := net.Pipe()
	t.Cleanup(func() { ctrl.Close(); peer.Close() })
	pc := &socksUDP{UDPConn: local, relay: relay.LocalAddr().(*net.UDPAddr), ctrl: ctrl}
	target := origin.LocalAddr().(*net.UDPAddr)

	tr := &quic.Transport{Conn: quicConn(pc)}
	t.Cleanup(func() { tr.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	go func() { // nobody answers: the dial only has to send its Initial
		_, _ = tr.Dial(ctx, target, &tls.Config{ServerName: "origin.lab", InsecureSkipVerify: true, NextProtos: []string{"h3"}}, labQUIC()) //nolint:gosec // test
	}()

	buf := make([]byte, 2048)
	_ = relay.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := relay.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no packet reached the SOCKS5 relay: %v", err)
	}
	ip := target.IP.To4()
	want := []byte{0, 0, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(target.Port >> 8), byte(target.Port)}
	if n < len(want)+1200 || string(buf[:len(want)]) != string(want) {
		t.Fatalf("the relay's datagram (%d bytes) does not start with the SOCKS5 UDP header for the origin: % x", n, buf[:min(n, 12)])
	}
	if buf[len(want)]&0xc0 != 0xc0 {
		t.Fatalf("no QUIC long header after the SOCKS5 header: %#x", buf[len(want)])
	}
	_ = origin.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	if n, _, err := origin.ReadFromUDP(buf); err == nil {
		t.Fatalf("a %d-byte packet reached the origin without crossing the proxy", n)
	}
}

// TestH3DownloadBypassWithoutFix documents the cause: the same dial with the socksUDP handed to quic-go as it is
// reaches the origin directly. If quic-go ever stops preferring the socket's WriteMsgUDP this fails, and quicConn
// can go.
func TestH3DownloadBypassWithoutFix(t *testing.T) {
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	relay, origin, local := listen(), listen(), listen()
	ctrl, peer := net.Pipe()
	t.Cleanup(func() { ctrl.Close(); peer.Close() })
	pc := &socksUDP{UDPConn: local, relay: relay.LocalAddr().(*net.UDPAddr), ctrl: ctrl}
	tr := &quic.Transport{Conn: pc}
	t.Cleanup(func() { tr.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	go func() {
		_, _ = tr.Dial(ctx, origin.LocalAddr(), &tls.Config{ServerName: "origin.lab", InsecureSkipVerify: true, NextProtos: []string{"h3"}}, labQUIC()) //nolint:gosec // test
	}()
	buf := make([]byte, 2048)
	_ = origin.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := origin.ReadFromUDP(buf); err != nil {
		t.Fatalf("expected the unwrapped socksUDP to bypass the proxy (quic-go's OOB path): %v", err)
	}
}

// TestH3DownloadBothDirectionsCrossProxy completes a real QUIC handshake through a minimal SOCKS5 UDP relay: the
// relay strips the RFC 1928 header on the way to a QUIC listener and adds it on the way back. The handshake can
// only finish if quic-go both writes through socksUDP.WriteTo and reads through socksUDP.ReadFrom, and the listener
// must see the relay's address as its peer, never the client socket's.
func TestH3DownloadBothDirectionsCrossProxy(t *testing.T) {
	loop := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	cert, err := selfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	originSocket := loop()
	ln, err := quic.Listen(originSocket, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}, labQUIC())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	origin := originSocket.LocalAddr().(*net.UDPAddr)

	relayIn, relayOut, local := loop(), loop(), loop()
	var client *net.UDPAddr
	clientSeen := make(chan struct{})
	go func() { // client → relay: strip the 10-byte IPv4 header, forward from the relay's far socket
		buf := make([]byte, 4096)
		first := true
		for {
			n, from, err := relayIn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 10 || buf[3] != 1 {
				continue
			}
			if first {
				client, first = from, false
				close(clientSeen)
			}
			_, _ = relayOut.WriteToUDP(buf[10:n], origin)
		}
	}()
	go func() { // origin → relay: add the header, send to the client
		buf := make([]byte, 4096)
		ip := origin.IP.To4()
		hdr := []byte{0, 0, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(origin.Port >> 8), byte(origin.Port)}
		for {
			n, _, err := relayOut.ReadFromUDP(buf)
			if err != nil {
				return
			}
			<-clientSeen
			_, _ = relayIn.WriteToUDP(append(append([]byte(nil), hdr...), buf[:n]...), client)
		}
	}()

	ctrl, peer := net.Pipe()
	t.Cleanup(func() { ctrl.Close(); peer.Close() })
	pc := &socksUDP{UDPConn: local, relay: relayIn.LocalAddr().(*net.UDPAddr), ctrl: ctrl}
	tr := &quic.Transport{Conn: quicConn(pc)}
	t.Cleanup(func() { tr.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	accepted := make(chan net.Addr, 1)
	go func() {
		c, err := ln.Accept(ctx)
		if err == nil {
			accepted <- c.RemoteAddr()
		}
	}()
	conn, err := tr.Dial(ctx, origin, &tls.Config{ServerName: "origin.lab", InsecureSkipVerify: true, NextProtos: []string{"h3"}}, labQUIC()) //nolint:gosec // test
	if err != nil {
		t.Fatalf("the handshake through the SOCKS5 relay did not complete: %v", err)
	}
	defer conn.CloseWithError(0, "")
	select {
	case got := <-accepted:
		if got.String() != relayOut.LocalAddr().String() {
			t.Fatalf("the origin's QUIC peer is %v, want the relay's far socket %v (the client socket is %v)", got, relayOut.LocalAddr(), local.LocalAddr())
		}
	case <-ctx.Done():
		t.Fatal("the origin accepted no connection")
	}
}
