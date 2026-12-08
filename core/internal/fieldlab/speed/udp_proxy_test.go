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
