package cuventransport

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// TestMultiHomedRelayReplySourceQUIC (R20 / 备用服务器地址): a relay bound to a WILDCARD UDP socket owns every local
// address; when a client dials one of them (here 127.0.0.2, a non-default loopback address), the relay must reply
// FROM that address, or the client — whose socket expects packets from 127.0.0.2 — never receives the handshake.
// This is the reply-source assumption behind failing over to a second address of one multi-homed relay. A
// successful QUIC handshake dialing 127.0.0.2 against a wildcard server proves quic-go's IP_PKTINFO path replies
// from the dialed address.
func TestMultiHomedRelayReplySourceQUIC(t *testing.T) {
	cert := newTestCertificate(t)
	serverTLS := cert.server.Clone()
	serverTLS.NextProtos = []string{"cuven-reply-test"}

	wild, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0}) // 0.0.0.0 owns 127.0.0.1 and 127.0.0.2
	if err != nil {
		t.Fatal(err)
	}
	defer wild.Close()
	port := wild.LocalAddr().(*net.UDPAddr).Port

	tr := &quic.Transport{Conn: wild}
	defer tr.Close()
	ln, err := tr.Listen(serverTLS, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	go func() {
		for {
			conn, err := ln.Accept(srvCtx)
			if err != nil {
				return
			}
			go func() {
				st, err := conn.AcceptStream(srvCtx)
				if err != nil {
					return
				}
				buf := make([]byte, 4)
				if _, err := io.ReadFull(st, buf); err == nil {
					st.Write(buf)
				}
				st.Close()
			}()
		}
	}()

	for _, host := range []string{"127.0.0.1", "127.0.0.2"} {
		t.Run(host, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			conn, err := quic.DialAddr(ctx, net.JoinHostPort(host, strconv.Itoa(port)), cert.client("cuven-reply-test"), &quic.Config{})
			if err != nil {
				t.Fatalf("QUIC dial %s against the wildcard (multi-homed) server failed — reply-source wrong: %v", host, err)
			}
			defer conn.CloseWithError(0, "")
			st, err := conn.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			st.Write([]byte("ping"))
			st.Close()
			buf := make([]byte, 4)
			if _, err := io.ReadFull(st, buf); err != nil || string(buf) != "ping" {
				t.Fatalf("echo via %s: %q %v", host, buf, err)
			}
		})
	}
}

// TestMultiHomedRelayReplySourceTCP confirms the TCP decoy carrier: a wildcard TCP listener serves a client dialing
// 127.0.0.2 and replies from the accepted socket's local address inherently (TCP is connection-oriented).
func TestMultiHomedRelayReplySourceTCP(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4)
				if _, err := io.ReadFull(c, buf); err == nil {
					c.Write(buf)
				}
			}()
		}
	}()
	for _, host := range []string{"127.0.0.1", "127.0.0.2"} {
		t.Run(host, func(t *testing.T) {
			c, err := net.DialTimeout("tcp4", net.JoinHostPort(host, strconv.Itoa(port)), 3*time.Second)
			if err != nil {
				t.Fatalf("TCP dial %s against the wildcard listener failed: %v", host, err)
			}
			defer c.Close()
			c.Write([]byte("ping"))
			buf := make([]byte, 4)
			if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
				t.Fatalf("TCP echo via %s: %q %v", host, buf, err)
			}
		})
	}
}
