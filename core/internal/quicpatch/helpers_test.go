package quicpatch

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// recordingConn records the size and first byte of every datagram written.
type recordingConn struct {
	net.PacketConn
	mu      sync.Mutex
	written []datagram
	bytes   [][]byte // the first datagrams, whole
	drop    int      // the 1-based index of one datagram to drop after recording; 0 drops none
}

type datagram struct {
	size  int
	first byte
}

func (c *recordingConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	c.written = append(c.written, datagram{size: len(b), first: b[0]})
	if len(c.bytes) < 8 {
		c.bytes = append(c.bytes, append([]byte(nil), b...))
	}
	dropped := len(c.written) == c.drop
	c.mu.Unlock()
	if dropped {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, addr)
}

func (c *recordingConn) raw() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([][]byte(nil), c.bytes...)
}

func (c *recordingConn) datagrams() []datagram {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]datagram(nil), c.written...)
}

func serverTLS(t testing.TB) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"quicpatch"},
		MinVersion:   tls.VersionTLS13,
	}
}

func clientTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"quicpatch"}, MinVersion: tls.VersionTLS13}
}

// echoServer accepts connections and echoes the first stream and every
// datagram until the test ends.
func echoServer(t testing.TB, conf *quic.Config) net.Addr {
	t.Helper()
	ln, err := quic.ListenAddr("127.0.0.1:0", serverTLS(t), conf)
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
				go func() {
					for {
						data, err := conn.ReceiveDatagram(context.Background())
						if err != nil {
							return
						}
						_ = conn.SendDatagram(data)
					}
				}()
				stream, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				buf := make([]byte, 64<<10)
				for {
					n, err := stream.Read(buf)
					if n > 0 {
						if _, err := stream.Write(buf[:n]); err != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr()
}

// dial connects a client over a recording socket.
func dial(t testing.TB, server net.Addr, conf *quic.Config) (*quic.Conn, *recordingConn) {
	t.Helper()
	return dialDropping(t, server, conf, 0)
}

// dialDropping is dial with the drop-th datagram the client writes lost.
func dialDropping(t testing.TB, server net.Addr, conf *quic.Config, drop int) (*quic.Conn, *recordingConn) {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingConn{PacketConn: udp, drop: drop}
	tr := &quic.Transport{Conn: rec}
	t.Cleanup(func() { tr.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx, server, clientTLS(), conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	return conn, rec
}

// exchange sends n bytes on one stream and n datagrams of size d and waits for the echoes.
func exchange(t testing.TB, conn *quic.Conn, n, datagrams, d int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, n)
	go stream.Write(payload)
	got := 0
	buf := make([]byte, 64<<10)
	for got < n {
		k, err := stream.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		got += k
	}
	for range datagrams {
		_ = conn.SendDatagram(make([]byte, d))
		if _, err := conn.ReceiveDatagram(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
