package quicpatch

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// TestServerHelloTap checks patch 10: the tap sees the whole first
// ClientHello and picks the identity (certificate) and datagram offer.
func TestServerHelloTap(t *testing.T) {
	a, b := serverTLS(t), serverTLS(t)
	var helloOK atomic.Bool
	tap := func(info *quic.ClientInfo, hello []byte) (quic.ServerHelloDecision, error) {
		if len(hello) > 4 && hello[0] == 1 && int(hello[1])<<16|int(hello[2])<<8|int(hello[3]) == len(hello)-4 && info.RemoteAddr != nil {
			helloOK.Store(true)
		}
		switch {
		case bytes.Contains(hello, []byte("refuse.test")):
			return quic.ServerHelloDecision{}, errors.New("no")
		case bytes.Contains(hello, []byte("b.test")):
			return quic.ServerHelloDecision{TLSConfig: b, NoDatagrams: true}, nil
		}
		return quic.ServerHelloDecision{TLSConfig: a}, nil
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", serverTLS(t), &quic.Config{EnableDatagrams: true, ServerHelloTap: tap})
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
	dialName := func(name string) (*quic.Conn, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		conf := clientTLS()
		conf.ServerName = name
		return quic.DialAddr(ctx, ln.Addr().String(), conf, &quic.Config{EnableDatagrams: true})
	}
	leaf := func(c *tls.Config) []byte { return c.Certificates[0].Certificate[0] }
	for name, want := range map[string]*tls.Config{"a.test": a, "b.test": b} {
		c, err := dialName(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		state := c.ConnectionState()
		if !bytes.Equal(state.TLS.PeerCertificates[0].Raw, leaf(want)) {
			t.Fatalf("%s: wrong certificate", name)
		}
		if state.SupportsDatagrams.Remote != (want == a) {
			t.Fatalf("%s: datagrams offered %v", name, state.SupportsDatagrams.Remote)
		}
		c.CloseWithError(0, "")
	}
	if !helloOK.Load() {
		t.Fatal("the tap did not get a complete ClientHello")
	}
	if c, err := dialName("refuse.test"); err == nil {
		c.CloseWithError(0, "")
		t.Fatal("a refused hello connected")
	} else {
		var te *quic.TransportError
		if !errors.As(err, &te) || te.ErrorCode != quic.ConnectionRefused {
			t.Fatalf("refusal: %v", err)
		}
	}
}
