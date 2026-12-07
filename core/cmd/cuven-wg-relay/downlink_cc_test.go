package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// confirmedConn returns the server side of a new, confirmed QUIC connection on loopback.
func confirmedConn(t *testing.T) *quic.Conn {
	t.Helper()
	template, err := certificateTemplate([]string{"127.0.0.1"}, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"t"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	accepted := make(chan *quic.Conn, 1)
	go func() {
		conn, err := listener.Accept(ctx)
		if err == nil {
			accepted <- conn
		}
	}()
	client, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"t"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.CloseWithError(0, "") })
	var server *quic.Conn
	select {
	case server = <-accepted:
	case <-ctx.Done():
		t.Fatal("no connection")
	}
	select {
	case <-server.HandshakeComplete():
	case <-ctx.Done():
		t.Fatal("no handshake")
	}
	return server
}

// TestDownlinkSwitch runs the relay's switch on real, confirmed QUIC connections, a fresh one per case, as the relay
// calls it (after HandshakeComplete). An install is proven by patch 19's rate limit refusing the next one
// (ErrCongestionControlTooSoon); a refusal is proven to have installed nothing by an install that still succeeds.
func TestDownlinkSwitch(t *testing.T) {
	t.Run("tcc with the breaker wired installs NewReno", func(t *testing.T) {
		server := confirmedConn(t)
		if err := installDownlink(server, cuventransport.NegTCC, true, false); err != nil {
			t.Fatalf("tcc: %v", err)
		}
		if err := server.SetCongestionControl(congestion.NewReno()); !errors.Is(err, quic.ErrCongestionControlTooSoon) {
			t.Fatalf("after tcc an install gave %v, want ErrCongestionControlTooSoon (nothing was installed)", err)
		}
	})
	t.Run("bb3 with the gate open installs BBRv3", func(t *testing.T) {
		server := confirmedConn(t)
		if err := installDownlink(server, cuventransport.NegBB3, false, true); err != nil {
			t.Fatalf("bb3: %v", err)
		}
		if err := server.SetCongestionControl(congestion.NewReno()); !errors.Is(err, quic.ErrCongestionControlTooSoon) {
			t.Fatalf("after bb3 an install gave %v, want ErrCongestionControlTooSoon (nothing was installed)", err)
		}
	})
	t.Run("bb1 installs BBRv1", func(t *testing.T) {
		server := confirmedConn(t)
		if err := installDownlink(server, cuventransport.NegBB1, false, false); err != nil {
			t.Fatalf("bb1: %v", err)
		}
		if err := server.SetCongestionControl(congestion.NewReno()); !errors.Is(err, quic.ErrCongestionControlTooSoon) {
			t.Fatalf("after bb1 an install gave %v, want ErrCongestionControlTooSoon (nothing was installed)", err)
		}
	})
	// downlinkSwitch reads the process-wide BBRv3 gate, which -bbr3-experimental (on by default) opens in any test
	// that parses flags: close it here and restore it, so the refusal is tested whatever ran before.
	t.Run("downlinkSwitch refuses bb3 while the gate is closed", func(t *testing.T) {
		if bbr3.GatePassed {
			t.Skip("BBRv3 passed its gate: no closed gate to test")
		}
		was := bbr3.Allowed()
		bbr3.EnableExperimental(false)
		t.Cleanup(func() { bbr3.EnableExperimental(was) })
		server := confirmedConn(t)
		if err := downlinkSwitch(server, cuventransport.NegBB3); !errors.Is(err, errBBR3NotInstallable) {
			t.Fatalf("got %v, want %v", err, errBBR3NotInstallable)
		}
	})
	for _, c := range []struct {
		name       string
		controller cuventransport.NegBit
		want       error
	}{
		{"tcc without the breaker", cuventransport.NegTCC, errBreakerNotInstallable},
		{"bb3 with the gate closed", cuventransport.NegBB3, errBBR3NotInstallable},
		{"a position that is no controller", cuventransport.NegHop, nil},
	} {
		t.Run(c.name+" is refused", func(t *testing.T) {
			server := confirmedConn(t)
			err := installDownlink(server, c.controller, false, false) // breaker not wired, BBRv3 gate closed
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if server.Context().Err() != nil {
				t.Fatal("the refusal closed the connection")
			}
			if err := server.SetCongestionControl(congestion.NewReno()); err != nil {
				t.Fatalf("after the refusal an install gave %v: the refusal installed something", err)
			}
		})
	}
}
