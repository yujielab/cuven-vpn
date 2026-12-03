//go:build fieldlab && advlab

package probe

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	advprobe "github.com/yujielab/cuven-vpn/core/internal/advlab/probe"
)

// tlsServer accepts TLS with cert; deadline, when > 0, is a total deadline per connection from its accept.
func tlsServer(t *testing.T, cert tls.Certificate, deadline time.Duration) string {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if deadline > 0 {
					c.SetDeadline(time.Now().Add(deadline))
				}
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
				if tc.Handshake() == nil {
					io.Copy(io.Discard, tc)
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestSlowDrip(t *testing.T) {
	cert := testServerCert(t)
	strict := advprobe.Target{TCP: tlsServer(t, cert, 800*time.Millisecond), ServerName: "site.test"}
	patient := advprobe.Target{TCP: tlsServer(t, cert, 0), ServerName: "site.test"}
	probe := SlowDrip(50*time.Millisecond, 1500*time.Millisecond)
	a := probe.Run(context.Background(), strict)
	b := probe.Run(context.Background(), patient)
	if a["during-drip"] == "none" || b["during-drip"] != "none" || b["completed"] != "tls-handshake type 2" {
		t.Fatalf("a total deadline %v, an idle timeout %v", a, b)
	}
	if len(advprobe.Diff(advprobe.Results{"d": a}, advprobe.Results{"d": b})) == 0 {
		t.Fatal("the probe does not tell the two apart")
	}
}

func TestHoldDuration(t *testing.T) {
	cert := testServerCert(t)
	a := HoldDuration(3*time.Second).Run(context.Background(), advprobe.Target{TCP: tlsServer(t, cert, 1500*time.Millisecond)})
	if a["held"] != "≤5s" || a["end"] != "eof" {
		t.Fatalf("a 1.5 s hold: %v", a)
	}
	b := HoldDuration(time.Second).Run(context.Background(), advprobe.Target{TCP: tlsServer(t, cert, 0)})
	if b["held"] != "open at ≤1s" {
		t.Fatalf("a server that holds: %v", b)
	}
}

func TestFlightReplay(t *testing.T) {
	cert := testServerCert(t)
	addr := tlsServer(t, cert, 0)
	hello := clientHello(t, "site.test")
	if got := FlightReplay("r", "tcp", hello).Run(context.Background(), advprobe.Target{TCP: addr}); got["answer"] != "tls-handshake type 2" {
		t.Fatalf("replay: %v", got)
	}
	other := serveTCP(t, func(c net.Conn) { c.SetDeadline(time.Now().Add(5 * time.Second)); io.Copy(io.Discard, c) })
	if got := SecondAddressReplay("r2", "tcp", other.String(), hello).Run(context.Background(), advprobe.Target{}); got["answer"] != "timeout" {
		t.Fatalf("second address: %v", got)
	}
}

// quicServer runs a quic-go listener on a transport configured by configure.
func quicServer(t *testing.T, cert tls.Certificate, configure func(*quic.Transport)) string {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: pc}
	configure(tr)
	ln, err := tr.Listen(&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); tr.Close() })
	go func() {
		for {
			if _, err := ln.Accept(context.Background()); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().String()
}

// TestQUICRetry: two servers that differ only in address validation.
func TestQUICRetry(t *testing.T) {
	cert := testServerCert(t)
	plain := advprobe.Target{UDP: quicServer(t, cert, func(*quic.Transport) {}), ServerName: "site.test"}
	validating := advprobe.Target{UDP: quicServer(t, cert, func(tr *quic.Transport) {
		tr.VerifySourceAddress = func(net.Addr) bool { return true }
	}), ServerName: "site.test"}
	if got := QUICRetry().Run(context.Background(), plain); got["answer"] != "quic-initial" {
		t.Fatalf("plain: %v", got)
	}
	if got := QUICRetry().Run(context.Background(), validating); got["answer"] != "quic-retry" {
		t.Fatalf("validating: %v", got)
	}
}

// TestStatelessReset: two servers that differ only in having a stateless reset key.
func TestStatelessReset(t *testing.T) {
	cert := testServerCert(t)
	var key quic.StatelessResetKey
	key[0] = 1
	without := advprobe.Target{UDP: quicServer(t, cert, func(*quic.Transport) {}), ServerName: "site.test"}
	with := advprobe.Target{UDP: quicServer(t, cert, func(tr *quic.Transport) { tr.StatelessResetKey = &key }), ServerName: "site.test"}
	if got := StatelessReset().Run(context.Background(), without); got["answer"] != "timeout" {
		t.Fatalf("no reset key: %v", got)
	}
	if got := StatelessReset().Run(context.Background(), with); got["answer"] != "stateless-reset" {
		t.Fatalf("a reset key: %v", got)
	}
}

// TestFlightReplayOneShot: two servers that differ only in how they treat a replay: one answers every copy of a
// first flight, the other answers its first copy and stays silent on a repeat (one-shot tokens, PROBE-A).
func TestFlightReplayOneShot(t *testing.T) {
	flight := randomBytes(80, 13)
	serve := func(oneShot bool) string {
		var mu sync.Mutex
		seen := map[string]bool{}
		return serveTCP(t, func(c net.Conn) {
			c.SetDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, len(flight))
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			mu.Lock()
			repeat := seen[string(buf)]
			seen[string(buf)] = true
			mu.Unlock()
			if oneShot && repeat {
				io.Copy(io.Discard, c)
				return
			}
			c.Write([]byte("ok"))
		}).String()
	}
	always, once := serve(false), serve(true)
	probe := FlightReplay("replay", "tcp", flight)
	for _, addr := range []string{always, once} {
		if got := probe.Run(context.Background(), advprobe.Target{TCP: addr}); got["answer"] != "bytes" {
			t.Fatalf("first copy to %s: %v", addr, got)
		}
	}
	if got := probe.Run(context.Background(), advprobe.Target{TCP: always}); got["answer"] != "bytes" {
		t.Fatalf("a replay to the server that answers every copy: %v", got)
	}
	if got := probe.Run(context.Background(), advprobe.Target{TCP: once}); got["answer"] != "timeout" {
		t.Fatalf("a replay to the one-shot server: %v", got)
	}
}
