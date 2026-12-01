package hy2

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/cover"
)

// coverHY2Server is an authenticating Hysteria 2 test server with datagrams
// enabled, like the official server, that records the datagrams it receives.
type coverHY2Server struct {
	addr      string
	roots     *x509.CertPool
	mu        sync.Mutex
	datagrams [][]byte
}

func (s *coverHY2Server) received() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.datagrams...)
}

func startCoverHY2Server(t *testing.T) *coverHY2Server {
	t.Helper()
	fixture := httptest.NewTLSServer(nil)
	certificate := fixture.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	fixture.Close()
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{certificate}, NextProtos: []string{http3.NextProtoH3},
		MinVersion: tls.VersionTLS13,
	}, &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	s := &coverHY2Server{addr: listener.Addr().String(), roots: roots}
	srv := &http3.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Hysteria-UDP", "true")
		w.WriteHeader(233)
	})}
	var served sync.WaitGroup
	t.Cleanup(func() {
		_ = srv.Close()
		_ = listener.Close()
		served.Wait()
	})
	served.Go(func() {
		for {
			connection, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			served.Go(func() {
				for {
					datagram, err := connection.ReceiveDatagram(connection.Context())
					if err != nil {
						return
					}
					s.mu.Lock()
					s.datagrams = append(s.datagrams, datagram)
					s.mu.Unlock()
				}
			})
			served.Go(func() { _ = srv.ServeQUICConn(connection) })
		}
	})
	return s
}

func TestKeeperOffIsNil(t *testing.T) {
	k := newKeeper(cover.Off, func() *quic.Conn { return nil })
	if k != nil || k.ownsKeepalive() || k.coverBytesSent() != 0 {
		t.Fatal("level 0 keeper is active")
	}
	k.run(context.Background())
	if newKeeper(cover.Balanced, nil) != nil {
		t.Fatal("keeper without a connection source")
	}
	if !newKeeper(cover.Strong, func() *quic.Conn { return nil }).ownsKeepalive() {
		t.Fatal("level 2 keeper does not own the keep-alive")
	}
}

func TestKeeperSendsCoverDatagrams(t *testing.T) {
	server := startCoverHY2Server(t)
	client, err := Dial(t.Context(), Config{Address: server.addr, Auth: "secret", RootCAs: server.roots})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	k := newKeeper(cover.Balanced, func() *quic.Conn { return client.connection })
	k.rng = cover.SeededRand(1)
	// Each drawn silence is replaced by a short real wait, long enough for
	// the connection to fall silent.
	var mu sync.Mutex
	var draws []time.Duration
	k.wait = func(ctx context.Context, d time.Duration) bool {
		mu.Lock()
		draws = append(draws, d)
		mu.Unlock()
		return sleepContext(ctx, 150*time.Millisecond)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		k.run(ctx)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for len(server.received()) < 3 {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("server received %d keeper datagrams", len(server.received()))
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	mu.Lock()
	for _, d := range draws {
		if d < cover.HY2KeeperMin || d > cover.HY2KeeperMax {
			t.Fatalf("keeper drew %v", d)
		}
	}
	mu.Unlock()
	var total uint64
	for _, datagram := range server.received() {
		total += uint64(len(datagram))
		if len(datagram) < keeperMinSize || len(datagram) > keeperMaxSize || datagram[8] != 0 {
			t.Fatalf("keeper datagram of %d bytes, address length byte %d", len(datagram), datagram[8])
		}
		// A Hysteria 2 parser rejects it: the address length is zero.
		if _, err := decodeUDP(datagram); err == nil {
			t.Fatal("keeper datagram parsed as a UDP message")
		}
	}
	if k.coverBytesSent() != total {
		t.Fatalf("counted %d bytes, server received %d", k.coverBytesSent(), total)
	}
	if client.connection.Context().Err() != nil {
		t.Fatal("keeper datagrams closed the connection")
	}
}

func TestKeeperWaitsWhileTrafficFlows(t *testing.T) {
	server := startCoverHY2Server(t)
	client, err := Dial(t.Context(), Config{Address: server.addr, Auth: "secret", RootCAs: server.roots})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	k := newKeeper(cover.Balanced, func() *quic.Conn { return client.connection })
	rounds := 0
	k.wait = func(ctx context.Context, d time.Duration) bool {
		if rounds++; rounds > 20 {
			return false
		}
		// Traffic during every interval: a stream opened and closed.
		stream, err := client.connection.OpenStream()
		if err == nil {
			_ = stream.Close()
			stream.CancelRead(0)
		}
		return sleepContext(ctx, 20*time.Millisecond)
	}
	k.run(t.Context())
	if k.coverBytesSent() != 0 || len(server.received()) != 0 {
		t.Fatalf("keeper sent %d bytes during traffic", k.coverBytesSent())
	}
	// Without a connection it sends nothing and keeps waiting.
	none := newKeeper(cover.Strong, func() *quic.Conn { return nil })
	waits := 0
	none.wait = func(context.Context, time.Duration) bool { waits++; return waits < 5 }
	none.run(t.Context())
	if waits != 5 || none.coverBytesSent() != 0 {
		t.Fatal("keeper without a connection")
	}
}
