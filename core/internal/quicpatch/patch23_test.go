package quicpatch

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// patch23Server listens with ListenEarly on a Transport whose ConnContext hands each new connection a cancellable
// context; cancelNow cancels it before ConnContext even returns. It returns the address, the cancel functions of the
// connections so far, and a channel of the connections Accept returned.
func patch23Server(t *testing.T, cancelNow bool) (net.Addr, func() []context.CancelCauseFunc, <-chan *quic.Conn, *atomic.Int32) {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var cancels []context.CancelCauseFunc
	var calls atomic.Int32
	tr := &quic.Transport{Conn: socket, ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
		calls.Add(1)
		ctx, cancel := context.WithCancelCause(ctx)
		mu.Lock()
		cancels = append(cancels, cancel)
		mu.Unlock()
		if cancelNow {
			cancel(errors.New("admission closed it"))
		}
		return ctx, nil
	}}
	ln, err := tr.ListenEarly(serverTLS(t), &quic.Config{HandshakeIdleTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); tr.Close() })
	accepted := make(chan *quic.Conn, 16)
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	list := func() []context.CancelCauseFunc {
		mu.Lock()
		defer mu.Unlock()
		return append([]context.CancelCauseFunc(nil), cancels...)
	}
	return socket.LocalAddr(), list, accepted, &calls
}

// Patch 23, before the handshake completes: a connection whose ConnContext context is cancelled is destroyed
// silently, so with every context cancelled no handshake completes, the client sees nothing from the server (not even
// CONNECTION_REFUSED: its dial ends in a timeout), Accept never returns a connection, and the client's later Initials
// (retransmits, the rest of the ClientHello) meet the closed entry: ConnContext runs once. The client sends a default
// (post-quantum, split over Initials) ClientHello, the case the relay needs: a handshake HTTP/3 never accepts.
func TestPatch23CancelBeforeHandshake(t *testing.T) {
	addr, _, accepted, calls := patch23Server(t, true)
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	_, err := quic.DialAddr(ctx, addr.String(), clientTLS(), &quic.Config{HandshakeIdleTimeout: time.Second})
	var te *quic.TransportError
	switch {
	case err == nil:
		t.Fatal("a handshake completed though its ConnContext context was cancelled")
	case errors.As(err, &te) && te.Remote:
		t.Fatalf("the server sent a CONNECTION_CLOSE before the handshake completed: %v", err)
	}
	select {
	case <-accepted:
		t.Fatal("Accept returned a connection whose ConnContext context was cancelled")
	default:
	}
	// The dial sent the rest of its split ClientHello and retransmitted its Initials: the closed entry
	// kept them all from starting new connections.
	if n := calls.Load(); n != 1 {
		t.Fatalf("ConnContext called %d times, want 1", n)
	}
}

// Patch 23, after the handshake completes: cancelling the connection's ConnContext context closes it with
// CONNECTION_REFUSED; a connection whose context is never cancelled is unaffected.
func TestPatch23CancelAfterHandshake(t *testing.T) {
	addr, cancels, accepted, _ := patch23Server(t, false)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	kept, err := quic.DialAddr(ctx, addr.String(), clientTLS(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer kept.CloseWithError(0, "")
	closed, err := quic.DialAddr(ctx, addr.String(), clientTLS(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// ListenEarly accepts at 0.5-RTT: wait until the server's handshakes are complete (the client's Dial returns
	// before the server has its Finished).
	for range 2 {
		select {
		case conn := <-accepted:
			select {
			case <-conn.HandshakeComplete():
			case <-ctx.Done():
				t.Fatal("the server's handshake did not complete")
			}
		case <-ctx.Done():
			t.Fatal("not accepted")
		}
	}
	list := cancels()
	if len(list) != 2 {
		t.Fatalf("%d ConnContext calls, want 2", len(list))
	}
	list[1](errors.New("admission closed it"))
	select {
	case <-closed.Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the connection outlived its cancelled ConnContext context")
	}
	var te *quic.TransportError
	if err := context.Cause(closed.Context()); !errors.As(err, &te) || !te.Remote || te.ErrorCode != quic.ConnectionRefused {
		t.Fatalf("closed with %v, want CONNECTION_REFUSED from the server", err)
	}
	time.Sleep(200 * time.Millisecond)
	if kept.Context().Err() != nil {
		t.Fatalf("a connection whose context was not cancelled closed: %v", context.Cause(kept.Context()))
	}
}
