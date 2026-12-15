package quic

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// flightRecorder records the sizes of the datagrams a server sends.
type flightRecorder struct {
	net.PacketConn
	mu    sync.Mutex
	sizes []int
}

func (r *flightRecorder) WriteTo(b []byte, addr net.Addr) (int, error) {
	r.mu.Lock()
	r.sizes = append(r.sizes, len(b))
	r.mu.Unlock()
	return r.PacketConn.WriteTo(b, addr)
}

func (r *flightRecorder) sent() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]int(nil), r.sizes...)
}

// Cuven: patch 55. With FlightHold on a server, nothing leaves after the handshake until ReleaseFlight; then the
// held flight (the handshake's 1-RTT frames, the ACK and the answer) leaves as one datagram sized by the policy, and
// a second size no packet used goes out as a PING packet of exactly that size. Without a release the hold ends by
// itself after FlightHold. PadPing sends one PING datagram of a given size.
func TestCuvenFlightHold(t *testing.T) {
	serverTLS, clientTLS := cuvenTestTLS(t)
	for _, release := range []bool{true, false} {
		name := map[bool]string{true: "release", false: "expiry"}[release]
		t.Run(name, func(t *testing.T) {
			udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			rec := &flightRecorder{PacketConn: udp}
			hold := 2 * time.Second
			if !release {
				hold = 100 * time.Millisecond
			}
			ln, err := Listen(rec, serverTLS, &Config{FlightHold: hold})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			// The client sends its Finished with its request (the browser flight): the hold arms only then.
			c, err := DialAddr(ctx, udp.LocalAddr().String(), clientTLS, &Config{FlightHold: 2 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseWithError(0, "")
			st, err := c.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			c.ReleaseFlight(nil)
			s, err := ln.Accept(ctx)
			if err != nil {
				t.Fatal(err)
			}
			ss, err := s.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(ss, make([]byte, 5)); err != nil {
				t.Fatal(err)
			}
			if _, err := ss.Write([]byte("world")); err != nil {
				t.Fatal(err)
			}
			before := len(rec.sent())
			start := time.Now()
			if release {
				time.Sleep(50 * time.Millisecond)
				if n := len(rec.sent()); n != before {
					t.Fatalf("%d datagrams left during the hold", n-before)
				}
				select {
				case <-s.ReleaseFlight([]int{0, 700}):
				case <-ctx.Done():
					t.Fatal("the released flight was never sent")
				}
			}
			got := make([]byte, 5)
			_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(st, got); err != nil || string(got) != "world" {
				t.Fatalf("answer %q, %v", got, err)
			}
			if !release {
				if d := time.Since(start); d < 50*time.Millisecond {
					t.Fatalf("the answer came after %v, before the hold could end", d)
				}
				return
			}
			time.Sleep(50 * time.Millisecond)
			after := rec.sent()[before:]
			if len(after) < 2 || after[1] != 700 {
				t.Fatalf("flight %v, want 2 datagrams, the second of 700 B", after)
			}
			if again := s.ReleaseFlight([]int{900}); again == nil {
				t.Fatal("a second release returned no channel")
			}
			// PadPing: one PING datagram of the given size, when the caller chooses.
			mark := len(rec.sent())
			s.PadPing(555)
			time.Sleep(50 * time.Millisecond)
			if pinged := rec.sent()[mark:]; len(pinged) == 0 || pinged[0] != 555 {
				t.Fatalf("PadPing sent %v, want a 555 B datagram first", pinged)
			}
		})
	}
}

// Cuven: patch 55, security review H1. A client that completes the handshake and sends no request in its Finished
// datagram (a prober without the key) gets the server's post-handshake flight at once: no hold arms.
func TestCuvenFlightHoldNeedsRequest(t *testing.T) {
	serverTLS, clientTLS := cuvenTestTLS(t)
	// sentAfter dials a server with hold, completes the handshake without a request, and returns how many datagrams
	// that carry more than acknowledgements the server sent by 300 ms after it accepted the connection: its
	// handshake datagrams and the post-handshake flight (HANDSHAKE_DONE, the session ticket, NEW_CONNECTION_IDs:
	// about 300 B). Bare ACK datagrams (25 B here, one per packet the client happens to send in the window, such
	// as its path MTU probes) and an ACK-only Initial are not counted: their number varies from run to run by
	// more than the one datagram a hold would keep back, which made the plain count fail about one run in three.
	sentAfter := func(hold time.Duration) int {
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		rec := &flightRecorder{PacketConn: udp}
		ln, err := Listen(rec, serverTLS, &Config{FlightHold: hold})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		c, err := DialAddr(ctx, udp.LocalAddr().String(), clientTLS, &Config{})
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseWithError(0, "")
		if _, err := ln.Accept(ctx); err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond)
		n := 0
		for _, size := range rec.sent() {
			if size >= 100 {
				n++
			}
		}
		return n
	}
	plain, held := sentAfter(0), sentAfter(2*time.Second)
	if plain < 3 {
		t.Fatalf("without FlightHold the server sent %d datagrams larger than an ACK: the count does not see the flight", plain)
	}
	if held != plain {
		t.Fatalf("with FlightHold the server sent %d datagrams larger than an ACK after a request-less handshake, %d without: it held them", held, plain)
	}
}

// Cuven: patch 55's InitialGap: a client's two Initial datagrams are the given time apart.
func TestCuvenInitialGap(t *testing.T) {
	serverTLS, clientTLS := cuvenTestTLS(t)
	ln, err := ListenAddr("127.0.0.1:0", serverTLS, &Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var at []time.Time
	rec := &stampConn{PacketConn: udp, stamp: func() { mu.Lock(); at = append(at, time.Now()); mu.Unlock() }}
	tr := &Transport{Conn: rec}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// A ClientHello padded past one Initial, so the first flight is 2 datagrams.
	clientTLS = clientTLS.Clone()
	clientTLS.ServerName = strings.Repeat("a", 1500) + ".example"
	c, err := tr.Dial(ctx, ln.Addr(), clientTLS, &Config{InitialGap: func() time.Duration { return 3 * time.Millisecond }})
	if err == nil {
		c.CloseWithError(0, "")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(at) < 2 {
		t.Fatalf("%d datagrams", len(at))
	}
	if gap := at[1].Sub(at[0]); gap < 3*time.Millisecond || gap > 50*time.Millisecond {
		t.Fatalf("Initial gap %v, want about 3 ms", gap)
	}
}

type stampConn struct {
	net.PacketConn
	stamp func()
}

func (c *stampConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.stamp()
	return c.PacketConn.WriteTo(b, addr)
}

