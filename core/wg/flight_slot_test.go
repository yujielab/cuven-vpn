package wg

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// specShapeFlight opens a tunnel with the browser flight and the speculative first flight across a 100 ms round
// trip, dials syns device connections as soon as Open returns, writes a hello of that many bytes on each (after
// wait), and returns the sizes of the client's datagrams between its handshake's end and the relay's first answer:
// the flight after the handshake. The GET gap is fixed at 20 ms, so "before the slot has left" is not a race.
func specShapeFlight(t *testing.T, shape bool, syns, hello int, wait time.Duration) []int {
	t.Helper()
	opening, flight, was, gap := browserOpening.Load(), browserFlight.Load(), specShape.Load(), browserGETGap
	t.Cleanup(func() {
		SetBrowserOpening(opening)
		SetBrowserFlight(flight)
		SetSpecShape(was)
		browserGETGap = gap
	})
	SetBrowserOpening(true)
	SetBrowserFlight(true)
	SetSpecShape(shape)
	browserGETGap = func() time.Duration { return 20 * time.Millisecond }
	env := specStart(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc))
	echo := specEchoServer(t)
	type datagram struct {
		at   time.Time
		size int
	}
	var mu sync.Mutex
	var ups []datagram
	observe := func(up bool, size int) {
		if up {
			mu.Lock()
			ups = append(ups, datagram{time.Now(), size})
			mu.Unlock()
		}
	}
	env.quic.observe.Store(&observe)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	opens := SpeculativeOpens()
	tunnel := specOpen(t, ctx, env.cfg)
	opened := time.Now() // Open returns once the carrier request is written: the flight's first datagram leaves now
	device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
	var flows sync.WaitGroup
	for range syns {
		flows.Go(func() {
			conn, err := device.DialTCP(ctx, netip.MustParseAddrPort(echo))
			if err != nil {
				t.Errorf("dial: %v", err)
				return
			}
			defer conn.Close()
			time.Sleep(wait)
			if _, err := conn.Write(make([]byte, hello)); err != nil {
				t.Errorf("hello: %v", err)
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			buf := make([]byte, 4096)
			for got := 0; got < hello; {
				n, err := conn.Read(buf)
				if err != nil {
					t.Errorf("echo: %d of %d: %v", got, hello, err)
					return
				}
				got += n
			}
		})
	}
	flows.Wait()
	awaitCarrier(t, tunnel)
	if got := SpeculativeOpens() - opens; got != uint64(syns) {
		t.Fatalf("%d speculative opens, want %d: the connections were not staged before the carrier's answer", got, syns)
	}
	env.quic.observe.Store(nil)
	mu.Lock()
	defer mu.Unlock()
	// The flight after the handshake leaves around the moment Open returns (once the carrier request is written)
	// and is over before the relay's answer to it, one round trip later. A datagram more than a millisecond before
	// that is the handshake's own (the client's acknowledgement of the relay's Initial, sent before it verifies the
	// certificate). ACK-only datagrams (under 100 B) are not part of the shape being counted.
	var sizes []int
	for _, d := range ups {
		if since := d.at.Sub(opened); since > -time.Millisecond && since < 3*specDelay/2 && d.size >= 100 {
			sizes = append(sizes, d.size)
		}
	}
	return sizes
}

// TestSpecShapeFlightCounts counts the client's datagrams after the handshake with the opening shape on: the
// 1250 B one, then
//   - no staged connection: the GET-sized PING, as without speculation;
//   - staged connections whose hello comes before the GET gap ends: the hello's own datagrams and nothing else (no
//     PING, no datagram for the window raise or the CONNECT HEADERS alone);
//   - a staged connection whose hello comes after the gap: the GET-sized datagram carrying the raise and the HEADERS,
//     then the hello.
//
// Without the shape the same openings send the PING, the raise and the HEADERS as datagrams of their own.
func TestSpecShapeFlightCounts(t *testing.T) {
	if perfRace {
		// The counts depend on a connection being staged within the 20 ms gap and on the handshake not timing out;
		// the race detector's slowdown breaks both. The slot's concurrency is covered under -race by
		// TestSpecShapeDestinationSpeaksFirst and the speculative tests, which run with the shape on.
		t.Skip("datagram counts are timing-shaped: not under the race detector")
	}
	const mtu = 1150 // what one datagram carries of a stream at the least, for the bounds
	ceil := func(a, b int) int { return (a + b - 1) / b }
	for _, c := range []struct {
		name        string
		syns, hello int
		wait        time.Duration
		want        int // datagrams after the 1250 B one, at most
	}{
		{"no connection", 0, 0, 0, 1},
		{"1 connection, 517 B hello", 1, 517, 0, 1},
		// A 1.7 KB hello reaches the stream as two TCP segments, so it may be packed as three datagrams.
		{"1 connection, 1.7 KB hello", 1, 1700, 0, ceil(1700+300, mtu) + 1},
		// Three connections write at their own moments, so each hello is packed as it comes: its own datagrams,
		// and a short tail where a hello ends before the next begins.
		{"3 connections, 517 B hellos", 3, 517, 0, 3*ceil(517+300, mtu) + 2},
		{"3 connections, 1.7 KB hellos", 3, 1700, 0, 3*ceil(1700+300, mtu) + 2},
		{"1 connection, 517 B hello after the gap", 1, 517, 45 * time.Millisecond, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			// About one opening in sixty has a handshake datagram inside the window (the client's acknowledgement
			// of the relay's Initial, when the handshake's own work takes under a millisecond); nothing in a
			// datagram's size tells it from the flight's. An opening over the bound is therefore taken again, up
			// to three times: a shape that really sends more does so every time.
			var on []int
			for attempt := 0; attempt < 3; attempt++ {
				if on = specShapeFlight(t, true, c.syns, c.hello, c.wait); len(on)-1 <= c.want {
					break
				}
			}
			off := specShapeFlight(t, false, c.syns, c.hello, c.wait)
			t.Logf("client flight after the handshake: shape on %v, off %v", on, off)
			if len(on) == 0 || on[0] < 1200 {
				t.Fatalf("the flight does not start with the Finished's full datagram: %v", on)
			}
			if got := len(on) - 1; got > c.want {
				t.Errorf("%d datagrams after the first, want at most %d: %v", got, c.want, on)
			}
			if c.syns == 0 {
				if len(on) != 2 || on[1] < 440 || on[1] > 500 {
					t.Errorf("without a connection the second datagram is not the GET-sized one: %v", on)
				}
				return
			}
			if c.syns > 1 {
				// Three hellos written at their own moments are packed differently from run to run, by more
				// than the two or three datagrams the shape removes: only the bound above is asserted, and a
				// hello's tail may be a short datagram of its own.
				return
			}
			if len(on) >= len(off) {
				t.Errorf("the shape did not save a datagram: on %v, off %v", on, off)
			}
			// No datagram of the flight is the raise or the HEADERS alone (well under 200 B on the wire).
			for _, size := range on[1:] {
				if size < 300 {
					t.Errorf("a %d B datagram in the flight (the raise or the HEADERS alone?): %v", size, on)
				}
			}
		})
	}
}

// A stream that waits for the slot is never left waiting: with no data written at all (a protocol where the
// destination speaks first) its request leaves in the GET slot and the destination's bytes arrive.
func TestSpecShapeDestinationSpeaksFirst(t *testing.T) {
	was, gap := specShape.Load(), browserGETGap
	opening, flight := browserOpening.Load(), browserFlight.Load()
	t.Cleanup(func() {
		SetSpecShape(was)
		browserGETGap = gap
		SetBrowserOpening(opening)
		SetBrowserFlight(flight)
	})
	SetBrowserOpening(true)
	SetBrowserFlight(true)
	SetSpecShape(true)
	browserGETGap = func() time.Duration { return 20 * time.Millisecond }
	env := specStart(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc))
	banner := bannerServer(t, "220 ready\r\n")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	opens := SpeculativeOpens()
	tunnel := specOpen(t, ctx, env.cfg)
	device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
	conn, err := device.DialTCP(ctx, netip.MustParseAddrPort(banner))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "220 ready\r\n" {
		t.Fatalf("the destination's banner: %q, %v", buf[:n], err)
	}
	if SpeculativeOpens()-opens != 1 {
		t.Fatal("the connection was not opened speculatively")
	}
}

// bannerServer writes banner to every connection and keeps it open, on the host's address.
func bannerServer(t *testing.T, banner string) string {
	t.Helper()
	own, ok := hostAddr()
	if !ok {
		t.Skip("this host has no non-loopback IPv4 address for the device's destination")
	}
	ln, err := net.Listen("tcp4", netip.AddrPortFrom(own, 0).String())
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
			go func() { _, _ = c.Write([]byte(banner)); time.Sleep(5 * time.Second); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

// The opening shape is built in (builtin.go "spec-shape"): on by default, and the lab's kill-switch turns it off
// alone.
func TestSpecShapeBuiltIn(t *testing.T) {
	t.Cleanup(func() { applyBuiltins("") })
	applyBuiltins("")
	if !specShape.Load() || !tcpTermSpeculative.Load() || !browserFlight.Load() {
		t.Fatal("the opening shape, the speculative first flight or the browser flight is off by default")
	}
	applyBuiltins("spec-shape")
	if specShape.Load() || !tcpTermSpeculative.Load() || !browserFlight.Load() {
		t.Fatal("CUVEN_LAB_OFF=spec-shape did not turn the opening shape alone off")
	}
}
