//go:build unix

package quic

import (
	"context"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

// cpuTime is the process's CPU time so far (user and system).
func cpuTime(t *testing.T) time.Duration {
	t.Helper()
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// Cuven: patch 55. A held flight costs no CPU. The request that arms a server's hold is ack-eliciting, so the ACK
// alarm falls due (25 ms later) inside the hold, where nothing may be sent: the run loop woke for the alarm at
// once, skipped the send, and woke again, a busy loop for the rest of the hold. Where time advances only when every
// goroutine is blocked (testing/synctest) that loop never ends: core/internal/sim's TestLossRC hung in CI.
func TestCuvenFlightHoldDoesNotSpin(t *testing.T) {
	serverTLS, clientTLS := cuvenTestTLS(t)
	const hold = 1500 * time.Millisecond
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := Listen(udp, serverTLS, &Config{FlightHold: hold})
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
	// The server now holds its flight, with an ACK owed for the request. Measure the middle of the hold.
	time.Sleep(100 * time.Millisecond)
	start, cpu := time.Now(), cpuTime(t)
	time.Sleep(time.Second)
	used, wall := cpuTime(t)-cpu, time.Since(start)
	t.Logf("CPU used over %v of a held flight: %v", wall.Round(time.Millisecond), used.Round(time.Millisecond))
	if used > wall/3 {
		t.Fatalf("a held flight used %v of CPU in %v: the run loop is spinning", used, wall)
	}
	// The hold still ends by itself, and the answer and the ACK leave then.
	got := make([]byte, 5)
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(st, got); err != nil || string(got) != "world" {
		t.Fatalf("answer %q, %v", got, err)
	}
}
