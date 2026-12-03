package tunneltest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// The reachability grid (DESIGN17 §3 A2, A7b, harness only): what an app's connect() sees through the Hysteria 2
// pipeline, with dial-first on and off, against what it would see through plain NAT. Ports open, closed (RST),
// filtered (silent) and answering ICMP unreachable; IPv4 and IPv6; the origin near or behind delay.
//
// The Hysteria 2 server is modelled by the open function: it waits the origin delay (the server's round trip to the
// origin), then dials a loopback listener for an open port or a closed loopback port (a real RST), or fails as the
// server's own dial fails for a filtered port (after serverDialTimeout) or an unreachable one (EHOSTUNREACH after the
// delay). Hysteria 2 tells the client only success or failure. The tunnel's own round trip is not modelled (the
// pipe is in-process): times below are the origin's share.

const serverDialTimeout = 300 * time.Millisecond // a real server waits longer; the class is what counts here

type port int

const (
	portOpen port = iota
	portClosed
	portFiltered
	portUnreachable
)

func (p port) String() string {
	return [...]string{"open", "closed", "filtered", "ICMP unreachable"}[p]
}

// outcome is the class of what the app's connect() sees.
type outcome int

const (
	connected     outcome = iota // connect() succeeded and the connection works
	acceptedReset                // connect() succeeded, then the connection was reset
	refused                      // connect() failed with a reset (ECONNREFUSED)
	unreachable                  // connect() failed with host unreachable
	timedOut                     // connect() got no answer
)

func (o outcome) String() string {
	return [...]string{"connected", "accepted then reset", "refused (RST)", "unreachable (ICMP)", "no answer (timeout)"}[o]
}

// nat is what plain NAT gives the app for each port: DESIGN17's reference.
var nat = map[port]outcome{portOpen: connected, portClosed: refused, portFiltered: timedOut, portUnreachable: unreachable}

// expected is what the Hysteria 2 pipeline gives, dial-first on or off. Hysteria 2 reports only success or failure,
// so with dial-first every failure is a reset; without it every connect() is accepted first.
func expected(p port, dialFirst bool) outcome {
	switch {
	case p == portOpen:
		return connected
	case dialFirst:
		return refused
	default:
		return acceptedReset
	}
}

func TestReachabilityGrid(t *testing.T) {
	type family struct {
		name           string
		device, origin netip.Addr
		loopback       string
	}
	families := []family{
		{"IPv4", deviceAddr, netip.MustParseAddr("192.0.2.40"), "127.0.0.1"},
		// The family under test is the device's, through the tunnel; the server's own leg to the origin dials IPv4
		// loopback in both cases (it does not change what the client sees, and not every host has IPv6 loopback).
		{"IPv6", netip.MustParseAddr("fd31:6375:7665::1"), netip.MustParseAddr("2001:db8::40"), "127.0.0.1"},
	}
	var rows []string
	for _, fam := range families {
		listener, err := net.Listen("tcp", net.JoinHostPort(fam.loopback, "0"))
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() {
			for {
				c, err := listener.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); _, _ = c.Write([]byte("ok")) }()
			}
		}()
		closed, err := net.Listen("tcp", net.JoinHostPort(fam.loopback, "0"))
		if err != nil {
			t.Fatal(err)
		}
		closedPort := closed.Addr().(*net.TCPAddr).Port
		closed.Close() // nothing listens there now: a real RST
		openPort := listener.Addr().(*net.TCPAddr).Port

		for _, dialFirst := range []bool{true, false} {
			for _, delay := range []time.Duration{0, 150 * time.Millisecond} {
				portOf := map[uint16]port{}
				for p := portOpen; p <= portUnreachable; p++ {
					portOf[uint16(1000+int(p))] = p
				}
				server := func(ctx context.Context, address string) (net.Conn, error) {
					a, err := netip.ParseAddrPort(address)
					if err != nil {
						return nil, err
					}
					p := portOf[a.Port()]
					wait := delay
					if p == portFiltered {
						wait = serverDialTimeout
					}
					select {
					case <-time.After(wait):
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					switch p {
					case portOpen:
						return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(fam.loopback, fmt.Sprint(openPort)))
					case portClosed:
						return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(fam.loopback, fmt.Sprint(closedPort)))
					case portFiltered:
						return nil, os.ErrDeadlineExceeded
					default:
						return nil, syscall.EHOSTUNREACH
					}
				}
				pipe, err := tunnel.OpenRelay(t.Context(), tunnel.Relay{
					OpenTCP: server,
					OpenUDP: func() (tunnel.UDPSession, error) { return nil, errors.New("no UDP here") },
				}, tunnel.Options{DialFirst: dialFirst})
				if err != nil {
					t.Fatal(err)
				}
				device := NewDevice(t, pipe, fam.device)
				for p := portOpen; p <= portUnreachable; p++ {
					devicePort := uint16(1000 + int(p))
					got, took := connectOutcome(t, device, netip.AddrPortFrom(fam.origin, devicePort))
					want := expected(p, dialFirst)
					rows = append(rows, fmt.Sprintf("%-4s dial-first=%-5v delay=%-5v %-16s → %-19s in %4d ms   (NAT: %s)",
						fam.name, dialFirst, delay, p, got, took.Milliseconds(), nat[p]))
					if got != want {
						t.Errorf("%s dial-first=%v delay=%v %s: %s, want %s", fam.name, dialFirst, delay, p, got, want)
					}
					// Timing: dial-first answers connect() once the server knows (one origin delay, or its dial
					// timeout for a silent port), as NAT does for open, closed and unreachable ports. Without
					// dial-first connect() completes at once whatever the origin.
					var lo, hi time.Duration
					switch {
					case !dialFirst:
						lo, hi = 0, 100*time.Millisecond
					case p == portFiltered:
						lo, hi = serverDialTimeout, serverDialTimeout+150*time.Millisecond
					default:
						lo, hi = delay, delay+150*time.Millisecond
					}
					if took < lo || took > hi {
						t.Errorf("%s dial-first=%v delay=%v %s: connect() took %v, want %v–%v", fam.name, dialFirst, delay, p, took, lo, hi)
					}
				}
				_ = pipe.Close()
			}
		}
	}
	t.Log("reachability grid (connect() outcome and time, against plain NAT):\n" + strings.Join(rows, "\n"))
}

// connectOutcome connects from the device and classifies the outcome, with the time connect() took. A reset is
// told apart by the wire, not by the app's error: if a SYN-ACK reached the device first, the connection was accepted
// and then reset (the app's connect() may still report the reset, when the RST lands before it returns, which is a
// race in the stack and not a different outcome); with no SYN-ACK it was refused before any handshake.
func connectOutcome(t *testing.T, device *Device, to netip.AddrPort) (outcome, time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := device.DialTCP(ctx, to)
	took := time.Since(start)
	accepted := device.SYNACKs(to.Port()) > 0
	switch {
	case err == nil:
	case errors.Is(err, context.DeadlineExceeded):
		return timedOut, took
	case strings.Contains(err.Error(), "refused") || strings.Contains(err.Error(), "reset"):
		if accepted {
			return acceptedReset, took
		}
		return refused, took
	case strings.Contains(err.Error(), "unreachable"):
		return unreachable, took
	default:
		t.Fatalf("connect to %s: unclassified error %v", to, err)
	}
	defer conn.Close()
	if !accepted {
		t.Fatalf("connect to %s succeeded without a SYN-ACK on the wire", to)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 2)
	if _, err := conn.Read(b); err != nil || string(b) != "ok" {
		return acceptedReset, took
	}
	return connected, took
}
