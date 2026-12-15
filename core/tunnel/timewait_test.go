package tunnel

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// A device that connects again from the same address and port to the same destination, after a connection the
// destination closed first, must be answered at once. The netstack was the active closer of that connection (it
// forwarded the destination's FIN), so its endpoint sat in TIME_WAIT for gVisor's default 60 s; gVisor hands a new
// SYN in TIME_WAIT only to a listening endpoint, and a forwarder has none, so every SYN of the new connection was
// dropped until the 60 s had passed (the fieldlab's page cell: one 50-connection page in about 30 took 68 s).
func TestTCPSameTupleAfterRemoteClose(t *testing.T) {
	SetNoTimeWait(true)
	t.Cleanup(func() { SetNoTimeWait(true) })
	for _, dialFirst := range []bool{false, true} {
		name := map[bool]string{false: "accept first", true: "dial first"}[dialFirst]
		t.Run(name, func(t *testing.T) {
			// The destination: one line, then it closes first.
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = listener.Close() })
			go func() {
				for {
					c, err := listener.Accept()
					if err != nil {
						return
					}
					go func() { _, _ = c.Write([]byte("hello\n")); _ = c.Close() }()
				}
			}()
			relay := newFakeRelay(t).transport()
			relay.openTCP = func(ctx context.Context, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
			}
			pipe, err := open(t.Context(), relay, Options{DialFirst: dialFirst})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pipe.Close() })
			peer := startPeer(t, pipe)
			target := peer.address(netip.MustParseAddrPort("203.0.113.9:8080"))
			local := tcpip.FullAddress{NIC: peer.nic, Addr: tcpip.AddrFromSlice(netip.MustParseAddr("198.18.0.1").AsSlice()), Port: 45458}
			fetch := func(round int) time.Duration {
				start := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
				defer cancel()
				c, err := gonet.DialTCPWithBind(ctx, peer.app, local, target, peer.proto)
				if err != nil {
					t.Fatalf("connection %d from the same address and port: %v after %v", round, err, time.Since(start))
				}
				took := time.Since(start)
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if line, err := io.ReadAll(c); err != nil || string(line) != "hello\n" {
					t.Fatalf("connection %d read %q: %v", round, line, err)
				}
				_ = c.Close()
				return took
			}
			fetch(0)
			for round := 1; round <= 3; round++ {
				// The device's own stack frees the pair as soon as its close has been acknowledged.
				time.Sleep(300 * time.Millisecond)
				if took := fetch(round); took > 2*time.Second {
					t.Fatalf("connection %d from the same address and port took %v to connect", round, took)
				}
			}
		})
	}
}

// The switch: on (the default) no TIME_WAIT; off, gVisor's 60 s.
func TestNoTimeWaitSwitch(t *testing.T) {
	if !noTimeWait.Load() {
		t.Fatal("no TIME_WAIT is not the default")
	}
	for _, on := range []bool{false, true} {
		SetNoTimeWait(on)
		pipe, err := open(t.Context(), newFakeRelay(t).transport(), Options{})
		SetNoTimeWait(true)
		if err != nil {
			t.Fatal(err)
		}
		var got tcpip.TCPTimeWaitTimeoutOption
		if err := pipe.stack.TransportProtocolOption(tcp.ProtocolNumber, &got); err != nil {
			t.Fatal(err)
		}
		_ = pipe.Close()
		want := tcpip.TCPTimeWaitTimeoutOption(tcp.DefaultTCPTimeWaitTimeout)
		if on {
			want = 0
		}
		if got != want {
			t.Fatalf("switch %v: TIME_WAIT %v, want %v", on, time.Duration(got), time.Duration(want))
		}
	}
}
