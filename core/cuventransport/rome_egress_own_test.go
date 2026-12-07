package cuventransport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// TestRomeRefusesWithoutHostAddresses: a relay that cannot read the host's addresses (a sandbox without
// AF_NETLINK) refuses to serve Rome rather than let flows reach the server's own addresses.
func TestRomeRefusesWithoutHostAddresses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rome-users")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = old })
	interfaceAddrs = func() ([]net.Addr, error) { return nil, errors.New("address family not supported by protocol") }
	if _, err := NewRomeServer(RomeOptions{UsersFile: path}); !errors.Is(err, errHostAddresses) {
		t.Fatalf("NewRomeServer without host addresses: %v, want errHostAddresses", err)
	}
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("203.0.113.7"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	s, err := NewRomeServer(RomeOptions{UsersFile: path})
	if err != nil {
		t.Fatal(err)
	}
	if s.egress.allowed(netip.MustParseAddr("203.0.113.7"), 443, true) {
		t.Fatal("a flow to the host's own address is allowed")
	}
}

// Review item 6: Rome checks a dialed socket for the host itself after the dial, since an address added after the last
// read of the host's addresses (a SLAAC address, a floating IP) passes the check before it; the host's addresses are
// read again at most once a minute and fail closed.
func TestRomeReachedSelf(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	dial := func(local string) net.Conn {
		t.Helper()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}
		c, err := d.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	stale := func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil }
	e := &romeEgress{own: &egressPolicy{ownFunc: stale}}
	// The kernel answers a host address from itself: local equals remote, whatever the last read said.
	if !e.reachedSelf(dial("127.0.0.1")) {
		t.Fatal("a socket from the host to itself (local = remote) was not refused")
	}
	// Another source, and the destination not among the host's addresses: not the host.
	other := dial("127.0.0.2")
	if e.reachedSelf(other) {
		t.Fatal("a socket to an address that is not the host's was refused")
	}
	// The destination among the host's addresses read now.
	e.own = &egressPolicy{ownFunc: func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}}
	if !e.reachedSelf(other) {
		t.Fatal("a socket to one of the host's addresses was not refused")
	}
	// The addresses cannot be read: fail closed.
	e.own = &egressPolicy{ownFunc: func() ([]netip.Addr, error) { return nil, errHostAddresses }}
	if !e.reachedSelf(other) {
		t.Fatal("a socket was allowed while the host's addresses could not be read")
	}
	// UDP sockets too.
	u, err := net.Dial("udp4", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	e.own = &egressPolicy{ownFunc: stale}
	if !e.reachedSelf(u) {
		t.Fatal("a UDP socket from the host to itself was not refused")
	}
	// The read is refreshed: an address added after the first read is the host's within a minute.
	added := false
	p := &egressPolicy{ownFunc: func() ([]netip.Addr, error) {
		if added {
			return []netip.Addr{netip.MustParseAddr("198.51.100.9")}, nil
		}
		return nil, nil
	}}
	if p.isOwn(netip.MustParseAddr("198.51.100.9")) {
		t.Fatal("own before it was added")
	}
	added = true
	p.ownAt = time.Now().Add(-2 * time.Minute)
	if !p.isOwn(netip.MustParseAddr("198.51.100.9")) {
		t.Fatal("an address added later was not read again")
	}
}

// Fix-check NIT: dialTCP and dialUDP check the dialed socket with reachedSelf, and NewRomeServer's own-address set is
// the refreshing one. The dial of a public destination is routed to a socket from the host to itself (an address the
// host gained after its last read), which must be refused with ErrProhibited.
func TestRomeEgressDialsCheckSelf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rome-users")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = old })
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("203.0.113.7"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	s, err := NewRomeServer(RomeOptions{UsersFile: path})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	udp := localSocket(t)
	s.egress.testDial = func(_ *net.Dialer, ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		if network == "udp" {
			return d.DialContext(ctx, "udp4", udp.LocalAddr().String())
		}
		return d.DialContext(ctx, "tcp4", ln.Addr().String())
	}
	dest := rome.Authority{Addr: netip.MustParseAddr("8.8.8.8"), Port: 443}
	if conn, errType := s.egress.dialTCP(t.Context(), dest); errType != rome.ErrProhibited {
		if conn != nil {
			conn.Close()
		}
		t.Fatalf("dialTCP reaching the host itself: %q, want %q", errType, rome.ErrProhibited)
	}
	if conn, errType := s.egress.dialUDP(t.Context(), dest); errType != rome.ErrProhibited {
		if conn != nil {
			conn.Close()
		}
		t.Fatalf("dialUDP reaching the host itself: %q, want %q", errType, rome.ErrProhibited)
	}
	// The set is read again: an address the host gains is its own after the next refresh.
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("8.8.8.8"), Mask: net.CIDRMask(32, 32)}}, nil
	}
	s.egress.own.mu.Lock()
	s.egress.own.ownAt = time.Time{}
	s.egress.own.mu.Unlock()
	if s.egress.allowed(netip.MustParseAddr("8.8.8.8"), 443, true) {
		t.Fatal("an address the host gained was allowed after a refresh")
	}
}

// R2's audit: IPv4-compatible IPv6 addresses (::/96, deprecated by RFC 4291) are refused, ::127.0.0.1 and those
// wrapping a public IPv4 alike; a public IPv6 address passes.
func TestRomeEgressRefusesIPv4Compatible(t *testing.T) {
	e := &romeEgress{own: &egressPolicy{ownFunc: func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}}}
	for _, a := range []string{"::127.0.0.1", "::10.0.0.1", "::8.8.8.8", "::1:2"} {
		if e.allowed(netip.MustParseAddr(a), 443, true) {
			t.Errorf("%s allowed", a)
		}
	}
	if !e.allowed(netip.MustParseAddr("2606:4700::1111"), 443, true) {
		t.Error("a public IPv6 address refused")
	}
}
