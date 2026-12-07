package cuventransport

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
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
