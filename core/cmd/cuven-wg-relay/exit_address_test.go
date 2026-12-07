package main

import (
	"errors"
	"net/netip"
	"testing"
)

func TestParseExitAddresses(t *testing.T) {
	set := map[netip.Addr]bool{netip.MustParseAddr("203.0.113.20"): true, netip.MustParseAddr("2001:db8::20"): true,
		netip.MustParseAddr("203.0.113.21"): true}
	own := func() (map[netip.Addr]bool, error) { return set, nil }
	got, err := parseExitAddresses("203.0.113.20,2001:db8::20", own)
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"198.51.100.9", "203.0.113.20,203.0.113.21", "127.0.0.1", "fe80::1", "x", "10.0.0.1"} {
		if _, err := parseExitAddresses(bad, own); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if got, err := parseExitAddresses("", own); err != nil || got != nil {
		t.Fatal("empty")
	}
	// Fail closed: a host whose addresses cannot be read refuses the flag (AF_NETLINK), and is not even asked
	// without it.
	failing := func() (map[netip.Addr]bool, error) { return nil, errors.New("AF_NETLINK not allowed") }
	if _, err := parseExitAddresses("203.0.113.20", failing); err == nil {
		t.Fatal("-exit-address accepted without the host's addresses")
	}
	if got, err := parseExitAddresses("", failing); err != nil || got != nil {
		t.Fatal("without -exit-address the host's addresses are not needed")
	}
}
