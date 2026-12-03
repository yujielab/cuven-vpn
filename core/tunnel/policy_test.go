package tunnel

import (
	"net/netip"
	"testing"
)

func TestLANTarget(t *testing.T) {
	for _, tc := range []struct {
		address string
		want    bool
	}{
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"172.32.0.1", false},
		{"192.168.1.255", true},
		{"127.0.0.1", true},
		{"0.0.0.1", true},
		{"169.254.1.10", true},
		{"100.64.1.10", true},
		{"224.0.0.251", true},
		{"255.255.255.255", true},
		{"1.1.1.1", false},
		{"198.18.0.1", false},
		{"::", true},
		{"::1", true},
		{"fc00::2", true},
		{"fd31:6375:7665::1", true},
		{"fe80::1", true},
		{"ff02::fb", true},
		{"2606:4700:4700::1111", false},
		{"::ffff:192.168.1.1", true},
		{"64:ff9b::c0a8:101", true},
		{"64:ff9b::101:101", false},
		{"64:ff9b:1::1", true},
	} {
		if got := IsLocalDestination(netip.MustParseAddr(tc.address)); got != tc.want {
			t.Errorf("IsLocalDestination(%q) = %v, want %v", tc.address, got, tc.want)
		}
	}
}

func TestAlwaysBlocked(t *testing.T) {
	for _, tc := range []struct {
		address string
		want    bool
	}{
		{"127.0.0.1", true},
		{"127.255.255.254", true},
		{"0.0.0.0", true},
		{"0.1.2.3", true},
		{"169.254.169.254", true},
		{"169.254.0.1", true},
		{"224.0.0.251", true},
		{"239.255.255.250", true},
		{"255.255.255.255", true},
		{"::", true},
		{"::1", true},
		{"fe80::1", true},
		{"febf::1", true},
		{"ff02::fb", true},
		{"ff05::1:3", true},
		{"::ffff:127.0.0.1", true},
		{"::ffff:169.254.169.254", true},
		{"64:ff9b::a9fe:a9fe", true},
		{"64:ff9b::7f00:1", true},
		// The local-use NAT64 prefix with a /96 translation prefix.
		{"64:ff9b:1::a9fe:a9fe", true},
		{"64:ff9b:1::7f00:1", true},
		{"64:ff9b:1:abcd::a9fe:a9fe", true},
		{"64:ff9b:1::e000:fb", true},
		{"64:ff9b:1::1", true}, // 0.0.0.1
		// Private and shared ranges depend on BlockLAN.
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"100.64.0.1", false},
		{"fd00::1", false},
		{"fec0::1", false},
		{"64:ff9b::c0a8:101", false},
		{"64:ff9b:1::c0a8:101", false},
		{"64:ff9b:1::101:101", false},
		{"1.1.1.1", false},
		{"198.18.0.1", false},
		{"169.253.255.255", false},
		{"169.255.0.0", false},
		{"2606:4700:4700::1111", false},
		{"64:ff9b::101:101", false},
	} {
		address := netip.MustParseAddr(tc.address)
		if got := IsAlwaysBlocked(address); got != tc.want {
			t.Errorf("IsAlwaysBlocked(%q) = %v, want %v", tc.address, got, tc.want)
		}
		if tc.want && !IsLocalDestination(address) {
			t.Errorf("IsLocalDestination(%q) = false for an always-blocked address", tc.address)
		}
	}
	if !IsAlwaysBlocked(netip.Addr{}) {
		t.Error("the zero address is not blocked")
	}
}

func TestAlwaysBlockedPacket(t *testing.T) {
	v4 := func(destination string) []byte {
		packet := make([]byte, 28)
		packet[0] = 0x45
		address := netip.MustParseAddr(destination).As4()
		copy(packet[16:], address[:])
		return packet
	}
	v6 := func(destination string) []byte {
		packet := make([]byte, 48)
		packet[0] = 0x60
		address := netip.MustParseAddr(destination).As16()
		copy(packet[24:], address[:])
		return packet
	}
	for _, test := range []struct {
		name   string
		packet []byte
		block  bool
		lan    bool
	}{
		{"IPv4 public", v4("192.0.2.1"), false, false},
		{"IPv4 private", v4("192.168.1.1"), false, true},
		{"IPv4 metadata", v4("169.254.169.254"), true, true},
		{"IPv4 loopback", v4("127.0.0.1"), true, true},
		{"IPv4 broadcast", v4("255.255.255.255"), true, true},
		{"IPv4 multicast", v4("224.0.0.251"), true, true},
		{"IPv4 this network", v4("0.0.0.7"), true, true},
		{"IPv6 public", v6("2001:db8::1"), false, false},
		{"IPv6 unique local", v6("fd00::1"), false, true},
		{"IPv6 link local", v6("fe80::1"), true, true},
		{"IPv6 multicast", v6("ff02::1"), true, true},
		{"IPv6 loopback", v6("::1"), true, true},
		{"IPv6 mapped loopback", v6("::ffff:127.0.0.1"), true, true},
		{"IPv6 NAT64 metadata", v6("64:ff9b::a9fe:a9fe"), true, true},
		{"IPv6 local NAT64 metadata", v6("64:ff9b:1::a9fe:a9fe"), true, true},
		{"IPv6 local NAT64 loopback", v6("64:ff9b:1::7f00:1"), true, true},
		{"IPv6 local NAT64 public", v6("64:ff9b:1::101:101"), false, true},
		{"truncated IPv4", v4("192.0.2.1")[:19], true, false},
		{"truncated IPv6", v6("2001:db8::1")[:39], true, false},
		{"unknown version", append([]byte{0x50}, make([]byte, 40)...), true, false},
		{"empty", nil, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := IsAlwaysBlockedPacket(test.packet); got != test.block {
				t.Errorf("IsAlwaysBlockedPacket() = %v, want %v", got, test.block)
			}
			if got := IsLANPacket(test.packet); got != test.lan {
				t.Errorf("IsLANPacket() = %v, want %v", got, test.lan)
			}
		})
	}
}
