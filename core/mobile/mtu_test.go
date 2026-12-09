package mobile

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

func TestTunnelMTU(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	for _, c := range []struct {
		exp, protocol string
		want          int64
	}{
		{"", ProtocolRome, 1280},
		{"", ProtocolSolomon, 1280},
		{"tun-mtu=1500", ProtocolRome, 1500},
		{"tun-mtu=9000", ProtocolRome, 9000},
		{"tun-mtu=1500", ProtocolSolomon, 1280},
		{"tun-mtu=1279", ProtocolRome, 1280},
		{"tun-mtu=9001", ProtocolRome, 1280},
		{"tun-mtu=x", ProtocolRome, 1280},
	} {
		exp.Set(c.exp)
		if got := TunnelMTU(c.protocol); got != c.want {
			t.Errorf("exp %q, %s: %d, want %d", c.exp, c.protocol, got, c.want)
		}
	}
}
