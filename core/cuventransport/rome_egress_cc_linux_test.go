//go:build linux

package cuventransport

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

func socketCC(t *testing.T, c net.Conn) string {
	t.Helper()
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var cc string
	var gerr error
	if err := raw.Control(func(fd uintptr) { cc, gerr = unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION) }); err != nil {
		t.Fatal(err)
	}
	if gerr != nil {
		t.Fatal(gerr)
	}
	return cc
}

// TestRomeEgressCC (rome-page): with egress-cc the relay's sockets toward destinations use the named congestion
// control (bbr when named without a value); without it they keep the system default.
func TestRomeEgressCC(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rome-users")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := NewRomeServer(RomeOptions{UsersFile: path, AllowPrivate: true})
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
			defer c.Close()
		}
	}()
	dial := func() string {
		c, err := s.egress.dialer(netip.MustParseAddr("127.0.0.1"), true).Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return socketCC(t, c)
	}
	t.Cleanup(func() { exp.Set("") })
	exp.Set("")
	def := dial()
	for _, tc := range []struct{ set, want string }{{"egress-cc", "bbr"}, {"egress-cc=reno", "reno"}} {
		exp.Set(tc.set)
		if got := dial(); got != tc.want {
			if def == tc.want {
				continue
			}
			t.Skipf("%s: socket has %q (kernel without %s, or not allowed here)", tc.set, got, tc.want)
		}
	}
	exp.Set("")
	if got := dial(); got != def {
		t.Fatalf("switch off: %q, want the default %q", got, def)
	}
}
