//go:build linux

package main

import (
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// procList reads a space-separated list from /proc/sys.
func procList(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile("/proc/sys/net/ipv4/" + name)
	if err != nil {
		t.Skipf("cannot read %s: %v", name, err)
	}
	return strings.Fields(string(data))
}

// acceptedCongestionControl listens with listenTCP and returns the congestion
// control of the listener and of a connection it accepted.
func acceptedCongestionControl(t *testing.T) (listening, accepted string) {
	t.Helper()
	listener, err := listenTCP(t.Context(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return congestionControl(listener.(syscall.Conn)), congestionControl(conn.(syscall.Conn))
}

// The relay asks for BBR on its TCP port and gets it wherever an
// unprivileged process may choose it.
func TestListenTCPAsksForBBR(t *testing.T) {
	defaultName := procList(t, "tcp_congestion_control")
	listening, accepted := acceptedCongestionControl(t)
	if listening != accepted {
		t.Fatalf("accepted connection uses %q, the listener %q", accepted, listening)
	}
	if slices.Contains(procList(t, "tcp_allowed_congestion_control"), "bbr") {
		if accepted != "bbr" {
			t.Fatalf("congestion control %q although bbr is allowed", accepted)
		}
		return
	}
	if accepted != "bbr" && accepted != defaultName[0] {
		t.Fatalf("congestion control %q, want bbr or the default %q", accepted, defaultName[0])
	}
}

// Accepted connections inherit the listener's choice, not the system
// default.
func TestListenTCPConnectionsInherit(t *testing.T) {
	defaultName := procList(t, "tcp_congestion_control")[0]
	allowed := procList(t, "tcp_allowed_congestion_control")
	other := ""
	for _, name := range allowed {
		if name != defaultName {
			other = name
			break
		}
	}
	if other == "" {
		t.Skip("no allowed congestion control besides the default")
	}
	saved := tcpCongestionControl
	tcpCongestionControl = other
	t.Cleanup(func() { tcpCongestionControl = saved })
	if listening, accepted := acceptedCongestionControl(t); listening != other || accepted != other {
		t.Fatalf("listener %q, accepted %q, want %q", listening, accepted, other)
	}
}

// Without the congestion control the relay still listens, with the system
// default.
func TestListenTCPFallsBackSilently(t *testing.T) {
	defaultName := procList(t, "tcp_congestion_control")[0]
	saved := tcpCongestionControl
	tcpCongestionControl = "cuven-none"
	t.Cleanup(func() { tcpCongestionControl = saved })
	if listening, accepted := acceptedCongestionControl(t); listening != defaultName || accepted != defaultName {
		t.Fatalf("listener %q, accepted %q, want the default %q", listening, accepted, defaultName)
	}
}
