package romeclient

import (
	"net/netip"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// The uplink memory keeps one sample per relay address for uplinkResumeTTL and stays bounded.
func TestUplinkResumeMemory(t *testing.T) {
	a := netip.MustParseAddrPort("192.0.2.1:443")
	now := time.Now()
	putUplink(a, uplinkSample{cwnd: 400 << 10, rtt: 80 * time.Millisecond, at: now})
	if s, ok := getUplink(a, now.Add(time.Minute)); !ok || s.cwnd != 400<<10 || s.rtt != 80*time.Millisecond {
		t.Fatalf("got %+v %v", s, ok)
	}
	if _, ok := getUplink(a, now.Add(uplinkResumeTTL+time.Second)); ok {
		t.Fatal("kept past the TTL")
	}
	if _, ok := getUplink(netip.MustParseAddrPort("192.0.2.2:443"), now); ok {
		t.Fatal("another relay's sample")
	}
	for i := range 3 * uplinkResumeEntries {
		putUplink(netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), uint16(i+1)), uplinkSample{cwnd: 1, at: now})
	}
	uplinkResume.mu.Lock()
	n := len(uplinkResume.m)
	uplinkResume.mu.Unlock()
	if n > uplinkResumeEntries {
		t.Fatalf("%d entries", n)
	}
}

// Off (builtin=off): startUplinkResume neither arms nor samples (a nil connection would panic if it did).
func TestUplinkResumeOff(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	exp.Set("builtin=off")
	startUplinkResume(nil, netip.MustParseAddrPort("192.0.2.1:443"), nil)
}
