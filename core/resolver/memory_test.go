package resolver

import (
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// liveBytes returns the heap in use plus the goroutine stacks after a full collection.
func liveBytes() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc + m.StackInuse
}

// heldUpstream holds every query without a goroutine, as core/doh's Client does with its connection open, until
// release.
type heldUpstream struct {
	*fakeUpstream
	mu    sync.Mutex
	dones []func([]byte, error)
}

func (h *heldUpstream) ExchangeAsync(query, buf []byte, done func([]byte, error)) {
	h.mu.Lock()
	h.dones = append(h.dones, done)
	h.mu.Unlock()
}

func (h *heldUpstream) release() {
	h.mu.Lock()
	dones := h.dones
	h.dones = nil
	h.mu.Unlock()
	for _, done := range dones {
		done(nil, errUpstream)
	}
}

// TestResolverMemory is part of DESIGN13 §3.4 oracle (e): the resolver with 64 queries in flight (their goroutines
// included) and 16 open DNS-over-TCP connections stays well inside the 1 MiB budget it shares with the client stack
// and the DoH session (measured in their own packages).
func TestResolverMemory(t *testing.T) {
	up := &heldUpstream{fakeUpstream: &fakeUpstream{}}
	defer up.release()
	before := liveBytes()
	r := newTest(t, up, nil)
	msg := clientQuery{id: 1, name: "www.example.com.", qtype: dnsmessage.TypeA, edns: true}.build(t)
	for i := range MaxInFlight - maxTCPConns {
		r.Intercept(udpPacket(netip.AddrPortFrom(dev4, uint16(30000+i)), netip.AddrPortFrom(r4, 53), msg))
	}
	for i := range maxTCPConns {
		d := &tcpDevice{t: t, r: r, from: netip.AddrPortFrom(dev4, uint16(41000+i)), to: netip.AddrPortFrom(r4, 53)}
		d.connect()
		d.send(tcpACK|tcpPSH, framed(msg))
	}
	time.Sleep(50 * time.Millisecond)
	if got := len(r.sem); got != MaxInFlight {
		t.Fatalf("%d queries in flight, want %d", got, MaxInFlight)
	}
	used := int64(liveBytes()) - int64(before)
	t.Logf("resolver: %d KiB with %d queries in flight and %d TCP connections", used>>10, MaxInFlight, maxTCPConns)
	if used > 256<<10 {
		t.Fatalf("resolver uses %d KiB, budget share 256 KiB", used>>10)
	}
}
