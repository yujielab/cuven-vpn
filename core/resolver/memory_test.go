package resolver

import (
	"context"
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

// bigAsync answers at once with a large answer, from another goroutine, like core/doh.
type bigAsync struct{ *fakeUpstream }

func (b bigAsync) ExchangeAsync(query, buf []byte, done func([]byte, error)) {
	q := append([]byte(nil), query...)
	go func() { done(b.Exchange(context.Background(), q, buf)) }()
}

// TestResolverMemoryLargeAnswers (the lead's review): 64-KiB answers to 48 UDP and 16 TCP clients while nobody reads
// the device queue. The queue holds at most queueBytes and the terminator at most tcpAllBuffered, so the resolver
// stays within the ledger whatever the answers' sizes.
func TestResolverMemoryLargeAnswers(t *testing.T) {
	up := bigAsync{&fakeUpstream{answer: func(q []byte) ([]byte, error) { return buildAnswer(q, answerSpec{records: 1, txtSize: 60000}) }}}
	before := liveBytes()
	r := newTest(t, up, nil)
	msg := clientQuery{id: 1, name: "big.example.", qtype: dnsmessage.TypeTXT, edns: true, udpSize: 65535}.build(t)
	for i := range 48 {
		r.Intercept(udpPacket(netip.AddrPortFrom(dev4, uint16(30000+i)), netip.AddrPortFrom(r4, 53), msg))
	}
	for i := range maxTCPConns {
		d := &tcpDevice{t: t, r: r, from: netip.AddrPortFrom(dev4, uint16(41000+i)), to: netip.AddrPortFrom(r4, 53)}
		d.seq = 1000
		d.send(tcpSYN, nil, 2, 4, 0x05, 0xb4)
		d.seq, d.ack = 1001, 0 // the SYN-ACK is left unread: a stalled device
		r.tcp.mu.Lock()
		for _, c := range r.tcp.conns {
			if c.key.device == d.from {
				d.ack = c.iss + 1
			}
		}
		r.tcp.mu.Unlock()
		d.send(tcpACK, nil)
		d.send(tcpACK|tcpPSH, framed(msg))
	}
	time.Sleep(300 * time.Millisecond)
	// The bound that holds under any load: the bytes the resolver accounts for itself.
	r.tcp.mu.Lock()
	term := r.tcp.buffered()
	r.tcp.mu.Unlock()
	if term > tcpAllBuffered {
		t.Fatalf("terminator holds %d bytes", term)
	}
	// The process heap also counts what other tests in this package left behind (goroutines winding down, timers):
	// that only adds, so the least of a few samples is the resolver's share.
	used := int64(liveBytes()) - int64(before)
	for range 4 {
		if used <= 2<<20 {
			break
		}
		time.Sleep(200 * time.Millisecond)
		used = min(used, int64(liveBytes())-int64(before))
	}
	t.Logf("large answers, stalled reader: %d KiB live, %d KiB queued, %d KiB in the terminator", used>>10, r.queued.Load()>>10, func() int {
		r.tcp.mu.Lock()
		defer r.tcp.mu.Unlock()
		return r.tcp.buffered() >> 10
	}())
	if r.queued.Load() > queueBytes {
		t.Fatalf("queue holds %d bytes", r.queued.Load())
	}
	if used > 2<<20 {
		t.Fatalf("resolver holds %d KiB with a stalled reader", used>>10)
	}
}
