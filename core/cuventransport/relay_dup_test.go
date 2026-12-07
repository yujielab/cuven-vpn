package cuventransport

import (
	"sync"
	"testing"
	"time"
)

type relayDupHarness struct {
	d      *relayDup
	now    time.Time
	mu     sync.Mutex
	copies [][]byte
}

func newRelayDupHarness() *relayDupHarness {
	h := &relayDupHarness{now: time.Unix(1_700_000_000, 0)}
	h.d = newRelayDup(func(m []byte) error {
		h.mu.Lock()
		h.copies = append(h.copies, m)
		h.mu.Unlock()
		return nil
	})
	h.d.now = func() time.Time { return h.now }
	h.d.after = func(_ time.Duration, f func()) { f() }
	return h
}

func (h *relayDupHarness) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.copies)
}

func wgMessage(kind byte, size int) []byte {
	m := make([]byte, size)
	m[0] = kind
	return m
}

// TestRelayDupRules: handshake responses and the first transport message after FlowDupIdle are copied; messages in
// a running flow and keepalives are not; the burst tail is copied after FlowDupTailGap unless already copied.
func TestRelayDupRules(t *testing.T) {
	h := newRelayDupHarness()
	h.d.observe(wgMessage(wgMessageResponse, 92))  // copied
	h.d.observe(wgMessage(wgMessageTransport, 96)) // first after idle (never sent before data): copied
	h.now = h.now.Add(time.Millisecond)
	h.d.observe(wgMessage(wgMessageTransport, 1300)) // running flow: not copied
	h.d.observe(wgMessage(wgMessageTransport, 32))   // keepalive: not copied, and not a tail
	if n := h.count(); n != 2 {
		t.Fatalf("%d copies, want 2", n)
	}
	h.now = h.now.Add(FlowDupIdle)
	h.d.observe(wgMessage(wgMessageTransport, 200)) // after idle: copied, so not also a tail
	time.Sleep(3 * FlowDupTailGapMax)
	if n := h.count(); n != 3 {
		t.Fatalf("%d copies after an idle start, want 3", n)
	}
	h.now = h.now.Add(time.Millisecond)
	h.d.observe(wgMessage(wgMessageTransport, 300)) // a tail
	time.Sleep(3 * FlowDupTailGapMax)
	if n := h.count(); n != 4 {
		t.Fatalf("%d copies after a tail, want 4", n)
	}
	h.d.stop()
	h.now = h.now.Add(FlowDupIdle)
	h.d.observe(wgMessage(wgMessageResponse, 92))
	if n := h.count(); n != 4 {
		t.Fatal("a stopped duplicator sent a copy")
	}
}

// TestRelayDupBudget: copies stop at the allowance plus FlowDupShare of the bytes sent.
func TestRelayDupBudget(t *testing.T) {
	h := newRelayDupHarness()
	for range 100 {
		h.d.observe(wgMessage(wgMessageResponse, 1000))
	}
	want := (FlowDupAllowance + int(FlowDupShare*100*1000)) / 1000
	if n := h.count(); n < want-1 || n > want {
		t.Fatalf("%d copies, want about %d", n, want)
	}
	h.d.stop()
}
