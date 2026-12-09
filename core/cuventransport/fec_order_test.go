package cuventransport

import (
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

// orderedRun sends n numbered messages from a to b over a path that drops loss of them (both ways) and returns, for
// what b's inner side saw: how many never arrived, and how many arrived out of sequence order (a later number
// before an earlier one that did arrive: what makes an inner TCP count duplicate ACKs).
func orderedRun(t *testing.T, loss float64, ordered bool, n uint32) (missing, disordered int, a, b *FECSession) {
	t.Helper()
	a, b, ab, ba := newFECPair(loss, 10*time.Millisecond)
	var mu sync.Mutex
	var order []uint32
	got := func(msg []byte) {
		mu.Lock()
		order = append(order, binary.BigEndian.Uint32(msg))
		mu.Unlock()
	}
	ab.got = got
	ba.got = func([]byte) {}
	if ordered {
		a.SetOrdered(func([]byte) {})
		b.SetOrdered(got)
	}
	msg := make([]byte, 1200)
	for i := range n {
		binary.BigEndian.PutUint32(msg, i)
		if !a.Send(msg) {
			t.Fatal("refused")
		}
		if i%2 == 0 {
			time.Sleep(time.Millisecond) // about 2000 messages a second (20 Mbit/s)
		}
		if i%100 == 0 {
			b.Send([]byte("reverse-traffic")) // ACK-like traffic back, which carries the reports and NACKs
		}
	}
	time.Sleep(700 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	seen := map[uint32]bool{}
	var high uint32
	for _, v := range order {
		if seen[v] {
			continue // a second copy: WireGuard's replay filter drops it
		}
		seen[v] = true
		if v < high {
			disordered++
		} else {
			high = v
		}
	}
	missing = int(n) - len(seen)
	return missing, disordered, a, b
}

// TestFECOrderedHidesLoss: at 3 % loss both ways, ordered release hands the inner side every message in sequence
// order (a handful at most given up at the deadline), where plain LOSSY-1 hands most recovered messages over late
// (out of order), which an inner TCP answers with duplicate ACKs and a window cut.
func TestFECOrderedHidesLoss(t *testing.T) {
	const n = 6000
	missingPlain, disorderedPlain, a0, b0 := orderedRun(t, 0.03, false, n)
	a0.Close()
	b0.Close()
	missing, disordered, a, b := orderedRun(t, 0.03, true, n)
	defer a.Close()
	defer b.Close()
	held, filled, expired := b.OrderStats()
	t.Logf("plain: missing %d, out of order %d; ordered: missing %d, out of order %d (held %d, gaps filled %d, given up %d; resends %d, recovered %d)",
		missingPlain, disorderedPlain, missing, disordered, held, filled, expired,
		a.counters.Retransmits.Load(), b.counters.Recovered.Load())
	if disorderedPlain+missingPlain < n/100 {
		t.Fatalf("the plain arm shows only %d holes at 3 %% loss: the comparison is void", disorderedPlain+missingPlain)
	}
	if missing+disordered > n/1000 { // under 0.1 % of the messages show the inner side a hole
		t.Fatalf("ordered release left %d missing and %d out of order of %d", missing, disordered, n)
	}
	if expired > filled/20 {
		t.Fatalf("%d gaps given up against %d filled", expired, filled)
	}
}

// TestFECOrderedCleanPath: without loss nothing is held, nothing is resent and no repairs flow.
func TestFECOrderedCleanPath(t *testing.T) {
	missing, disordered, a, b := orderedRun(t, 0, true, 2000)
	defer a.Close()
	defer b.Close()
	held, _, expired := b.OrderStats()
	if missing != 0 || disordered != 0 || held != 0 || expired != 0 || a.counters.Retransmits.Load() != 0 || a.counters.RepairsSent.Load() != 0 {
		t.Fatalf("clean path: missing %d, out of order %d, held %d, given up %d, resends %d, repairs %d", missing, disordered,
			held, expired, a.counters.Retransmits.Load(), a.counters.RepairsSent.Load())
	}
}

// TestFECOrderedDeadline: a seq that never arrives (its resends are lost too) holds what follows only until the
// deadline, and what was held then leaves in order through the sink.
func TestFECOrderedDeadline(t *testing.T) {
	a, b, ab, ba := newFECPair(0, 5*time.Millisecond)
	defer a.Close()
	defer b.Close()
	var mu sync.Mutex
	var order []uint32
	var at []time.Time
	got := func(msg []byte) {
		mu.Lock()
		order, at = append(order, binary.BigEndian.Uint32(msg)), append(at, time.Now())
		mu.Unlock()
	}
	ab.got, ba.got = got, func([]byte) {}
	a.SetOrdered(func([]byte) {})
	b.SetOrdered(got)
	msg := make([]byte, 400) // above ReliableMinMessage: smaller messages stay outside the ordered sequence
	send := func(i uint32) {
		binary.BigEndian.PutUint32(msg, i)
		a.Send(msg)
	}
	send(0)
	time.Sleep(20 * time.Millisecond)
	ab.mu.Lock()
	ab.loss = 1 // message 1 and every resend of it are lost
	ab.mu.Unlock()
	send(1)
	a.mu.Lock()
	a.ordRing[1%fecOrderRing].used = false // and it cannot be resent
	a.mu.Unlock()
	ab.mu.Lock()
	ab.loss = 0
	ab.mu.Unlock()
	start := time.Now()
	for i := uint32(2); i < 6; i++ {
		send(i)
	}
	time.Sleep(fecOrderHold(10*time.Millisecond) + 100*time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(order) != 5 {
		t.Fatalf("delivered %v, want 0 and 2..5", order)
	}
	for i, want := range []uint32{0, 2, 3, 4, 5} {
		if order[i] != want {
			t.Fatalf("delivered %v, want 0 2 3 4 5", order)
		}
	}
	if wait := at[1].Sub(start); wait < fecOrderHold(10*time.Millisecond)-15*time.Millisecond || wait > fecOrderHold(10*time.Millisecond)+60*time.Millisecond {
		t.Fatalf("the gap held its followers for %v, want about %v", wait, fecOrderHold(10*time.Millisecond))
	}
}

// TestFECOrderedLeavesSmallMessagesOut: an ordered sender does not number a message of ReliableMinMessage bytes or
// less (a bare TCP ACK): the caller sends it as plain Data, so it neither waits behind a gap nor makes one.
func TestFECOrderedLeavesSmallMessagesOut(t *testing.T) {
	a, b, _, _ := newFECPair(0, time.Millisecond)
	defer a.Close()
	defer b.Close()
	a.SetOrdered(func([]byte) {})
	if a.Send(make([]byte, ReliableMinMessage)) {
		t.Fatal("an ordered sender numbered a small message")
	}
	if !a.Send(make([]byte, ReliableMinMessage+1)) {
		t.Fatal("an ordered sender refused a data-sized message")
	}
	if !b.Send(make([]byte, ReliableMinMessage)) { // not ordered: plain LOSSY-1 numbers everything
		t.Fatal("a plain sender refused a small message")
	}
}
