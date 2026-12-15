package romeclient

import (
	"context"
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

// backlogSocket is a socket with one open flow on a fake attachment.
func backlogSocket(t *testing.T, m *udpFlows, a *fakeAttachment, dest string) (*udpSocket, uint64) {
	t.Helper()
	u, err := m.open()
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Send([]byte("x"), dest); err != nil {
		t.Fatal(err)
	}
	caps, _ := a.take()
	return u.(*udpSocket), mustOpen(t, caps[0]).FlowID
}

func seqPayload(seq, size int) []byte {
	b := make([]byte, size)
	binary.BigEndian.PutUint32(b, uint32(seq))
	return b
}

// A burst far over the 64 payloads the reader takes at once is kept, in order: nothing is dropped while the
// backlog is within its bound. (Before, the 65th payload of a burst was dropped.)
func TestUDPBacklogKeepsBurst(t *testing.T) {
	m := newUDPFlows(nil)
	a := &fakeAttachment{kind: CarrierT}
	m.attach(a)
	u, id := backlogSocket(t, m, a, "192.0.2.1:9")
	const burst = 300 // 300 × 1200 B = 360 KiB, inside udpBacklogBytes
	for i := range burst {
		m.datagram(a, id, seqPayload(i, 1200))
	}
	if d := m.drops.Load(); d != 0 {
		t.Fatalf("%d payloads of a %d-payload burst dropped", d, burst)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := range burst {
		b, from, err := u.Receive(ctx)
		if err != nil {
			t.Fatalf("payload %d: %v", i, err)
		}
		if got := int(binary.BigEndian.Uint32(b)); got != i || from != "192.0.2.1:9" {
			t.Fatalf("payload %d arrived as %d from %s", i, got, from)
		}
	}
	if n := m.backlog.Load(); n != 0 {
		t.Fatalf("%d backlog bytes accounted after the reader took everything", n)
	}
}

// Over the bound the oldest payloads go and the newest stay, still in order; the backlog never holds more than
// udpBacklogBytes.
func TestUDPBacklogDropsOldest(t *testing.T) {
	m := newUDPFlows(nil)
	a := &fakeAttachment{kind: CarrierT}
	m.attach(a)
	u, id := backlogSocket(t, m, a, "192.0.2.1:9")
	const size, total = 1200, 2000 // 2.3 MiB into a 512 KiB backlog
	for i := range total {
		m.datagram(a, id, seqPayload(i, size))
		if n := m.backlog.Load(); n > udpBacklogBytes {
			t.Fatalf("backlog %d bytes after payload %d, bound %d", n, i, udpBacklogBytes)
		}
	}
	kept := udpQueue + udpBacklogBytes/size
	if d := int(m.drops.Load()); d != total-kept {
		t.Fatalf("%d dropped, want %d (all but the %d the queue holds)", d, total-kept, kept)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := total - kept; i < total; i++ {
		b, _, err := u.Receive(ctx)
		if err != nil {
			t.Fatalf("payload %d: %v", i, err)
		}
		if got := int(binary.BigEndian.Uint32(b)); got != i {
			t.Fatalf("got payload %d, want %d: the newest %d must stay, in order", got, i, kept)
		}
	}
	select {
	case p := <-u.in:
		t.Fatalf("a payload beyond the kept ones: %d", binary.BigEndian.Uint32(p.b))
	default:
	}
}

// The session's bound holds across sockets, and a closed socket gives its backlog back.
func TestUDPBacklogSessionBound(t *testing.T) {
	m := newUDPFlows(nil)
	a := &fakeAttachment{kind: CarrierT}
	m.attach(a)
	var socks []*udpSocket
	for i := range 8 {
		u, id := backlogSocket(t, m, a, "192.0.2.1:"+string(rune('1'+i)))
		socks = append(socks, u)
		for j := range 600 { // 720 KiB each: every socket fills its own bound
			m.datagram(a, id, seqPayload(j, 1200))
			if n := m.backlog.Load(); n > udpBacklogSession {
				t.Fatalf("session backlog %d bytes, bound %d", n, udpBacklogSession)
			}
		}
	}
	if m.backlog.Load() == 0 {
		t.Fatal("no backlog was kept")
	}
	for _, u := range socks {
		_ = u.Close()
	}
	if n := m.backlog.Load(); n != 0 {
		t.Fatalf("%d backlog bytes left after every socket closed", n)
	}
}

// A reader and the carrier at once: every payload arrives once, in order, or is counted as dropped.
func TestUDPBacklogConcurrent(t *testing.T) {
	m := newUDPFlows(nil)
	a := &fakeAttachment{kind: CarrierT}
	m.attach(a)
	u, id := backlogSocket(t, m, a, "192.0.2.1:9")
	const total = 20000
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range total {
			m.datagram(a, id, seqPayload(i, 600))
		}
	}()
	got, last := 0, -1
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		b, _, err := u.Receive(ctx)
		cancel()
		if err != nil {
			select {
			case <-done:
				if got+int(m.drops.Load()) != total {
					t.Fatalf("%d received + %d dropped of %d", got, m.drops.Load(), total)
				}
				if n := m.backlog.Load(); n != 0 {
					t.Fatalf("%d backlog bytes accounted with the queue empty", n)
				}
				return
			default:
				continue
			}
		}
		seq := int(binary.BigEndian.Uint32(b))
		if seq <= last {
			t.Fatalf("payload %d after %d: out of order", seq, last)
		}
		last = seq
		got++
	}
}

// A backlog that never quite empties (the reader takes 9 of every 10 payloads) keeps a slice of the backlog's own
// size: the slots of payloads already taken are reused, not kept ahead of an ever-growing slice.
func TestUDPBacklogSliceBounded(t *testing.T) {
	m := newUDPFlows(nil)
	a := &fakeAttachment{kind: CarrierT}
	m.attach(a)
	u, id := backlogSocket(t, m, a, "192.0.2.1:9")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Fill the reader's 64 and some backlog first, so the backlog is in use throughout.
	for i := range 200 {
		m.datagram(a, id, seqPayload(i, 1200))
	}
	const total = 250_000
	// At most the bound's worth of payloads can be queued, so the slice needs no more than a small multiple of it
	// (the compaction lets the taken prefix reach the backlog's length before it moves down).
	limit := 4 * (udpBacklogBytes/1200 + udpQueue)
	maxCap, emptied := 0, false
	for i := 200; i < total; i++ {
		m.datagram(a, id, seqPayload(i, 1200))
		if i%10 != 0 {
			if _, _, err := u.Receive(ctx); err != nil {
				t.Fatal(err)
			}
		}
		u.qmu.Lock()
		maxCap = max(maxCap, cap(u.back))
		if i > 1000 && u.backAt == len(u.back) {
			emptied = true
		}
		u.qmu.Unlock()
		if maxCap > limit {
			t.Fatalf("after %d payloads the backlog's slice holds %d slots, limit %d", i, maxCap, limit)
		}
	}
	if emptied {
		t.Fatal("the backlog emptied: the test must keep it in use")
	}
	if n := m.backlog.Load(); n > udpBacklogBytes {
		t.Fatalf("backlog %d bytes, bound %d", n, udpBacklogBytes)
	}
	t.Logf("%d payloads through a backlog that never emptied: the slice's capacity peaked at %d slots (limit %d)", total, maxCap, limit)
}
