package cuventransport

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fecLink is one direction of a fake path: it copies each envelope's payload to the peer's session after delay,
// dropping a share of them.
type fecLink struct {
	mu    sync.Mutex
	r     *rand.Rand
	loss  float64
	delay time.Duration
	peer  *FECSession
	got   func(msg []byte)
	// record, when set, sees each payload that crosses the path (after the loss).
	record func(kind Kind, payload []byte)
	full   atomic.Bool // the local queue refuses everything
	seal   atomic.Bool // sealing fails (a SealLimit error)
	sent   atomic.Int64
	once   sync.Once
	q      chan fecItem // in order, like a path
}

type fecItem struct {
	at      time.Time
	kind    Kind
	payload []byte
}

func (l *fecLink) SendFEC(kind Kind, payload []byte) error {
	if l.seal.Load() {
		return errFECTestSeal
	}
	if l.full.Load() {
		return ErrFECRefused
	}
	l.sent.Add(1)
	l.mu.Lock()
	drop := l.r.Float64() < l.loss
	l.mu.Unlock()
	if drop {
		return nil
	}
	if l.record != nil {
		l.record(kind, payload)
	}
	l.once.Do(func() {
		l.q = make(chan fecItem, 1<<16)
		go func() {
			for it := range l.q {
				time.Sleep(time.Until(it.at))
				l.peer.Receive(it.kind, it.payload, l.got)
			}
		}()
	})
	l.q <- fecItem{time.Now().Add(l.delay), kind, append([]byte(nil), payload...)}
	return nil
}

var errFECTestSeal = errors.New("seal failed")

func (l *fecLink) NoteFEC(int)                       {}
func (l *fecLink) Room() int                         { return MaxDatagramSize }
func (l *fecLink) RTT() (srtt, minRTT time.Duration) { return 2 * l.delay, 2 * l.delay }
func newFECPair(loss float64, delay time.Duration) (*FECSession, *FECSession, *fecLink, *fecLink) {
	// got defaults to a no-op: a test that never reads one direction (TestFECOrderedLeavesSmallMessagesOut) still
	// has its messages delivered by the link's goroutine, possibly after the test returned, and a nil got panicked.
	ab := &fecLink{r: rand.New(rand.NewPCG(1, 2)), loss: loss, delay: delay, got: func([]byte) {}}
	ba := &fecLink{r: rand.New(rand.NewPCG(3, 4)), loss: loss, delay: delay, got: func([]byte) {}}
	a := NewFECSession(ab, nil, nil, false)
	b := NewFECSession(ba, nil, nil, false)
	ab.peer, ba.peer = b, a
	return a, b, ab, ba
}

// Messages from a to b over a lossy path: b reports the loss, a's controller turns repairs on, b recovers and NACKs
// the rest, and nearly every message arrives (each exactly once or as a duplicate WireGuard drops).
func TestFECSessionRecovers(t *testing.T) {
	a, b, ab, ba := newFECPair(0.03, 10*time.Millisecond)
	defer a.Close()
	defer b.Close()
	var mu sync.Mutex
	got := map[uint32]bool{}
	ab.got = func(msg []byte) {
		mu.Lock()
		got[binary.BigEndian.Uint32(msg)] = true
		mu.Unlock()
	}
	ba.got = func([]byte) {}
	msg := make([]byte, 1200)
	const n = 8000
	for i := range uint32(n) {
		binary.BigEndian.PutUint32(msg, i)
		if !a.Send(msg) {
			t.Fatal("refused")
		}
		if i%4 == 0 {
			time.Sleep(time.Millisecond) // about 4000 messages a second (40 Mbit/s): 2 s
		}
		if i%500 == 0 {
			b.Send([]byte("reverse")) // some traffic back too
		}
	}
	time.Sleep(500 * time.Millisecond)
	mu.Lock()
	missing := 0
	for i := uint32(n / 2); i < n; i++ { // after the controller settled
		if !got[i] {
			missing++
		}
	}
	mu.Unlock()
	c := a.counters
	t.Logf("level %d, missing %d of %d; repairs %d, recovered %d, retransmits %d, NACKs %d, out of ring %d",
		a.Level(), missing, n, c.RepairsSent.Load(), b.counters.Recovered.Load(), c.Retransmits.Load(),
		b.counters.NacksSent.Load(), c.NackOutOfRing.Load())
	if a.Level() == 0 || c.RepairsSent.Load() == 0 || b.counters.Recovered.Load() == 0 {
		t.Fatal("repairs never started")
	}
	if missing > n/2/300 { // 3 % lost on the path; under 0.33 % left of the second half
		t.Fatalf("%d of the last %d missing", missing, n/2)
	}
}

// A clean path costs nothing but the SeqData header and the reports: no repairs, the encoder never allocated.
func TestFECSessionCleanAndLocalDrops(t *testing.T) {
	a, b, ab, ba := newFECPair(0, 5*time.Millisecond)
	defer a.Close()
	defer b.Close()
	var delivered atomic.Int64
	ab.got = func([]byte) { delivered.Add(1) }
	ba.got = func([]byte) {}
	for range 2000 {
		a.Send(make([]byte, 100))
	}
	time.Sleep(200 * time.Millisecond)
	if delivered.Load() != 2000 || a.counters.RepairsSent.Load() != 0 || a.enc != nil {
		t.Fatalf("delivered %d, repairs %d, encoder %v", delivered.Load(), a.counters.RepairsSent.Load(), a.enc != nil)
	}
	// Our own queue refusing SeqData is counted and never read as path loss by our controller.
	ab.full.Store(true)
	for range 100 {
		a.Send(make([]byte, 100))
	}
	ab.full.Store(false)
	for range 3000 {
		a.Send(make([]byte, 100))
	}
	time.Sleep(300 * time.Millisecond)
	if a.counters.LocalDrops.Load() < 100 || a.Level() != 0 {
		t.Fatalf("local drops %d, level %d", a.counters.LocalDrops.Load(), a.Level())
	}
	// A seal error is not a local drop: Send reports false (the caller sends plain Data) and the seq is reused.
	ab.seal.Store(true)
	a.mu.Lock()
	next, drops := a.next, a.counters.LocalDrops.Load()
	a.mu.Unlock()
	if a.Send(make([]byte, 100)) {
		t.Fatal("a message whose envelope could not be sealed was taken")
	}
	ab.seal.Store(false)
	a.mu.Lock()
	if a.next != next || a.counters.LocalDrops.Load() != drops {
		t.Fatalf("seal error: next %d → %d, local drops %d → %d", next, a.next, drops, a.counters.LocalDrops.Load())
	}
	a.mu.Unlock()
	// A message too large for a SeqData envelope is left to the caller.
	if a.Send(make([]byte, MaxPayloadSize)) {
		t.Fatal("an oversized message was taken")
	}
}

// The limiter keeps a session's repairs off when no slot is free, counted.
func TestFECSessionLimiter(t *testing.T) {
	lim := &fecTestLimiter{max: 0}
	ab := &fecLink{r: rand.New(rand.NewPCG(1, 2)), loss: 0.05, delay: 5 * time.Millisecond}
	ba := &fecLink{r: rand.New(rand.NewPCG(3, 4)), delay: 5 * time.Millisecond}
	a := NewFECSession(ab, lim, nil, false)
	b := NewFECSession(ba, nil, nil, false)
	defer a.Close()
	defer b.Close()
	ab.peer, ba.peer, ab.got, ba.got = b, a, func([]byte) {}, func([]byte) {}
	for i := range 6000 {
		a.Send(make([]byte, 500))
		if i%60 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if a.counters.Capped.Load() == 0 || a.counters.RepairsSent.Load() != 0 || a.enc != nil {
		t.Fatalf("capped %d, repairs %d", a.counters.Capped.Load(), a.counters.RepairsSent.Load())
	}
}

// R3: a session that goes quiet at a level above off frees its encoder and ring and its limiter slot after
// fecIdle, without later traffic, keeps its level, and allocates again on the next source.
func TestFECSessionIdleFrees(t *testing.T) {
	// Reports stop 50 ms after the last arrival, so the active ticks end long before fecIdle: freeing must come
	// from the quiet tick scheduled at fecIdle.
	saved, savedQuiet := fecIdle, fecQuietReports
	fecIdle, fecQuietReports = 300*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { fecIdle, fecQuietReports = saved, savedQuiet })
	lim := &fecTestLimiter{max: 1}
	ab := &fecLink{r: rand.New(rand.NewPCG(1, 2)), loss: 0.05, delay: 5 * time.Millisecond}
	ba := &fecLink{r: rand.New(rand.NewPCG(3, 4)), delay: 5 * time.Millisecond}
	a := NewFECSession(ab, lim, nil, false)
	b := NewFECSession(ba, nil, nil, false)
	defer a.Close()
	defer b.Close()
	ab.peer, ba.peer, ab.got, ba.got = b, a, func([]byte) {}, func([]byte) {}
	state := func() (level int, enc bool, slots int) {
		a.mu.Lock()
		level, _ = a.ctl.Level()
		enc = a.enc != nil
		a.mu.Unlock()
		lim.mu.Lock()
		defer lim.mu.Unlock()
		return level, enc, lim.cur
	}
	for i := range 6000 {
		a.Send(make([]byte, 500))
		if i%60 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if level, enc, slots := state(); level == 0 || !enc || slots != 1 {
		t.Fatalf("after loss: level %d, encoder %v, slots %d", level, enc, slots)
	}
	// End on pending sources that no forced burst can cover (no credit): they must not keep the 10 ms ticks
	// running, so freeing below can only come from the quiet tick at fecIdle.
	a.mu.Lock()
	a.forceCredit = 0
	a.mu.Unlock()
	a.Send(make([]byte, 500))
	// Silence: no sources, and the peer's reports stop with them.
	deadline := time.Now().Add(3 * time.Second)
	quiet := ab.sent.Load() + ba.sent.Load()
	for {
		level, enc, slots := state()
		b.mu.Lock()
		dec := b.dec != nil
		b.mu.Unlock()
		if !enc && slots == 0 && !dec {
			if level == 0 {
				t.Fatal("the level was reset while freeing")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("quiet at level %d: encoder %v, slots %d", level, enc, slots)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Reports stop with the data: a few after it, not one every 50 ms on both sides.
	if n := ab.sent.Load() + ba.sent.Load() - quiet; n > 10 {
		t.Fatalf("%d envelopes exchanged while quiet", n)
	}
	a.Send(make([]byte, 500))
	if _, enc, slots := state(); !enc || slots != 1 {
		t.Fatalf("next source: encoder %v, slots %d", enc, slots)
	}
}

type fecTestLimiter struct {
	mu       sync.Mutex
	max, cur int
}

func (l *fecTestLimiter) Acquire() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cur >= l.max {
		return false
	}
	l.cur++
	return true
}

func (l *fecTestLimiter) Release() {
	l.mu.Lock()
	l.cur--
	l.mu.Unlock()
}
