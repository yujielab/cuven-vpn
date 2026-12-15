package cuventransport

import (
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

// gatedFECPair is a FEC pair whose a→b direction has a gate: the test moves it between the DATAGRAM lane (the
// link's loss) and the stream (no loss), as the carrier's writer would.
type gatedFECPair struct {
	a, b  *FECSession
	ab    *fecLink
	state GatedState
	mu    sync.Mutex
	got   map[uint32]bool
	bad   int
}

func newGatedFECPair(t *testing.T) *gatedFECPair {
	p := &gatedFECPair{got: map[uint32]bool{}}
	p.a, p.b, p.ab, _ = newFECPair(0, 5*time.Millisecond)
	t.Cleanup(p.a.Close)
	t.Cleanup(p.b.Close)
	p.a.SetRepairGate(p.state.Paused)
	p.ab.got = func(msg []byte) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if len(msg) != 1000 || msg[999] != msg[3] {
			p.bad++
			return
		}
		p.got[binary.BigEndian.Uint32(msg)] = true
	}
	return p
}

// lane moves the direction to the stream (gated) or to DATAGRAMs with loss.
func (p *gatedFECPair) lane(gated bool, loss float64) {
	p.ab.mu.Lock()
	p.ab.loss = loss
	if gated {
		p.ab.loss = 0
	}
	p.ab.mu.Unlock()
	p.state.Set(gated, loss)
}

// send sends messages from..to-1, every one at interval/each, and returns how many of them had been sent when the
// first repair of this call was made (-1: none).
func (p *gatedFECPair) send(t *testing.T, from, to uint32, each int, interval time.Duration) (firstRepair int) {
	t.Helper()
	firstRepair = -1
	before := p.a.counters.RepairsSent.Load()
	msg := make([]byte, 1000)
	for i := from; i < to; i++ {
		binary.BigEndian.PutUint32(msg, i)
		msg[999] = msg[3]
		if !p.a.Send(msg) {
			t.Fatal("refused")
		}
		if firstRepair < 0 && p.a.counters.RepairsSent.Load() > before {
			firstRepair = int(i - from + 1)
		}
		if int(i-from)%each == each-1 {
			time.Sleep(interval)
		}
		if i%200 == 0 {
			p.b.Send([]byte("reverse")) // the reports' ride back
		}
	}
	return firstRepair
}

func (p *gatedFECPair) missing(from, to uint32) (n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := from; i < to; i++ {
		if !p.got[i] {
			n++
		}
	}
	return n
}

// TestGatedFECBulk: a bulk sender at 10 % loss. On DATAGRAMs its repairs run; while the gate holds the session on
// the stream not one repair is made, whatever the level was, and every message arrives; when the gate opens repairs
// resume at once and recover losses again: the decoder takes the pause as unprotected sources (no hole, nothing
// corrupt), and the repairs after it cover only what was sent since.
func TestGatedFECBulk(t *testing.T) {
	p := newGatedFECPair(t)
	c := p.a.counters
	p.lane(false, 0.10)
	p.send(t, 0, 4000, 4, time.Millisecond)
	if p.a.Level() == 0 || c.RepairsSent.Load() == 0 {
		t.Fatal("repairs never started on the DATAGRAM lane")
	}

	p.lane(true, 0.10)
	repairs := c.RepairsSent.Load()
	p.send(t, 4000, 8000, 4, time.Millisecond)
	time.Sleep(100 * time.Millisecond) // past the forced-burst ticks
	if got := c.RepairsSent.Load(); got != repairs {
		t.Fatalf("%d repairs made while gated", got-repairs)
	}
	time.Sleep(200 * time.Millisecond)
	if n := p.missing(4000, 8000); n != 0 {
		t.Fatalf("%d of 4000 stream-borne messages missing", n)
	}

	p.lane(false, 0.10)
	recovered := p.b.counters.Recovered.Load()
	first := p.send(t, 8000, 12000, 4, time.Millisecond)
	time.Sleep(500 * time.Millisecond)
	missing := p.missing(8000, 12000)
	t.Logf("after the gate opened: level %d, first repair after %d sources, %d of 4000 missing, recovered %d, bad %d",
		p.a.Level(), first, missing, p.b.counters.Recovered.Load()-recovered, p.bad)
	if first < 0 || first > 16 {
		t.Fatalf("first repair %d sources after the gate opened, want within 16", first)
	}
	if p.b.counters.Recovered.Load() == recovered {
		t.Fatal("nothing recovered after the gate opened")
	}
	if missing > 4000/50 { // 10 % lost on the path; under 2 % left
		t.Fatalf("%d of 4000 missing after the gate opened", missing)
	}
	if p.bad != 0 {
		t.Fatalf("%d corrupt messages delivered", p.bad)
	}
}

// TestGatedFECRealTimeAlone: a 2 Mbit/s application-limited flow at 10 % loss. When the gate opens
// under it (a transfer before it had the session on the stream; the meter never puts this flow there: internal/gatemeter,
// and romecc's TestGateSimAppLimitedAndBulk with the real senders), it has
// its loss repair, at once (the level is seeded from the gate's loss, before the peer's reports could raise it)
// and for as long as it runs.
func TestGatedFECRealTimeAlone(t *testing.T) {
	p := newGatedFECPair(t)
	c := p.a.counters
	p.lane(true, 0)
	p.send(t, 0, 50, 1, 4*time.Millisecond) // a moment on the stream (the gate had been on for a transfer before)
	if c.RepairsSent.Load() != 0 {
		t.Fatal("repairs on the stream")
	}
	// The gate's meter on this flow: 250 packets a second, 10 % lost, the writer never busy.
	meter, now, stats := NewGatedMeter(), time.Unix(1_700_000_000, 0), GatedStats{}
	for range 400 {
		now = now.Add(25 * time.Millisecond)
		stats.Sent += 6
		stats.Lost = stats.Sent / 10
		meter.Busy(now, false)
		if meter.Reliable(now, func() GatedStats { return stats }) {
			t.Fatal("the meter put an application-limited flow on the stream")
		}
	}
	p.lane(false, 0.10)
	p.state.Set(false, meter.Loss())
	if meter.Loss() < 0.05 {
		t.Fatalf("meter loss %.3f on a 10 %% path", meter.Loss())
	}
	first := p.send(t, 50, 300, 1, 4*time.Millisecond) // 250 messages a second, 1 s
	mid := c.RepairsSent.Load()
	p.send(t, 300, 550, 1, 4*time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	missing := p.missing(50, 550)
	t.Logf("level %d, first repair after %d sources, repairs %d then %d, %d of 500 missing, bad %d", p.a.Level(), first,
		mid, c.RepairsSent.Load(), missing, p.bad)
	if first < 0 || first > 8 {
		t.Fatalf("first repair %d sources after the flow left the stream, want within 8", first)
	}
	if c.RepairsSent.Load() <= mid {
		t.Fatal("repairs stopped while the flow ran")
	}
	if missing > 500/20 || p.bad != 0 { // 10 % lost on the path; under 5 % left at this packet rate
		t.Fatalf("%d of 500 missing, %d corrupt", missing, p.bad)
	}
}

// TestGatedFECIdleTicks: a paused session that stops sending arms no more ticks. Sources from before the pause stay
// pending in the encoder (the pause makes no repair for them), and their unspent forced-burst credit kept the 10 ms
// tick re-arming until fecIdle, a minute of 100 wakeups a second on a phone after every transfer.
func TestGatedFECIdleTicks(t *testing.T) {
	p := newGatedFECPair(t)
	p.lane(false, 0.10)
	p.send(t, 0, 2000, 4, time.Millisecond) // repairs run: the encoder holds pending sources
	if p.a.Level() == 0 {
		t.Fatal("repairs never started")
	}
	p.lane(true, 0.10)
	p.send(t, 2000, 2400, 4, time.Millisecond)
	time.Sleep(3 * time.Second) // past the last arrivals, reports and judgements
	armed := 0
	for range 100 {
		p.a.mu.Lock()
		if p.a.armed && !p.a.idleWait {
			armed++
		}
		p.a.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	if armed != 0 {
		t.Fatalf("a paused, idle session had a tick armed in %d of 100 samples", armed)
	}
}

// gatedWriter is a carrier's writer as it drives its gate: Took for each envelope it takes, with what still waits
// in its send queue, and Waiting each time it finds the queue empty before it blocks.
type gatedWriter struct {
	lane   *GatedLane
	state  GatedState
	now    time.Time
	stats  GatedStats
	unsent int
}

func newGatedWriter() *gatedWriter {
	w := &gatedWriter{now: time.Unix(1_700_000_000, 0)}
	w.lane = NewGatedLane(func() GatedStats { return w.stats }, func() int { return w.unsent }, &w.state)
	return w
}

// bulk sends for d as a sender the connection holds back, at 10 % loss: the queue never empties, and on the stream
// lane the stream stays at its backlog bound.
func (w *gatedWriter) bulk(d time.Duration) (stream bool) {
	for end := w.now.Add(d); w.now.Before(end); {
		w.now = w.now.Add(time.Millisecond)
		w.stats.Sent += 2
		w.stats.Lost = w.stats.Sent / 10
		w.unsent = 16 << 10
		stream = w.lane.Took(w.now, 5)
	}
	return stream
}

// TestGatedLaneOpensAfterTransfer: a bulk transfer on a lossy path goes to the stream; when it ends the writer
// waits with an empty queue, and the gate opens through the idle time: the published state after GatedIdleOpen, and
// the first envelope of whatever comes next rides a DATAGRAM. (The last envelope of a transfer sees a full stream,
// and that reading used to stand for all the idle time after it.)
func TestGatedLaneOpensAfterTransfer(t *testing.T) {
	w := newGatedWriter()
	if w.bulk(time.Second) {
		t.Fatal("on the stream after 1 s of backlog")
	}
	if !w.bulk(2*time.Second) || !w.state.onAt(w.now) {
		t.Fatal("bulk at 10 % loss for 3 s is not on the stream")
	}
	// A short gap inside the transfer (the queue empties for a moment) does not move it.
	w.lane.Waiting(w.now)
	w.now = w.now.Add(300 * time.Millisecond)
	if !w.state.onAt(w.now) || !w.bulk(time.Second) {
		t.Fatal("a 300 ms gap moved the transfer off the stream")
	}
	// The transfer ends: the last envelope left the stream full, then the writer waits.
	w.lane.Waiting(w.now)
	w.unsent = 0
	if !w.state.onAt(w.now.Add(time.Second)) {
		t.Fatal("the published gate opened 1 s after the transfer, before the meter would")
	}
	if w.state.onAt(w.now.Add(GatedIdleOpen)) {
		t.Fatal("the published gate is still closed after GatedIdleOpen idle")
	}
	w.now = w.now.Add(5 * time.Second)
	w.stats.Sent++
	if w.lane.Took(w.now, 0) {
		t.Fatal("the first envelope 5 s after the transfer rode the stream")
	}
	if paused, loss := w.state.Paused(); paused || loss < 0.05 {
		t.Fatalf("after the transfer: paused %v, loss %.3f; want open with the transfer's loss for the repair seed", paused, loss)
	}
	var none *GatedLane
	none.Waiting(w.now)
	if none.Took(w.now, 9) {
		t.Fatal("a nil lane is the stream")
	}
}
