package cuventransport

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// sparsePipe is one direction between two FECSessions over a path with a fixed delay that keeps the order of what
// it carries (one queue, as one path does: a timer per envelope would let a repair overtake the source sent just
// before it at the same instant). The test drops chosen sources and records what crossed.
type sparsePipe struct {
	mu          sync.Mutex
	delay       time.Duration
	peer        *FECSession
	deliver     func([]byte)
	dropSource  map[int]bool // by the count of sources, from 0
	nextSource  bool         // the next SeqData is a source the test is sending (not a bare report)
	sources     int
	repairs     int
	repairBytes int
	hash        interface{ Write([]byte) (int, error) }
	queue       chan sparseItem // nil until run starts the path
}

type sparseItem struct {
	at   time.Time
	kind Kind
	b    []byte
}

// run carries the queue to the peer, each envelope delay after it was sent, in order, until stop is called.
func (p *sparsePipe) run() (stop func()) {
	p.queue = make(chan sparseItem, 1<<16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for it := range p.queue {
			time.Sleep(time.Until(it.at))
			p.peer.Receive(it.kind, it.b, p.deliver)
		}
	}()
	return func() { close(p.queue); <-done }
}

func (p *sparsePipe) SendFEC(kind Kind, body []byte) error {
	p.mu.Lock()
	if p.hash != nil {
		_, _ = p.hash.Write([]byte{byte(kind)})
		_ = binary.Write(p.hash, binary.BigEndian, uint32(len(body)))
		_, _ = p.hash.Write(body)
	}
	drop := false
	if kind == Repair {
		p.repairs++
		p.repairBytes += len(body)
	} else if p.nextSource {
		p.nextSource = false
		drop = p.dropSource[p.sources]
		p.sources++
	}
	queue := p.queue
	p.mu.Unlock()
	if drop || queue == nil {
		return nil
	}
	queue <- sparseItem{time.Now().Add(p.delay), kind, bytes.Clone(body)}
	return nil
}
func (p *sparsePipe) Room() int                           { return 1400 }
func (p *sparsePipe) RTT() (time.Duration, time.Duration) { return 2 * p.delay, 2 * p.delay }
func (p *sparsePipe) NoteFEC(int)                         {}

// sparseRun sends n packets of size bytes, one every gap, from a Rome udpfec session at the loss level given, with
// the sources in drop lost on the way, and returns how late each dropped source was delivered (against when it
// would have arrived) and the sender's pipe.
func sparseRun(t *testing.T, sparse bool, loss float64, n, size int, gap time.Duration, drop ...int) (late map[int]time.Duration, ab *sparsePipe) {
	late = map[int]time.Duration{}
	synctest.Test(t, func(t *testing.T) {
		const delay = 40 * time.Millisecond
		ab = &sparsePipe{delay: delay, dropSource: map[int]bool{}}
		ba := &sparsePipe{delay: delay}
		for _, d := range drop {
			ab.dropSource[d] = true
		}
		a, b := NewFECSession(ab, nil, nil, false), NewFECSession(ba, nil, nil, false)
		a.SetLevelTable(RomeFECLevels)
		b.SetLevelTable(RomeFECLevels)
		a.SetSparseRepair(sparse)
		b.SetSparseRepair(sparse)
		ab.peer, ba.peer = b, a
		stopAB, stopBA := ab.run(), ba.run()
		a.SeedLoss(loss)
		start := time.Now()
		var mu sync.Mutex
		ab.deliver = func(p []byte) {
			i := int(binary.BigEndian.Uint32(p))
			due := start.Add(time.Duration(i)*gap + delay)
			mu.Lock()
			if ab.dropSource[i] {
				late[i] = time.Since(due)
			}
			mu.Unlock()
		}
		ba.deliver = func([]byte) {}
		msg := make([]byte, size)
		for i := range n {
			binary.BigEndian.PutUint32(msg, uint32(i))
			ab.mu.Lock()
			ab.nextSource = true
			ab.mu.Unlock()
			if !a.Send(msg) {
				t.Errorf("packet %d was not sent through the session", i)
			}
			time.Sleep(gap)
		}
		time.Sleep(time.Second)
		a.Close()
		b.Close()
		stopAB()
		stopBA()
		synctest.Wait()
	})
	return late, ab
}

// The real-time cell's flow (250 packets a second of 1000 bytes) at the 3 % and the 10 % levels, one source lost
// per run, at each of 16 consecutive places in the flow (the level's schedule repeats every 16 or 8 sources, so
// the places cover its cycle). With the level's schedule the lost packet is rebuilt 10 ms or more after it should
// have arrived in the worst place; with sparse repair, within a millisecond in every place.
func TestFECSparseRebuildsAtOnce(t *testing.T) {
	for _, loss := range []float64{0.03, 0.10} {
		var before, after []time.Duration
		for lost := 301; lost < 317; lost++ { // well after the flow has been slow for a window
			b, _ := sparseRun(t, false, loss, 500, 1000, 4*time.Millisecond, lost)
			a, _ := sparseRun(t, true, loss, 500, 1000, 4*time.Millisecond, lost)
			lb, okb := b[lost]
			la, oka := a[lost]
			if !okb || !oka {
				t.Fatalf("loss level %.0f %%, source %d: rebuilt before=%v after=%v", loss*100, lost, okb, oka)
			}
			before, after = append(before, lb), append(after, la)
		}
		slices.Sort(before)
		slices.Sort(after)
		t.Logf("loss level %.0f %%: a lost packet arrived late by (min / median / max over 16 places) %v / %v / %v with the level's schedule, %v / %v / %v with sparse repair",
			loss*100, before[0], before[8], before[15], after[0], after[8], after[15])
		if before[15] < 10*time.Millisecond {
			t.Fatalf("loss level %.0f %%: without sparse repair the worst place was only %v late: the test no longer shows the delay", loss*100, before[15])
		}
		if after[15] > time.Millisecond {
			t.Fatalf("loss level %.0f %%: with sparse repair a packet was %v late, want at most 1 ms in every place", loss*100, after[15])
		}
	}
}

// A fast flow (2000 packets a second) never enters sparse mode: it sends the same repairs with the option as
// without, from its first packet to its last.
func TestFECSparseNotForFastFlows(t *testing.T) {
	_, off := sparseRun(t, false, 0.10, 4000, 1000, 500*time.Microsecond)
	_, on := sparseRun(t, true, 0.10, 4000, 1000, 500*time.Microsecond)
	if on.repairs != off.repairs || on.repairBytes != off.repairBytes {
		t.Fatalf("a 2000 packets/s flow sent %d repairs (%d B) with sparse repair, %d (%d B) without",
			on.repairs, on.repairBytes, off.repairs, off.repairBytes)
	}
	// A clean path gets none either: the level's schedule is off there.
	_, clean := sparseRun(t, true, 0, 600, 1000, 4*time.Millisecond)
	if clean.repairs != 0 {
		t.Fatalf("%d repairs on a clean path", clean.repairs)
	}
}

// The repairs sparse mode adds stay under 4 Mbit/s: a slow flow of large packets (600 packets a second of 1300
// bytes, 6.2 Mbit/s) gets a repair behind a source only while the rate allows.
func TestFECSparseRateCap(t *testing.T) {
	const n, size = 6000, 1300 // 10 s
	gap := time.Second / 600
	_, off := sparseRun(t, false, 0.10, n, size, gap)
	_, on := sparseRun(t, true, 0.10, n, size, gap)
	seconds := (time.Duration(n) * gap).Seconds()
	extra := float64(on.repairBytes-off.repairBytes) * 8 / seconds / 1e6
	total := float64(on.repairBytes) * 8 / seconds / 1e6
	t.Logf("repairs %.2f Mbit/s with sparse repair (%.2f without)", total, float64(off.repairBytes)*8/seconds/1e6)
	if on.repairs <= off.repairs {
		t.Fatal("sparse repair added nothing to a slow flow")
	}
	if limit := 4.0 + float64(sparseBurst)*8/seconds/1e6 + 0.05; total > limit || extra > limit {
		t.Fatalf("repairs %.2f Mbit/s (%.2f more than without), over the 4 Mbit/s cap", total, extra)
	}
}

// A session that does not set the option (Solomon's) sends byte for byte what it sent before the option existed:
// the hash is of every envelope of a scripted run, taken on the tree before fec_sparse.go.
func TestFECSparseOffSameEnvelopes(t *testing.T) {
	const golden = "28ecb89ba9cfcc55e07156252c8e3bf2f6f50cbac8e76fa45351f17598c24903"
	synctest.Test(t, func(t *testing.T) {
		h := sha256.New()
		p := &sparsePipe{delay: 40 * time.Millisecond, hash: h}
		s := NewFECSession(p, nil, nil, false) // Solomon's: the default table, no setter
		s.SeedLoss(0.05)
		msg := make([]byte, 1200)
		for i := range 2000 {
			binary.BigEndian.PutUint32(msg, uint32(i))
			n := 40 + (i*131)%1100
			if !s.Send(msg[:n]) {
				t.Fatalf("message %d was not sent", i)
			}
			// Gaps that never put a send at the same instant as one of the session's 10 ms ticks: the order of two
			// events at one instant is the scheduler's, and the envelopes would differ from run to run.
			time.Sleep(time.Duration(1+i%7) * 1000700 * time.Nanosecond)
		}
		time.Sleep(200 * time.Millisecond)
		s.Close()
		synctest.Wait()
		if got := hex.EncodeToString(h.Sum(nil)); got != golden {
			t.Fatalf("a session without the option sent different envelopes: %s (%d sources, %d repairs)", got, p.sources, p.repairs)
		}
	})
}

// Cuven Rome's udpfec sessions have sparse repair on (the built-in switch udpfec-sparse), off with
// udpfec-sparse=off; a session made as Solomon makes its own never has it.
func TestFECSparseSwitch(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	exp.Set("")
	r := NewRomeFECSession(&romeNullPort{}, nil, nil)
	defer r.Close()
	if !r.sparse.on {
		t.Fatal("a Rome udpfec session without sparse repair")
	}
	exp.Set("udpfec-sparse=off")
	off := NewRomeFECSession(&romeNullPort{}, nil, nil)
	defer off.Close()
	if off.sparse.on {
		t.Fatal("udpfec-sparse=off left sparse repair on")
	}
	exp.Set("")
	s := NewFECSession(&romeNullPort{}, nil, nil, false)
	defer s.Close()
	if s.sparse.on {
		t.Fatal("a Solomon session with sparse repair")
	}
}
