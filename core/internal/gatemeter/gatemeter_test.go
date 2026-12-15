package gatemeter

import (
	"testing"
	"time"
)

// path is a sender on a path: packets a second, the share lost, and the share of the time it is busy.
type path struct {
	m          *Meter
	now        time.Time
	sent, lost uint64
	owed, lose float64
}

func newPath() *path { return &path{m: New(), now: time.Unix(1_700_000_000, 0)} }

// run drives the meter in 10 ms steps and returns the lane at the end and how often it changed.
func (p *path) run(pps int, loss, busyShare float64, d time.Duration) (reliable bool, flips int) {
	stats := func() Stats { return Stats{Sent: p.sent, Lost: p.lost} }
	last := p.m.Reliable(p.now, stats)
	for step := 0; time.Duration(step)*10*time.Millisecond < d; step++ {
		p.now = p.now.Add(10 * time.Millisecond)
		for p.owed += float64(pps) / 100; p.owed >= 1; p.owed-- {
			p.sent++
			if p.lose += loss; p.lose >= 1 {
				p.lose--
				p.lost++
			}
		}
		p.m.Busy(p.now, float64(step%10) < busyShare*10)
		if r := p.m.Reliable(p.now, stats); r != last {
			last = r
			flips++
		}
	}
	return last, flips
}

// TestMeterStartsOpenAndNeedsBoth: a new gate is open; a clean backlogged sender and a lossy application-limited
// one both stay on DATAGRAMs; lossy and backlogged turns it on after about two seconds, once.
func TestMeterStartsOpenAndNeedsBoth(t *testing.T) {
	p := newPath()
	if p.m.Reliable(p.now, func() Stats { return Stats{} }) {
		t.Fatal("a new gate starts on the stream")
	}
	if r, flips := p.run(1800, 0, 1, 10*time.Second); r || flips != 0 {
		t.Fatalf("clean and backlogged: on the stream %v, %d changes", r, flips)
	}
	p = newPath()
	if r, flips := p.run(200, 0.10, 0, 60*time.Second); r || flips != 0 {
		t.Fatalf("10 %% loss, never busy (a call): on the stream %v, %d changes", r, flips)
	}
	if lossy, backlogged := p.m.State(); !lossy || backlogged {
		t.Fatalf("state lossy %v backlogged %v, want lossy and not backlogged", lossy, backlogged)
	}
	if r, _ := p.run(1800, 0.10, 1, 1500*time.Millisecond); r {
		t.Fatal("on the stream after 1.5 s of backlog, want 1.75 s")
	}
	if r, flips := p.run(1800, 0.10, 1, time.Second); !r || flips != 1 {
		t.Fatalf("10 %% loss and backlogged for 2.5 s: on the stream %v, %d changes", r, flips)
	}
	if r, flips := p.run(1800, 0.10, 1, 60*time.Second); !r || flips != 0 {
		t.Fatalf("10 %% loss and backlogged for a minute: on the stream %v, %d changes", r, flips)
	}
	// The sender turns application-limited: off after about two seconds, once, and it stays off.
	if r, flips := p.run(200, 0.10, 0, 3*time.Second); r || flips != 1 {
		t.Fatalf("back to a call: on the stream %v, %d changes", r, flips)
	}
}

// TestMeterLossHysteresis: on above 1 %, off below 0.5 %, held between them; no flapping at a threshold.
func TestMeterLossHysteresis(t *testing.T) {
	p := newPath()
	if r, _ := p.run(1800, 0.008, 1, 5*time.Second); r {
		t.Fatal("0.8 % loss (between the thresholds, from off) turned the gate on")
	}
	if r, _ := p.run(1800, 0.03, 1, 5*time.Second); !r {
		t.Fatal("3 % loss did not turn the gate on")
	}
	if r, flips := p.run(1800, 0.008, 1, 10*time.Second); !r || flips != 0 {
		t.Fatalf("0.8 %% loss (between the thresholds, from on): on the stream %v, %d changes", r, flips)
	}
	if r, _ := p.run(1800, 0.002, 1, 5*time.Second); r {
		t.Fatal("0.2 % loss did not turn the gate off")
	}
	if _, flips := p.run(1800, 0.01, 1, 30*time.Second); flips > 1 {
		t.Fatalf("1 %% loss changed the gate %d times in 30 s", flips)
	}
}

// TestMeterBusyShare: busy for moments (a frame's burst, a pacing phase) is not backlogged; busy most of the time
// is. A short idle pause does not move a backlogged session; a long one opens the gate at the next envelope.
func TestMeterBusyShare(t *testing.T) {
	p := newPath()
	if r, flips := p.run(800, 0.10, 0.3, 30*time.Second); r || flips != 0 {
		t.Fatalf("busy 30 %% of the time: on the stream %v, %d changes", r, flips)
	}
	if r, _ := p.run(1800, 0.10, 0.8, 5*time.Second); !r {
		t.Fatal("busy 80 % of the time at 10 % loss stayed on DATAGRAMs")
	}
	stats := func() Stats { return Stats{Sent: p.sent, Lost: p.lost} }
	p.m.Busy(p.now, false) // the writer waits for an envelope
	p.now = p.now.Add(750 * time.Millisecond)
	if !p.m.Reliable(p.now, stats) {
		t.Fatal("a 750 ms pause moved a backlogged session off the stream")
	}
	p.now = p.now.Add(5 * time.Second)
	if p.m.Reliable(p.now, stats) {
		t.Fatal("after 5 s idle the first envelope still rides the stream")
	}
	// A writer blocked for seconds is backlogged at its next envelope.
	p.m.Busy(p.now, true)
	p.now = p.now.Add(3 * time.Second)
	p.sent, p.lost = p.sent+3000, p.lost+300
	if !p.m.Reliable(p.now, stats) {
		t.Fatal("a writer blocked for 3 s at 10 % loss is not on the stream")
	}
}

// TestMeterSpuriousLoss: quic-go takes a packet back out of PacketsLost when its loss proves spurious, so the
// counter can decrease between samples. That reads as no loss (as an unsigned difference it read as 100 %, and
// held a clean backlogged session on the stream for seconds).
func TestMeterSpuriousLoss(t *testing.T) {
	p := newPath()
	p.lost = 5 // declared lost before the first sample
	p.run(1800, 0, 1, time.Second)
	p.lost = 3 // two of them arrived after all
	if r, flips := p.run(1800, 0, 1, 10*time.Second); r || flips != 0 {
		t.Fatalf("a spurious loss on a clean path: on the stream %v, %d changes", r, flips)
	}
	if lossy, _ := p.m.State(); lossy || p.m.Loss() != 0 {
		t.Fatalf("lossy %v, loss %.3f after a spurious loss on a clean path", lossy, p.m.Loss())
	}
	// Real loss after it is still counted from the new base.
	if r, _ := p.run(1800, 0.05, 1, 5*time.Second); !r {
		t.Fatal("5 % loss after the rebase did not turn the gate on")
	}
	var none *Meter
	none.Busy(p.now, true)
	if none.Reliable(p.now, nil) || none.Loss() != 0 {
		t.Fatal("a nil meter is reliable")
	}
}
