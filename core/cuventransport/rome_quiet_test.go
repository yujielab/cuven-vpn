package cuventransport

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// acknowledgeBefore is acknowledge as it was before quiet timers (a 250 ms time.Ticker), kept word for word as the
// golden test's reference; only the tick counter for the test is added.
func (s *romeSession) acknowledgeBefore(done <-chan struct{}, fired *int) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			*fired++
		case <-s.ackNow:
		}
		s.mu.Lock()
		flows := make([]*romeTCPFlow, 0, len(s.tcp))
		for _, f := range s.tcp {
			flows = append(flows, f)
		}
		s.mu.Unlock()
		var acks []rome.FlowAck
		for _, f := range flows {
			if off, ok := f.takeAck(); ok {
				acks = append(acks, rome.FlowAck{FlowID: f.id, Received: off})
			}
		}
		if len(acks) > 0 {
			if c := s.controlStream(); c == nil || c.send(rome.AppendFlowAcks(nil, acks)) != nil {
				return
			}
		}
	}
}

// romeAckSchedule runs one acknowledger through a fixed script in virtual time and returns what it wrote, each
// capsule as "offset bytes", and how often its timer fired.
func romeAckSchedule(t *testing.T, before bool) (events []string, fires int) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var mu sync.Mutex
		s := &romeSession{done: make(chan struct{}), ackNow: make(chan struct{}, 1), ackFlows: make(chan struct{}, 1),
			tcp: map[uint64]*romeTCPFlow{}}
		s.control = &romeControl{write: func(b []byte) error {
			mu.Lock()
			events = append(events, fmt.Sprintf("%v %x", time.Since(start), b))
			mu.Unlock()
			return nil
		}}
		flow := func(id uint64) *romeTCPFlow {
			f := &romeTCPFlow{id: id, sess: s}
			f.cond = sync.NewCond(&f.mu)
			return f
		}
		f1, f2 := flow(1), flow(2)
		open := func(f *romeTCPFlow) {
			s.mu.Lock()
			s.tcp[f.id] = f
			s.mu.Unlock()
			s.flowOpened() // as the CONNECT handler does
		}
		received := func(f *romeTCPFlow, n uint64) {
			f.mu.Lock()
			f.recv = n
			f.mu.Unlock()
		}
		at := func(offset time.Duration, f func()) {
			go func() {
				time.Sleep(offset)
				f()
			}()
		}
		at(3100*time.Millisecond, func() { open(f1) })
		at(3300*time.Millisecond, func() { received(f1, 1000) })
		at(4050*time.Millisecond, func() { received(f1, 9000) })
		at(4600*time.Millisecond, func() { received(f1, 9500); s.requestAck() }) // a flow asks: at once
		at(6900*time.Millisecond, func() { received(f1, 12000) })
		at(9*time.Second, func() { s.removeTCP(f1) })
		at(40700*time.Millisecond, func() { open(f2) })
		at(41020*time.Millisecond, func() { received(f2, 64) })
		at(41600*time.Millisecond, func() { open(f1); received(f1, 20000) })
		at(50*time.Second, func() { s.removeTCP(f1); s.removeTCP(f2) })
		at(60*time.Second, func() { close(s.done) })
		was := romeAckFires.Load()
		if before {
			s.acknowledgeBefore(s.done, &fires)
		} else {
			s.acknowledge(s.done)
			fires = int(romeAckFires.Load() - was)
		}
		synctest.Wait()
		mu.Lock()
		events = slices.Clone(events)
		mu.Unlock()
	})
	return events, fires
}

// The golden schedule, the relay's half (R21 efficiency-5): with quiet timers the acknowledger writes the same
// ROME_FLOW_ACK capsules at the same instants as the ticker loop it replaces, through sessions with and without
// flows and a flow that asks for an acknowledgement at once; without the experiment it is the ticker. A session
// without a flow holds no timer.
func TestRomeAckScheduleGolden(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	exp.Set("quiet-relay")
	want, wantFires := romeAckSchedule(t, true)
	if len(want) < 6 {
		t.Fatalf("the script wrote %d acknowledgements: %v", len(want), want)
	}
	for _, e := range want {
		var at string
		var b []byte
		if _, err := fmt.Sscanf(e, "%s %x", &at, &b); err != nil || len(b) < 2 || uint64(b[0]&0x3f)<<8|uint64(b[1]) != rome.CapsuleFlowAck {
			t.Fatalf("not a ROME_FLOW_ACK: %s", e)
		}
	}
	got, fires := romeAckSchedule(t, false)
	if !slices.Equal(got, want) {
		t.Fatalf("the schedule changed.\nbefore: %v\nquiet:  %v", want, got)
	}
	// Flows are open for 5.9 s and 9.3 s of the minute: about 61 ticks, not 240.
	if fires > 70 || wantFires < 239 {
		t.Fatalf("%d timer fires with quiet timers, %d before", fires, wantFires)
	}
	t.Logf("one minute, flows open for 15 s: %d acknowledgements at the same instants; timer fires %d before, %d with quiet timers",
		len(want), wantFires, fires)

	exp.Set("") // the default: the ticker again
	off, offFires := romeAckSchedule(t, false)
	if !slices.Equal(off, want) || offFires != wantFires {
		t.Fatalf("the default: %d fires (the ticker: %d).\nbefore: %v\ndefault: %v", offFires, wantFires, want, off)
	}
}
