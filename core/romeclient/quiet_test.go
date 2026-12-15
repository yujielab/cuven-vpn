package romeclient

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// superviseBefore is supervise as it was before quiet timers (a 250 ms time.Ticker, the jittered pings of R21), kept
// word for word as the golden test's reference, but for the test's tick counter and its draws (idleSilence, pingDraw).
func (s *Session) superviseBefore(a *attachment, fired *int) ReconnectReason {
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	idleUntil := s.cfg.Now().Add(s.idleSilence())
	var pingID, ticks uint64
	wasActive := false
	pings := pinger{gap: s.pingDraw}
	var checkSince time.Time               // a Check's PING is out: the path is dead without a PONG within deadAfter
	returned, stopReturn := s.returnToQ(a) // recover-return-q (recover.go): nil without it
	defer stopReturn()
	for {
		select {
		case <-s.ctx.Done():
			return 0
		case <-returned:
			return reconnectReturnQ
		case <-a.dead:
			return ReconnectDeadPath
		case <-a.c.Done():
			return ReconnectDeadPath
		case r := <-s.reconnect:
			return r
		case <-s.check:
			now := s.cfg.Now()
			if checkSince.IsZero() {
				checkSince = now
				pingID++
				a.post(rome.AppendPing(nil, rome.CapsulePing, pingID, randomPadding(16)))
			}
			continue
		case <-ticker.C:
			*fired++
		}
		now := s.cfg.Now()
		if !checkSince.IsZero() {
			if time.Unix(0, a.pong.Load()).After(checkSince) {
				checkSince = time.Time{}
			} else if now.Sub(checkSince) > deadAfter {
				return ReconnectWake
			}
		}
		s.sendAcks(a)
		ticks++
		if s.active() {
			if !wasActive {
				a.pong.Store(now.UnixNano()) // count from when the flow became active
			}
			wasActive = true
			if now.Sub(time.Unix(0, a.pong.Load())) > deadAfter {
				return ReconnectDeadPath
			}
			if pings.due(now, a.life()) {
				pingID++
				a.post(rome.AppendPing(nil, rome.CapsulePing, pingID, randomPadding(16)))
			}
			continue
		}
		wasActive = false
		if now.After(idleUntil) {
			a.post(rome.AppendCapsule(nil, rome.CapsulePadding, randomPadding(64)))
			idleUntil = now.Add(s.idleSilence())
		}
	}
}

// superviseSchedule runs one supervise loop through a fixed script in virtual time and returns what it posted, each
// capsule as "offset type", and how often its timer fired. script nil: an idle session for span.
func superviseSchedule(t *testing.T, before bool, span time.Duration, scripted bool) (events []string, fires int) {
	synctest.Test(t, func(t *testing.T) {
		link, _ := testLink(t)
		s := New(Config{Link: link})
		draws := 0
		s.silence = func() time.Duration { // 10–20 s, the same series in every run
			draws++
			return 10*time.Second + time.Duration(draws*3777%10000)*time.Millisecond
		}
		gaps := 0
		s.pingDraw = func() time.Duration { // 0.5–1.5 s, the same series in every run
			gaps++
			return 500*time.Millisecond + time.Duration(gaps*619%1000)*time.Millisecond
		}
		a := &attachment{s: s, c: newFakeCarrier(), dead: make(chan struct{}), ctrlq: make(chan []byte, ctrlQueue)}
		start := time.Now()
		a.pong.Store(start.UnixNano())
		var mu sync.Mutex
		go func() {
			for {
				select {
				case b := <-a.ctrlq:
					typ, _, _ := quicvarint.Parse(b)
					mu.Lock()
					events = append(events, fmt.Sprintf("%v %#x", time.Since(start), typ))
					mu.Unlock()
				case <-s.ctx.Done():
					return
				}
			}
		}()
		go func() { // the relay answers every ping
			for s.ctx.Err() == nil {
				time.Sleep(100 * time.Millisecond)
				a.pong.Store(time.Now().UnixNano())
			}
		}()
		at := func(offset time.Duration, f func()) {
			go func() {
				time.Sleep(offset)
				f()
			}()
		}
		newFlow := func(id uint64) *flow {
			f := &flow{s: s, id: id, target: "198.51.100.9:443", buf: newResumeBuffer(s)}
			f.cnd = sync.NewCond(&f.mu)
			return f
		}
		addFlow := func(f *flow) {
			s.mu.Lock()
			s.flows[f.id] = f
			s.mu.Unlock()
			s.kickSupervise() // as OpenTCP does
		}
		set := func(f *flow, change func()) {
			f.mu.Lock()
			change()
			f.mu.Unlock()
		}
		if scripted {
			f1, f2 := newFlow(1), newFlow(2)
			at(47100*time.Millisecond, func() { addFlow(f1) })
			at(50050*time.Millisecond, func() { set(f1, func() { f1.recv = 1000 }) })
			at(52600*time.Millisecond, func() { set(f1, func() { f1.recv = 5000 }) })
			at(58300*time.Millisecond, func() { set(f1, func() { f1.finished = true }) })
			at(95200*time.Millisecond, func() { // a UDP payload, as udpSocket.Send notes it
				m := s.udp.(*udpFlows)
				m.sent.Store(m.now().UnixNano())
				m.kick()
			})
			at(120400*time.Millisecond, s.Check)
			at(130*time.Second, func() { s.waiting.Add(1) }) // an opener waits
			at(131300*time.Millisecond, func() { s.waiting.Add(-1) })
			at(150700*time.Millisecond, func() { addFlow(f2) })
			at(151900*time.Millisecond, func() { set(f2, func() { f2.recv = 77 }) })
			at(153200*time.Millisecond, func() { set(f2, func() { f2.finished = true }) })
		}
		at(span, s.cancel) // the session ends: supervise returns
		was := superviseFires.Load()
		if before {
			s.superviseBefore(a, &fires)
		} else {
			s.supervise(a)
			fires = int(superviseFires.Load() - was)
		}
		time.Sleep(time.Second) // the helpers see the session's end and leave before the bubble does
		synctest.Wait()
		mu.Lock()
		events = slices.Clone(events)
		mu.Unlock()
	})
	return events, fires
}

// The golden schedule (R21 efficiency-5): through idle stretches, two flows with acknowledgements, a UDP payload, a
// connection check and a waiting opener, supervise with quiet timers posts the same capsules at the same instants
// as the loop it replaces (the keepalive, ROME_FLOW_ACK and the jittered ROME_PING), and the default is that loop.
func TestSuperviseScheduleGolden(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	exp.Set("quiet")
	const span = 200 * time.Second
	want, wantFires := superviseSchedule(t, true, span, true)
	count := func(events []string, typ uint64) (n int) {
		for _, e := range events {
			var at string
			var got uint64
			if _, err := fmt.Sscanf(e, "%s %v", &at, &got); err == nil && got == typ {
				n++
			}
		}
		return n
	}
	// The script exercises all three: otherwise the comparison proves little.
	if k, acks, pings := count(want, rome.CapsulePadding), count(want, rome.CapsuleFlowAck), count(want, rome.CapsulePing); k < 8 || acks < 3 || pings < 12 {
		t.Fatalf("the script posted %d keepalives, %d flow acknowledgements, %d pings:\n%v", k, acks, pings, want)
	}
	got, fires := superviseSchedule(t, false, span, true)
	if !slices.Equal(got, want) {
		t.Fatalf("the schedule changed.\nbefore: %v\nquiet:  %v", want, got)
	}
	if fires*3 > wantFires {
		t.Fatalf("%d timer fires with quiet timers, %d before: not fewer", fires, wantFires)
	}
	t.Logf("scripted %v: %d capsules at the same instants; timer fires %d before, %d with quiet timers", span, len(want), wantFires, fires)

	// Without the experiment (the default) the loop is the ticker's, fire for fire.
	exp.Set("")
	off, offFires := superviseSchedule(t, false, span, true)
	if !slices.Equal(off, want) {
		t.Fatalf("the default changed the schedule.\nbefore: %v\ndefault: %v", want, off)
	}
	if offFires != wantFires {
		t.Fatalf("the default: %d timer fires, want the ticker's %d", offFires, wantFires)
	}
}

// An idle hour: the loop wakes once per keepalive, not 4 times a second, and the keepalives are the same.
func TestSuperviseIdleHourFires(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	exp.Set("quiet")
	want, wantFires := superviseSchedule(t, true, time.Hour, false)
	got, fires := superviseSchedule(t, false, time.Hour, false)
	if !slices.Equal(got, want) {
		t.Fatalf("the idle keepalives moved.\nbefore: %v\nquiet:  %v", want, got)
	}
	if fires != len(want) && fires != len(want)+1 { // one fire per keepalive; the last armed tick may fall past the hour
		t.Fatalf("%d timer fires for %d keepalives in an idle hour", fires, len(want))
	}
	if wantFires < 14000 {
		t.Fatalf("the ticker fired %d times in an hour, want about 14400", wantFires)
	}
	t.Logf("idle hour: %d keepalives; timer fires %d before, %d with quiet timers", len(want), wantFires, fires)
}

// The loops without an event to wait for back off only with quiet timers on.
func TestQuietBackoffFollowsTheSwitch(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	exp.Set("quiet")
	if o := quietBackoff(quietWatchMax, &watchFires); o.Backoff != quietWatchMax || o.Fires != &watchFires {
		t.Fatalf("quiet: %+v", o)
	}
	exp.Set("")
	if o := quietBackoff(quietSampleMax, &sampleFires); o.Backoff != 0 {
		t.Fatalf("the default backs off to %v", o.Backoff)
	}
}
