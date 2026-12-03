package cover

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var coverEpoch = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func TestLevels(t *testing.T) {
	for _, l := range []Level{Off, Balanced, Strong} {
		if !l.Valid() {
			t.Fatalf("level %d invalid", l)
		}
	}
	if Level(3).Valid() {
		t.Fatal("level 3 valid")
	}
	if p := Client(Off, false, false); p.Level != Off || p.MicroBurst != 0 {
		t.Fatalf("Off params = %+v", p)
	}
	if p := Client(Strong, false, true); p.Level != Balanced || p.AGF || p.MaxJitter != 0 {
		t.Fatalf("constrained Strong = %+v, want Balanced", p)
	}
	strong, expensive := Client(Strong, false, false), Client(Strong, true, false)
	balanced := Client(Balanced, false, false)
	if expensive.Level != Strong || expensive.RequestMax != balanced.RequestMax ||
		expensive.RequestWindowMax != balanced.RequestWindowMax || strong.RequestMax != 700 {
		t.Fatalf("expensive Strong requests = %d/%v", expensive.RequestMax, expensive.RequestWindowMax)
	}
	if Relay(Off) != (RelayParams{}) || Relay(Balanced).MaxCount != 300 || Relay(Strong).MaxOutstanding != 2000 {
		t.Fatal("relay params")
	}
}

func TestRequestEncodeAndParse(t *testing.T) {
	want := Request{Count: 321, Window: 1500 * time.Millisecond, Delay: 250 * time.Millisecond, Mix: MixSmall}
	body := want.Body()
	if len(body) != RequestBodySize || body[0] != FlagRequest || body[8] != 0 {
		t.Fatalf("body = %x", body)
	}
	got, ok := ParseRequest(body)
	if !ok || got != want {
		t.Fatalf("parsed %+v, %v; want %+v", got, ok, want)
	}
	// Extra bytes and unknown flag bits are ignored.
	extended := append(bytes.Clone(body), 7, 7, 7)
	extended[0] |= 0x80
	if got, ok := ParseRequest(extended); !ok || got != want {
		t.Fatalf("extended body parsed %+v, %v", got, ok)
	}
	// Body clamps out-of-range fields.
	clamped, ok := ParseRequest(Request{Count: 99999, Window: time.Millisecond, Delay: time.Hour, Mix: 9}.Body())
	if !ok || clamped.Count != MaxRequestCount || clamped.Window != MinRequestWindow ||
		clamped.Delay != MaxRequestDelay || clamped.Mix != MixSmall {
		t.Fatalf("clamped = %+v, %v", clamped, ok)
	}
	if _, ok := ParseRequest(PlainBody()); ok {
		t.Fatal("plain body parsed as a request")
	}
	if _, ok := ParseRequest(body[:8]); ok {
		t.Fatal("short body parsed")
	}
	noFlag := bytes.Clone(body)
	noFlag[0] = 0
	if _, ok := ParseRequest(noFlag); ok {
		t.Fatal("body without REQUEST parsed")
	}
	for name, field := range map[string][2]int{
		"count 0":      {1, 0},
		"count 2001":   {1, 2001},
		"window 49":    {3, 49},
		"window 20001": {3, 20001},
		"delay 10001":  {5, 10001},
	} {
		bad := bytes.Clone(body)
		bad[field[0]], bad[field[0]+1] = byte(field[1]>>8), byte(field[1])
		if _, ok := ParseRequest(bad); ok {
			t.Fatalf("%s accepted", name)
		}
	}
	badMix := bytes.Clone(body)
	badMix[7] = 3
	if _, ok := ParseRequest(badMix); ok {
		t.Fatal("mix 3 accepted")
	}
}

func TestRayleighOffsets(t *testing.T) {
	r := SeededRand(1)
	if Offsets(r, 0, time.Second) != nil || Offsets(r, 5, 0) != nil {
		t.Fatal("empty episode has offsets")
	}
	w := 700 * time.Millisecond
	for range 50 {
		offsets := Offsets(r, 200, w)
		if len(offsets) > 200 || len(offsets) < 195 {
			t.Fatalf("%d offsets of 200", len(offsets))
		}
		for i, o := range offsets {
			if o < 0 || o > 4*w || (i > 0 && o < offsets[i-1]) {
				t.Fatalf("offset %d = %v out of order or range", i, o)
			}
		}
	}
}

func TestEpisodeAndBluntPlans(t *testing.T) {
	r := SeededRand(2)
	for _, level := range []Level{Balanced, Strong} {
		p := Client(level, false, false)
		for range 100 {
			e := PlanEpisode(r, p)
			if len(e.Offsets) > p.EpisodeMax || len(e.Classes) != len(e.Offsets) {
				t.Fatalf("episode of %d dummies", len(e.Offsets))
			}
			if e.Request.Count < p.RequestMin || e.Request.Count > p.RequestMax ||
				e.Request.Window < p.RequestWindowMin || e.Request.Window > p.RequestWindowMax ||
				e.Request.Delay != 0 || e.Request.Mix != MixLarge {
				t.Fatalf("episode request %+v", e.Request)
			}
			b := PlanBlunt(r, p, 0, 0)
			if b.Up < p.BluntUpMin || b.Up > p.BluntUpMax || b.UpWindow != 2*DefaultSRTT ||
				b.Request.Count < p.BluntRequestMin || b.Request.Count > p.BluntRequestMax {
				t.Fatalf("blunt %+v", b)
			}
			if b.Request.Delay < DefaultSRTT || b.Request.Delay > 2*DefaultSRTT {
				t.Fatalf("blunt delay %v without inner RTT", b.Request.Delay)
			}
		}
	}
	p := Client(Strong, false, false)
	for range 100 {
		b := PlanBlunt(r, p, 40*time.Millisecond, 200*time.Millisecond)
		if b.Request.Delay < 100*time.Millisecond || b.Request.Delay > 300*time.Millisecond ||
			b.Request.Window < 200*time.Millisecond || b.Request.Window > 600*time.Millisecond {
			t.Fatalf("strong blunt with inner RTT: %+v", b.Request)
		}
	}
}

func TestEventsAttachRequest(t *testing.T) {
	r := SeededRand(3)
	req := Request{Count: 10, Window: time.Second, Mix: MixLarge}
	early := Events(r, coverEpoch, []time.Duration{20 * time.Millisecond, time.Second}, []Class{ClassSmall, ClassLarge}, req)
	if len(early) != 2 || early[0].Request != req || early[1].Request.Count != 0 {
		t.Fatalf("request not on the first dummy: %+v", early)
	}
	late := Events(r, coverEpoch, []time.Duration{200 * time.Millisecond}, []Class{ClassLarge}, req)
	if len(late) != 2 || late[0].Request.Count != 0 || late[1].Request != req ||
		late[1].At.Sub(coverEpoch) > RequestLead || late[1].Class != ClassSmall {
		t.Fatalf("request-only event missing: %+v", late)
	}
	none := Events(r, coverEpoch, nil, nil, req)
	if len(none) != 1 || none[0].Request != req {
		t.Fatalf("request without dummies: %+v", none)
	}
}

func TestBudgetBoundsCoverAcrossReconnects(t *testing.T) {
	p := Client(Balanced, false, false)
	s := NewState()
	r := SeededRand(4)
	var real, cover uint64
	// Twenty simulated tunnels of one profile: each earns from real
	// traffic and tries to send far more cover than the budget allows.
	for range 20 {
		for range 200 {
			wire := uint64(UniformInt(r, 96, 1452))
			real += wire
			s.Earn(p, wire)
			for range 5 {
				bound := 1452
				if !s.Take(p, bound) {
					continue
				}
				sent := UniformInt(r, 96, bound)
				s.Refund(p, bound-sent)
				cover += uint64(sent)
			}
			if n := s.TakeRequest(p, 50); n > 0 {
				cover += uint64(n * RequestCost)
			}
		}
	}
	if limit := p.Alpha*float64(real) + float64(p.C0); float64(cover) > limit {
		t.Fatalf("cover %d exceeds alpha*real + C0 = %.0f", cover, limit)
	}
	if s.Credit(p) < 0 {
		t.Fatalf("credit %v below zero", s.Credit(p))
	}

	// No cover without credit; C0 is granted once per State.
	fresh := NewState()
	if !fresh.Take(p, p.C0) || fresh.Take(p, 1) || fresh.TakeRequest(p, 1) != 0 {
		t.Fatal("budget allowed more than C0")
	}
	if fresh.Credit(p) != 0 {
		t.Fatalf("credit %v after spending C0", fresh.Credit(p))
	}
	fresh.Earn(p, 1000)
	if got := fresh.Credit(p); got != 150 {
		t.Fatalf("credit %v after 1000 real bytes, want 150", got)
	}
	fresh.Earn(p, 1<<30)
	if got := fresh.Credit(p); got != float64(p.Cmax) {
		t.Fatalf("credit %v, want Cmax %d", got, p.Cmax)
	}
	var nilState *State
	if nilState.Take(p, 1) || nilState.TakeRequest(p, 1) != 0 {
		t.Fatal("nil state granted credit")
	}
}

func TestConnectEpisodeRateLimit(t *testing.T) {
	s := NewState()
	now := coverEpoch
	if !s.ConnectEpisode(now) {
		t.Fatal("first connect episode refused")
	}
	for i := range 20 {
		now = now.Add(10 * time.Second)
		if s.ConnectEpisode(now) {
			t.Fatalf("connect episode %d allowed within 5 min", i)
		}
	}
	if !s.ConnectEpisode(coverEpoch.Add(ConnectEpisodeInterval)) {
		t.Fatal("connect episode refused after 5 min")
	}
}

func TestBucket(t *testing.T) {
	b := NewBucket(10)
	now := coverEpoch
	allowed := 0
	for range 30 {
		if b.Allow(now, 1) {
			allowed++
		}
	}
	if allowed != 10 {
		t.Fatalf("burst allowed %d, want 10", allowed)
	}
	if b.Allow(now.Add(50*time.Millisecond), 1) || !b.Allow(now.Add(100*time.Millisecond), 1) {
		t.Fatal("refill rate")
	}
	var zero Bucket
	if zero.Allow(now, 1) {
		t.Fatal("zero bucket allowed")
	}
}

func TestScheduleMicroBurst(t *testing.T) {
	var s Schedule
	for i := range 10 {
		s.Push(Event{At: coverEpoch.Add(time.Duration(i) * 100 * time.Microsecond)})
	}
	s.Push(Event{At: coverEpoch.Add(time.Second)})
	// An older relay gets micro-bursts of two with at least 1 ms between.
	now := coverEpoch
	var times []time.Time
	for s.Len() > 1 {
		due := s.Due(now, OldRelayMicroBurst, BurstSpacing)
		if len(due) > OldRelayMicroBurst {
			t.Fatalf("burst of %d", len(due))
		}
		for range due {
			times = append(times, now)
		}
		next, ok := s.Next()
		if !ok {
			t.Fatal("schedule empty")
		}
		if len(due) > 0 && next.Before(now.Add(BurstSpacing)) {
			t.Fatalf("next burst %v after the last", next.Sub(now))
		}
		now = next
	}
	if len(times) != 10 || !times[9].Before(coverEpoch.Add(10*time.Millisecond)) {
		t.Fatalf("dummies left at %v", times)
	}
	if due := s.Due(coverEpoch.Add(500*time.Millisecond), 4, BurstSpacing); len(due) != 0 {
		t.Fatal("event left before its time")
	}
	if due := s.Due(coverEpoch.Add(time.Second), 4, BurstSpacing); len(due) != 1 {
		t.Fatal("late event not due")
	}
}

func TestStartupGapsAreNotAComb(t *testing.T) {
	r := SeededRand(5)
	seen := map[time.Duration]bool{}
	for range 100 {
		g := StartupGap(r)
		if g < StartupGapMin || g > StartupGapMax {
			t.Fatalf("startup gap %v", g)
		}
		seen[g] = true
	}
	if len(seen) < 50 {
		t.Fatalf("only %d distinct startup gaps in 100", len(seen))
	}
}

func TestKeeperDraws(t *testing.T) {
	r := SeededRand(6)
	for range 1000 {
		if d := WGKeepalive(r); d < 10*time.Second || d > 25*time.Second {
			t.Fatalf("WireGuard keeper %v", d)
		}
		if d := WGPassive(r); d < 2*time.Second || d > 9500*time.Millisecond {
			t.Fatalf("passive keeper %v", d)
		}
		if d := QUICKeeper(r); d < 4*time.Second || d > 14*time.Second {
			t.Fatalf("QUIC keeper %v", d)
		}
		if d := HY2Keeper(r); d < 3*time.Second || d > 9*time.Second {
			t.Fatalf("HY2 keeper %v", d)
		}
		if n := SmallDataLen(r); n < 1 || n > 120 {
			t.Fatalf("small dataLen %d", n)
		}
	}
}

func TestSizes(t *testing.T) {
	r := SeededRand(7)
	var s Sizes
	if _, ok := s.Sample(r, coverEpoch); ok {
		t.Fatal("empty histogram sampled")
	}
	for range 50 {
		s.Observe(coverEpoch, 1300)
	}
	for range 100 {
		n, ok := s.Sample(r, coverEpoch.Add(time.Second))
		if !ok || n < 1186 || n > 1313 {
			t.Fatalf("sampled %d, %v", n, ok)
		}
	}
	// Real falls back to the mixed classes before any traffic, and every
	// class is capped by the carrier.
	for range 100 {
		var empty Sizes
		n := DataLen(r, ClassReal, &empty, coverEpoch, 1405)
		if n != LargeDataLen && (n < 1 || n > 120) {
			t.Fatalf("fallback dataLen %d", n)
		}
		if n := DataLen(r, ClassLarge, nil, coverEpoch, 900); n != 900 {
			t.Fatalf("capped large dataLen %d", n)
		}
		if n := DataLen(r, ClassHello, nil, coverEpoch, 1405); n < 500 || n > LargeDataLen {
			t.Fatalf("hello dataLen %d", n)
		}
	}
	if DataLen(r, ClassSmall, nil, coverEpoch, 0) != 0 {
		t.Fatal("dataLen without a carrier")
	}
}

func TestAGFTransitionsAndTokens(t *testing.T) {
	r := SeededRand(8)
	a := NewAGF()
	if a.State() != AGFIdle {
		t.Fatal("not idle")
	}
	if _, ok := a.Deadline(); ok {
		t.Fatal("idle machine has a deadline")
	}
	now := coverEpoch
	// Real packets move it to Burst; drawing infinity returns it to Idle.
	sawBurst, sawGap, sawIdle := false, false, false
	for range 200 {
		a.Real(r, now)
		switch a.State() {
		case AGFBurst:
			sawBurst = true
			deadline, ok := a.Deadline()
			if !ok || deadline.Sub(now) < time.Millisecond || deadline.Sub(now) >= 512*time.Millisecond {
				t.Fatalf("burst deadline %v", deadline.Sub(now))
			}
			if a.Fire(r, deadline.Add(-time.Nanosecond)) {
				t.Fatal("fired early")
			}
			if !a.Fire(r, deadline) {
				t.Fatal("did not fire at the deadline")
			}
			if a.State() == AGFGap {
				sawGap = true
			} else if a.State() == AGFIdle {
				sawIdle = true
			}
			now = deadline
		case AGFIdle:
			sawIdle = true
		}
		now = now.Add(time.Second)
	}
	if !sawBurst || !sawGap || !sawIdle {
		t.Fatalf("states seen: burst %v gap %v idle %v", sawBurst, sawGap, sawIdle)
	}

	// A real packet removes the token of the gap it fills.
	b := NewAGF()
	for b.State() != AGFBurst {
		b.Real(r, now)
		now = now.Add(time.Second)
	}
	before := b.Tokens(AGFBurst)
	b.Real(r, b.last.Add(5*time.Millisecond)) // Bin [4, 8) ms.
	after := b.Tokens(AGFBurst)
	if after[2] != before[2]-1 {
		t.Fatalf("token of bin 2: %d then %d", before[2], after[2])
	}
	// Emptying every finite bin refills the histogram.
	c := NewAGF()
	c.state, c.last = AGFBurst, now
	for bin, n := range agfBurstTokens[:agfInfinity] {
		for range n {
			c.remove(AGFBurst, bin)
		}
	}
	if c.Tokens(AGFBurst) != agfBurstTokens {
		t.Fatalf("histogram not refilled: %v", c.Tokens(AGFBurst))
	}
}

func TestDelayLineOrderAndBound(t *testing.T) {
	d := NewDelayLine(20*time.Millisecond, SeededRand(9))
	now := coverEpoch
	arrival := map[byte]time.Time{}
	for i := range 100 {
		at := now.Add(time.Duration(i) * 300 * time.Microsecond)
		arrival[byte(i)] = at
		if !d.Push(at, []byte{byte(i)}) {
			t.Fatal("push refused")
		}
	}
	var got []byte
	var last time.Time
	for clock := now; d.Len() > 0; clock = clock.Add(100 * time.Microsecond) {
		for _, p := range d.Pop(clock) {
			if delay := clock.Sub(arrival[p[0]]); delay > 20*time.Millisecond+100*time.Microsecond {
				t.Fatalf("packet %d delayed %v", p[0], delay)
			}
			got = append(got, p[0])
		}
		last = clock
	}
	for i, b := range got {
		if int(b) != i {
			t.Fatalf("order %v", got)
		}
	}
	if len(got) != 100 || last.Sub(arrival[99]) > 21*time.Millisecond {
		t.Fatalf("%d packets, last after %v", len(got), last.Sub(arrival[99]))
	}
}

func TestDelayLineBlocksWhenFullAndCloses(t *testing.T) {
	d := NewDelayLine(20*time.Millisecond, SeededRand(10))
	for i := range DelayQueue {
		d.Push(coverEpoch, []byte{byte(i)})
	}
	var pushed atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		pushed.Store(d.Push(coverEpoch, []byte{1}))
	}()
	select {
	case <-done:
		t.Fatal("push into a full line did not block")
	case <-time.After(50 * time.Millisecond):
	}
	if n := len(d.Pop(coverEpoch.Add(time.Second))); n != DelayQueue {
		t.Fatalf("popped %d", n)
	}
	<-done
	if !pushed.Load() || d.Len() != 1 {
		t.Fatal("blocked push not admitted after room was made")
	}
	for range DelayQueue - 1 {
		d.Push(coverEpoch, []byte{0})
	}
	blocked := make(chan bool)
	go func() { blocked <- d.Push(coverEpoch, []byte{2}) }()
	time.Sleep(10 * time.Millisecond)
	d.Close()
	if <-blocked {
		t.Fatal("push succeeded after close")
	}
	if d.Push(coverEpoch, []byte{3}) || d.Len() != 0 {
		t.Fatal("closed line kept packets")
	}
}

func TestDelayLineRunReleasesInOrder(t *testing.T) {
	d := NewDelayLine(5*time.Millisecond, NewRand())
	ctx, cancel := context.WithCancel(t.Context())
	var mu sync.Mutex
	var got []byte
	released := make(chan struct{}, 64)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		d.Run(ctx, time.Now, func(p []byte) {
			mu.Lock()
			got = append(got, p[0])
			mu.Unlock()
			released <- struct{}{}
		})
	}()
	for i := range 32 {
		d.Push(time.Now(), []byte{byte(i)})
	}
	for range 32 {
		select {
		case <-released:
		case <-time.After(5 * time.Second):
			t.Fatal("delay line did not release")
		}
	}
	cancel()
	<-finished
	mu.Lock()
	defer mu.Unlock()
	for i, b := range got {
		if int(b) != i {
			t.Fatalf("released out of order: %v", got)
		}
	}
	if d.Push(time.Now(), []byte{0}) {
		t.Fatal("line accepted packets after Run ended")
	}
}

func TestFlowLimiter(t *testing.T) {
	r := SeededRand(11)
	strong := Client(Strong, false, false)
	var f FlowLimiter
	admitted := 0
	for range 20 {
		if f.Admit(r, coverEpoch, strong) {
			admitted++
		}
	}
	if admitted != 8 {
		t.Fatalf("strong admitted %d flows in one second, want 8", admitted)
	}
	if !f.Admit(r, coverEpoch.Add(time.Second), strong) {
		t.Fatal("next second refused")
	}
	balanced := Client(Balanced, false, false)
	var g FlowLimiter
	admitted = 0
	for i := range 400 {
		if g.Admit(r, coverEpoch.Add(time.Duration(i)*time.Second), balanced) {
			admitted++
		}
	}
	if admitted == 0 || admitted == 400 {
		t.Fatalf("balanced admitted %d of 400 flows", admitted)
	}
	if g.Admit(r, coverEpoch, Client(Off, false, false)) {
		t.Fatal("Off admitted a flow")
	}
}

// TestMachineFragmentFlagIsIgnored checks that the flag core/REGISTRY.md reserves for cover-machine fragments
// changes nothing yet: a body with only that flag carries no request, and it does not disturb one that has both.
func TestMachineFragmentFlagIsIgnored(t *testing.T) {
	if FlagMachineFragment&FlagRequest != 0 {
		t.Fatal("the fragment flag overlaps the request flag")
	}
	want := Request{Count: 10, Window: time.Second, Delay: 0, Mix: MixMixed}
	body := want.Body()
	body[0] = FlagMachineFragment
	if _, ok := ParseRequest(body); ok {
		t.Fatal("a fragment body parsed as a request")
	}
	body[0] = FlagMachineFragment | FlagRequest
	if got, ok := ParseRequest(body); !ok || got != want {
		t.Fatalf("ParseRequest = %+v, %v", got, ok)
	}
}
