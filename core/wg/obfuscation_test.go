package wg

import (
	"bytes"
	"context"
	"encoding/binary"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// coverTestClock is a fake clock.
type coverTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *coverTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *coverTestClock) advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return c.now
}

type coverSent struct {
	at      time.Time
	body    []byte
	dataLen int
}

// coverFakeLink is a coverLink that records what the obfuscation sends. Its
// keepalive and sendData report the WireGuard message back like the tunnel
// does.
type coverFakeLink struct {
	clock *coverTestClock
	obf   *clientObfuscation

	mu         sync.Mutex
	kind       Carrier
	relay      cover.Level
	activity   time.Time
	maxData    int
	st         carrierStats
	covers     []coverSent
	data       [][]byte
	keepalives []time.Time
	idle       bool
}

func (l *coverFakeLink) innerIdle() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.idle
}

func (l *coverFakeLink) sendCover(body []byte, dataLen int) (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.kind == CarrierNone {
		return 0, false
	}
	now := l.clock.Now()
	l.covers = append(l.covers, coverSent{at: now, body: bytes.Clone(body), dataLen: dataLen})
	l.activity = now
	return max(dataLen, len(body)) + coverOverhead, true
}

func (l *coverFakeLink) sendData(payload []byte) {
	l.mu.Lock()
	l.data = append(l.data, bytes.Clone(payload))
	l.activity = l.clock.Now()
	l.mu.Unlock()
	l.obf.sentData(len(payload)+coverOverhead, payload)
}

func (l *coverFakeLink) maxDataLen() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.maxData
}

func (l *coverFakeLink) stats() carrierStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.st
}

func (l *coverFakeLink) carrier() Carrier {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.kind
}

func (l *coverFakeLink) relayCoverLevel() cover.Level {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.relay
}

func (l *coverFakeLink) lastActivity() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.activity
}

func (l *coverFakeLink) keepalive() {
	l.mu.Lock()
	l.keepalives = append(l.keepalives, l.clock.Now())
	sent := l.kind != CarrierNone
	if sent {
		l.activity = l.clock.Now()
	}
	l.mu.Unlock()
	if sent {
		l.obf.sentData(32+coverOverhead, coverKeepaliveMessage())
	}
}

func coverKeepaliveMessage() []byte {
	msg := make([]byte, 32)
	msg[0] = 4
	return msg
}

func coverTransportMessage(value byte, size int) []byte {
	msg := bytes.Repeat([]byte{value}, size)
	binary.LittleEndian.PutUint32(msg, 4)
	return msg
}

// coverSetup returns an obfuscation with a fake link and clock.
func coverSetup(t *testing.T, level cover.Level, state *cover.State, kind Carrier, relay cover.Level, seed uint64) (*clientObfuscation, *coverFakeLink, *coverTestClock) {
	t.Helper()
	clock := &coverTestClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	link := &coverFakeLink{clock: clock, kind: kind, relay: relay, maxData: 1405, activity: clock.now}
	o := newClientObfuscationWith(level, state, nil, link, clock.Now, cover.SeededRand(seed))
	if o == nil {
		t.Fatal("no obfuscation")
	}
	link.obf = o
	return o, link, clock
}

// coverDrive steps the obfuscation at every deadline until until, like run
// does with a real timer, and returns the deadlines it used.
func coverDrive(o *clientObfuscation, clock *coverTestClock, until time.Time) {
	for {
		next := o.step(clock.Now())
		if next.After(until) {
			clock.mu.Lock()
			clock.now = until
			clock.mu.Unlock()
			return
		}
		if !next.After(clock.Now()) {
			next = clock.Now().Add(time.Microsecond)
		}
		clock.mu.Lock()
		clock.now = next
		clock.mu.Unlock()
	}
}

func TestClientObfuscationOffIsNil(t *testing.T) {
	link := &coverFakeLink{clock: &coverTestClock{}}
	o := newClientObfuscation(cover.Off, nil, nil, link)
	if o != nil || o.ownsKeepalives() || o.holdData([]byte{1}) {
		t.Fatal("level 0 obfuscation is active")
	}
	o.sentData(100, coverTransportMessage(1, 100))
	o.receivedData(100, coverTransportMessage(1, 100))
	o.receivedCover(100)
	o.carrierUp(false)
	o.flowStarted(time.Millisecond)
	o.run(context.Background())
	if sent, received := o.coverBytes(); sent != 0 || received != 0 {
		t.Fatal("nil obfuscation counted cover")
	}
	for _, level := range []cover.Level{cover.Balanced, cover.Strong} {
		if !newClientObfuscation(level, nil, nil, link).ownsKeepalives() {
			t.Fatalf("level %d does not own keepalives", level)
		}
	}
}

func TestClientWireGuardKeeper(t *testing.T) {
	o, link, clock := coverSetup(t, cover.Balanced, nil, CarrierTCP, cover.Balanced, 1)
	start := clock.Now()
	coverDrive(o, clock, start.Add(10*time.Minute))
	link.mu.Lock()
	keepalives := append([]time.Time(nil), link.keepalives...)
	link.mu.Unlock()
	if len(keepalives) < 24 || len(keepalives) > 60 {
		t.Fatalf("%d keepalives in 10 min", len(keepalives))
	}
	previous := start
	for _, at := range keepalives {
		if gap := at.Sub(previous); gap < cover.WGKeepaliveMin || gap > cover.WGKeepaliveMax {
			t.Fatalf("keepalive after %v of silence", gap)
		}
		previous = at
	}

	// Traffic re-arms the keeper: no keepalive while messages flow.
	link.mu.Lock()
	link.keepalives = nil
	link.mu.Unlock()
	for range 120 {
		clock.advance(time.Second)
		o.sentData(200, coverTransportMessage(1, 200))
		o.step(clock.Now())
	}
	link.mu.Lock()
	if len(link.keepalives) != 0 {
		t.Fatalf("%d keepalives during traffic", len(link.keepalives))
	}
	link.mu.Unlock()
}

func TestClientPassiveKeepalive(t *testing.T) {
	o, link, clock := coverSetup(t, cover.Balanced, nil, CarrierTCP, cover.Balanced, 2)
	for i := range 30 {
		o.step(clock.Now())
		link.mu.Lock()
		link.keepalives = nil
		link.mu.Unlock()
		received := clock.advance(time.Second)
		o.receivedData(200, coverTransportMessage(byte(i), 200))
		if !o.passiveArmed.Load() {
			// The loop would be woken; it arms the passive deadline.
			select {
			case <-o.wake:
			default:
				t.Fatal("receive did not wake the loop")
			}
		}
		coverDrive(o, clock, received.Add(10*time.Second))
		link.mu.Lock()
		if len(link.keepalives) == 0 {
			t.Fatal("no passive keepalive")
		}
		if d := link.keepalives[0].Sub(received); d < cover.WGPassiveMin || d > cover.WGPassiveMax {
			t.Fatalf("passive keepalive after %v", d)
		}
		link.mu.Unlock()
	}
	// A send cancels it; a received keepalive does not arm it.
	coverDrive(o, clock, clock.Now().Add(30*time.Second))
	link.mu.Lock()
	link.keepalives = nil
	link.mu.Unlock()
	received := clock.Now()
	o.receivedData(200, coverTransportMessage(9, 200))
	o.step(clock.Now())
	clock.advance(time.Second)
	o.sentData(200, coverTransportMessage(9, 200))
	o.receivedData(32+coverOverhead, coverKeepaliveMessage())
	coverDrive(o, clock, received.Add(9500*time.Millisecond))
	link.mu.Lock()
	defer link.mu.Unlock()
	if len(link.keepalives) != 0 {
		t.Fatalf("passive keepalive after a send: %v", link.keepalives[0].Sub(received))
	}
}

func TestClientQUICKeeperOnlyOnHTTPS3(t *testing.T) {
	for _, kind := range []Carrier{CarrierHTTPS3, CarrierTCP, CarrierUDP} {
		o, link, clock := coverSetup(t, cover.Balanced, nil, kind, cover.Balanced, 3)
		start := clock.Now()
		coverDrive(o, clock, start.Add(5*time.Minute))
		link.mu.Lock()
		covers := append([]coverSent(nil), link.covers...)
		link.mu.Unlock()
		if kind != CarrierHTTPS3 {
			if len(covers) != 0 {
				t.Fatalf("%v carrier sent %d keeper covers", kind, len(covers))
			}
			continue
		}
		if len(covers) < 10 {
			t.Fatalf("HTTPS/3 sent %d keeper covers in 5 min", len(covers))
		}
		for _, c := range covers {
			if c.dataLen < 1 || c.dataLen > 120 || !bytes.Equal(c.body, []byte{0}) {
				t.Fatalf("keeper cover %+v", c)
			}
		}
		// Each keeper cover follows at least 4 s and at most 14 s (plus the
		// WireGuard keeper's own traffic) of silence.
		for i := 1; i < len(covers); i++ {
			if gap := covers[i].at.Sub(covers[i-1].at); gap < cover.QUICKeeperMin {
				t.Fatalf("keeper covers %v apart", gap)
			}
		}
		if sent, _ := o.coverBytes(); sent == 0 {
			t.Fatal("keeper cover not counted")
		}
	}
}

func TestClientDelayLineReleasesInOrder(t *testing.T) {
	clock := &coverTestClock{}
	link := &coverFakeLink{clock: clock, kind: CarrierHTTPS3, relay: cover.Strong, maxData: 1405}
	o := newClientObfuscation(cover.Strong, nil, nil, link)
	link.obf = o
	if o.holdData(coverTransportMessage(1, 100)) {
		t.Fatal("delay line held data before run")
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		o.run(ctx)
	}()
	for !o.running.Load() {
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	for i := range 100 {
		msg := coverTransportMessage(byte(i), 200)
		if !o.holdData(msg) {
			t.Fatal("level 2 did not hold data")
		}
		msg[5] = 0xee // The line keeps a copy.
	}
	for {
		link.mu.Lock()
		n := len(link.data)
		link.mu.Unlock()
		if n == 100 {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatalf("%d of 100 released", n)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	link.mu.Lock()
	defer link.mu.Unlock()
	for i, msg := range link.data {
		if !bytes.Equal(msg, coverTransportMessage(byte(i), 200)) {
			t.Fatalf("message %d out of order or modified", i)
		}
	}
	if o.holdData(coverTransportMessage(1, 100)) {
		t.Fatal("delay line held data after run")
	}
	// Balanced has no delay line.
	b, _, _ := coverSetup(t, cover.Balanced, nil, CarrierHTTPS3, cover.Balanced, 4)
	b.running.Store(true)
	if b.holdData(coverTransportMessage(1, 100)) {
		t.Fatal("level 1 held data")
	}
}

func TestClientConnectEpisodeLimits(t *testing.T) {
	state := cover.NewState()
	o, link, clock := coverSetup(t, cover.Balanced, state, CarrierHTTPS3, cover.Balanced, 5)
	o.carrierUp(false)
	scheduled := o.schedule.Len()
	if scheduled == 0 {
		t.Fatal("first carrier started no episode")
	}
	// The episode carries one downstream request; the first second paces
	// cover with random gaps of 1.5 to 4 ms, one at a time. (The keepers
	// are not paced; they stay quiet for at least 4 s.)
	start := clock.Now()
	coverDrive(o, clock, start.Add(cover.StartupPeriod))
	link.mu.Lock()
	covers := append([]coverSent(nil), link.covers...)
	link.mu.Unlock()
	if len(covers) < 2 {
		t.Fatalf("%d covers in the first second", len(covers))
	}
	requests := 0
	gaps := map[time.Duration]bool{}
	for i, c := range covers {
		if req, ok := cover.ParseRequest(c.body); ok {
			requests++
			if req.Count < 30 || req.Count > 200 || req.Mix != cover.MixLarge {
				t.Fatalf("request %+v", req)
			}
		}
		if i > 0 {
			gap := c.at.Sub(covers[i-1].at)
			if gap < cover.StartupGapMin {
				t.Fatalf("startup covers %v apart", gap)
			}
			gaps[gap] = true
		}
	}
	if len(covers) > 3 && len(gaps) < 2 {
		t.Fatalf("startup gaps form a comb: %v", gaps)
	}
	coverDrive(o, clock, start.Add(15*time.Second))
	link.mu.Lock()
	for _, c := range link.covers[len(covers):] {
		if _, ok := cover.ParseRequest(c.body); ok {
			requests++
		}
	}
	link.mu.Unlock()
	if requests != 1 {
		t.Fatalf("episode sent %d requests", requests)
	}

	// A reconnect, and a new tunnel of the same profile, within 5 min start
	// none.
	clock.advance(time.Minute)
	o.carrierUp(true)
	if o.schedule.Len() != 0 {
		t.Fatal("reconnect within 5 min started an episode")
	}
	o2, _, _ := coverSetup(t, cover.Balanced, state, CarrierHTTPS3, cover.Balanced, 6)
	o2.clock = func() time.Time { return clock.Now().Add(2 * time.Minute) }
	o2.carrierUp(false)
	if o2.schedule.Len() != 0 {
		t.Fatal("second tunnel of the profile started an episode within 5 min")
	}
	// After 5 min a reconnect starts one again.
	clock.advance(cover.ConnectEpisodeInterval)
	o.carrierUp(true)
	if o.schedule.Len() == 0 {
		t.Fatal("reconnect after 5 min started no episode")
	}
}

func TestClientOldRelayGetsGentleCover(t *testing.T) {
	o, link, clock := coverSetup(t, cover.Strong, nil, CarrierHTTPS3, cover.Off, 7)
	o.carrierUp(false)
	clock.advance(2 * time.Second) // Past the startup pacing.
	for range 5 {
		o.flowStarted(0)
	}
	clock.advance(10 * time.Second)
	link.sendData(coverTransportMessage(1, 1000)) // After idle: an episode.
	coverDrive(o, clock, clock.Now().Add(time.Minute))
	link.mu.Lock()
	defer link.mu.Unlock()
	if len(link.covers) < 10 {
		t.Fatalf("%d covers", len(link.covers))
	}
	perMillisecond := map[time.Time]int{}
	for _, c := range link.covers {
		if len(c.body) != 1 {
			t.Fatalf("request sent to an older relay: %x", c.body)
		}
		perMillisecond[c.at.Truncate(time.Millisecond)]++
	}
	for at, n := range perMillisecond {
		if n > cover.OldRelayMicroBurst {
			t.Fatalf("%d covers within 1 ms at %v", n, at)
		}
	}
}

func TestClientBudgetAcrossReconnects(t *testing.T) {
	state := cover.NewState()
	p := cover.Client(cover.Balanced, false, false)
	var real, sent, requested uint64
	clock := &coverTestClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	for i := range 20 {
		link := &coverFakeLink{clock: clock, kind: CarrierHTTPS3, relay: cover.Balanced, maxData: 1405, activity: clock.Now()}
		o := newClientObfuscationWith(cover.Balanced, state, nil, link, clock.Now, cover.SeededRand(uint64(100+i)))
		link.obf = o
		o.carrierUp(i > 0)
		for range 50 {
			clock.advance(3 * time.Second)
			msg := coverTransportMessage(1, 1000)
			o.sentData(1100, msg)
			real += 1100
			o.flowStarted(0)
			coverDrive(o, clock, clock.Now().Add(3*time.Second))
		}
		o.stop()
		link.mu.Lock()
		for _, c := range link.covers {
			if req, ok := cover.ParseRequest(c.body); ok {
				requested += uint64(req.Count) * cover.RequestCost
			}
		}
		link.mu.Unlock()
		s, _ := o.coverBytes()
		sent += s
	}
	// Keeper covers are exempt; they are at most one per 4 s per tunnel.
	keepers := uint64(20*150/4) * (120 + coverOverhead)
	if limit := p.Alpha*float64(real) + float64(p.C0) + float64(keepers); float64(sent+requested) > limit {
		t.Fatalf("cover %d + requested %d exceeds alpha*real + C0 + keepers = %.0f", sent, requested, limit)
	}
}

func TestClientCongestionSkipsCover(t *testing.T) {
	o, link, clock := coverSetup(t, cover.Balanced, nil, CarrierHTTPS3, cover.Balanced, 8)
	link.st = carrierStats{srtt: 200 * time.Millisecond, minRTT: 100 * time.Millisecond}
	o.carrierUp(false)
	scheduled := o.schedule.Len()
	coverDrive(o, clock, clock.Now().Add(15*time.Second))
	link.mu.Lock()
	defer link.mu.Unlock()
	for _, c := range link.covers {
		if c.dataLen > 120 {
			t.Fatalf("episode cover sent under congestion: %+v", c)
		}
	}
	if scheduled == 0 || o.schedule.Len() != 0 {
		t.Fatalf("%d scheduled, %d left", scheduled, o.schedule.Len())
	}
}

// TestIdleKeepers (the idle-keeper experiment, R4's review): with the switch on, a locally idle tunnel's keepers
// widen over a randomized ramp, after which the WireGuard keepalive is the single keeper. R4's probe: over many seeds
// and an idle hour, every WireGuard keepalive gap stays within the idle maximum (the relay evicts a session after a
// minute without WireGuard frames), the QUIC keeper's cover stops after the ramp, and the hour costs about 160
// keepalives. Off, nothing changes. The first inner packet returns today's ranges at once.
func TestIdleKeepers(t *testing.T) {
	if cover.IdleKeeperMax+4*time.Second > defaultHealth.quicIdle {
		t.Fatalf("idle keeper max %v too close to the QUIC idle timeout %v", cover.IdleKeeperMax, defaultHealth.quicIdle)
	}
	idleHour := func(on bool, seed uint64) (o *clientObfuscation, link *coverFakeLink, start time.Time) {
		EnableIdleKeepers(on)
		t.Cleanup(func() { EnableIdleKeepers(false) })
		o, link, clock := coverSetup(t, cover.Balanced, nil, CarrierHTTPS3, cover.Balanced, seed)
		link.mu.Lock()
		link.idle = true
		link.mu.Unlock()
		start = clock.Now()
		coverDrive(o, clock, start.Add(time.Hour))
		return o, link, start
	}
	var rampEnds []time.Duration
	totalOn, totalOff := 0, 0
	for seed := uint64(1); seed <= 20; seed++ {
		o, link, start := idleHour(true, seed)
		link.mu.Lock()
		keepalives := append([]time.Time(nil), link.keepalives...)
		covers := append([]coverSent(nil), link.covers...)
		link.mu.Unlock()
		prev := start
		for _, at := range keepalives {
			if gap := at.Sub(prev); gap > cover.IdleKeeperMax+time.Millisecond {
				t.Fatalf("seed %d: a WireGuard keepalive gap of %v (relay idle timeout 60 s)", seed, gap)
			}
			prev = at
		}
		if end := start.Add(time.Hour).Sub(prev); end > cover.IdleKeeperMax+time.Millisecond {
			t.Fatalf("seed %d: %v without a keepalive at the end", seed, end)
		}
		o.mu.Lock()
		ramp, quicOff := o.ramp, o.quicOff
		o.mu.Unlock()
		if !quicOff || ramp < o.rampMin || ramp > o.rampMax {
			t.Fatalf("seed %d: ramp %v, QUIC keeper off %v", seed, ramp, quicOff)
		}
		rampEnds = append(rampEnds, ramp)
		for _, c := range covers {
			if c.at.After(start.Add(ramp + time.Second)) {
				t.Fatalf("seed %d: a QUIC keeper cover %v into the idle hour, after the %v ramp", seed, c.at.Sub(start), ramp)
			}
		}
		totalOn += len(keepalives) + len(covers)
		_, offLink, _ := idleHour(false, seed)
		offLink.mu.Lock()
		totalOff += len(offLink.keepalives) + len(offLink.covers)
		offLink.mu.Unlock()
	}
	t.Logf("keeper sends per idle hour: off %d, on %d (mean of 20 seeds)", totalOff/20, totalOn/20)
	if perHour := totalOn / 20; perHour > 200 || perHour < 120 {
		t.Fatalf("%d keeper sends per idle hour with the switch on, want about 160", perHour)
	}
	// The onset is no fixed timer: the ramps differ across seeds.
	slices.Sort(rampEnds)
	if rampEnds[len(rampEnds)-1]-rampEnds[0] < 30*time.Second {
		t.Fatalf("ramps %v..%v: too alike", rampEnds[0], rampEnds[len(rampEnds)-1])
	}

	// The return: inner data mid-hour ends the ramp and redraws today's ranges at once.
	EnableIdleKeepers(true)
	o, link, clock := coverSetup(t, cover.Balanced, nil, CarrierHTTPS3, cover.Balanced, 8)
	link.mu.Lock()
	link.idle = true
	link.mu.Unlock()
	coverDrive(o, clock, clock.Now().Add(5*time.Minute))
	if !o.stretched.Load() {
		t.Fatal("not stretched after 5 idle minutes")
	}
	link.mu.Lock()
	link.idle = false
	link.covers, link.keepalives = nil, nil
	link.mu.Unlock()
	o.sentData(200, coverTransportMessage(1, 200))
	select {
	case <-o.wake:
	default:
		t.Fatal("inner data did not wake the loop")
	}
	o.mu.Lock()
	if o.stretched.Load() || o.quicOff || o.quicDelay > cover.QUICKeeperMax || o.wgDelay > cover.WGKeepaliveMax {
		t.Fatalf("after inner data: stretched %v, QUIC off %v, delays %v / %v", o.stretched.Load(), o.quicOff, o.quicDelay, o.wgDelay)
	}
	o.mu.Unlock()
	data := clock.Now()
	coverDrive(o, clock, data.Add(cover.QUICKeeperMax+time.Second))
	link.mu.Lock()
	n := len(link.covers)
	link.mu.Unlock()
	if n == 0 {
		t.Fatalf("no QUIC keeper within %v of inner data", cover.QUICKeeperMax)
	}
}

// TestAlignedKeeper (option a): the health monitor gets a channel only while the idle keepers are past their ramp,
// and it is signalled when the single keeper sends; with the switch off, or before the ramp ends, it is nil.
func TestAlignedKeeper(t *testing.T) {
	var none *clientObfuscation
	if none.alignedKeeper() != nil {
		t.Fatal("a nil obfuscation aligned")
	}
	for _, on := range []bool{false, true} {
		EnableIdleKeepers(on)
		o, link, clock := coverSetup(t, cover.Balanced, nil, CarrierHTTPS3, cover.Balanced, 11)
		o.rampMin, o.rampMax = time.Second, 2*time.Second
		if o.alignedKeeper() != nil {
			t.Fatalf("switch %v: aligned before idle", on)
		}
		link.mu.Lock()
		link.idle = true
		link.mu.Unlock()
		coverDrive(o, clock, clock.Now().Add(time.Minute))
		fired := o.alignedKeeper()
		if !on {
			if fired != nil {
				t.Fatal("aligned with the switch off")
			}
			continue
		}
		if fired == nil {
			t.Fatal("not aligned a minute into idle with a 2 s ramp")
		}
		link.mu.Lock()
		n := len(link.keepalives)
		link.mu.Unlock()
		coverDrive(o, clock, clock.Now().Add(cover.IdleKeeperMax+time.Millisecond))
		link.mu.Lock()
		sent := len(link.keepalives) > n
		link.mu.Unlock()
		select {
		case <-fired:
			if !sent {
				t.Fatal("signalled without a keepalive")
			}
		default:
			t.Fatal("the keeper's keepalive did not signal the monitor")
		}
		// Inner data ends the alignment and releases a probe already waiting (review: it waited up to 27 s).
		waiting := o.alignedKeeper()
		link.mu.Lock()
		link.idle = false
		link.mu.Unlock()
		o.sentData(200, coverTransportMessage(1, 200))
		select {
		case <-waiting:
		default:
			t.Fatal("inner data did not release the waiting probe")
		}
		if o.alignedKeeper() != nil {
			t.Fatal("still aligned after inner data")
		}
	}
	EnableIdleKeepers(false)
}

// TestRekeyKeepsIdleRamp (R4): WireGuard handshake messages (wireguard-go's ~120 s rekey) do not end the idle ramp;
// only inner transport data with content does.
func TestRekeyKeepsIdleRamp(t *testing.T) {
	EnableIdleKeepers(true)
	defer EnableIdleKeepers(false)
	o, link, clock := coverSetup(t, cover.Balanced, nil, CarrierHTTPS3, cover.Balanced, 12)
	o.rampMin, o.rampMax = time.Second, 2*time.Second
	link.mu.Lock()
	link.idle = true
	link.mu.Unlock()
	coverDrive(o, clock, clock.Now().Add(time.Minute))
	if !o.stretched.Load() || o.ramps.Load() != 1 {
		t.Fatalf("stretched %v after %d ramps", o.stretched.Load(), o.ramps.Load())
	}
	initiation := make([]byte, wgInitiationSize)
	initiation[0] = 1
	response := make([]byte, 92)
	response[0] = 2
	o.sentData(len(initiation)+coverOverhead, initiation)
	o.receivedData(len(response)+coverOverhead, response)
	if !o.stretched.Load() {
		t.Fatal("a rekey ended the idle ramp")
	}
	o.receivedData(200, coverTransportMessage(1, 200))
	if o.stretched.Load() {
		t.Fatal("inner transport data did not end the ramp")
	}
}
