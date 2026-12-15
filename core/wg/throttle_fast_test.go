package wg

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

// slots builds a ring of n equal samples at an 80 ms path.
func slots(n int, s fastSample) []fastSample {
	if s.minRTT == 0 {
		s.srtt, s.minRTT = 85*time.Millisecond, 80*time.Millisecond
	}
	s.elapsed = 500 * time.Millisecond
	ring := make([]fastSample, n)
	for i := range ring {
		ring[i] = s
	}
	return ring
}

func TestFastSignature(t *testing.T) {
	p, h := fastDefaults, defaultHealth
	cases := []struct {
		name string
		ring []fastSample
		want bool
	}{
		{"policed download, a sender that does not halve", slots(6, fastSample{received: 80, missing: 20, sent: 30}), true},
		{"policed upload", slots(6, fastSample{sent: 80, lost: 20, received: 30}), true},
		{"10 % random loss at the line rate", slots(6, fastSample{received: 900, missing: 100, sent: 300}), false},
		{"10 % random loss on the upload", slots(6, fastSample{sent: 900, lost: 100, received: 300}), false},
		{"a quarter lost (a policer just under the offered rate)", slots(6, fastSample{received: 150, missing: 50, sent: 60}), true},
		{"3 % random loss at the line rate", slots(6, fastSample{received: 970, missing: 30, sent: 300}), false},
		{"1 % random loss", slots(6, fastSample{received: 990, missing: 10, sent: 300}), false},
		{"clean", slots(6, fastSample{received: 1000, sent: 300}), false},
		{"too few packets", slots(6, fastSample{received: 8, missing: 2}), false},
		{"too short a history", slots(5, fastSample{received: 80, missing: 20}), false},
		{"heavy loss, too few packets over the horizon", slots(6, fastSample{received: 32, missing: 8}), false},
		{"half of every slot lost for 1.5 s only (one burst: the short rule needs the whole horizon)", slots(3, fastSample{received: 43, missing: 43, sent: 30}), false},
		{"the short rule: light loss from the start, half of every slot lost in the last 1.5 s, too few packets for the heavy rule",
			append(slots(3, fastSample{received: 30, missing: 3}), slots(3, fastSample{received: 30, missing: 30})...), true},
		{"one 1.5 s burst after a clean start (Wi-Fi interference, a roam on the same gateway)",
			append(slots(3, fastSample{received: 100, sent: 30}), slots(3, fastSample{received: 43, missing: 43, sent: 30})...), false},
		{"half of every slot lost for 1 s only", slots(2, fastSample{received: 43, missing: 43, sent: 30}), false},
		{"half lost, a handful of packets", slots(3, fastSample{received: 5, missing: 5}), false},
		{"half of the upload lost for 1.5 s only", slots(3, fastSample{sent: 60, lost: 30, received: 30}), false},
		{"the short rule on the upload", append(slots(3, fastSample{sent: 30, lost: 3, received: 30}), slots(3, fastSample{sent: 30, lost: 30, received: 30})...), true},
		{"half lost behind a standing queue", slots(3, fastSample{received: 43, missing: 43, srtt: 400 * time.Millisecond, minRTT: 80 * time.Millisecond}), false},
		{"heavy loss behind a standing queue (a slow or bloated line)", slots(6, fastSample{received: 80, missing: 20, srtt: 400 * time.Millisecond, minRTT: 80 * time.Millisecond}), false},
		{"no RTT sample", slots(6, fastSample{received: 80, missing: 20, srtt: 1, minRTT: -1}), false},
	}
	// One burst (a slow-start overshoot, a handover) and nothing after it is not persistent.
	burst := slots(6, fastSample{received: 500, sent: 100})
	burst[0].missing = 2000
	cases = append(cases, struct {
		name string
		ring []fastSample
		want bool
	}{"one loss burst", burst, false})
	// The burst followed by Reno-like 3 % stays below the heavy threshold once the burst leaves the horizon.
	reno := slots(6, fastSample{received: 97, missing: 3, sent: 40})
	cases = append(cases, struct {
		name string
		ring []fastSample
		want bool
	}{"steady 3 % at a low rate", reno, false})
	for _, c := range cases {
		if got := p.signature(c.ring, h); got != c.want {
			t.Errorf("%s: signature %v, want %v", c.name, got, c.want)
		}
	}
	// Only the latest horizon counts.
	old := append(slots(6, fastSample{received: 80, missing: 20}), slots(6, fastSample{received: 100})...)
	if p.signature(old, h) {
		t.Error("loss older than the horizon made a signature")
	}
	// The short rule needs its slots in a row, the latest ones.
	gap := slots(3, fastSample{received: 43, missing: 43})
	gap[1].missing = 0
	if p.signature(gap, h) {
		t.Error("two heavy slots around a clean one made a signature")
	}
}

func TestFastRate(t *testing.T) {
	ring := slots(4, fastSample{bytes: 50_000})
	if r := fastRate(ring); r != 100_000 {
		t.Fatalf("rate %v, want 100000 bytes/s", r)
	}
	if fastRate(nil) != 0 {
		t.Fatal("an empty ring has a rate")
	}
}

// fastTestManager is a manager on the fake carriers whose slow path cannot act within the test (an hour's dwell),
// with the fast path on for it alone and its durations shortened.
func fastTestManager(t *testing.T, on bool) (*carrierManager, *failoverDialers) {
	t.Helper()
	d := newFailoverDialers(t)
	d.set(CarrierHTTPS3, failoverBehavior{migratable: true})
	health := throttleHealth()
	health.switchDwell = time.Hour
	m := failoverManager(t, d, health)
	m.fastOverride = on
	m.fast = fastParams{slot: 20 * time.Millisecond, horizon: 6, minPackets: 150, loss: 0.08, dwell: 100 * time.Millisecond, trial: 300 * time.Millisecond,
		strongSlots: 3, strongLoss: 0.30, strongPackets: 30}
	runSupervisor(t, m)
	return m, d
}

// policedDownload is a QUIC tick with a fifth of the relay's packets missing and no queue.
func policedDownload(bytes uint64) pathTick {
	tick := clean(bytes)
	tick.received, tick.missing = 40, 10
	return tick
}

// A policer signature with a TCP three times as fast: the fast path runs the A/B at once, without the dwell, the
// windows or a new source port, and TCP stays under the controller's own verdict.
func TestCarrierFastThrottleTrial(t *testing.T) {
	m, d := fastTestManager(t, true)
	before := FastThrottleRemedies()
	drivePath(t, m, byKind(policedDownload(10_000), clean(30_000)))
	waitFor(t, 10*time.Second, "a TCP better verdict", func() bool {
		kind, _ := verdictOf(m)
		return kind == verdictTCPBetter
	})
	if m.carrier() != CarrierTCP || m.fallbacks.Load() != 1 || !m.caches.memory.impaired(netpath.Hint{}.Key()) {
		t.Fatalf("carrier %v, fallbacks %d, impaired %v", m.carrier(), m.fallbacks.Load(), m.caches.memory.impaired(netpath.Hint{}.Key()))
	}
	if m.migrations.Load() != 0 {
		t.Fatalf("%d source-port changes on the fast path", m.migrations.Load())
	}
	if n := d.count(CarrierTCP); n != 1 {
		t.Fatalf("TCP dialed %d times", n)
	}
	if FastThrottleRemedies() != before+1 {
		t.Fatalf("fast remedies %d, want %d", FastThrottleRemedies(), before+1)
	}
	time.Sleep(500 * time.Millisecond)
	if m.carrier() != CarrierTCP || d.count(CarrierHTTPS3) != 1 {
		t.Fatalf("carrier %v after the verdict; QUIC dialed %d times", m.carrier(), d.count(CarrierHTTPS3))
	}
}

// The same signature where TCP is no faster (a slow line with a shallow queue): one short A/B, back to QUIC with a
// TCP no better verdict, and no second A/B while the verdict lives.
func TestCarrierFastThrottleTCPNoBetter(t *testing.T) {
	m, d := fastTestManager(t, true)
	drivePath(t, m, byKind(policedDownload(10_000), clean(10_000)))
	waitFor(t, 10*time.Second, "a TCP no better verdict", func() bool {
		kind, _ := verdictOf(m)
		return kind == verdictTCPNoBetter
	})
	waitFor(t, 5*time.Second, "the return to QUIC", func() bool { return m.carrier() == CarrierHTTPS3 })
	time.Sleep(time.Second) // many horizons of the same signature
	if n := d.count(CarrierTCP); n != 1 {
		t.Fatalf("TCP dialed %d times, want one A/B", n)
	}
	if m.carrier() != CarrierHTTPS3 || m.caches.memory.impaired(netpath.Hint{}.Key()) {
		t.Fatalf("carrier %v, impaired %v", m.carrier(), m.caches.memory.impaired(netpath.Hint{}.Key()))
	}
}

// Random loss of 3 %, a single burst, and heavy loss behind a queue are not signatures: the fast path does nothing.
func TestCarrierFastThrottleNoFalseTrial(t *testing.T) {
	random := clean(10_000)
	random.received, random.missing = 97, 3
	queued := policedDownload(10_000)
	queued.srtt, queued.minRTT = 300*time.Millisecond, 20*time.Millisecond
	for name, tick := range map[string]pathTick{"3 % random loss": random, "loss behind a queue": queued, "clean": clean(10_000)} {
		t.Run(name, func(t *testing.T) {
			m, d := fastTestManager(t, true)
			drivePath(t, m, byKind(tick, clean(30_000)))
			time.Sleep(1500 * time.Millisecond)
			if m.carrier() != CarrierHTTPS3 || d.count(CarrierTCP) != 0 {
				t.Fatalf("carrier %v, TCP dialed %d times", m.carrier(), d.count(CarrierTCP))
			}
		})
	}
}

// Off (the lab's CUVEN_LAB_OFF=throttle-fast; built in and on by default: TestThrottleStreamArmBuiltIn), a policer
// signature changes nothing: the controller's own windows and dwell decide.
func TestCarrierFastThrottleOff(t *testing.T) {
	EnableFastThrottle(false)
	t.Cleanup(func() { EnableFastThrottle(true) })
	m, d := fastTestManager(t, false)
	drivePath(t, m, byKind(policedDownload(10_000), clean(30_000)))
	time.Sleep(1500 * time.Millisecond)
	if m.carrier() != CarrierHTTPS3 || d.count(CarrierTCP) != 0 {
		t.Fatalf("carrier %v, TCP dialed %d times with the fast path off", m.carrier(), d.count(CarrierTCP))
	}
}

// A move to TCP whose dial fails (a reset or a timeout, not a rejection) holds the fast path off on that network: the
// verdict in force does not make it dial TCP again every fastDwell (review R20: 19 dials in 2 s before the fix).
func TestCarrierFastThrottleFailedMoveBacksOff(t *testing.T) {
	m, d := fastTestManager(t, true)
	d.set(CarrierTCP, failoverBehavior{fail: true})
	m.caches.memory.recordVerdict(netpath.Hint{}.Key(), verdictTCPBetter, time.Now(), time.Hour, time.Hour)
	before := FastThrottleRemedies()
	drivePath(t, m, byKind(policedDownload(10_000), clean(30_000)))
	waitFor(t, 5*time.Second, "a TCP dial", func() bool { return d.count(CarrierTCP) >= 1 })
	time.Sleep(2 * time.Second)
	if n := d.count(CarrierTCP); n != 1 {
		t.Fatalf("TCP dialed %d times after a failed move, want 1 (the fast path backs off)", n)
	}
	if m.carrier() != CarrierHTTPS3 {
		t.Fatalf("carrier %v, want HTTP/3 (the TCP dial fails)", m.carrier())
	}
	if FastThrottleRemedies() != before {
		t.Fatalf("a failed move counted as a remedy: %d, want %d", FastThrottleRemedies(), before)
	}
}

// The fast path keeps the dwell after a carrier change: no A/B inside it.
func TestCarrierFastThrottleDwell(t *testing.T) {
	d := newFailoverDialers(t)
	health := throttleHealth()
	health.switchDwell = time.Hour
	m := failoverManager(t, d, health)
	m.fastOverride = true
	m.fast = fastParams{slot: 20 * time.Millisecond, horizon: 6, minPackets: 150, loss: 0.08, dwell: time.Hour, trial: 300 * time.Millisecond}
	runSupervisor(t, m)
	drivePath(t, m, byKind(policedDownload(10_000), clean(30_000)))
	time.Sleep(time.Second)
	if m.carrier() != CarrierHTTPS3 || d.count(CarrierTCP) != 0 {
		t.Fatalf("carrier %v, TCP dialed %d times inside the dwell", m.carrier(), d.count(CarrierTCP))
	}
}

// A terminated connection's traffic arms a throttle window only with a switch on.
func TestThrottleStreamArm(t *testing.T) {
	EnableThrottleStreamArm(false) // built in (on): this test starts from off
	EnableFastThrottle(false)      // built in (on), and it arms too: off as well
	t.Cleanup(func() { EnableThrottleStreamArm(true); EnableFastThrottle(true) })
	d := newFailoverDialers(t)
	m := failoverManager(t, d, throttleHealth())
	armed := func() bool {
		select {
		case <-m.throttle:
			return true
		default:
			return false
		}
	}
	m.noteStreamActivity()
	if armed() || m.sendSeen.Load() {
		t.Fatal("stream traffic armed a window with the switches off")
	}
	EnableThrottleStreamArm(true)
	m.noteStreamActivity()
	if !armed() {
		t.Fatal("stream traffic did not arm a window")
	}
	m.noteStreamActivity()
	if armed() {
		t.Fatal("armed twice for one window")
	}
	EnableThrottleStreamArm(false)
	m.sendSeen.Store(false)
	m.fastOverride = true
	m.noteStreamActivity()
	if !armed() {
		t.Fatal("the fast path does not include the arming")
	}
}

// TestThrottleStreamArmBuiltIn: the arming is a built-in default (a tunnel carrying only TCP 加速 streams must close
// throttle windows as one carrying WireGuard data does), the lab's kill-switch turns it off by name, and so is the
// fast path (built in since the R20 integration), each turned off by its own name.
func TestThrottleStreamArmBuiltIn(t *testing.T) {
	t.Cleanup(func() { applyBuiltins("") })
	applyBuiltins("")
	if !throttleStreamArm.Load() {
		t.Fatal("stream arming is not on by default")
	}
	if !throttleFast.Load() {
		t.Fatal("the fast throttle path is not on by default")
	}
	if LabSwitches()["wg.throttle-arm"] != "true" || LabSwitches()["wg.throttle-fast"] != "true" {
		t.Fatalf("lab switch report: %v", LabSwitches())
	}
	applyBuiltins("throttle-arm")
	if throttleStreamArm.Load() {
		t.Fatal("CUVEN_LAB_OFF=throttle-arm left the arming on")
	}
	if !throttleFast.Load() {
		t.Fatal("CUVEN_LAB_OFF=throttle-arm turned the fast path off too")
	}
	applyBuiltins("throttle-fast")
	if throttleFast.Load() {
		t.Fatal("CUVEN_LAB_OFF=throttle-fast left the fast path on")
	}
	if !throttleStreamArm.Load() {
		t.Fatal("CUVEN_LAB_OFF=throttle-fast turned the arming off too")
	}
}

// TestTermConnArmsThrottleWindow: with the defaults, the callback TCP 加速 gives each terminated connection arms a
// throttle window, once per window. (On the base before this fix a stream's reads and writes reached nothing.)
func TestTermConnArmsThrottleWindow(t *testing.T) {
	applyBuiltins("")
	d := newFailoverDialers(t)
	m := failoverManager(t, d, throttleHealth())
	active := (&tcpTerm{mgr: m}).streamActive()
	if active == nil {
		t.Fatal("no callback for a terminated connection")
	}
	c := &termConn{active: active}
	c.active()
	select {
	case <-m.throttle:
	default:
		t.Fatal("a terminated connection's traffic armed no throttle window")
	}
	if (&tcpTerm{}).streamActive() != nil {
		t.Fatal("a callback without a manager")
	}
}

// TestFastSignatureNotOnRandomLoss is the false-move guard: independent random loss of 3, 5 and 10 %, in either
// direction, at packet rates from a trickle to the line rate, never makes a policer signature, over 20,000 sampler
// slots per case (about 2.8 hours of traffic each). A signature starts a TCP A/B, and on a random-loss path TCP is
// the worse carrier, so a false one costs the user a trial's worth of goodput.
func TestFastSignatureNotOnRandomLoss(t *testing.T) {
	p, h := fastDefaults, defaultHealth
	r := rand.New(rand.NewPCG(18, 20))
	draw := func(n int, loss float64) (lost uint64) {
		for range n {
			if r.Float64() < loss {
				lost++
			}
		}
		return lost
	}
	for _, loss := range []float64{0.03, 0.05, 0.10} {
		for _, perSlot := range []int{8, 30, 60, 150, 500, 1700} {
			for _, up := range []bool{false, true} {
				var ring []fastSample
				for slot := range 20_000 {
					s := fastSample{srtt: 85 * time.Millisecond, minRTT: 80 * time.Millisecond, elapsed: p.slot}
					l := draw(perSlot, loss)
					if up {
						s.sent, s.lost, s.received = uint64(perSlot), l, uint64(perSlot/3)
					} else {
						s.received, s.missing, s.sent = uint64(perSlot)-l, l, uint64(perSlot/3)
					}
					if ring = append(ring, s); len(ring) > p.horizon {
						ring = ring[1:]
					}
					if p.signature(ring, h) {
						t.Fatalf("%.0f %% random loss, %d packets a slot, upload %v: a signature at slot %d", loss*100, perSlot, up, slot)
					}
				}
			}
		}
	}
}
