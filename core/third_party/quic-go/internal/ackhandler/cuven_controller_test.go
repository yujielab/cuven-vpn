package ackhandler

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	qcc "github.com/quic-go/quic-go/congestion"
	icc "github.com/quic-go/quic-go/internal/congestion"
	"github.com/quic-go/quic-go/internal/congestion/bbr"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

// ccOp is one step of a recorded trace: send n packets, receive an ACK of
// [lo, hi] (with an ECN CE increase), or let the loss detection timer fire.
type ccOp struct {
	kind   int // 0 send, 1 ack, 2 timeout, 3 a late ACK of an earlier gap (spurious loss), 4 a PTO probe abandoning the oldest packet
	n      int
	lo, hi protocol.PacketNumber
	ecnCE  bool
	ackElc bool
	wait   time.Duration
}

// recordTrace draws a trace from seed: bursts of sends, ACKs of ranges with
// gaps (losses), some ECN CE increases, and loss timer firings.
func recordTrace(seed uint64, steps int) []ccOp { return recordTraceWith(seed, steps, false) }

// recordTraceWith is recordTrace, with PTO probes that abandon the oldest packet (QueueProbePacket) when probes.
func recordTraceWith(seed uint64, steps int, probes bool) []ccOp {
	rng := rand.New(rand.NewPCG(seed, seed))
	var ops []ccOp
	next, acked := protocol.PacketNumber(1), protocol.PacketNumber(0)
	var gaps []protocol.PacketNumber
	rising := seed%2 == 0 // the RTT grows step by step (a filling queue): hybrid slow start exits
	for step := range steps {
		switch r := rng.IntN(10); {
		case r < 5:
			n := 1 + rng.IntN(12)
			ops = append(ops, ccOp{kind: 0, n: n, ackElc: rng.IntN(8) != 0, wait: time.Duration(rng.IntN(3000)) * time.Microsecond})
			next += protocol.PacketNumber(n)
		case r < 9:
			if acked+1 >= next {
				continue
			}
			lo := acked + 1 + protocol.PacketNumber(rng.IntN(3)) // a gap: losses by threshold, eventually
			if rising {
				lo = acked + 1 // no loss: slow start ends by the RTT only
			}
			for g := acked + 1; g < lo; g++ {
				gaps = append(gaps, g)
			}
			hi := lo + protocol.PacketNumber(rng.IntN(16))
			if hi >= next {
				hi = next - 1
			}
			if lo > hi {
				continue
			}
			wait := time.Duration(5+rng.IntN(60)) * time.Millisecond
			if rising {
				wait = 20*time.Millisecond + time.Duration(step)*300*time.Microsecond
			}
			ops = append(ops, ccOp{kind: 1, lo: lo, hi: hi, ecnCE: rng.IntN(12) == 0, wait: wait})
			acked = hi
		case r == 9 && len(gaps) > 0 && rng.IntN(2) == 0:
			g := gaps[rng.IntN(len(gaps))]
			ops = append(ops, ccOp{kind: 3, lo: g, hi: acked, wait: time.Millisecond})
		case probes && rng.IntN(3) == 0:
			ops = append(ops, ccOp{kind: 4})
		default:
			ops = append(ops, ccOp{kind: 2})
		}
	}
	return ops
}

// switchableECN reports ECN CE when told to.
type switchableECN struct {
	ecnHandler
	ce    bool
	fired int // CE increases reported
}

func (e *switchableECN) HandleNewlyAcked([]packetWithPacketNumber, int64, int64, int64) bool {
	ce := e.ce
	e.ce = false
	if ce {
		e.fired++
	}
	return ce
}
func (*switchableECN) SentPacket(monotime.Time, protocol.PacketNumber, protocol.ECN) {}
func (*switchableECN) LostPacket(protocol.PacketNumber)                              {}
func (*switchableECN) Mode() protocol.ECN                                            { return protocol.ECNNon }

type ccRun struct {
	h   *sentPacketHandler
	ecn *switchableECN
}

func newCCRun(useBBR bool) ccRun {
	var stats utils.ConnectionStats
	h := NewSentPacketHandler(0, 1252, utils.NewRTTStats(), &stats, false, false,
		func(protocol.PacketNumber) {}, protocol.PerspectiveClient, nil, utils.DefaultLogger, useBBR).(*sentPacketHandler)
	e := &switchableECN{}
	h.ecnTracker = e
	// The trace numbers its packets itself, from 1. A 1-RTT PTO skips the
	// generator's next number (at random, as the generator skips too): far
	// above the trace's, so no ACK of the trace ever names it.
	h.pns = newPacketNumberGenerator(1<<40, skipPacketInitialPeriod, skipPacketMaxPeriod)
	return ccRun{h: h, ecn: e}
}

// replay runs ops on r from t0 and calls check after every step.
func replay(t *testing.T, r ccRun, t0 monotime.Time, ops []ccOp, check func(step int, now monotime.Time)) {
	now := t0
	pn := protocol.PacketNumber(1)
	for i, op := range ops {
		switch op.kind {
		case 0:
			for range op.n {
				var frames []Frame
				if op.ackElc {
					frames = []Frame{{Frame: &wire.PingFrame{}}}
				}
				r.h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, frames, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
				pn++
			}
			now = now.Add(op.wait)
		case 1:
			now = now.Add(op.wait)
			r.ecn.ce = op.ecnCE
			ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: op.lo, Largest: op.hi}}}
			if _, err := r.h.ReceivedAck(ack, protocol.Encryption1RTT, now); err != nil {
				t.Fatalf("step %d: %v", i, err)
			}
		case 3:
			// The largest acknowledged again, and a packet below it that an
			// earlier ACK skipped (declared lost by now, or not).
			now = now.Add(op.wait)
			ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: op.hi, Largest: op.hi}, {Smallest: op.lo, Largest: op.lo}}}
			if op.lo >= op.hi {
				break
			}
			if _, err := r.h.ReceivedAck(ack, protocol.Encryption1RTT, now); err != nil {
				t.Fatalf("step %d: %v", i, err)
			}
		case 4:
			r.h.QueueProbePacket(protocol.PacketNumberSpaceAppData)
		case 2:
			if at := r.h.GetLossDetectionTimeout(); !at.IsZero() {
				now = at
				if err := r.h.OnLossDetectionTimeout(now); err != nil {
					t.Fatalf("step %d: %v", i, err)
				}
			}
		}
		check(i, now)
	}
}

// Cuven: patch 19's conformance. NewReno and BBRv1 run through the public
// Controller interface (adapter and built-in) are bit-identical to the senders
// the ack handler runs directly, on recorded traces of sends, partial ACKs
// with losses, ECN CE marks and loss/PTO timers: same window, send mode,
// pacing time and budget, and bytes in flight after every step.
func TestControllerConformance(t *testing.T) {
	// BBR draws a random gain-cycle offset: the same for both runs.
	randInt31n := bbr.RandInt31n
	bbr.RandInt31n = func(n int32) int32 { return 3 % n }
	t.Cleanup(func() { bbr.RandInt31n = randInt31n })
	for _, useBBR := range []bool{false, true} {
		for seed := uint64(1); seed <= 20; seed++ {
			// With PTO probes abandoning the oldest packet: the built-ins skip what the senders run directly never hear.
			ops := recordTraceWith(seed, 400, true)
			t0 := monotime.Now()
			direct, viaController := newCCRun(useBBR), newCCRun(useBBR)
			for _, r := range []ccRun{direct, viaController} {
				r.h.DropPackets(protocol.EncryptionInitial, t0)
				r.h.DropPackets(protocol.EncryptionHandshake, t0)
			}
			if useBBR {
				// The direct BBR starts at t0 too (the built-in starts at its Start time).
				s := bbr.NewBbrSender(fixedClock(t0), 1252, bbr.ProfileStandard)
				s.SetRTTStatsProvider(direct.h.rttStats)
				direct.h.congestion = s
				viaController.h.SetCongestionControl(qcc.BBRv1(), t0)
			} else {
				viaController.h.SetCongestionControl(qcc.NewReno(), t0)
			}
			type obs struct {
				cwnd, inFlight protocol.ByteCount
				mode           SendMode
				until          monotime.Time
				budget         bool
			}
			var want []obs
			observe := func(h *sentPacketHandler, now monotime.Time) obs {
				return obs{h.congestion.GetCongestionWindow(), h.bytesInFlight, h.SendMode(now), h.congestion.TimeUntilSend(), h.congestion.HasPacingBudget(now)}
			}
			replay(t, direct, t0, ops, func(_ int, now monotime.Time) { want = append(want, observe(direct.h, now)) })
			replay(t, viaController, t0, ops, func(step int, now monotime.Time) {
				if got := observe(viaController.h, now); got != want[step] {
					t.Fatalf("BBR %v, seed %d, step %d (%+v): through the Controller %+v, direct %+v", useBBR, seed, step, ops[step], got, want[step])
				}
			})
			if viaController.h.connStats.CCFallbacks.Load() != 0 {
				t.Fatal("a built-in controller fell back")
			}
		}
	}
}

type fixedClock monotime.Time

func (c fixedClock) Now() monotime.Time { return monotime.Time(c) }

// badController violates one invariant once armed.
type badController struct {
	qcc.Controller
	armed bool
	how   string
}

func (b *badController) OnPacketSent(p qcc.SentPacket) {
	b.Controller.OnPacketSent(p)
	if b.armed && b.how == "panic" {
		panic("controller bug")
	}
}
func (b *badController) Window() int {
	if b.armed && b.how == "zero window" {
		return 0
	}
	return b.Controller.Window()
}
func (b *badController) PacingRate() float64 {
	if b.armed && b.how == "NaN rate" {
		return math.NaN()
	}
	if b.armed && b.how == "Inf rate" {
		return math.Inf(1)
	}
	return b.Controller.PacingRate()
}

// The invariant guard: a controller that panics, reports a zero window or a
// NaN pacing rate is replaced by NewReno, and CCFallbacks counts it; the
// connection keeps sending.
func TestControllerGuard(t *testing.T) {
	for _, how := range []string{"panic", "zero window", "NaN rate", "Inf rate"} {
		r := newCCRun(false)
		t0 := monotime.Now()
		r.h.DropPackets(protocol.EncryptionInitial, t0)
		r.h.DropPackets(protocol.EncryptionHandshake, t0)
		bad := &badController{Controller: qcc.NewReno(), how: how}
		r.h.SetCongestionControl(bad, t0)
		ops := recordTrace(7, 100)
		replay(t, r, t0, ops, func(step int, _ monotime.Time) {
			if step < 50 && r.h.connStats.CCFallbacks.Load() != 0 {
				t.Fatalf("%s: fell back before the fault", how)
			}
			if step == 49 {
				bad.armed = true // from the next step on
			}
		})
		if r.h.connStats.CCFallbacks.Load() != 1 {
			t.Fatalf("%s: %d fallbacks", how, r.h.connStats.CCFallbacks.Load())
		}
		if w := r.h.congestion.GetCongestionWindow(); w <= 0 {
			t.Fatalf("%s: window %d after the fallback", how, w)
		}
		if m := r.h.SendMode(t0.Add(3 * time.Minute)); m == SendNone {
			t.Fatalf("%s: the connection stopped sending (tracked %d, amplification %v)", how, r.h.hist.Len(), r.h.isAmplificationLimited())
		}
	}
}

// spySender logs the ack handler's calls on a sender, in the Controller's
// terms; spyController logs the adapter's calls on a Controller.
type spySender struct {
	icc.SendAlgorithmEx
	log *[]string
}

func (s spySender) OnPacketSentInFlight(t monotime.Time, prior protocol.ByteCount, pn protocol.PacketNumber, size protocol.ByteCount, ae bool) {
	*s.log = append(*s.log, fmt.Sprint("sent ", t, prior, pn, size, ae))
	s.SendAlgorithmEx.OnPacketSentInFlight(t, prior, pn, size, ae)
}
func (s spySender) MaybeExitSlowStart() {
	*s.log = append(*s.log, "rtt")
	s.SendAlgorithmEx.MaybeExitSlowStart()
}
func (s spySender) OnCongestionEvent(pn protocol.PacketNumber) {
	*s.log = append(*s.log, fmt.Sprint("congestion ", pn))
	s.SendAlgorithmEx.OnCongestionEvent(pn)
}
func (s spySender) OnPacketAcked(pn protocol.PacketNumber, prior protocol.ByteCount) {
	*s.log = append(*s.log, fmt.Sprint("acked ", pn, prior))
	s.SendAlgorithmEx.OnPacketAcked(pn, prior)
}
func (s spySender) OnCongestionEventEx(prior protocol.ByteCount, t monotime.Time, acked []icc.AckedPacketInfo, lost []icc.LostPacketInfo) {
	*s.log = append(*s.log, fmt.Sprint("event ", prior, t, len(acked), len(lost)))
	s.SendAlgorithmEx.OnCongestionEventEx(prior, t, acked, lost)
}
func (s spySender) OnSpuriousLoss(pn protocol.PacketNumber) {
	*s.log = append(*s.log, fmt.Sprint("spurious ", pn))
	s.SendAlgorithmEx.OnSpuriousLoss(pn)
}

type spyController struct {
	qcc.Controller
	log *[]string
	ecn *int // OnCongestionEvent calls flagged ECN
}

func (s spyController) OnPacketSent(p qcc.SentPacket) {
	*s.log = append(*s.log, fmt.Sprint("sent ", monotime.FromTime(p.Time), protocol.ByteCount(p.PriorInFlight), protocol.PacketNumber(p.PacketNumber), protocol.ByteCount(p.Bytes), p.AckEliciting))
	s.Controller.OnPacketSent(p)
}
func (s spyController) OnRTTUpdated() {
	*s.log = append(*s.log, "rtt")
	s.Controller.OnRTTUpdated()
}
func (s spyController) OnCongestionEvent(pn int64, ecn bool) {
	if ecn && s.ecn != nil {
		*s.ecn++
	}
	*s.log = append(*s.log, fmt.Sprint("congestion ", protocol.PacketNumber(pn)))
	s.Controller.OnCongestionEvent(pn, ecn)
}
func (s spyController) OnPacketAcked(pn int64, prior int) {
	*s.log = append(*s.log, fmt.Sprint("acked ", protocol.PacketNumber(pn), protocol.ByteCount(prior)))
	s.Controller.OnPacketAcked(pn, prior)
}
func (s spyController) OnAckEvent(e qcc.AckEvent) {
	*s.log = append(*s.log, fmt.Sprint("event ", protocol.ByteCount(e.PriorInFlight), monotime.FromTime(e.Time), len(e.Acked), len(e.Lost)))
	s.Controller.OnAckEvent(e)
}
func (s spyController) OnSpuriousLoss(pn int64) {
	*s.log = append(*s.log, fmt.Sprint("spurious ", protocol.PacketNumber(pn)))
	s.Controller.OnSpuriousLoss(pn)
}

// The adapter forwards every call the ack handler makes on a sender, in the
// same order and with the same values, whatever the sender does with them.
func TestControllerForwardsEveryCall(t *testing.T) {
	randInt31n := bbr.RandInt31n
	bbr.RandInt31n = func(n int32) int32 { return 3 % n }
	t.Cleanup(func() { bbr.RandInt31n = randInt31n })
	spurious, ecnTotal := 0, 0
	for _, useBBR := range []bool{false, true} {
		for seed := uint64(1); seed <= 10; seed++ {
			ops := recordTrace(seed, 300)
			t0 := monotime.Now()
			direct, viaController := newCCRun(useBBR), newCCRun(useBBR)
			for _, r := range []ccRun{direct, viaController} {
				r.h.DropPackets(protocol.EncryptionInitial, t0)
				r.h.DropPackets(protocol.EncryptionHandshake, t0)
			}
			var directLog, controllerLog []string
			var ecnFlagged int
			if useBBR {
				s := bbr.NewBbrSender(fixedClock(t0), 1252, bbr.ProfileStandard)
				s.SetRTTStatsProvider(direct.h.rttStats)
				direct.h.congestion = spySender{SendAlgorithmEx: s, log: &directLog}
				viaController.h.SetCongestionControl(spyController{Controller: qcc.BBRv1(), log: &controllerLog, ecn: &ecnFlagged}, t0)
			} else {
				// NewReno is no SendAlgorithmEx: the spy gives it the in-flight call's values.
				direct.h.congestion = spySender{SendAlgorithmEx: renoEx{icc.NewRenoSender(direct.h.rttStats, 1252, nil)}, log: &directLog}
				viaController.h.SetCongestionControl(spyController{Controller: qcc.NewReno(), log: &controllerLog, ecn: &ecnFlagged}, t0)
			}
			replay(t, direct, t0, ops, func(int, monotime.Time) {})
			replay(t, viaController, t0, ops, func(int, monotime.Time) {})
			if len(directLog) == 0 || !slices.Equal(directLog, controllerLog) {
				for i := range min(len(directLog), len(controllerLog)) {
					if directLog[i] != controllerLog[i] {
						t.Fatalf("seed %d, call %d: direct %q, through the Controller %q", seed, i, directLog[i], controllerLog[i])
					}
				}
				t.Fatalf("seed %d: %d calls direct, %d through the Controller", seed, len(directLog), len(controllerLog))
			}
			// Exactly the ECN CE events are flagged ECN; losses are not.
			if ecnFlagged != viaController.ecn.fired {
				t.Fatalf("seed %d: %d congestion events flagged ECN, %d CE increases", seed, ecnFlagged, viaController.ecn.fired)
			}
			ecnTotal += ecnFlagged
			for _, l := range directLog {
				if strings.HasPrefix(l, "spurious") {
					spurious++
				}
			}
		}
	}
	if spurious == 0 || ecnTotal == 0 {
		t.Fatalf("%d spurious losses, %d ECN events in all traces", spurious, ecnTotal)
	}
}

// renoEx gives NewReno the SendAlgorithmEx calls the ack handler makes on
// an Ex sender, as the adapter does.
type renoEx struct{ icc.SendAlgorithm }

func (r renoEx) OnPacketSentInFlight(t monotime.Time, _ protocol.ByteCount, pn protocol.PacketNumber, size protocol.ByteCount, ae bool) {
	r.OnPacketSent(t, pn, size, ae)
}
func (renoEx) OnCongestionEventEx(protocol.ByteCount, monotime.Time, []icc.AckedPacketInfo, []icc.LostPacketInfo) {
}
func (renoEx) SetRTTStatsProvider(icc.RTTStatsProvider) {}

type panicStart struct{ qcc.Controller }

func (panicStart) Start(qcc.State) { panic("start") }

// All or nothing (edge's relay hook): a controller whose Start panics, or
// that reports an invalid window or rate when it starts, is not installed;
// the connection keeps the sender it had, and no fallback is counted.
func TestControllerGuardStart(t *testing.T) {
	for _, c := range []qcc.Controller{panicStart{qcc.NewReno()}, zeroStart{qcc.NewReno()}, rateController{qcc.NewReno(), 1e-9}} {
		r := newCCRun(false)
		t0 := monotime.Now()
		r.h.DropPackets(protocol.EncryptionInitial, t0)
		r.h.DropPackets(protocol.EncryptionHandshake, t0)
		before := r.h.congestion
		if err := r.h.SetCongestionControl(c, t0); !errors.Is(err, ErrControllerStart) {
			t.Fatalf("%T: %v", c, err)
		}
		if r.h.congestion != before || r.h.connStats.CCFallbacks.Load() != 0 {
			t.Fatalf("%T: the sender changed (%T) or a fallback was counted (%d)", c, r.h.congestion, r.h.connStats.CCFallbacks.Load())
		}
	}
}

type zeroStart struct{ qcc.Controller }

func (zeroStart) Window() int { return 0 }

// rateController is a fixed-window Controller paced by the connection at a
// given rate.
type rateController struct {
	qcc.Controller
	rate float64
}

func (c rateController) PacingRate() float64 { return c.rate }

// Huge rates pace (clamped) without a spurious fallback; a rate below one
// packet per 64 s (a unit error) is refused instead of wedging the
// connection.
func TestControllerRateClamp(t *testing.T) {
	for _, c := range []struct {
		rate     float64
		fallback bool
	}{{1e-9, true}, {0.5, true}, {19, true}, {20, false}, {1252, false}, {1e19, false}, {math.MaxFloat64, false}} {
		r := newCCRun(false)
		t0 := monotime.Now()
		r.h.DropPackets(protocol.EncryptionInitial, t0)
		r.h.DropPackets(protocol.EncryptionHandshake, t0)
		err := r.h.SetCongestionControl(rateController{qcc.NewReno(), c.rate}, t0)
		if (err != nil) != c.fallback {
			t.Fatalf("rate %g: %v", c.rate, err)
		}
		replay(t, r, t0, recordTrace(3, 50), func(_ int, now monotime.Time) {
			r.h.SendMode(now)
			r.h.congestion.TimeUntilSend()
		})
		if n := r.h.connStats.CCFallbacks.Load(); n != 0 {
			t.Fatalf("rate %g: %d fallbacks", c.rate, n)
		}
	}
}

type bypassPanics struct{ qcc.Controller }

func (bypassPanics) ExcludesBypass() bool { panic("excludes") }

// R5's probe: a panic in an optional method (ExcludesBypass) is guarded like
// every other call: the install is refused, nothing crashes.
func TestControllerOptionalMethodPanics(t *testing.T) {
	r := newCCRun(false)
	t0 := monotime.Now()
	r.h.DropPackets(protocol.EncryptionInitial, t0)
	r.h.DropPackets(protocol.EncryptionHandshake, t0)
	before := r.h.congestion
	if err := r.h.SetCongestionControl(bypassPanics{qcc.NewReno()}, t0); !errors.Is(err, ErrControllerStart) {
		t.Fatal(err)
	}
	if r.h.congestion != before || r.h.connStats.CCFallbacks.Load() != 0 {
		t.Fatal("a refused install changed the sender or counted a fallback")
	}
}

// R3: a refused install never counts a fallback, not even for an instant (a
// concurrent ConnectionStats reader, such as wg's UplinkCC, saw a phantom).
func TestControllerRefusedInstallNeverCounts(t *testing.T) {
	r := newCCRun(false)
	t0 := monotime.Now()
	r.h.DropPackets(protocol.EncryptionInitial, t0)
	r.h.DropPackets(protocol.EncryptionHandshake, t0)
	done := make(chan struct{})
	seen := make(chan uint64, 1)
	go func() {
		var maxSeen uint64
		for {
			select {
			case <-done:
				seen <- maxSeen
				return
			default:
				maxSeen = max(maxSeen, r.h.connStats.CCFallbacks.Load())
			}
		}
	}()
	for range 2000 {
		_ = r.h.SetCongestionControl(panicStart{qcc.NewReno()}, t0)
	}
	close(done)
	if n := <-seen; n != 0 {
		t.Fatalf("a reader saw %d fallbacks during refused installs", n)
	}
}

// hystartTraceRounds is hystartTrace's length: enough rounds for HyStart++ (patch 26) to enter Conservative Slow
// Start on the first RTT rise and end slow start after its 5 CSS rounds.
const hystartTraceRounds = 12

// hystartTrace: rounds of 40 packets sent at once, each acknowledged on its
// own with no loss, the RTT rising 15 ms a round from 50 ms: HyStart++ (patch
// 26) enters CSS at the first rise (cwnd ≥ 16 packets, ≥ 8 samples a round,
// the round's minimum RTT past the last round's plus its threshold) and ends
// slow start after 5 CSS rounds.
func hystartTrace() []ccOp {
	var ops []ccOp
	pn := protocol.PacketNumber(1)
	for round := range hystartTraceRounds {
		ops = append(ops, ccOp{kind: 0, n: 40, ackElc: true})
		rtt := 50*time.Millisecond + time.Duration(round)*15*time.Millisecond
		for i := range 40 {
			wait := 100 * time.Microsecond
			if i == 0 {
				wait = rtt
			}
			ops = append(ops, ccOp{kind: 1, lo: pn, hi: pn, wait: wait})
			pn++
		}
	}
	return ops
}

// R3: the built-in NewReno maps OnRTTUpdated to MaybeExitSlowStart. On a
// trace that leaves slow start through delay (no loss), the direct sender does
// leave it, and the one behind the Controller interface matches it step by
// step. Since patch 26 (HyStart++, RFC 9406) an RTT rise first enters CSS
// (growth a quarter of slow start's) and slow start ends only after 5 CSS
// rounds.
func TestControllerHybridSlowStart(t *testing.T) {
	ops := hystartTrace()
	t0 := monotime.Now()
	direct, viaController := newCCRun(false), newCCRun(false)
	for _, r := range []ccRun{direct, viaController} {
		r.h.DropPackets(protocol.EncryptionInitial, t0)
		r.h.DropPackets(protocol.EncryptionHandshake, t0)
	}
	if err := viaController.h.SetCongestionControl(qcc.NewReno(), t0); err != nil {
		t.Fatal(err)
	}
	slow := func(h *sentPacketHandler) bool { return h.congestion.(interface{ InSlowStart() bool }).InSlowStart() }
	var want []protocol.ByteCount
	leftAt := -1
	replay(t, direct, t0, ops, func(step int, _ monotime.Time) {
		want = append(want, direct.h.congestion.GetCongestionWindow())
		if leftAt < 0 && !slow(direct.h) {
			leftAt = step
		}
	})
	if leftAt < 0 || direct.h.connStats.PacketsLost.Load() != 0 {
		t.Fatalf("the trace did not leave slow start by the RTT (left at step %d, %d lost)", leftAt, direct.h.connStats.PacketsLost.Load())
	}
	// Each round is 41 ops (one send, 40 ACKs). The first rise is in round 1: slow start may end no earlier than
	// 5 CSS rounds later, and a CSS round grows the window by under half what a slow-start round does.
	const opsPerRound = 41
	if round := leftAt / opsPerRound; round < 5 {
		t.Fatalf("slow start ended in round %d, before HyStart++'s 5 CSS rounds", round)
	}
	growth := func(round int) protocol.ByteCount { return want[(round+1)*opsPerRound-1] - want[round*opsPerRound] }
	if css, ss := growth(3), growth(0); css*2 >= ss {
		t.Fatalf("CSS round grew %d bytes, slow start round %d: not conservative", css, ss)
	}
	replay(t, viaController, t0, ops, func(step int, _ monotime.Time) {
		if got := viaController.h.congestion.GetCongestionWindow(); got != want[step] {
			t.Fatalf("step %d: window %d through the Controller, %d direct", step, got, want[step])
		}
	})
}

// QueueProbePacket (a PTO with nothing new to send) declares the first outstanding packet lost and removes it from
// bytes in flight: an installed controller hears of it as lost (an AckEvent, no congestion event); the built-in
// path gets no call, as upstream.
func TestControllerHearsProbeQueueLoss(t *testing.T) {
	t0 := monotime.Now()
	var log []string
	r := newCCRun(false)
	r.h.DropPackets(protocol.EncryptionInitial, t0)
	r.h.DropPackets(protocol.EncryptionHandshake, t0)
	if err := r.h.SetCongestionControl(spyController{Controller: qcc.NewReno(), log: &log}, t0); err != nil {
		t.Fatal(err)
	}
	for pn := protocol.PacketNumber(1); pn <= 3; pn++ {
		r.h.SentPacket(t0, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	}
	log = nil
	if !r.h.QueueProbePacket(protocol.Encryption1RTT.PacketNumberSpace()) {
		t.Fatal("no packet to probe with")
	}
	if len(log) != 1 || !strings.HasPrefix(log[0], "event 3600 ") || !strings.HasSuffix(log[0], " 0 1") {
		t.Fatalf("the controller heard %q, want one AckEvent with the packet lost and 3600 bytes in flight before", log)
	}
	if r.h.bytesInFlight != 2400 {
		t.Fatalf("bytes in flight %d", r.h.bytesInFlight)
	}
	// A late ACK of the abandoned packet (it was only delayed), twice: the controller hears it was spurious, once.
	lost := r.h.connStats.PacketsLost.Load()
	var all []string
	for range 2 {
		log = nil
		ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 3}}}
		if _, err := r.h.ReceivedAck(ack, protocol.Encryption1RTT, t0.Add(30*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		all = append(all, log...)
	}
	if n := strings.Count(strings.Join(all, "\n")+"\n", "spurious 1\n"); n != 1 {
		t.Fatalf("the abandoned packet's late ACK was reported spurious %d times: %q", n, all)
	}
	if r.h.connStats.PacketsLost.Load() != lost {
		t.Fatal("connStats changed: the probe-abandoned packet is not quic-go's loss")
	}

	// Built-in: nothing (spySender logs every call it gets).
	var direct []string
	b := newCCRun(false)
	b.h.DropPackets(protocol.EncryptionInitial, t0)
	b.h.DropPackets(protocol.EncryptionHandshake, t0)
	b.h.congestion = spySender{SendAlgorithmEx: renoEx{icc.NewRenoSender(b.h.rttStats, 1252, nil)}, log: &direct}
	b.h.SentPacket(t0, 1, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	direct = nil
	b.h.QueueProbePacket(protocol.Encryption1RTT.PacketNumberSpace())
	if len(direct) != 0 {
		t.Fatalf("the built-in sender got %q", direct)
	}
	if _, err := b.h.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 1}}}, protocol.Encryption1RTT, t0.Add(30*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	for _, l := range direct {
		if strings.HasPrefix(l, "spurious") {
			t.Fatalf("the built-in sender heard a spurious loss it never heard of: %q", direct)
		}
	}
}

// lostRecorder records the Lost entries of every AckEvent and the congestion events.
type lostRecorder struct {
	qcc.Controller
	lost       []qcc.LostPacket
	congestion []int64
}

func (r *lostRecorder) OnAckEvent(e qcc.AckEvent) {
	r.lost = append(r.lost, e.Lost...)
	r.Controller.OnAckEvent(e)
}
func (r *lostRecorder) OnCongestionEvent(pn int64, ecn bool) {
	r.congestion = append(r.congestion, pn)
	r.Controller.OnCongestionEvent(pn, ecn)
}

// A lost path MTU probe leaves bytes in flight without a congestion signal: an installed controller hears of it as
// lost, marked NoCongestion, with no congestion event; the sender run directly hears nothing of it (as upstream).
func TestControllerHearsLostMTUProbe(t *testing.T) {
	t0 := monotime.Now()
	run := func(install func(r ccRun)) ccRun {
		r := newCCRun(false)
		r.h.DropPackets(protocol.EncryptionInitial, t0)
		r.h.DropPackets(protocol.EncryptionHandshake, t0)
		install(r)
		ping := []Frame{{Frame: &wire.PingFrame{}}}
		r.h.SentPacket(t0, 1, protocol.InvalidPacketNumber, nil, ping, protocol.Encryption1RTT, protocol.ECNNon, 1400, true, false)
		for pn := protocol.PacketNumber(2); pn <= 5; pn++ {
			r.h.SentPacket(t0, pn, protocol.InvalidPacketNumber, nil, ping, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
		}
		ack := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 2, Largest: 5}}}
		if _, err := r.h.ReceivedAck(ack, protocol.Encryption1RTT, t0.Add(50*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		return r
	}
	rec := &lostRecorder{Controller: qcc.NewReno()}
	run(func(r ccRun) {
		if err := r.h.SetCongestionControl(rec, t0); err != nil {
			t.Fatal(err)
		}
	})
	if len(rec.lost) != 1 || rec.lost[0].PacketNumber != 1 || !rec.lost[0].NoCongestion || rec.lost[0].Bytes != 1400 {
		t.Fatalf("the controller heard losses %+v", rec.lost)
	}
	if len(rec.congestion) != 0 {
		t.Fatalf("a lost MTU probe was a congestion event: %v", rec.congestion)
	}
	var direct []string
	run(func(r ccRun) {
		r.h.congestion = spySender{SendAlgorithmEx: renoEx{icc.NewRenoSender(r.h.rttStats, 1252, nil)}, log: &direct}
	})
	for _, l := range direct {
		if strings.HasPrefix(l, "congestion") || (strings.HasPrefix(l, "event") && !strings.HasSuffix(l, " 0")) {
			t.Fatalf("the sender run directly heard of the MTU probe: %q", direct)
		}
	}
}

// appLimitedSpy records what OnAppLimited is told.
type appLimitedSpy struct {
	qcc.Controller
	excludes bool
	panics   bool
	got      []int
}

func (s *appLimitedSpy) ExcludesBypass() bool { return s.excludes }
func (s *appLimitedSpy) OnAppLimited(inFlight int) {
	if s.panics {
		panic("app-limited")
	}
	s.got = append(s.got, inFlight)
}

// OnAppLimited gets the bytes in flight the window admits against: without patch 15's bypass bytes for a
// controller that excludes them, with them otherwise; a controller without AppLimitedAware is not called, and
// nothing reaches a controller after a fallback.
func TestOnAppLimitedBytesInFlight(t *testing.T) {
	t0 := monotime.Now()
	setup := func(c qcc.Controller) *sentPacketHandler {
		r := newCCRun(false)
		r.h.DropPackets(protocol.EncryptionInitial, t0)
		r.h.DropPackets(protocol.EncryptionHandshake, t0)
		if err := r.h.SetCongestionControl(c, t0); err != nil {
			t.Fatal(err)
		}
		r.h.SentPacket(t0, 1, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
		bypass := []Frame{{Frame: &wire.DatagramFrame{}, Handler: testBypassHandler{}}}
		r.h.SentPacket(t0, 2, protocol.InvalidPacketNumber, nil, bypass, protocol.Encryption1RTT, protocol.ECNNon, 1000, false, false)
		return r.h
	}
	for _, excludes := range []bool{true, false} {
		spy := &appLimitedSpy{Controller: qcc.NewReno(), excludes: excludes}
		h := setup(spy)
		h.OnAppLimited()
		want := 2200
		if excludes {
			want = 1200
		}
		if len(spy.got) != 1 || spy.got[0] != want {
			t.Fatalf("excludes bypass %v: OnAppLimited got %v, want [%d]", excludes, spy.got, want)
		}
	}
	// Not AppLimitedAware: nothing to call, nothing breaks.
	setup(qcc.NewReno()).OnAppLimited()
	// A panic falls back to NewReno; after it the controller hears nothing more.
	spy := &appLimitedSpy{Controller: qcc.NewReno(), panics: true}
	h := setup(spy)
	h.OnAppLimited()
	if !h.congestion.(*controllerSender).failed() {
		t.Fatal("a panicking OnAppLimited did not fall back")
	}
	spy.panics = false
	h.OnAppLimited()
	if len(spy.got) != 0 {
		t.Fatalf("a controller replaced by NewReno still heard %v", spy.got)
	}
}

// abandonRun installs c, sends n ack-eliciting packets from pn 1 and lets a PTO probe abandon the oldest k of them.
func abandonRun(t *testing.T, c qcc.Controller, n, k int) (ccRun, monotime.Time) {
	t.Helper()
	t0 := monotime.Now()
	r := newCCRun(false)
	r.h.ecnTracker = nil // the ECN stub cannot follow a migration
	r.h.DropPackets(protocol.EncryptionInitial, t0)
	r.h.DropPackets(protocol.EncryptionHandshake, t0)
	if err := r.h.SetCongestionControl(c, t0); err != nil {
		t.Fatal(err)
	}
	for pn := protocol.PacketNumber(1); pn <= protocol.PacketNumber(n); pn++ {
		r.h.SentPacket(t0, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	}
	for range k {
		r.h.QueueProbePacket(protocol.PacketNumberSpaceAppData)
	}
	return r, t0
}

func ackLate(t *testing.T, r ccRun, t0 monotime.Time, lo, hi protocol.PacketNumber) {
	t.Helper()
	if _, err := r.h.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: lo, Largest: hi}}}, protocol.Encryption1RTT, t0.Add(30*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
}

func hasSpurious(log []string) bool {
	for _, l := range log {
		if strings.HasPrefix(l, "spurious") {
			return true
		}
	}
	return false
}

// A path migration restarts the controller, which then hears no spurious report of a packet abandoned before it.
func TestAbandonedForgottenOnMigration(t *testing.T) {
	var log []string
	r, t0 := abandonRun(t, spyController{Controller: qcc.NewReno(), log: &log}, 3, 1)
	r.h.MigratedPath(t0, 1252)
	log = nil
	ackLate(t, r, t0, 1, 1)
	if hasSpurious(log) {
		t.Fatalf("the restarted controller heard %q", log)
	}
}

// panicOnAckEvent panics on its first AckEvent: the abandon's report makes it fall back.
type panicOnAckEvent struct{ qcc.Controller }

func (panicOnAckEvent) OnAckEvent(qcc.AckEvent) { panic("ack event") }

// After a fallback, NewReno hears no spurious report of a packet abandoned earlier (it could undo a real cutback).
func TestAbandonedNotReportedAfterFallback(t *testing.T) {
	r, t0 := abandonRun(t, panicOnAckEvent{qcc.NewReno()}, 3, 1)
	cs := r.h.congestion.(*controllerSender)
	if !cs.failed() {
		t.Fatal("no fallback")
	}
	var log []string
	cs.fallback = spySender{SendAlgorithmEx: renoEx{icc.NewRenoSender(r.h.rttStats, 1252, nil)}, log: &log}
	ackLate(t, r, t0, 1, 1)
	if hasSpurious(log) {
		t.Fatalf("the fallback sender heard %q", log)
	}
}

// The late ACK of a packet abandoned more than MaxAbandoned abandons earlier is not reported (the loss stands).
func TestAbandonedBound(t *testing.T) {
	var log []string
	r, t0 := abandonRun(t, spyController{Controller: qcc.NewReno(), log: &log}, qcc.MaxAbandoned+2, qcc.MaxAbandoned+1)
	log = nil
	ackLate(t, r, t0, 1, 1)
	if hasSpurious(log) {
		t.Fatalf("a packet abandoned %d abandons ago was reported: %q", qcc.MaxAbandoned+1, log)
	}
	ackLate(t, r, t0, 2, 2)
	if !slices.Contains(log, "spurious 2") {
		t.Fatalf("a packet within the bound was not reported: %q", log)
	}
}
