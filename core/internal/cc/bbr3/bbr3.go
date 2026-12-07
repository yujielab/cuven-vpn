// Package bbr3 is an in-house, clean-room BBRv3 congestion controller (DESIGN17 A3b, E3; WP-CC), written from the
// text of draft-ietf-ccwg-bbr-07 (N. Cardwell, I. Swett, J. Beshay, 2 November 2026; Experimental) and nothing else:
// not from Linux's GPL code, not from Google's v3 branch. Section numbers in comments are the draft's.
//
// It is the sender's controller for one QUIC connection: the transport tells it what it sent, what was
// acknowledged and what was lost, and asks it for the congestion window and the pacing rate. The per-packet
// delivery-rate state (§4.1.2) travels with the transport's own packet records (PacketState), so the controller is
// a fixed size.
//
// Where the draft's prose and pseudo-code differ, the pseudo-code is followed, except:
//   - Reno coexistence (§5.3.3.8.2) compares rounds with TargetInflight in packets (bytes / SMSS), as the prose
//     says, capped at 63;
//   - on a PTO the window is cut to the bytes in flight plus one SMSS (§5.6.4.4), as the prose says.
//
// Where the draft leaves something open:
//   - C.is_cwnd_limited (undefined in the draft) is "a send found the window full in this round or the last";
//   - C.min_rtt, which filters rate samples (§4.1.2.3), is the connection's lowest RTT sample, never expiring;
//   - the windowed max filters keep exactly the current unit and len-1 before it (max_bw: this ProbeBW cycle and
//     the last, §2.11), one slot per unit, decaying as the count advances;
//   - the pacing rate never drops to 0: with no bandwidth sample (bw 0) it keeps its last value.
//
// As the draft's pseudo-code does, a lost packet's tx_in_flight, lost and app-limited fields replace the ACK's in
// the rate sample (HandleLostPacket, §5.5.10.2), and the model update that follows in the same event sees them.
//
// QUIC specifics: the connection always has selective acknowledgements; the offload budget is one send quantum
// (§5.5.8); a packet acknowledged that was sent after loss recovery began (strictly later) ends recovery (RFC 9002
// §7.3.2), which restores the window (§5.6.4.4). ECN CE marks count as loss events (§3.7).
//
// The transport's contract: it reports each packet acknowledged or lost once, with the PacketState OnPacketSent
// returned for it, and gives event times from one clock that carries a monotonic reading (time.Now), so a
// wall-clock step moves nothing.
//
// The controller ships 实验性 and off: the relay grants it only once GatePassed is true, set in the commit whose
// lab run (wire's E6 cells) meets DESIGN17 A3b's gate.
package bbr3

import (
	"errors"
	"math"
	"math/rand/v2"
	"sync/atomic"
	"time"
)

// GatePassed is set in the commit whose lab run meets DESIGN17 A3b's gate on wire's E6 cells. Until then neither
// side runs BBRv3 outside the lab: the relay never grants bb3, and the client uploads with NewReno
// (wg/cc_bbr3.go).
//
// Last E6 run (patch 19's OnAppLimited, as now; one run, 6 s windows), Mbit/s down/up, NewReno in brackets: clean
// 80 ms 26.3/30.2 (39.9/30.5) ✗ down; the lossy cells beat NewReno ✓; policer 4.7/5.1 (9.0/10.4) ✗; jitter up 4.8
// (6.4) ✗; Jain down 0.998 ✓, up 0.912 (NewReno 0.988) ✗; FOCI down responsive (0.64) ✓, up unresponsive (0.74) ✗.
// The run before, with an app-limited heuristic in the adapter: FOCI unresponsive both ways (0.78/0.87). Open: the
// upload's loss response, the policer (BBRv3 responds through inflight_hi only), clean 80 ms down. GatePassed flips
// only in a reviewed commit with the full table.
const GatePassed = false

// experimental is the process's opt-in to BBRv3 before GatePassed (EnableExperimental).
var experimental atomic.Bool

// EnableExperimental lets this process run BBRv3 although GatePassed is false: the lossy-path lab's loss-tolerant
// arm (E6 measured it beating NewReno on the lossy cells), a relay operator's -bbr3-experimental, or a client's
// 实验性 opt-in. It is never the default, and GatePassed keeps its meaning: the shipped default stays NewReno.
func EnableExperimental(on bool) { experimental.Store(on) }

// Allowed reports whether this process may run BBRv3: the gate passed, or EnableExperimental.
func Allowed() bool { return GatePassed || experimental.Load() }

// Draft revision this package implements, pinned for the differential test.
const DraftRevision = "draft-ietf-ccwg-bbr-07"

// Parameters (§2).
const (
	startupPacingGain   = 2.7725887222397811 // 4·ln 2 (§2.5).
	defaultCwndGain     = 2.0                // §2.6.
	drainPacingGain     = 0.5                // §2.5.
	pacingMarginPercent = 1                  // §2.5.
	lossThresh          = 0.02               // §2.8.
	beta                = 0.7                // §2.8.
	headroom            = 0.15               // §2.8.
	minPipeCwndPackets  = 4                  // §2.8: 4 SMSS.
	minRTTFilterLen     = 10 * time.Second   // §2.16.1.
	probeRTTDuration    = 200 * time.Millisecond
	probeRTTCwndGain    = 0.5
	maxBwFilterLen      = 2  // ProbeBW cycles (§2.11).
	extraAckedFilterLen = 10 // Rounds (§2.12).
	startupFullLossCnt  = 6  // §2.13.
	fullBwGrowth        = 1.25
	fullBwCount         = 3
	probeUpCwndGain     = 2.25
	maxProbeUpRounds    = 30
	drainMaxRounds      = 3
	renoMaxRounds       = 63
	sendQuantumMax      = 64 << 10
	// maxDatagram bounds MSS and packet sizes (a UDP payload); maxWindow bounds the window (1 TiB).
	maxDatagram    = 65535
	maxWindow      = 1 << 40
	maxInitialCwnd = 1 << 26
)

// Mode is BBR's state (§5.1.1).
type Mode uint8

const (
	Startup Mode = iota
	Drain
	ProbeBWDown
	ProbeBWCruise
	ProbeBWRefill
	ProbeBWUp
	ProbeRTT
)

func (m Mode) String() string {
	return [...]string{"Startup", "Drain", "ProbeBW_DOWN", "ProbeBW_CRUISE", "ProbeBW_REFILL", "ProbeBW_UP", "ProbeRTT"}[m]
}

func (m Mode) isProbeBW() bool { return m >= ProbeBWDown && m <= ProbeBWUp }

// inf stands for the draft's Infinity in byte and rate quantities.
var inf = math.Inf(1)

// PacketState is the per-packet state the delivery-rate sampler snapshots at send time (§4.1.2.2). The transport
// keeps it with its own record of the packet and hands it back when the packet is acknowledged or lost, so the
// controller's own state stays a fixed size whatever is in flight.
type PacketState struct {
	size          int
	sendTime      int64 // Nanoseconds since the controller's epoch, as the other times.
	delivered     float64
	deliveredTime int64
	firstSendTime int64
	txInFlight    float64
	lost          float64
	appLimited    bool
}

// Config configures a controller.
type Config struct {
	// MSS is the sender's maximum datagram size in bytes (C.SMSS).
	MSS int
	// InitialCwnd is the transport's initial window in bytes (§5.6.4.1).
	InitialCwnd int
	// SRTT is the connection's smoothed RTT when the controller is installed (E1 carries it over); 0 when none is
	// known yet. It sets the initial pacing rate (§5.6.2).
	SRTT time.Duration
	// Rand draws the probe waits; a seeded source makes runs reproducible. nil draws a fresh random seed per
	// controller, so connections never probe in step. A Rand must not be shared between connections whose
	// controllers run on different goroutines.
	Rand *rand.Rand
}

// Controller is one connection's BBRv3 state. It is not safe for concurrent use: the connection's send loop owns it.
type Controller struct {
	mss, initialCwnd float64
	rng              *rand.Rand

	// epoch is the instant the internal clock counts nanoseconds from, a second before New's now so that no event
	// time is 0, which the draft uses for "unset".
	epoch time.Time

	// Connection state the sampler keeps (§4.1.2).
	delivered     float64
	deliveredTime int64
	firstSendTime int64
	appLimited    float64
	lostTotal     float64
	inflight      float64

	// Rate sample of the ACK being processed (§4.1.2.3).
	rs struct {
		deliveryRate   float64
		isAppLimited   bool
		interval       int64
		delivered      float64
		priorDelivered float64
		priorTime      int64
		sendElapsed    int64
		ackElapsed     int64
		rtt            int64
		newlyAcked     float64
		newlyLost      float64
		txInFlight     float64
		lost           float64
		lastEnd        int64 // Send time of the newest packet in the sample.
		hasData        bool
	}

	// Model and state (§2).
	mode                   Mode
	pacingGain             float64
	cwndGain               float64
	pacingRate             float64 // Bytes per second.
	sendQuantum            float64
	cwnd                   float64
	priorCwnd              float64
	maxInflight            float64
	fullBwReached          bool
	fullBwNow              bool
	fullBw                 float64
	fullBwCnt              int
	roundCount             uint64
	roundStart             bool
	nextRoundDelivered     float64
	idleRestart            bool
	inRecovery             bool
	cwndLimited            [2]bool // A send found the window full in this round, in the last one.
	recoveryStart          int64   // Packets sent after it end recovery when acknowledged.
	maxBw                  windowedMax
	cycleCount             uint64
	bwShortterm            float64
	inflightShortterm      float64
	inflightLongterm       float64
	bw                     float64
	minRTT                 int64 // Nanoseconds; -1 is the draft's Infinity.
	connMinRTT             int64 // The transport's C.min_rtt over the connection; 0 before a sample.
	pacingFromRTT          bool  // The initial pacing rate used an RTT, not the 1 ms placeholder.
	minRTTStamp            int64
	minRTTExpired          bool
	probeRTTCwnd           float64
	probeRTTDoneStamp      int64
	probeRTTRoundDone      bool
	extraAcked             windowedMax
	extraAckedStart        int64
	extraAckedDelivered    float64
	drainStartRound        uint64
	cycleStamp             int64
	bwProbeWait            int64
	roundsSinceProbe       uint64
	probeUpRounds          int
	probeUpAcked           float64
	probeUpAckedPerInc     float64
	checkProbeLoss         bool
	isBwProbeStopping      bool
	prevProbeTooHigh       bool
	prevProbePrecautionary bool
	// Congestion signals of the current round (§5.5.10).
	lossInRound        bool
	lossEventsInRound  int
	lossRoundDelivered float64
	lossRoundStart     bool
	bwLatest           float64
	inflightLatest     float64
	// Undo state for spurious losses (§5.5.11).
	undoMode                                                     Mode
	undoValid                                                    bool
	undoBwShortterm, undoInflightShortterm, undoInflightLongterm float64
}

// ErrInvariant is returned by Check when the controller's state is unusable; the transport then falls back to
// NewReno (DESIGN17 E1's invariant guard).
var ErrInvariant = errors.New("bbr3: invariant broken")

// New returns a controller in Startup (§5.3.1).
func New(cfg Config, now time.Time) *Controller {
	mss := float64(min(max(cfg.MSS, 1200), maxDatagram))
	initial := fmin(fmax(float64(cfg.InitialCwnd), minPipeCwndPackets*mss), maxInitialCwnd)
	rng := cfg.Rand
	if rng == nil {
		rng = rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	}
	c := &Controller{
		mss: mss, initialCwnd: initial, rng: rng,
		epoch:              now.Add(-time.Second),
		cwnd:               initial,
		minRTT:             -1,
		bwShortterm:        inf,
		inflightShortterm:  inf,
		inflightLongterm:   inf,
		probeUpAckedPerInc: inf,
		probeRTTCwnd:       inf,
	}
	c.minRTTStamp = c.clock(now)
	c.extraAckedStart = c.minRTTStamp
	// Rate sampling starts now (§4.1.2.1's C.first_send_time and C.delivered_time): a controller installed with bytes
	// in flight, which OnPacketSent's inflight-0 reset never sees while the sender stays busy, otherwise stamps every
	// packet with delivered time 0, so no acknowledgement gives a sample and Startup paces at its initial rate for good.
	c.firstSendTime, c.deliveredTime = c.minRTTStamp, c.minRTTStamp
	c.maxBw.len = maxBwFilterLen
	c.extraAcked.len = 1
	c.enterStartup()
	c.initPacingRate(cfg.SRTT)
	c.setSendQuantum()
	return c
}

// initPacingRate is InitPacingRate (§5.6.2): StartupPacingGain · InitialCwnd / SRTT, or / 1 ms while no RTT is
// known. New runs it with Config.SRTT; without one, the first RTT sample runs it again while there is no bandwidth
// sample yet, so Startup is paced from the first round trip.
func (c *Controller) initPacingRate(srtt time.Duration) {
	if srtt <= 0 {
		srtt = time.Millisecond
	} else {
		c.pacingFromRTT = true
	}
	c.pacingRate = startupPacingGain * c.initialCwnd / srtt.Seconds()
	c.setSendQuantum()
}

// clock is t on the internal clock. Sub uses the monotonic readings when both times carry one (time.Now's do), so a
// wall-clock step never moves the controller's stamps.
func (c *Controller) clock(t time.Time) int64 { return int64(t.Sub(c.epoch)) }

// Window returns the congestion window in bytes.
func (c *Controller) Window() int { return int(c.cwnd) }

// PacingRate returns the pacing rate in bytes per second.
func (c *Controller) PacingRate() float64 { return c.pacingRate }

// SetMSS changes the sender's maximum datagram size (C.SMSS), bounded as Config.MSS is.
func (c *Controller) SetMSS(size int) {
	c.mss = float64(min(max(size, 1200), maxDatagram))
	c.cwnd = fmax(c.cwnd, c.minPipeCwnd())
	c.setSendQuantum()
}

// Mode returns the current state.
func (c *Controller) Mode() Mode { return c.mode }

// CanSend reports whether a packet may be sent with inflight bytes in flight.
func (c *Controller) CanSend(inflight int) bool { return float64(inflight) < c.cwnd }

// Check reports ErrInvariant when the state is unusable: a window that is not positive or above maxWindow (Window
// would not fit an int), or a pacing rate that is not a positive finite number.
func (c *Controller) Check() error {
	if !(c.cwnd > 0) || !(c.cwnd <= maxWindow) || !(c.pacingRate > 0) || math.IsInf(c.pacingRate, 0) {
		return ErrInvariant
	}
	return nil
}

// OnBeforeSend is the draft's restart from idle (§5.4.1), "before the flow sends": the transport calls it before it
// schedules a packet's pacing slot, inflight being the bytes in flight, so the first packet after idle leaves at the
// restarted rate. OnPacketSent runs the same check, for a transport that does not call it.
func (c *Controller) OnBeforeSend(now time.Time, inflight int) {
	c.inflight = fmin(float64(max(inflight, 0)), maxWindow)
	c.handleRestartFromIdle(c.clock(now))
}

// OnPacketSent records a packet of size bytes sent at now (§4.1.2.2, §5.4.1), inflight being the bytes in flight
// before it. The transport keeps the returned state with the packet and returns it in AckEvent.
func (c *Controller) OnPacketSent(now time.Time, size int, inflight int) PacketState {
	t := c.clock(now)
	c.inflight = fmin(float64(max(inflight, 0)), maxWindow)
	size = min(max(size, 0), maxDatagram)
	c.handleRestartFromIdle(t)
	if c.inflight == 0 {
		c.firstSendTime, c.deliveredTime = t, t
	}
	p := PacketState{
		size: size, sendTime: t, delivered: c.delivered, deliveredTime: c.deliveredTime,
		firstSendTime: c.firstSendTime, appLimited: c.appLimited != 0,
		txInFlight: c.inflight + float64(size), lost: c.lostTotal,
	}
	c.inflight = p.txInFlight
	if c.inflight+c.mss > c.cwnd {
		c.cwndLimited[0] = true
	}
	return p
}

// SetAppLimited marks the connection application-limited (§4.1.2.4): the transport calls it at each write, ACK
// and timer that finds nothing to send while the window has room, inflight being the bytes in flight.
func (c *Controller) SetAppLimited(inflight int) {
	c.appLimited = fmax(c.delivered+fmin(float64(max(inflight, 0)), maxWindow), 1)
}

// AckEvent is one acknowledgement: the packets it newly acknowledges and those declared lost while processing it,
// each with the state OnPacketSent returned for it.
type AckEvent struct {
	Now         time.Time
	Acked, Lost []PacketState
	// RTT is the sample of the newest acknowledged packet; 0 when there is none.
	RTT time.Duration
	// InFlight is the bytes in flight after the event.
	InFlight int
	// ECNCE counts packets newly reported with CE marks; each counts as a loss event in the round (§3.7: CE is
	// congestion). As the draft's loss path, they lower the short-term bounds outside the probing states (Drain,
	// DOWN, CRUISE, ProbeRTT); they neither end Startup (that needs loss recovery) nor stop ProbeBW_UP (that needs
	// lost bytes over LossThresh).
	ECNCE int
}

// OnAck processes one acknowledgement event in the draft's per-ACK order (§5.2.3).
func (c *Controller) OnAck(ev *AckEvent) {
	t := c.clock(ev.Now)
	c.rs.newlyAcked, c.rs.newlyLost, c.rs.hasData = 0, 0, false
	c.rs.rtt = -1
	if ev.RTT > 0 {
		c.rs.rtt = int64(ev.RTT)
		if c.connMinRTT == 0 || c.rs.rtt < c.connMinRTT {
			c.connMinRTT = c.rs.rtt // C.min_rtt: the connection's, which never expires.
		}
		if !c.pacingFromRTT && c.maxBw.get() == 0 {
			c.initPacingRate(ev.RTT)
		}
	}
	for i := range ev.Acked {
		p := &ev.Acked[i]
		c.updateRateSample(t, p)
		c.rs.newlyAcked += float64(p.size)
		if c.inRecovery && p.sendTime > c.recoveryStart {
			c.inRecovery = false
			c.restoreCwnd()
		}
	}
	for i := range ev.Lost {
		p := &ev.Lost[i]
		c.lostTotal += float64(p.size)
		c.rs.newlyLost += float64(p.size)
		if !c.inRecovery {
			// OnEnterFastRecovery (§5.6.4.4).
			c.saveStateUponLoss()
			c.inRecovery, c.recoveryStart = true, t
		}
		c.handleLostPacket(t, p)
	}
	if ev.ECNCE > 0 {
		c.noteLoss()
		c.lossEventsInRound += min(ev.ECNCE, 1<<20) - 1
	}
	c.inflight = fmin(float64(max(ev.InFlight, 0)), maxWindow)
	c.generateRateSample()
	c.updateModelAndState(t)
	c.updateControlParameters()
}

// OnPTO handles a probe timeout as the draft handles an RTO (§5.6.4.4), inflight being the bytes in flight. The
// window becomes the bytes in flight plus one SMSS (the prose's reading; the pseudo-code's "+ 1" has no unit); recovery ends, and the window is restored,
// when a packet sent after the timeout is acknowledged.
func (c *Controller) OnPTO(now time.Time, inflight int) {
	c.saveStateUponLoss()
	c.inRecovery, c.recoveryStart = true, c.clock(now)
	c.inflight = fmin(float64(max(inflight, 0)), maxWindow)
	c.cwnd = fmin(c.inflight+c.mss, maxWindow)
}

// OnSpuriousLoss undoes the reaction to losses later found spurious (§5.5.11).
func (c *Controller) OnSpuriousLoss() {
	c.restoreCwnd()
	c.inRecovery = false // Recovery ends by undoing (§5.6.4.4).
	c.lossInRound, c.lossEventsInRound = false, 0
	c.resetFullBw()
	c.bwShortterm = fmax(c.bwShortterm, c.undoBwShortterm)
	c.inflightShortterm = fmax(c.inflightShortterm, c.undoInflightShortterm)
	c.inflightLongterm = fmax(c.inflightLongterm, c.undoInflightLongterm)
	if c.undoValid {
		switch {
		case c.undoMode == Startup && c.mode != Startup:
			c.fullBwReached = false
			if c.mode != ProbeRTT {
				c.enterStartup()
			}
		case c.undoMode == ProbeBWUp && c.mode != ProbeBWUp:
			if c.mode != ProbeRTT {
				c.startProbeBWRefill()
			}
		}
	}
	c.undoValid = false
}

// --- Delivery rate sampling (§4.1.2) ---

func (c *Controller) updateRateSample(t int64, p *PacketState) {
	if p.deliveredTime == 0 {
		return
	}
	c.delivered += float64(p.size)
	c.deliveredTime = t
	if !c.rs.hasData || p.sendTime >= c.rs.lastEnd {
		c.rs.hasData = true
		c.rs.priorDelivered = p.delivered
		c.rs.priorTime = p.deliveredTime
		c.rs.isAppLimited = p.appLimited
		c.rs.sendElapsed = p.sendTime - p.firstSendTime
		c.rs.ackElapsed = c.deliveredTime - p.deliveredTime
		c.rs.txInFlight = p.txInFlight
		c.rs.lost = c.lostTotal - p.lost
		c.rs.lastEnd = p.sendTime
		c.firstSendTime = p.sendTime
	}
}

func (c *Controller) generateRateSample() {
	if c.appLimited != 0 && c.delivered > c.appLimited {
		c.appLimited = 0
	}
	c.rs.deliveryRate, c.rs.delivered = 0, 0
	if !c.rs.hasData || c.rs.priorTime == 0 {
		return
	}
	c.rs.interval = max(c.rs.sendElapsed, c.rs.ackElapsed)
	c.rs.delivered = c.delivered - c.rs.priorDelivered
	if c.rs.interval <= 0 || (c.connMinRTT > 0 && c.rs.interval < c.connMinRTT) {
		return
	}
	c.rs.deliveryRate = c.rs.delivered * 1e9 / float64(c.rs.interval)
}

// --- Per-ACK model and state (§5.2.3) ---

func (c *Controller) updateModelAndState(t int64) {
	c.updateLatestDeliverySignals()
	c.updateCongestionSignals()
	c.updateACKAggregation(t)
	c.checkFullBWReached()
	c.checkStartupDone()
	c.checkDrainDone(t)
	c.updateProbeBWCyclePhase(t)
	c.updateMinRTT(t)
	c.checkProbeRTT(t)
	c.advanceLatestDeliverySignals()
	c.boundBWForModel()
}

func (c *Controller) updateControlParameters() {
	c.setPacingRate()
	c.setSendQuantum()
	c.setCwnd()
}

// --- Rounds (§5.5.1) ---

func (c *Controller) startRound() { c.nextRoundDelivered = c.delivered }

func (c *Controller) updateRound() {
	c.roundStart = false
	if c.rs.hasData && c.rs.priorDelivered >= c.nextRoundDelivered {
		c.startRound()
		c.roundCount++
		c.roundsSinceProbe++
		c.roundStart = true
		c.cwndLimited = [2]bool{false, c.cwndLimited[0]}
	}
}

// --- Bandwidth (§5.5.2–5.5.6) ---

func (c *Controller) updateMaxBw() {
	c.updateRound()
	if c.rs.deliveryRate > 0 && (c.rs.deliveryRate >= c.maxBw.get() || !c.rs.isAppLimited) {
		c.maxBw.update(c.rs.deliveryRate, c.cycleCount)
	}
}

func (c *Controller) advanceMaxBwFilter() {
	c.cycleCount++
	c.maxBw.advance(c.cycleCount)
}

func (c *Controller) boundBWForModel() { c.bw = fmin(c.maxBw.get(), c.bwShortterm) }

func (c *Controller) bdpMultiple(gain float64) float64 {
	if c.minRTT < 0 {
		return c.initialCwnd
	}
	return gain * c.bw * float64(c.minRTT) * 1e-9
}

func (c *Controller) bdp() float64 { return c.bdpMultiple(1) }

// --- min_rtt and ProbeRTT (§5.3.4, §5.5.7) ---

func (c *Controller) updateMinRTT(t int64) {
	c.minRTTExpired = t > c.minRTTStamp+int64(minRTTFilterLen)
	if c.minRTTExpired {
		c.probeRTTCwnd = c.bdpMultiple(probeRTTCwndGain)
	}
	if c.rs.rtt >= 0 && (c.minRTT < 0 || c.rs.rtt < c.minRTT || c.minRTTExpired) {
		c.minRTT = c.rs.rtt
		c.minRTTStamp = t
	}
}

func (c *Controller) checkProbeRTT(t int64) {
	if c.mode != ProbeRTT && c.minRTTExpired && !c.idleRestart {
		c.saveCwnd()
		c.mode = ProbeRTT
		c.pacingGain, c.cwndGain = 1, probeRTTCwndGain
		c.probeRTTDoneStamp = 0
		c.isBwProbeStopping = true
		c.startRound()
	}
	if c.mode == ProbeRTT {
		c.handleProbeRTT(t)
	}
	if c.rs.delivered > 0 {
		c.idleRestart = false
	}
}

func (c *Controller) handleProbeRTT(t int64) {
	c.SetAppLimited(int(c.inflight))
	switch {
	case c.probeRTTDoneStamp == 0 && c.inflight <= c.probeRTTCwndValue():
		c.probeRTTDoneStamp = t + int64(probeRTTDuration)
		c.probeRTTRoundDone = false
		c.startRound()
	case c.probeRTTDoneStamp != 0:
		if c.roundStart {
			c.probeRTTRoundDone = true
		}
		if c.probeRTTRoundDone {
			c.checkProbeRTTDone(t)
		}
	}
}

func (c *Controller) checkProbeRTTDone(t int64) {
	if c.probeRTTDoneStamp != 0 && t > c.probeRTTDoneStamp {
		c.minRTTStamp = t
		c.restoreCwnd()
		c.exitProbeRTT(t)
	}
}

func (c *Controller) exitProbeRTT(t int64) {
	c.resetShortTermModel()
	if c.fullBwReached {
		c.startProbeBWDown(t)
		c.startProbeBWCruise()
	} else {
		c.enterStartup()
	}
}

func (c *Controller) probeRTTCwndValue() float64 {
	return fmax(fmin(c.bdpMultiple(probeRTTCwndGain), c.probeRTTCwnd), c.minPipeCwnd())
}

// --- Startup and Drain (§5.3.1, §5.3.2) ---

func (c *Controller) enterStartup() {
	c.mode = Startup
	c.pacingGain, c.cwndGain = startupPacingGain, defaultCwndGain
}

func (c *Controller) resetFullBw() { c.fullBw, c.fullBwCnt, c.fullBwNow = 0, 0, false }

func (c *Controller) checkFullBWReached() {
	if c.fullBwNow || !c.roundStart || c.rs.isAppLimited {
		return
	}
	if c.rs.deliveryRate >= c.fullBw*fullBwGrowth {
		c.resetFullBw()
		c.fullBw = c.rs.deliveryRate
		return
	}
	c.fullBwCnt++
	c.fullBwNow = c.fullBwCnt >= fullBwCount
	if c.fullBwNow {
		c.fullBwReached = true
	}
}

func (c *Controller) checkStartupHighLoss() {
	// QUIC acknowledges ranges, so the connection always has selective acknowledgements.
	if c.fullBwReached || !c.lossRoundStart || !c.inRecovery || c.lossEventsInRound < startupFullLossCnt ||
		!c.isInflightTooHigh() {
		return
	}
	c.undoMode, c.undoValid = Startup, true
	c.fullBwReached = true
	c.inflightLongterm = fmax(c.bdp(), c.inflightLatest)
}

func (c *Controller) checkStartupDone() {
	c.checkStartupHighLoss()
	if c.mode == Startup && c.fullBwReached {
		c.mode = Drain
		c.pacingGain, c.cwndGain = drainPacingGain, defaultCwndGain
		c.drainStartRound = c.roundCount
	}
}

func (c *Controller) checkDrainDone(t int64) {
	if c.mode == Drain && (c.inflight <= c.inflightGain(1) || c.roundCount > c.drainStartRound+drainMaxRounds) {
		c.cwndGain = defaultCwndGain // EnterProbeBW (§5.3.3.9).
		c.startProbeBWDown(t)
	}
}

// --- ProbeBW (§5.3.3) ---

func (c *Controller) pickProbeWait() {
	// T_bbr is 2 s plus a uniform draw in [0, 1 s); starting the round count at 0 or 1 makes the Reno bound 63 or
	// 62 rounds (§5.3.3.8.2).
	c.roundsSinceProbe = uint64(c.rng.IntN(2))
	c.bwProbeWait = int64(2*time.Second) + c.rng.Int64N(int64(time.Second))
}

func (c *Controller) resetCongestionSignals() {
	c.lossInRound, c.lossEventsInRound = false, 0
	c.bwLatest, c.inflightLatest = 0, 0
}

func (c *Controller) resetShortTermModel() { c.bwShortterm, c.inflightShortterm = inf, inf }

func (c *Controller) startProbeBWDown(t int64) {
	c.resetCongestionSignals()
	c.probeUpAckedPerInc = inf
	c.pickProbeWait()
	c.cycleStamp = t
	c.isBwProbeStopping = true
	c.startRound()
	c.mode = ProbeBWDown
	c.pacingGain, c.cwndGain = 0.9, defaultCwndGain
}

func (c *Controller) startProbeBWCruise() {
	c.mode = ProbeBWCruise
	c.pacingGain, c.cwndGain = 1, defaultCwndGain
}

func (c *Controller) startProbeBWRefill() {
	c.resetShortTermModel()
	c.probeUpRounds, c.probeUpAcked = 0, 0
	c.prevProbePrecautionary = false
	c.isBwProbeStopping = false
	c.startRound()
	c.mode = ProbeBWRefill
	c.pacingGain, c.cwndGain = 1, defaultCwndGain
}

func (c *Controller) startProbeBWUp(t int64) {
	c.startRound()
	c.resetFullBw()
	c.fullBw = c.rs.deliveryRate
	c.mode = ProbeBWUp
	c.pacingGain, c.cwndGain = 1.25, probeUpCwndGain
	c.cycleStamp = t
	c.raiseInflightLongtermSlope()
}

func (c *Controller) isTimeToProbeBW(t int64) bool {
	if t > c.cycleStamp+c.bwProbeWait || c.isRenoCoexistenceProbeTime() {
		c.startProbeBWRefill()
		return true
	}
	return false
}

// isRenoCoexistenceProbeTime compares the rounds since the last probe with the target inflight in packets, capped
// by the Reno bound (§5.3.3.8.2; the pseudo-code compares bytes with rounds, the prose says packets).
func (c *Controller) isRenoCoexistenceProbeTime() bool {
	// rounds ≥ min(⌊target/SMSS⌋, 63), without the division: ⌊target/SMSS⌋ ≤ r ⇔ target < (r+1)·SMSS.
	r := c.roundsSinceProbe
	return r >= renoMaxRounds || float64(r+1)*c.mss > c.targetInflight()
}

func (c *Controller) targetInflight() float64 { return fmin(c.bdp(), c.cwnd) }

func (c *Controller) inflightWithHeadroom() float64 {
	if math.IsInf(c.inflightLongterm, 1) {
		return inf
	}
	h := fmax(c.mss, headroom*c.inflightLongterm)
	return fmax(c.inflightLongterm-h, c.minPipeCwnd())
}

func (c *Controller) isTimeToCruise() bool {
	return c.inflight <= c.inflightWithHeadroom() && c.inflight <= c.inflightGain(1)
}

// isCwndLimited is the transport's C.is_cwnd_limited: whether the window, not the application or pacing, held a
// send back in this round or the last one, as Linux's and RFC 7661's notion (the draft does not define it).
func (c *Controller) isCwndLimited() bool {
	return c.cwndLimited[0] || c.cwndLimited[1] || c.inflight+c.mss > c.cwnd
}

func (c *Controller) isTimeToGoDown() bool {
	if c.prevProbeTooHigh && c.inflight >= c.inflightLongterm {
		c.prevProbePrecautionary = true
		return true
	}
	if c.isCwndLimited() && c.cwnd >= c.inflightLongterm {
		c.resetFullBw()
		c.fullBw = c.rs.deliveryRate
	} else if c.fullBwNow {
		return true
	}
	return false
}

func (c *Controller) updateProbeBWCyclePhase(t int64) {
	if !c.fullBwReached || c.adaptLongTermModel() || !c.mode.isProbeBW() {
		return
	}
	switch c.mode {
	case ProbeBWDown:
		if !c.isTimeToProbeBW(t) && c.isTimeToCruise() {
			c.startProbeBWCruise()
		}
	case ProbeBWCruise:
		c.isTimeToProbeBW(t)
	case ProbeBWRefill:
		// One packet-timed round of REFILL (§5.3.3.3).
		if c.roundStart {
			c.checkProbeLoss = true
			c.startProbeBWUp(t)
		}
	case ProbeBWUp:
		if c.isTimeToGoDown() {
			c.prevProbeTooHigh = false
			c.startProbeBWDown(t)
		}
	}
}

// adaptLongTermModel reports whether it started a new probe (§5.3.3.9).
func (c *Controller) adaptLongTermModel() bool {
	if c.isBwProbeStopping && c.roundStart {
		c.checkProbeLoss = false
		c.isBwProbeStopping = false
		if c.mode.isProbeBW() && !c.rs.isAppLimited {
			c.advanceMaxBwFilter()
		}
		if c.mode.isProbeBW() && c.prevProbePrecautionary && !c.prevProbeTooHigh {
			c.startProbeBWRefill()
			return true
		}
	}
	if !c.isInflightTooHigh() {
		if math.IsInf(c.inflightLongterm, 1) {
			return false
		}
		c.inflightLongterm = fmax(c.inflightLongterm, c.rs.txInFlight)
		if c.mode == ProbeBWUp {
			c.probeInflightLongtermUpward()
		}
	}
	return false
}

func (c *Controller) raiseInflightLongtermSlope() {
	growth := math.Ldexp(1, c.probeUpRounds)
	c.probeUpRounds = min(c.probeUpRounds+1, maxProbeUpRounds)
	c.probeUpAckedPerInc = fmax(c.cwnd/growth, c.mss)
}

func (c *Controller) probeInflightLongtermUpward() {
	if !c.isCwndLimited() || c.cwnd < c.inflightLongterm {
		return
	}
	c.probeUpAcked += c.rs.newlyAcked
	if c.probeUpAcked >= c.probeUpAckedPerInc {
		delta := math.Floor(c.probeUpAcked / c.probeUpAckedPerInc)
		c.probeUpAcked -= delta * c.probeUpAckedPerInc
		c.inflightLongterm += delta * c.mss
	}
	if c.roundStart {
		c.raiseInflightLongtermSlope()
	}
}

// --- Aggregation (§5.5.9) ---

func (c *Controller) updateACKAggregation(t int64) {
	expected := c.bw * float64(t-c.extraAckedStart) * 1e-9
	if c.extraAckedDelivered <= expected {
		c.extraAckedDelivered = 0
		c.extraAckedStart = t
		expected = 0
	}
	c.extraAckedDelivered += c.rs.newlyAcked
	extra := fmin(c.extraAckedDelivered-expected, c.cwnd)
	if c.fullBwReached {
		c.extraAcked.setLen(extraAckedFilterLen)
	} else {
		c.extraAcked.setLen(1)
	}
	c.extraAcked.update(extra, c.roundCount)
}

// --- Loss (§5.5.10, §5.5.11, §5.6.4.4) ---

func (c *Controller) saveStateUponLoss() {
	c.saveCwnd()
	c.undoValid = false
	c.undoBwShortterm, c.undoInflightShortterm, c.undoInflightLongterm = c.bwShortterm, c.inflightShortterm, c.inflightLongterm
}

func (c *Controller) noteLoss() {
	if !c.lossInRound {
		c.lossRoundDelivered = c.delivered
		c.saveStateUponLoss()
	}
	c.lossInRound = true
	c.lossEventsInRound++
}

func (c *Controller) handleLostPacket(t int64, p *PacketState) {
	c.noteLoss()
	if !c.checkProbeLoss {
		return
	}
	c.rs.txInFlight = p.txInFlight
	c.rs.lost = c.lostTotal - p.lost
	c.rs.isAppLimited = p.appLimited
	if c.isInflightTooHigh() {
		c.rs.txInFlight = c.inflightAtLoss(p)
		c.handleInflightTooHigh(t)
	}
}

func (c *Controller) isInflightTooHigh() bool { return c.rs.lost > c.rs.txInFlight*lossThresh }

func (c *Controller) inflightAtLoss(p *PacketState) float64 {
	size := float64(p.size)
	inflightPrev := c.rs.txInFlight - size
	lostPrev := c.rs.lost - size
	lostPrefix := (lossThresh*inflightPrev - lostPrev) / (1 - lossThresh)
	return inflightPrev + lostPrefix
}

func (c *Controller) handleInflightTooHigh(t int64) {
	c.prevProbeTooHigh = true
	c.checkProbeLoss = false
	if !c.rs.isAppLimited {
		c.inflightLongterm = fmax(c.rs.txInFlight, c.targetInflight()*beta)
	}
	if c.mode == ProbeBWUp {
		c.undoMode, c.undoValid = ProbeBWUp, true
		c.startProbeBWDown(t)
	}
}

func (c *Controller) updateLatestDeliverySignals() {
	c.lossRoundStart = false
	c.bwLatest = fmax(c.bwLatest, c.rs.deliveryRate)
	c.inflightLatest = fmax(c.inflightLatest, c.rs.delivered)
	if c.rs.hasData && c.rs.priorDelivered >= c.lossRoundDelivered {
		c.lossRoundDelivered = c.delivered
		c.lossRoundStart = true
	}
}

func (c *Controller) advanceLatestDeliverySignals() {
	if c.lossRoundStart {
		c.bwLatest = c.rs.deliveryRate
		c.inflightLatest = c.rs.delivered
		c.lossEventsInRound = 0
	}
}

func (c *Controller) updateCongestionSignals() {
	c.updateMaxBw()
	if c.lossRoundStart {
		c.adaptLowerBoundsFromCongestion()
		c.lossInRound = false
	}
}

func (c *Controller) isProbingBW() bool {
	return c.mode == Startup || c.mode == ProbeBWRefill || c.mode == ProbeBWUp
}

func (c *Controller) adaptLowerBoundsFromCongestion() {
	if c.isProbingBW() || !c.lossInRound {
		return
	}
	if math.IsInf(c.bwShortterm, 1) {
		c.bwShortterm = c.maxBw.get()
	}
	if math.IsInf(c.inflightShortterm, 1) {
		c.inflightShortterm = c.cwnd
	}
	c.bwShortterm = fmax(c.bwLatest, beta*c.bwShortterm)
	c.inflightShortterm = fmax(c.inflightLatest, beta*c.inflightShortterm)
}

// --- Idle restart (§5.4.1) ---

func (c *Controller) handleRestartFromIdle(t int64) {
	if c.inflight == 0 && c.appLimited != 0 {
		c.idleRestart = true
		c.extraAckedStart = t
		if c.mode.isProbeBW() {
			c.setPacingRateWithGain(1)
		} else if c.mode == ProbeRTT {
			c.checkProbeRTTDone(t)
		}
	}
}

// --- Control parameters (§5.6) ---

func (c *Controller) setPacingRateWithGain(gain float64) {
	rate := gain * c.bw * (100 - pacingMarginPercent) / 100
	// With no bandwidth sample yet (bw 0) the rate keeps its last value rather than stalling the pacer at 0.
	if rate > 0 && (c.fullBwReached || rate > c.pacingRate) {
		c.pacingRate = rate
	}
}

func (c *Controller) setPacingRate() { c.setPacingRateWithGain(c.pacingGain) }

func (c *Controller) setSendQuantum() {
	c.sendQuantum = fmax(fmin(c.pacingRate*time.Millisecond.Seconds(), sendQuantumMax), 2*c.mss)
}

func (c *Controller) minPipeCwnd() float64 { return minPipeCwndPackets * c.mss }

// quantizationBudget is §5.6.4.2's, with QUIC's offload budget: one send quantum.
func (c *Controller) quantizationBudget(v float64) float64 {
	v = fmax(fmax(v, c.sendQuantum), c.minPipeCwnd())
	if c.mode == ProbeBWUp {
		v += 2 * c.mss
	}
	return v
}

func (c *Controller) inflightGain(gain float64) float64 {
	return c.quantizationBudget(c.bdpMultiple(gain))
}

func (c *Controller) saveCwnd() {
	if !c.inRecovery && c.mode != ProbeRTT {
		c.priorCwnd = c.cwnd
	} else {
		c.priorCwnd = fmax(c.priorCwnd, c.cwnd)
	}
}

func (c *Controller) restoreCwnd() { c.cwnd = fmax(c.cwnd, c.priorCwnd) }

func (c *Controller) setCwnd() {
	c.maxInflight = c.quantizationBudget(c.bdpMultiple(c.cwndGain) + c.extraAcked.get())
	if c.fullBwReached {
		c.cwnd = fmin(c.cwnd+c.rs.newlyAcked, c.maxInflight)
	} else if c.cwnd < c.maxInflight || c.delivered < c.initialCwnd {
		c.cwnd += c.rs.newlyAcked
	}
	c.cwnd = fmax(c.cwnd, c.minPipeCwnd())
	if c.mode == ProbeRTT {
		c.cwnd = fmin(c.cwnd, c.probeRTTCwndValue())
	}
	// BoundCwndForModel (§5.6.4.7).
	capv := inf
	if c.mode.isProbeBW() && c.mode != ProbeBWCruise {
		capv = c.inflightLongterm
	} else if c.mode == ProbeRTT || c.mode == ProbeBWCruise {
		capv = c.inflightWithHeadroom()
	}
	capv = fmax(fmin(capv, c.inflightShortterm), c.minPipeCwnd())
	c.cwnd = fmin(fmin(c.cwnd, capv), maxWindow)
}

// windowedMax is a max filter over the current unit of a monotonic count (ProbeBW cycles or rounds) and the len-1
// before it: one slot per unit, the exact form of the draft's windowed filters (§5.5.4: max_bw over 2 cycles, §5.5.9:
// extra_acked over 10 rounds or 1). A unit with no sample holds 0, so the filter decays as the count advances.
type windowedMax struct {
	len  uint64 // 1..maxFilterLen.
	t    uint64 // The current unit.
	slot [maxFilterLen]float64
	max  float64
}

const maxFilterLen = extraAckedFilterLen

func (w *windowedMax) get() float64 { return w.max }

// advance moves the filter to unit t, dropping the units that left the window.
func (w *windowedMax) advance(t uint64) {
	if t <= w.t {
		return
	}
	for u, n := w.t+1, 0; u <= t && n < maxFilterLen; u, n = u+1, n+1 {
		w.slot[u%maxFilterLen] = 0
	}
	w.t = t
	w.recompute()
}

func (w *windowedMax) recompute() {
	w.max = 0
	for k := range min(w.len, maxFilterLen) {
		w.max = fmax(w.max, w.slot[(w.t-k)%maxFilterLen])
	}
}

func (w *windowedMax) update(v float64, t uint64) {
	w.advance(t)
	if t < w.t {
		return // An old unit: already out of the window or folded in.
	}
	k := t % maxFilterLen
	w.slot[k] = fmax(w.slot[k], v)
	w.max = fmax(w.max, w.slot[k])
}

// setLen changes the window, as extra_acked's does when the pipe is first full.
func (w *windowedMax) setLen(n uint64) {
	if w.len != n {
		w.len = n
		w.recompute()
	}
}

// fmin and fmax are min and max for the controller's quantities, which are never NaN (Check guards that): the
// built-ins' NaN and signed-zero handling costs a few nanoseconds each, and setCwnd alone calls a dozen.
func fmin(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

func fmax(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
