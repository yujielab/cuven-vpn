package cuventransport

import (
	"errors"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
	"github.com/yujielab/cuven-vpn/core/internal/cc/romecc"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// Turbo mode (极速模式, ROME-v1 §9.2): a fixed-rate sender with a circuit breaker, granted per session on carrier Q
// only, never above the server's and the user's caps. It is unfair to other traffic and detectable from its loss
// response; the client must have told the user so before asking.
const (
	turboMinAck           = 0.8 // compensates up to 20 % loss
	turboHalveBelow       = 0.5 // three periods below: halve the rate
	turboEndBelow         = 0.2 // this long below: end turbo
	turboEndAfter         = 10 * time.Second
	turboFloor            = 256 << 10 // bytes/s: halving stops here
	turboMinRate          = 64 << 10  // a request below this is refused
	turboMinWindowPackets = 32
	turboRetryAfter       = 60 * time.Second
)

// ccState is a session's sending mode.
type ccState struct {
	turbo       *romeTurbo
	turboConn   *quic.Conn // the connection turbo runs on
	installedAt time.Time  // when turbo was last installed: the fork's interval between sender changes runs from it
	rate        uint64     // turbo's granted rate, bytes per second
	retryAfter  time.Time  // no turbo before this, after the breaker ended it
}

// defaultCC returns the sender of Rome's connections in default mode (RomeOptions.QUICSender), made by romecc with
// the experiment switches in force (core/rome/exp: cc-rttconfirm, cc-drain, cc-lt-*). Without a switch, bbrq, bbr1
// and newreno are exactly the fork's congestion.BBRv1BDPProbe, BBRv1 and NewReno.
func (s *RomeServer) defaultCC() congestion.Controller { return romecc.New(s.opts.QUICSender) }

// relayHasDefault reports whether a new connection already runs Rome's default sender: the relay's -quic-cc, which
// offers bbr1 and newreno only. A BBRv1 switch (cc-rttconfirm, cc-drain, cc-qcap) makes Rome's bbr1 differ from the relay's.
func (s *RomeServer) relayHasDefault() bool {
	switch s.opts.QUICSender {
	case romecc.BBR1:
		return s.bbr && !romecc.Switched()
	case "newreno":
		return !s.bbr
	}
	return false
}

// applySender gives a newly admitted carrier Q connection Rome's default sender (Cuven Solomon's keep the relay's).
// Turbo already running on this connection (requested in 0-RTT data, before admission) stays; turbo of an earlier
// connection is gone with it, and the client asks again. The session's sender changes are serialized by ccMu.
func (s *RomeServer) applySender(rc *romeConn) {
	sess := rc.session
	if sess == nil || rc.quic == nil {
		return
	}
	sess.ccMu.Lock()
	defer sess.ccMu.Unlock()
	sess.mu.Lock()
	keep := sess.cc.turbo != nil && sess.cc.turboConn == rc.quic
	if !keep {
		sess.cc.turbo, sess.cc.turboConn = nil, nil
	}
	sess.mu.Unlock()
	if !keep && !s.relayHasDefault() {
		set := s.opts.setSender
		if set == nil {
			set = romeSetSender
		}
		ctrl := s.defaultCC()
		if set(rc.quic, ctrl) == nil {
			RomeNoteSender(rc.quic, ctrl) // rome_fecfloor.go: udpfec's gate reads its floor
		}
	}
}

// romeIntervalMargin is added to the rest of the fork's interval before the default sender is put back.
const romeIntervalMargin = 20 * time.Millisecond

// romeSetSender installs a connection's first sender, which does not spend the fork's interval between sender changes,
// so the client may ask for turbo at once (quic-go patch 19); a test replaces it per server (RomeOptions.setSender).
var romeSetSender = func(c *quic.Conn, ctrl congestion.Controller) error { return c.SetInitialCongestionControl(ctrl) }

// romeChangeSender puts the default sender back after turbo (quic-go patch 19); tests replace it.
var romeChangeSender = func(c *quic.Conn, ctrl congestion.Controller) error { return c.SetCongestionControl(ctrl) }

// requestCC answers a client's ROME_CC: default mode always; turbo when offered, on carrier Q, within the caps. The
// session's CC messages go out in the order of the changes they report (ccOutMu).
func (s *romeSession) requestCC(c rome.CC) {
	s.ccOutMu.Lock()
	defer s.ccOutMu.Unlock()
	_ = s.sendControl(rome.AppendCC(nil, s.changeCC(c)))
}

// changeCC applies a ROME_CC request and returns the answer. The answer is sent after s.ccMu is released: a write to
// the control stream can wait for flow control, and the next connection's admission (applySender) waits for s.ccMu.
func (s *romeSession) changeCC(c rome.CC) rome.CC {
	s.ccMu.Lock()
	defer s.ccMu.Unlock()
	var quicConn *quic.Conn
	if rc := s.connection(); rc != nil {
		quicConn = rc.quic
	}
	if c.Mode == rome.ModeDefault {
		s.mu.Lock()
		wasTurbo := s.cc.turbo != nil
		s.cc.turbo, s.cc.turboConn = nil, nil
		s.mu.Unlock()
		if wasTurbo && quicConn != nil {
			s.restoreDefault(quicConn)
		}
		return rome.CC{Mode: rome.ModeDefault, Reason: rome.CCGranted}
	}
	limit := min(s.srv.opts.TurboMaxRate, s.user.turbo)
	if limit == 0 || quicConn == nil {
		return rome.CC{Mode: rome.ModeDefault, Reason: rome.CCNoTurbo}
	}
	s.mu.Lock()
	running, runningRate := s.cc.turbo != nil && s.cc.turboConn == quicConn, s.cc.rate
	s.mu.Unlock()
	if running {
		// The fork refuses a new controller within its interval, and the running one stays: the answer says so.
		return rome.CC{Mode: rome.ModeTurbo, Rate: runningRate, Reason: rome.CCPolicy}
	}
	s.mu.Lock()
	retry := s.cc.retryAfter
	s.mu.Unlock()
	if time.Now().Before(retry) {
		return rome.CC{Mode: rome.ModeDefault, Reason: rome.CCBreaker}
	}
	if c.Rate < turboMinRate {
		return rome.CC{Mode: rome.ModeDefault, Reason: rome.CCPolicy}
	}
	rate, reason := c.Rate, uint64(rome.CCGranted)
	if rate > limit {
		rate, reason = limit, rome.CCCapped
	}
	var t *romeTurbo
	t = newRomeTurbo(float64(rate), func(newRate float64, end bool) { go s.turboBreaker(t, newRate, end) })
	if err := quicConn.SetCongestionControl(t); err != nil {
		return rome.CC{Mode: rome.ModeDefault, Reason: rome.CCPolicy}
	}
	RomeNoteSender(quicConn, t) // turbo has no floor: udpfec's gate goes by its packet rule
	if s.restoreTimer != nil {  // a default sender still waiting for the interval is not wanted now
		s.restoreTimer.Stop()
		s.restoreTimer = nil
	}
	s.mu.Lock()
	s.cc.turbo, s.cc.turboConn, s.cc.installedAt, s.cc.rate = t, quicConn, time.Now(), rate
	s.mu.Unlock()
	return rome.CC{Mode: rome.ModeTurbo, Rate: rate, Reason: reason}
}

// turboBreaker reports the breaker's action on t to the client; at the end of turbo it restores the default
// controller. It runs off the connection's run loop (the controller's callbacks must not block it), and does nothing
// once t is no longer the session's turbo (the client ended it, or a new connection came).
func (s *romeSession) turboBreaker(t *romeTurbo, rate float64, end bool) {
	s.ccOutMu.Lock()
	defer s.ccOutMu.Unlock()
	s.ccMu.Lock()
	s.mu.Lock()
	current := s.cc.turbo == t
	conn := s.cc.turboConn
	if current && end {
		s.cc.turbo, s.cc.turboConn = nil, nil
		s.cc.retryAfter = time.Now().Add(turboRetryAfter)
	}
	s.mu.Unlock()
	if current && end && conn != nil {
		s.restoreDefault(conn)
	}
	s.ccMu.Unlock()
	switch {
	case !current:
	case end:
		_ = s.sendControl(rome.AppendCC(nil, rome.CC{Mode: rome.ModeDefault, Reason: rome.CCBreaker}))
	default:
		_ = s.sendControl(rome.AppendCC(nil, rome.CC{Mode: rome.ModeTurbo, Rate: uint64(rate), Reason: rome.CCBreaker}))
	}
}

// restoreDefault puts the default sender back on c after turbo; s.ccMu is held. Within the fork's interval since
// turbo was installed the change is refused, so it is made when the interval ends, unless turbo came back meanwhile.
// At most one such change waits (s.restoreTimer).
func (s *romeSession) restoreDefault(c *quic.Conn) {
	if s.restoreTimer != nil {
		s.restoreTimer.Stop()
		s.restoreTimer = nil
	}
	ctrl := s.srv.defaultCC()
	err := romeChangeSender(c, ctrl)
	if err == nil {
		RomeNoteSender(c, ctrl)
	}
	if !errors.Is(err, quic.ErrCongestionControlTooSoon) {
		return
	}
	s.mu.Lock()
	since := time.Since(s.cc.installedAt)
	s.mu.Unlock()
	wait := max(quic.CongestionControlInterval-since, 0) + romeIntervalMargin
	var timer *time.Timer
	timer = time.AfterFunc(wait, func() {
		s.ccMu.Lock()
		defer s.ccMu.Unlock()
		if s.restoreTimer != timer {
			return // replaced or cancelled
		}
		s.restoreTimer = nil
		s.mu.Lock()
		turbo := s.cc.turbo != nil
		s.mu.Unlock()
		if !turbo && !s.closed() {
			s.restoreDefault(c)
		}
	})
	s.restoreTimer = timer
}

// romeTurbo is the turbo controller (§9.2). Its methods run on the connection's run loop.
//
// It paces at R / max(A_c, 0.8): R is the granted rate and A_c the acknowledged fraction of the last period's rounds
// without a standing queue, so it compensates random loss as Hysteria 2's Brutal does. Unlike Brutal it does not
// compensate the loss of its own queue: a fixed-rate sender asked for slightly more than the line carries (the line
// rate counts packet headers, R does not) sees its queue overflow, raises its rate for the loss, overflows more, and
// ends at the 0.8 floor, sending 25 % more than the line delivers and keeping the queue full (the field lab measured
// 1.25 wire bytes per payload byte and 372 RPM, against BBR's 490). After a round whose lowest RTT sample shows a
// standing queue, the queue cap C holds the rate just under what the line delivered over the run of such rounds, and
// returns to that rate as soon as an RTT sample is back at the base, so the line is never left short; it grows again
// by 5 % per round without one. A forced drain renews the base RTT when no sample has confirmed it for 28 s.
type romeTurbo struct {
	rate        float64 // R, bytes per second
	rtt         congestion.RTT
	datagram    int
	ack         float64 // A over the last period, for the breaker
	ackClean    float64 // A_c: A over the last period's rounds without a standing queue
	periodStart time.Time
	acked, lost int
	// Acknowledged and lost bytes of the period's rounds without a standing queue.
	cleanAcked, cleanLost int
	// The current round: its start, its acknowledged and lost bytes, and its lowest RTT sample.
	roundStart            time.Time
	roundAcked, roundLost int
	roundMinRTT, sample   time.Duration
	baseRTT               time.Duration // the lowest RTT sample, renewed when older than turboBaseRTTWindow
	baseRTTAt             time.Time
	cap                   float64 // C, bytes per second; 0: none
	// The current run of rounds with a standing queue, when the line was busy: its acknowledged bytes and length,
	// whose mean is the line's delivery rate; drainFrom is that rate while C drains the queue, else 0.
	satAcked    int
	satTime     time.Duration
	drainFrom   float64
	probeTill   time.Time     // a forced drain that renews the base RTT runs until then
	probeMin    time.Duration // its lowest RTT sample
	lowPeriods  int
	severeSince time.Time
	ended       bool
	notify      func(rate float64, end bool)
}

const (
	turboBaseRTTWindow = 30 * time.Second
	turboQueueMin      = 6 * time.Millisecond // a standing queue: the round's lowest RTT above base + max(base/8, this)
	turboDrain         = 0.95                 // C after a round with a standing queue, as a share of the delivery rate
	turboCapGrowth     = 1.05                 // C's growth per round without one
	// A drain stops just short of empty, when an RTT sample is back within max(base/32, this) of base, so the line
	// is never left short. When no sample has confirmed the base RTT for turboBaseRTTWindow less turboProbeLead, a
	// forced drain at turboProbeDrain renews it, which a queue that never empties would let drift upwards; it ends at
	// the first sample at the base, or after two round trips (then the base is the drain's lowest sample).
	turboDrainedMargin = time.Millisecond
	turboProbeLead     = 2 * time.Second
	turboProbeDrain    = 0.9
)

var _ congestion.Controller = (*romeTurbo)(nil)

// NewTurbo returns ROME-v1 §9.2's turbo controller at rate bytes per second for a client's own uplink. notify hears
// the circuit breaker: a halved rate, or the end of turbo, after which the client puts its default sender back. It runs
// on the connection's run loop and must not block; nil hears nothing.
func NewTurbo(rate float64, notify func(rate float64, end bool)) congestion.Controller {
	if notify == nil {
		notify = func(float64, bool) {}
	}
	return newRomeTurbo(rate, notify)
}

func newRomeTurbo(rate float64, notify func(float64, bool)) *romeTurbo {
	return &romeTurbo{rate: rate, ack: 1, ackClean: 1, datagram: 1200, notify: notify}
}

func (t *romeTurbo) Start(st congestion.State) {
	t.rtt, t.periodStart, t.roundStart = st.RTT, st.Now, st.Now
	if st.MaxDatagramSize > 0 {
		t.datagram = st.MaxDatagramSize
	}
	t.acked, t.lost, t.cleanAcked, t.cleanLost = 0, 0, 0, 0
	t.roundAcked, t.roundLost, t.roundMinRTT, t.sample = 0, 0, 0, 0
	t.baseRTT, t.baseRTTAt, t.cap = 0, time.Time{}, 0 // a new path: forget the old one's queue
	t.satAcked, t.satTime, t.drainFrom, t.probeTill, t.probeMin = 0, 0, 0, time.Time{}, 0
}

func (t *romeTurbo) OnPacketSent(congestion.SentPacket) {}
func (t *romeTurbo) OnPacketAcked(int64, int)           {}
func (t *romeTurbo) OnSpuriousLoss(int64)               {}
func (t *romeTurbo) OnPTO(time.Time)                    {}

// OnRTTUpdated keeps the ACK frame's RTT sample for OnAckEvent, which has the time.
func (t *romeTurbo) OnRTTUpdated() {
	if t.rtt != nil {
		t.sample = t.rtt.LatestRTT()
	}
}

func (t *romeTurbo) OnCongestionEvent(_ int64, ecn bool) {
	if ecn {
		t.lost += t.datagram // a CE mark counts as a lost packet
		t.roundLost += t.datagram
	}
}

func (t *romeTurbo) OnAckEvent(e congestion.AckEvent) {
	for _, a := range e.Acked {
		t.acked += a.Bytes
		t.roundAcked += a.Bytes
	}
	for _, l := range e.Lost {
		t.lost += l.Bytes
		t.roundLost += l.Bytes
	}
	if s := t.sample; s > 0 {
		t.sample = 0
		if t.roundMinRTT == 0 || s < t.roundMinRTT {
			t.roundMinRTT = s
		}
		if t.baseRTT == 0 || s <= t.baseRTT || e.Time.Sub(t.baseRTTAt) > turboBaseRTTWindow {
			t.baseRTT, t.baseRTTAt = s, e.Time
		}
		if drained := s <= t.baseRTT+max(t.baseRTT/32, turboDrainedMargin); drained {
			t.baseRTTAt = e.Time // a sample at the base confirms it, and ends a forced drain
			t.probeTill, t.probeMin = time.Time{}, 0
			if t.drainFrom > 0 {
				t.cap, t.drainFrom = max(t.cap, t.drainFrom), 0
			}
		}
		if !t.probeTill.IsZero() && (t.probeMin == 0 || s < t.probeMin) {
			t.probeMin = s
		}
	}
	srtt := t.srtt()
	switch {
	case t.probeTill.IsZero() && t.baseRTT > 0 && e.Time.Sub(t.baseRTTAt) > turboBaseRTTWindow-turboProbeLead:
		t.probeTill, t.probeMin = e.Time.Add(2*srtt), 0 // no sample has confirmed the base for a while
	case !t.probeTill.IsZero() && e.Time.After(t.probeTill):
		if t.probeMin > 0 {
			t.baseRTT, t.baseRTTAt = t.probeMin, e.Time // the drained path's RTT
		}
		t.probeTill, t.probeMin = time.Time{}, 0
	}
	if d := e.Time.Sub(t.roundStart); d >= srtt && len(e.Acked) > 0 { // a loss timer's event does not end a round
		t.endRound(d)
		t.roundStart = e.Time
	}
	if e.Time.Sub(t.periodStart) < max(4*srtt, time.Second) {
		return
	}
	if total := t.acked + t.lost; total > 0 {
		t.ack = float64(t.acked) / float64(total)
	}
	if total := t.cleanAcked + t.cleanLost; total >= turboMinWindowPackets*t.datagram {
		t.ackClean = float64(t.cleanAcked) / float64(total)
	}
	t.acked, t.lost, t.cleanAcked, t.cleanLost, t.periodStart = 0, 0, 0, 0, e.Time
	t.breaker(e.Time)
}

// endRound applies the queue cap after a round of length d. A round without an RTT sample tells nothing about the
// queue: it counts as neither.
func (t *romeTurbo) endRound(d time.Duration) {
	queue := t.baseRTT > 0 && t.roundMinRTT > t.baseRTT+max(t.baseRTT/8, turboQueueMin)
	switch {
	case t.roundMinRTT == 0:
	case queue:
		t.satAcked, t.satTime = t.satAcked+t.roundAcked, t.satTime+d
		delivered := float64(t.satAcked) / t.satTime.Seconds() / max(t.ackClean, turboMinAck)
		t.cap, t.drainFrom = max(turboDrain*delivered, t.rate/2), delivered
	default:
		t.satAcked, t.satTime = 0, 0
		t.cleanAcked += t.roundAcked
		t.cleanLost += t.roundLost
		if t.cap > 0 {
			if t.cap *= turboCapGrowth; t.cap >= t.rate/turboMinAck {
				t.cap = 0
			}
		}
	}
	t.roundAcked, t.roundLost, t.roundMinRTT = 0, 0, 0
}

// breaker applies §9.2's circuit breaker at the end of a measurement period.
func (t *romeTurbo) breaker(now time.Time) {
	if t.ended {
		return
	}
	if t.ack < turboEndBelow {
		if t.severeSince.IsZero() {
			t.severeSince = now
		} else if now.Sub(t.severeSince) >= turboEndAfter {
			t.ended = true
			t.notify(0, true)
			return
		}
	} else {
		t.severeSince = time.Time{}
	}
	if t.ack < turboHalveBelow {
		if t.lowPeriods++; t.lowPeriods >= 3 {
			t.lowPeriods = 0
			if t.rate > turboFloor {
				t.rate = max(t.rate/2, turboFloor)
				t.notify(t.rate, false)
			}
		}
	} else {
		t.lowPeriods = 0
	}
}

func (t *romeTurbo) SetMaxDatagramSize(size int) {
	if size > 0 {
		t.datagram = size
	}
}

func (t *romeTurbo) srtt() time.Duration {
	if t.rtt != nil {
		if s := t.rtt.SmoothedRTT(); s > 0 {
			return s
		}
	}
	return 100 * time.Millisecond
}

// PacingRate is min(R / max(A_c, 0.8), C), and turboProbeDrain of that during a forced drain.
func (t *romeTurbo) PacingRate() float64 {
	p := t.rate / max(t.ackClean, turboMinAck)
	if t.cap > 0 {
		p = min(p, t.cap)
	}
	if !t.probeTill.IsZero() {
		p *= turboProbeDrain
	}
	return p
}

// Window is max(2·P·SRTT, 32 packets).
func (t *romeTurbo) Window() int {
	return max(int(2*t.PacingRate()*t.srtt().Seconds()), turboMinWindowPackets*t.datagram)
}

func (t *romeTurbo) CanSend(inFlight int) bool { return inFlight < t.Window() }
