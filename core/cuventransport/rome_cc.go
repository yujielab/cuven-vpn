package cuventransport

import (
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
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
	turbo      *romeTurbo
	retryAfter time.Time // no turbo before this, after the breaker ended it
}

// defaultCC returns the relay's default controller (-quic-cc).
func (s *RomeServer) defaultCC() congestion.Controller {
	if s.bbr {
		return congestion.BBRv1()
	}
	return congestion.NewReno()
}

// requestCC answers a client's ROME_CC: default mode always; turbo when offered, on carrier Q, within the caps.
func (s *romeSession) requestCC(c rome.CC) {
	reply := func(r rome.CC) { _ = s.sendControl(rome.AppendCC(nil, r)) }
	var quicConn *quic.Conn
	if rc := s.connection(); rc != nil {
		quicConn = rc.quic
	}
	if c.Mode == rome.ModeDefault {
		s.mu.Lock()
		wasTurbo := s.cc.turbo != nil
		s.cc.turbo = nil
		s.mu.Unlock()
		if wasTurbo && quicConn != nil {
			_ = quicConn.SetCongestionControl(s.srv.defaultCC())
		}
		reply(rome.CC{Mode: rome.ModeDefault, Reason: rome.CCGranted})
		return
	}
	limit := min(s.srv.opts.TurboMaxRate, s.user.turbo)
	if limit == 0 || quicConn == nil {
		reply(rome.CC{Mode: rome.ModeDefault, Reason: rome.CCNoTurbo})
		return
	}
	s.mu.Lock()
	retry := s.cc.retryAfter
	s.mu.Unlock()
	if time.Now().Before(retry) {
		reply(rome.CC{Mode: rome.ModeDefault, Reason: rome.CCBreaker})
		return
	}
	if c.Rate < turboMinRate {
		reply(rome.CC{Mode: rome.ModeDefault, Reason: rome.CCPolicy})
		return
	}
	rate, reason := c.Rate, uint64(rome.CCGranted)
	if rate > limit {
		rate, reason = limit, rome.CCCapped
	}
	t := newRomeTurbo(float64(rate), func(newRate float64, end bool) { go s.turboBreaker(newRate, end) })
	if err := quicConn.SetCongestionControl(t); err != nil {
		reply(rome.CC{Mode: rome.ModeDefault, Reason: rome.CCPolicy})
		return
	}
	s.mu.Lock()
	s.cc.turbo = t
	s.mu.Unlock()
	reply(rome.CC{Mode: rome.ModeTurbo, Rate: rate, Reason: reason})
}

// turboBreaker reports the breaker's action to the client; at the end of turbo it restores the default controller.
// It runs off the connection's run loop (the controller's callbacks must not block it).
func (s *romeSession) turboBreaker(rate float64, end bool) {
	if !end {
		_ = s.sendControl(rome.AppendCC(nil, rome.CC{Mode: rome.ModeTurbo, Rate: uint64(rate), Reason: rome.CCBreaker}))
		return
	}
	s.mu.Lock()
	s.cc.turbo = nil
	s.cc.retryAfter = time.Now().Add(turboRetryAfter)
	s.mu.Unlock()
	if rc := s.connection(); rc != nil && rc.quic != nil {
		_ = rc.quic.SetCongestionControl(s.srv.defaultCC())
	}
	_ = s.sendControl(rome.AppendCC(nil, rome.CC{Mode: rome.ModeDefault, Reason: rome.CCBreaker}))
}

// romeTurbo is the turbo controller. Its methods run on the connection's run loop.
type romeTurbo struct {
	rate        float64 // R, bytes per second
	rtt         congestion.RTT
	datagram    int
	ack         float64 // A over the last period
	periodStart time.Time
	acked, lost int
	lowPeriods  int
	severeSince time.Time
	ended       bool
	notify      func(rate float64, end bool)
}

var _ congestion.Controller = (*romeTurbo)(nil)

func newRomeTurbo(rate float64, notify func(float64, bool)) *romeTurbo {
	return &romeTurbo{rate: rate, ack: 1, datagram: 1200, notify: notify}
}

func (t *romeTurbo) Start(st congestion.State) {
	t.rtt, t.periodStart = st.RTT, st.Now
	if st.MaxDatagramSize > 0 {
		t.datagram = st.MaxDatagramSize
	}
	t.acked, t.lost = 0, 0
}

func (t *romeTurbo) OnPacketSent(congestion.SentPacket) {}
func (t *romeTurbo) OnRTTUpdated()                      {}
func (t *romeTurbo) OnPacketAcked(int64, int)           {}
func (t *romeTurbo) OnSpuriousLoss(int64)               {}
func (t *romeTurbo) OnPTO(time.Time)                    {}

func (t *romeTurbo) OnCongestionEvent(_ int64, ecn bool) {
	if ecn {
		t.lost += t.datagram // a CE mark counts as a lost packet
	}
}

func (t *romeTurbo) OnAckEvent(e congestion.AckEvent) {
	for _, a := range e.Acked {
		t.acked += a.Bytes
	}
	for _, l := range e.Lost {
		t.lost += l.Bytes
	}
	if e.Time.Sub(t.periodStart) < max(4*t.srtt(), time.Second) {
		return
	}
	if total := t.acked + t.lost; total > 0 {
		t.ack = float64(t.acked) / float64(total)
	}
	t.acked, t.lost, t.periodStart = 0, 0, e.Time
	t.breaker(e.Time)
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

// PacingRate is R / max(A, 0.8).
func (t *romeTurbo) PacingRate() float64 { return t.rate / max(t.ack, turboMinAck) }

// Window is max(2·P·SRTT, 32 packets).
func (t *romeTurbo) Window() int {
	return max(int(2*t.PacingRate()*t.srtt().Seconds()), turboMinWindowPackets*t.datagram)
}

func (t *romeTurbo) CanSend(inFlight int) bool { return inFlight < t.Window() }
