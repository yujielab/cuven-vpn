package mobile

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// 智能's carrier engine (the Solomon push, owner's order): the client picks the carrier per network from live signals
// and switches mid-session, make-before-break, with no user action; the congestion controller beside it is 自动's
// (ccauto.go). A fixed rule over the throttle controller's closed QUIC windows:
//   - Policed UDP: a policer drops one direction's QUIC hard while the other is clean and the RTT is not inflated
//     (random loss and congestion hit both directions or raise the RTT). Two such windows in a row, or the throttle
//     controller's TCP-better verdict, move this network to TCP at once, for smartHold; the A/B it would otherwise
//     run first takes minutes.
//   - Everything else stays on the profile's carrier (QUIC first): random loss is better carried by QUIC with 自动's
//     loss-tolerant controller than by TCP's in-order stream.
//   - A server IP that froze repeatedly (wg's IP-freeze rule) is reported, not acted on here: the race already tries
//     the relay's other addresses first.
//
// Choices are kept per network (ccNetworkKey) for the engine's life, so a return to a network applies its choice at
// once. The hold expires, after which the profile's carrier (and wg's per-network memory) decides again. Off in
// 高安全模式, whose carrier never changes for a rule's sake.

// smartCarrier switches the engine (default on).
var smartCarrier atomic.Bool

func init() { smartCarrier.Store(true) }

// SetSmartCarrier turns 智能's carrier engine on or off for the next start (on by default).
func (e *Engine) SetSmartCarrier(on bool) {
	quiet()
	smartCarrier.Store(on)
}

// smartFastPolicer enables the fast policer rule (two one-way-loss windows move the network to TCP before an A/B).
// Default OFF: random radio loss on a cellular downlink can look the same, and moving such a path to TCP makes it
// worse. With it off, 智能 follows the measured TCP-better verdict (the throttle controller's A/B) and remembers it.
var smartFastPolicer atomic.Bool

// The rule's thresholds.
const (
	smartHold       = 10 * time.Minute
	smartOneWayLoss = 0.05 // loss ratio of the policed direction
	smartOneWayLost = 20   // lost packets in it
	smartCleanLoss  = 0.005
	smartRTTInflate = 1.5 // SRTT over the network's lowest SRTT seen: above this the loss is congestion
	smartWindows    = 2   // consecutive policed windows
)

// smartChoice is the engine's decision for one network.
type smartChoice struct {
	carrier wg.Carrier // wg.CarrierNone: the profile's own
	until   time.Time
	reason  string
	at      time.Time     // when the choice was made
	oneWay  int           // consecutive policed windows
	minSRTT time.Duration // lowest window SRTT seen
}

// smartState is the engine's memory, kept across starts.
type smartState struct {
	mu       sync.Mutex
	networks map[string]*smartChoice
	// shown is what Stats reports: the live choice and why.
	shownCarrier, shownReason string
}

func (s *smartState) network(key string) *smartChoice {
	if s.networks == nil {
		s.networks = map[string]*smartChoice{}
	}
	c := s.networks[key]
	if c == nil {
		c = &smartChoice{}
		s.networks[key] = c
	}
	return c
}

// policedWindow reports whether w looks like a UDP policer: one direction lossy, the other clean, the RTT not
// inflated over minSRTT.
func policedWindow(w wg.WindowView, minSRTT time.Duration) bool {
	oneWay := func(loss float64, lost uint64, other float64) bool {
		return loss >= smartOneWayLoss && lost >= smartOneWayLost && other < smartCleanLoss
	}
	if !oneWay(w.UpLoss, w.UpLost, w.DownLoss) && !oneWay(w.DownLoss, w.DownLost, w.UpLoss) {
		return false
	}
	return minSRTT == 0 || w.SRTT <= time.Duration(float64(minSRTT)*smartRTTInflate)
}

// smartTunnel is what the engine needs of *wg.Tunnel.
type smartTunnel interface {
	throttleViewer
	SetCarrierPreference(wg.Carrier) error
	ServerIPLikelyBlocked() bool
}

var _ smartTunnel = (*wg.Tunnel)(nil)

// observe takes one closed window of network key and returns the network's choice.
func (s *smartState) observe(key string, w wg.WindowView, tcpBetter bool, now time.Time) *smartChoice {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.network(key)
	if w.SRTT > 0 && (c.minSRTT == 0 || w.SRTT < c.minSRTT) {
		c.minSRTT = w.SRTT
	}
	if policedWindow(w, c.minSRTT) {
		c.oneWay++
	} else {
		c.oneWay = 0
	}
	switch {
	case tcpBetter:
		c.carrier, c.until, c.reason, c.at = wg.CarrierTCP, now.Add(smartHold), "tcp-better verdict", now
	case c.oneWay >= smartWindows && smartFastPolicer.Load():
		c.carrier, c.until, c.reason, c.at = wg.CarrierTCP, now.Add(smartHold), "policed UDP", now
	}
	return c
}

// current returns network key's choice at now (an expired hold reads as none).
func (s *smartState) current(key string, now time.Time) (wg.Carrier, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.networks[key]
	if c == nil || c.carrier == wg.CarrierNone || !now.Before(c.until) {
		return wg.CarrierNone, ""
	}
	return c.carrier, c.reason
}

func (s *smartState) show(carrier, reason string) {
	s.mu.Lock()
	s.shownCarrier, s.shownReason = carrier, reason
	s.mu.Unlock()
}

func (s *smartState) shown() (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shownCarrier, s.shownReason
}

// startSmart runs the engine for live when it is on and the tunnel supports it.
func (e *Engine) startSmart(live *session, stack any, highSecurity bool) {
	t, ok := stack.(smartTunnel)
	if !ok || highSecurity || !smartCarrier.Load() {
		e.smart.show("", "")
		return
	}
	crash.Go("mobile/smart e.feedSmart", func() { e.feedSmart(live, t) })
}

// feedSmart applies the rule each poll until the session ends.
func (e *Engine) feedSmart(live *session, t smartTunnel) {
	ticker := time.NewTicker(ccPollInterval)
	defer ticker.Stop()
	var seen uint64
	applied := wg.CarrierNone
	for {
		select {
		case <-live.ctx.Done():
			return
		case <-live.closed:
			return
		case <-ticker.C:
		}
		if w, ok := any(t).(innerWaiter); ok && w.WaitInner(live.ctx).IsZero() && live.ctx.Err() != nil {
			return
		}
		v := t.ThrottleView()
		key, now := ccNetworkKey(), time.Now()
		if v.Closed > seen {
			fresh := int(min(v.Closed-seen, uint64(len(v.Recent))))
			seen = v.Closed
			for i := fresh - 1; i >= 0; i-- {
				e.smart.observe(v.Recent[i].Network, v.Recent[i], v.TCPBetter && v.Recent[i].Network == key, now)
			}
		} else if v.TCPBetter {
			e.smart.observe(key, wg.WindowView{}, true, now)
		}
		want, reason := e.smart.current(key, now)
		if want != applied && t.SetCarrierPreference(want) == nil {
			applied = want
		}
		shown := "profile"
		if want == wg.CarrierTCP {
			shown = "tcp"
		} else if want == wg.CarrierHTTPS3 {
			shown = "quic"
		}
		if t.ServerIPLikelyBlocked() {
			reason = "server IP likely blocked"
		}
		e.smart.show(shown, reason)
	}
}

// movedToTCPSince reports whether the engine moved any network to TCP after since (for the start prior: the next
// start on this network class then presumes TCP).
func (s *smartState) movedToTCPSince(since time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.networks {
		if c.carrier == wg.CarrierTCP && !c.at.Before(since) {
			return true
		}
	}
	return false
}
