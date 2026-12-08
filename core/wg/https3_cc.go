package wg

import (
	"errors"
	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/internal/cc/police"
	"github.com/yujielab/cuven-vpn/core/internal/cc/qcap"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// The upload half of the tunnel congestion controller (DESIGN17 E4/E7): what this client's QUIC connection sends
// with on the HTTPS/3 carrier. The download half is the relay's, asked for with the NEG bits (wire's quicFeatures).

// newBBR3 makes agile's in-house BBRv3 (core/internal/cc/bbr3) as a quic-go patch 19 controller. Nil until it
// lands: TunnelCCBBR3 then uploads with NewReno and UplinkCCStatus.BBR3Unavailable says so.
var newBBR3 func() congestion.Controller

// newUplinkBBR1 and newUplinkLossTol make 自动's loss-tolerant upload controllers (TunnelCCBBR1, TunnelCCLossTol);
// tests replace them.
var (
	newUplinkBBR1    = congestion.BBRv1
	newUplinkLossTol = losstol.NewQUIC
)

// setCongestionControl is quic-go patch 19's Conn.SetCongestionControl; tests refuse it as a client that has not
// yet confirmed its handshake does.
// Every controller it installs is wrapped in the policer- and bufferbloat-aware guard (police.Wrap; DESIGN19 LOSSY-3/4)
// while police.Enabled (SetPolicerPacing, off by default).
var setCongestionControl = func(c *quic.Conn, ctrl congestion.Controller) error {
	return c.SetCongestionControl(police.Wrap(ctrl))
}

// SetPolicerPacing is the process-wide switch of the policer- and bufferbloat-aware pacing guard around the upload
// controller (DESIGN19 LOSSY-3/4; default off, parked: see police.SetEnabled). Carrier connections made afterwards read it. With it on, a carrier
// that would send with quic-go's own NewReno installs patch 19's NewReno under the guard at connect, which takes patch
// 19's one change per 10 s.
func SetPolicerPacing(on bool) { police.SetEnabled(on) }

// ErrUplinkCCUnsupported: the current carrier has no controller of its own to change (TCP rides the kernel's, raw
// UDP has none), or there is no carrier.
var ErrUplinkCCUnsupported = errors.New("wg: the current carrier has no tunnel congestion controller (HTTPS/3 only)")

// UplinkCCStatus is the upload controller of the current carrier, for 诊断 and 自动.
type UplinkCCStatus struct {
	// Requested is the controller asked for (Auto resolved); InEffect the one sending: 断路器 only where the relay
	// granted tcc, NewReno where BBRv3 is unavailable, was refused, or was replaced by NewReno (CCFallbacks).
	Requested, InEffect TunnelCC
	BBR3Unavailable     bool
	// CCFallbacks counts controllers replaced by NewReno after violating an invariant (quic-go patch 19).
	CCFallbacks uint64
	// Err is why the last change did not take effect (nil: it did).
	Err error
	// TCPTermination: TCP-TERM's loss-tolerant controller is in place (trm granted in 标准): InEffect is BBRv3 or,
	// until BBRv3 installs, TunnelCCBBR1, and SetUplinkCC is refused (ErrUplinkCCPinned) while it lasts.
	TCPTermination bool
	// Conn identifies the carrier connection the status (CCFallbacks included) belongs to: a process-wide counter,
	// never 0, new for every HTTPS/3 carrier connection, so totals kept across reconnects can tell connections apart.
	Conn uint64
}

// carrierConnSeq numbers HTTPS/3 carrier connections (UplinkCCStatus.Conn).
var carrierConnSeq atomic.Uint64

// ErrBreakerNotGranted: 断路器 needs the relay's tcc grant, which is asked for when the carrier connects. The
// carrier then sends with NewReno (applyLocked).
var ErrBreakerNotGranted = errors.New("wg: 断路器 needs the relay's tcc grant on this carrier connection")

// uplinkCC is a carrier's upload controller state. InEffect is computed from what is actually installed.
type uplinkCC struct {
	mu          sync.Mutex
	requested   TunnelCC
	bbr3        bool   // a BBRv3 controller is installed
	lossTol     bool   // a losstol controller is installed as the asked-for controller (not TCP-TERM's)
	bbr1        bool   // a BBRv1 controller is installed (TunnelCCBBR1 asked for: 自动's loss-tolerant upload)
	fallbacks   uint64 // the connection's CCFallbacks just before it was
	unavailable bool
	err         error
	// term is TCP-TERM's loss-tolerant controller in place (TunnelCCBBR3 or TunnelCCBBR1; TunnelCCNewReno: none),
	// installed when the connection's fallback counter was termFallbacks.
	term          TunnelCC
	termFallbacks uint64
	// reapply: TCP-TERM's controller was left but the requested controller is not applied yet (patch 19 refused it).
	reapply bool
	// guarded: a patch 19 controller (wrapped by police.Wrap while it is on) replaced quic-go's own NewReno.
	guarded bool
	// lt is the loss-tolerant controller TCP-TERM installed (nil otherwise), fed by setAmbientLoss.
	lt losstol.AmbientLossSetter
}

// setAmbientLoss gives the carrier's loss-tolerant controller, if one is in place, the path's random loss as an
// outside measure (LOSSY-1's FEC egress judged loss, a fraction); the controller pays back the larger of it and its
// own floor. A no-op otherwise. Safe from any goroutine.
func (s *https3Carrier) setAmbientLoss(p float64) {
	s.cc.mu.Lock()
	lt := s.cc.lt
	s.cc.mu.Unlock()
	if lt != nil {
		lt.SetAmbientLoss(p)
	}
}

// ErrUplinkCCPinned: the carrier sends with TCP-TERM's loss-tolerant controller while trm is in use in 标准; the
// upload controller cannot be changed then (DECISIONS #7, lead 2026-12-07).
var ErrUplinkCCPinned = errors.New("wg: the upload controller is pinned to TCP-TERM's loss-tolerant controller")

// labTCPTermBBR3 is LabTCPTermUplinkBBR3's switch.
var labTCPTermBBR3 atomic.Bool

// LabTCPTermUplinkBBR3 is a lab knob (fieldlab, shape): with on, TCP-TERM's upload controller is agile's BBRv3,
// installed for the trm carrier only (the process-wide BBRv3 gate is not touched), as the reference arm against the
// shipped BBRv1. Carrier connections installing the controller afterwards read it. Never set by the app.
func LabTCPTermUplinkBBR3(on bool) { labTCPTermBBR3.Store(on) }

// lossTolerantCC is LossTolerantCC's switch: on by default (losstol, BBRv1 with the random-loss compensation).
// shield's interleaved A/B, n=3: identical to BBRv1 at 0 % loss, equal within the run-to-run spread at 1–3 % (the
// 1 %/200 ms mean slightly lower), ahead at 10 %.
var lossTolerantCC = func() *atomic.Bool { var b atomic.Bool; b.Store(true); return &b }()

// LossTolerantCC switches TCP-TERM's upload controller (标准, the trm carrier) between the loss-tolerant controller
// (core/internal/cc/losstol, on: the default) and BBRv1 (off). The loss-tolerant controller paces at the delivery
// rate, learns the path's random (queue-free) loss and pays it back up to a cap, and backs off only for loss above
// it with a queue, a held excess (a policer) or ECN. Carrier connections installing the controller afterwards read
// it. LabTCPTermUplinkBBR3 takes precedence.
func LossTolerantCC(on bool) { lossTolerantCC.Store(on) }

// lossTolerant returns TCP-TERM's outer controller: the loss-tolerant controller while LossTolerantCC is on, else BBRv1 (quic-go's internal/congestion/bbr). BBRv3 lost to it at
// 3 % loss (shape, n=10: its 2 % loss threshold caps inflight by design) and has not passed its gate (agile), so the
// trm carrier never uses it outside the lab knob, and TCP-TERM never touches the BBRv3 gate (batch 15 review).
func lossTolerant() (congestion.Controller, TunnelCC) {
	if labTCPTermBBR3.Load() {
		return bbr3.NewQUIC(), TunnelCCBBR3
	}
	if lossTolerantCC.Load() {
		return queueCapped(losstol.NewQUIC()), TunnelCCLossTol
	}
	return queueCapped(congestion.BBRv1()), TunnelCCBBR1
}

// uplinkQueueCap is SetUplinkQueueCap's switch.
var uplinkQueueCap atomic.Bool

// SetUplinkQueueCap (r18 proposal, off by default) puts TCP-TERM's upload controller under the queue cap
// (core/internal/cc/qcap): while the path shows a standing queue of the sender's own, the bytes in flight are
// bounded so the queue stays near an eighth of the minimum RTT; with no queue, and against a competing flow's
// queue, the controller is unchanged. Carrier connections installing the controller afterwards read it.
func SetUplinkQueueCap(on bool) { uplinkQueueCap.Store(on) }

func queueCapped(ctrl congestion.Controller) congestion.Controller {
	if uplinkQueueCap.Load() {
		return qcap.Wrap(ctrl, qcap.Config{})
	}
	return ctrl
}

// applyTCPTermCC installs TCP-TERM's loss-tolerant controller (once; patch 19's 10 s rule applies) while the carrier
// still wants it (s.trm, checked under cc.mu: a SetMode leaving 标准 and a retry pending since connect serialize
// here, R1). It returns nil when there is nothing (more) to install.
func (s *https3Carrier) applyTCPTermCC() error {
	s.cc.mu.Lock()
	defer s.cc.mu.Unlock()
	if s.cc.term != TunnelCCNewReno || s.trm == nil || !s.trm() {
		return nil
	}
	ctrl, kind := lossTolerant()
	before := s.conn.ConnectionStats().CCFallbacks
	if err := setCongestionControl(s.conn, ctrl); err != nil {
		s.cc.err = err
		return err
	}
	s.cc.term, s.cc.termFallbacks, s.cc.bbr3, s.cc.bbr1, s.cc.lossTol, s.cc.err, s.cc.guarded = kind, before, false, false, false, nil, true
	s.cc.lt, _ = ctrl.(losstol.AmbientLossSetter)
	s.resume.rearm(s.conn) // LOSSY-5: patch 19 restarted the controller
	s.setDatagramBypass(false)
	return nil
}

// dropTCPTermCCRetrying is dropTCPTermCC retried past patch 19's 10 s rule (a change shortly after the install is
// refused) until it succeeds or the carrier closes: never outside 标准 for longer than that.
func (s *https3Carrier) dropTCPTermCCRetrying() {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for s.dropTCPTermCC() != nil {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// dropTCPTermCC leaves TCP-TERM's controller (标准 was left): NewReno, then the controller asked for.
func (s *https3Carrier) dropTCPTermCC() error {
	s.cc.mu.Lock()
	defer s.cc.mu.Unlock()
	if s.cc.term != TunnelCCNewReno {
		if err := setCongestionControl(s.conn, congestion.NewReno()); err != nil {
			s.cc.err = err
			return err
		}
		s.cc.term, s.cc.reapply, s.cc.lt = TunnelCCNewReno, true, nil
	}
	if !s.cc.reapply {
		return nil
	}
	// The controller asked for (隧道拥塞控制 or 自动) goes back in; refused (patch 19's 10 s rule), it is retried.
	err := s.requestLocked(s.cc.requested)
	if err == nil || errors.Is(err, ErrBreakerNotGranted) {
		s.cc.reapply = false
		return nil
	}
	return err
}

// applyUplinkCC makes the carrier send with cc: NewReno (quic-go's own, or patch 19's NewReno after BBRv3),
// 断路器 (NewReno plus patch 15's bypass for eligible data, where the relay granted tcc), or BBRv3. Patch 19 allows
// a controller change at most once per 10 s; a refused change leaves the controller and the bypass as they were and
// is reported in UplinkCCStatus.Err.
func (s *https3Carrier) applyUplinkCC(cc TunnelCC) error {
	if cc == TunnelCCAuto || (cc > TunnelCCBBR1 && cc != TunnelCCLossTol) {
		return errors.New("wg: applyUplinkCC needs a resolved controller")
	}
	s.cc.mu.Lock()
	defer s.cc.mu.Unlock()
	return s.requestLocked(cc)
}

// requestLocked records cc as asked for (reported even when refused) and applies it.
func (s *https3Carrier) requestLocked(cc TunnelCC) error {
	s.cc.requested = cc
	if s.cc.term != TunnelCCNewReno {
		s.cc.err = ErrUplinkCCPinned
		return ErrUplinkCCPinned
	}
	s.cc.unavailable = cc == TunnelCCBBR3 && uplinkBBR3() == nil
	err := s.applyLocked(cc)
	s.cc.err = err
	return err
}

// 断路器 without the relay's tcc grant falls to NewReno, the safe default: a BBRv3 in place is replaced (moving
// away from it is what was asked), the bypass stays off, and ErrBreakerNotGranted is returned and reported as the
// reason (InEffect NewReno). Should the change to NewReno itself be refused (patch 19's 10 s rule), that error is
// returned instead and BBRv3 stays, reported as in effect.
func (s *https3Carrier) applyLocked(cc TunnelCC) error {
	granted := cc != TunnelCCBreaker || s.features.Granted(cuventransport.NegTCC)
	makeBBR3 := uplinkBBR3()
	wantBBR3 := cc == TunnelCCBBR3 && makeBBR3 != nil
	wantLT := cc == TunnelCCLossTol
	wantBBR1 := cc == TunnelCCBBR1
	switch {
	case wantBBR3 && !s.cc.bbr3:
		before := s.conn.ConnectionStats().CCFallbacks // a fallback from here on, Start included, replaced it
		if err := setCongestionControl(s.conn, makeBBR3()); err != nil {
			return err
		}
		s.cc.fallbacks = before
		s.resume.rearm(s.conn) // LOSSY-5: patch 19 restarted the controller
	case wantLT && !s.cc.lossTol:
		before := s.conn.ConnectionStats().CCFallbacks
		ctrl := newUplinkLossTol()
		if err := setCongestionControl(s.conn, ctrl); err != nil {
			return err
		}
		s.cc.fallbacks = before
		s.cc.lt, _ = ctrl.(losstol.AmbientLossSetter)
		s.resume.rearm(s.conn)
	case wantBBR1 && !s.cc.bbr1:
		// BBRv1 (quic-go's own BBR, the controller TUIC and Hysteria ship): tolerant of random loss, where NewReno
		// halves its window on every loss.
		before := s.conn.ConnectionStats().CCFallbacks // a fallback from here on replaced it (uplinkCCStatus)
		if err := setCongestionControl(s.conn, newUplinkBBR1()); err != nil {
			return err
		}
		s.cc.fallbacks = before
		s.resume.rearm(s.conn)
	case !wantBBR3 && !wantBBR1 && !wantLT && (s.cc.bbr3 || s.cc.bbr1 || s.cc.lossTol):
		if err := setCongestionControl(s.conn, congestion.NewReno()); err != nil {
			return err
		}
		s.resume.rearm(s.conn)
	case !wantBBR3 && !wantBBR1 && !wantLT && !s.cc.guarded && police.Enabled(): // never swaps an installed BBRv1/losstol back
		// quic-go's own NewReno has no guard: patch 19's NewReno goes in under it. Only a handshake not yet confirmed
		// is returned (applyAtConnect retries it); any other refusal leaves the unguarded NewReno sending.
		if err := setCongestionControl(s.conn, congestion.NewReno()); errors.Is(err, quic.ErrHandshakeNotConfirmed) {
			return err
		} else if err == nil {
			s.cc.guarded = true
			s.resume.rearm(s.conn)
		}
	}
	if wantBBR3 || s.cc.bbr3 || wantBBR1 || s.cc.bbr1 || wantLT || s.cc.lossTol { // a patch 19 controller is in place
		s.cc.guarded = true
	}
	if !wantLT {
		s.cc.lt = nil
	}
	s.cc.bbr3, s.cc.bbr1, s.cc.lossTol = wantBBR3, wantBBR1, wantLT
	s.setDatagramBypass(cc == TunnelCCBreaker && granted)
	if !granted {
		return ErrBreakerNotGranted
	}
	return nil
}

// applyAtConnect applies the connection's controller right after authorization. The client confirms the
// handshake on HANDSHAKE_DONE or an ACK of its 1-RTT data, which a lost packet can delay past the relay's
// answer: BBRv3 is then retried until the handshake is confirmed or the carrier closes.
// With trm (s.trm: granted in 标准, TCP-TERM), the carrier sends with TCP-TERM's loss-tolerant controller instead,
// retried the same way; each attempt re-checks s.trm.
func (s *https3Carrier) applyAtConnect(cc TunnelCC) {
	if s.trm != nil && s.trm() {
		s.cc.mu.Lock()
		s.cc.requested = cc
		s.cc.mu.Unlock()
		if err := s.applyTCPTermCC(); !errors.Is(err, quic.ErrHandshakeNotConfirmed) {
			return
		}
		go func() {
			defer crash.Guard("wg/https3_cc:217")
			tick := time.NewTicker(20 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-s.ctx.Done():
					return
				case <-tick.C:
				}
				if err := s.applyTCPTermCC(); !errors.Is(err, quic.ErrHandshakeNotConfirmed) {
					return
				}
			}
		}()
		return
	}
	if err := s.applyUplinkCC(cc); !errors.Is(err, quic.ErrHandshakeNotConfirmed) {
		return
	}
	go func() {
		defer crash.Guard("wg/https3_cc:236")
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-tick.C:
			}
			// Under one lock: a SetUplinkCC call that took over in between is never undone.
			s.cc.mu.Lock()
			if s.cc.requested != cc {
				s.cc.mu.Unlock()
				return
			}
			err := s.requestLocked(cc)
			s.cc.mu.Unlock()
			if !errors.Is(err, quic.ErrHandshakeNotConfirmed) {
				return
			}
		}
	}()
}

func (s *https3Carrier) uplinkCCStatus() UplinkCCStatus {
	fallbacks := s.conn.ConnectionStats().CCFallbacks
	s.cc.mu.Lock()
	defer s.cc.mu.Unlock()
	st := UplinkCCStatus{Requested: s.cc.requested, BBR3Unavailable: s.cc.unavailable, CCFallbacks: fallbacks, Err: s.cc.err,
		Conn: s.connID}
	switch {
	case s.cc.term != TunnelCCNewReno && fallbacks == s.cc.termFallbacks: // TCP-TERM's, unless a fallback replaced it
		st.InEffect, st.TCPTermination = s.cc.term, true
	case s.cc.bbr3 && fallbacks == s.cc.fallbacks: // a fallback since its install replaced it with NewReno
		st.InEffect = TunnelCCBBR3
	case s.cc.lossTol && fallbacks == s.cc.fallbacks:
		st.InEffect = TunnelCCLossTol
	case s.cc.bbr1 && fallbacks == s.cc.fallbacks: // as BBRv3: a fallback since its install replaced it with NewReno
		st.InEffect = TunnelCCBBR1
	case s.bypass.Load() && s.bypassing():
		st.InEffect = TunnelCCBreaker
	default:
		st.InEffect = TunnelCCNewReno
	}
	return st
}

// SetUplinkCC switches the upload controller of the current HTTPS/3 carrier (自动's mid-connection switch, E5). The
// fork refuses a change within 10 s of the last one; callers rate-limit too. 断路器 takes effect only on a carrier
// whose relay granted tcc, which is asked for at connection (Config.TunnelCC 断路器): elsewhere the carrier sends
// with NewReno (a BBRv3 in place is replaced) and it returns ErrBreakerNotGranted. The next carrier connection follows
// Config.TunnelCC and Config.CCChooser again.
func (t *Tunnel) SetUplinkCC(cc TunnelCC) error {
	if cc == TunnelCCAuto || (cc > TunnelCCBBR1 && cc != TunnelCCLossTol) {
		return errors.New("wg: SetUplinkCC takes NewReno, 断路器, BBRv3, BBRv1 or the loss-tolerant controller")
	}
	if t.mgr == nil {
		return ErrUplinkCCUnsupported
	}
	ac := t.mgr.current.Load()
	if ac == nil {
		return ErrUplinkCCUnsupported
	}
	h3, ok := ac.conn.(*https3Carrier)
	if !ok {
		return ErrUplinkCCUnsupported
	}
	return h3.applyUplinkCC(cc)
}

// UplinkCC reports the upload controller of the current carrier; ok is false without an HTTPS/3 carrier.
func (t *Tunnel) UplinkCC() (st UplinkCCStatus, ok bool) {
	if t.mgr == nil {
		return st, false
	}
	ac := t.mgr.current.Load()
	if ac == nil {
		return st, false
	}
	h3, ok := ac.conn.(*https3Carrier)
	if !ok {
		return st, false
	}
	return h3.uplinkCCStatus(), true
}
