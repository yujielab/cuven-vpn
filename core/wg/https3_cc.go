package wg

import (
	"errors"
	"sync"

	"github.com/quic-go/quic-go/congestion"
)

// The upload half of the tunnel congestion controller (DESIGN17 E4/E7): what this client's QUIC connection sends
// with on the HTTPS/3 carrier. The download half is the relay's, asked for with the NEG bits (wire's quicFeatures).

// newBBR3 makes agile's in-house BBRv3 (core/internal/cc/bbr3) as a quic-go patch 19 controller. Nil until it
// lands: TunnelCCBBR3 then uploads with NewReno and UplinkCCStatus.BBR3Unavailable says so.
var newBBR3 func() congestion.Controller

// ErrUplinkCCUnsupported: the current carrier has no controller of its own to change (TCP rides the kernel's, raw
// UDP has none), or there is no carrier.
var ErrUplinkCCUnsupported = errors.New("wg: the current carrier has no tunnel congestion controller (HTTPS/3 only)")

// UplinkCCStatus is the upload controller of the current carrier, for 诊断 and 自动.
type UplinkCCStatus struct {
	// Requested is the controller asked for (Auto resolved); InEffect the one sending: 断路器 only where the relay
	// granted tcc, NewReno where BBRv3 is unavailable.
	Requested, InEffect TunnelCC
	BBR3Unavailable     bool
	// CCFallbacks counts controllers replaced by NewReno after violating an invariant (quic-go patch 19).
	CCFallbacks uint64
}

// uplinkCC is a carrier's upload controller state.
type uplinkCC struct {
	mu          sync.Mutex
	requested   TunnelCC
	bbr3        bool // a BBRv3 controller is installed
	unavailable bool
}

// applyUplinkCC makes the carrier send with cc: NewReno (quic-go's own, or patch 19's NewReno after BBRv3),
// 断路器 (NewReno plus patch 15's bypass for eligible data), or BBRv3. Patch 19 allows a controller change at most
// once per 10 s; a refused change leaves everything as it was.
func (s *https3Carrier) applyUplinkCC(cc TunnelCC) error {
	if cc > TunnelCCBBR3 {
		return errors.New("wg: applyUplinkCC needs a resolved controller")
	}
	s.cc.mu.Lock()
	defer s.cc.mu.Unlock()
	// What was asked for is reported even when the change is refused.
	s.cc.requested = cc
	s.cc.unavailable = cc == TunnelCCBBR3 && newBBR3 == nil
	wantBBR3 := cc == TunnelCCBBR3 && newBBR3 != nil
	switch {
	case wantBBR3 && !s.cc.bbr3:
		if err := s.conn.SetCongestionControl(newBBR3()); err != nil {
			return err
		}
	case !wantBBR3 && s.cc.bbr3:
		if err := s.conn.SetCongestionControl(congestion.NewReno()); err != nil {
			return err
		}
	}
	s.cc.bbr3 = wantBBR3
	s.setDatagramBypass(cc == TunnelCCBreaker)
	return nil
}

func (s *https3Carrier) uplinkCCStatus() UplinkCCStatus {
	s.cc.mu.Lock()
	st := UplinkCCStatus{Requested: s.cc.requested, BBR3Unavailable: s.cc.unavailable}
	switch {
	case s.cc.bbr3:
		st.InEffect = TunnelCCBBR3
	case s.cc.requested == TunnelCCBreaker && s.bypassing():
		st.InEffect = TunnelCCBreaker
	default:
		st.InEffect = TunnelCCNewReno
	}
	s.cc.mu.Unlock()
	st.CCFallbacks = s.conn.ConnectionStats().CCFallbacks
	return st
}

// SetUplinkCC switches the upload controller of the current HTTPS/3 carrier (自动's mid-connection switch, E5). The
// fork refuses a change within 10 s of the last one; callers rate-limit too. The next carrier connection follows
// Config.TunnelCC and Config.CCChooser again.
func (t *Tunnel) SetUplinkCC(cc TunnelCC) error {
	if cc > TunnelCCBBR3 {
		return errors.New("wg: SetUplinkCC takes NewReno, 断路器 or BBRv3")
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
