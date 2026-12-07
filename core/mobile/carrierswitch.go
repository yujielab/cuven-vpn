package mobile

import "github.com/yujielab/cuven-vpn/core/wg"

// carrierSwitcher is implemented by *wg.Tunnel (R17, mid-session make-before-break carrier switch).
type carrierSwitcher interface {
	SetCarrierKind(kind wg.CarrierKind) error
	CarrierKindPreference() wg.CarrierKind
}

var _ carrierSwitcher = (*wg.Tunnel)(nil)

// SetCarrierPreference asks a running Solomon tunnel to move to the carrier kind ("quic", "h2", "tcp", or "auto" to
// clear the preference), bringing the new carrier up before the old one goes, and remembers the choice for the
// current network. It never blocks; it returns false when no Solomon tunnel runs, the name is unknown or the profile
// does not allow that carrier.
func (e *Engine) SetCarrierPreference(kind string) bool {
	quiet()
	k, ok := wg.ParseCarrierKind(kind)
	if !ok {
		return false
	}
	s := e.switcher()
	return s != nil && s.SetCarrierKind(k) == nil
}

// CarrierPreference returns the running Solomon tunnel's carrier preference ("auto", "quic" or "h2"), "" when none runs.
func (e *Engine) CarrierPreference() string {
	quiet()
	if s := e.switcher(); s != nil {
		return s.CarrierKindPreference().String()
	}
	return ""
}

func (e *Engine) switcher() carrierSwitcher {
	live := e.current()
	if live == nil || !live.running() {
		return nil
	}
	if s, ok := live.transport.(carrierSwitcher); ok {
		return s
	}
	if s, ok := live.tunnel.(carrierSwitcher); ok {
		return s
	}
	return nil
}

// SetCarrierSwitch sets the R17 switches: make-before-break (default on) and per-network memory (default on).
func SetCarrierSwitch(makeBeforeBreak, remember bool) {
	quiet()
	wg.SetCarrierSwitchMakeBeforeBreak(makeBeforeBreak)
	wg.SetCarrierSwitchRemember(remember)
}
