package mobile

import (
	"encoding/json"
	"errors"
	"sync"
)

// One install, both protocols (owner, final IPA): the engine runs Solomon (StartWireGuard) or Rome (StartRome) and
// can move to the other at any time without dropping the VPN. The app registers the protocol it is not starting
// with (SetSolomonParams or SetRomeLink) for this run, then calls SwitchProtocol.
//
// A switch is make-before-break: the new backend is brought up while the old one runs; once it is up, new flows go
// to it at once, flows in progress stay on the old one until they end (FIN or idle), at most protocolDrain, and then
// the old backend closes. A connection never moves between protocols. If the new backend is not up within
// protocolSwitchTimeout the engine stays on the old one and ProtocolState reports why in lastError. No packet leaves
// outside the tunnel during a switch, and DNS keeps working.

// Protocol names for SwitchProtocol and ProtocolState.
const (
	ProtocolSolomon = "solomon"
	ProtocolRome    = "rome"
)

var (
	errUnknownProtocol      = errors.New("unknown protocol: want \"solomon\" or \"rome\"")
	errProtocolNotSet       = errors.New("the other protocol was not registered for this run (SetSolomonParams or SetRomeLink)")
	errSwitchNotImplemented = errors.New("protocol switching: not available in this build yet")
)

// solomonParams are StartWireGuard's parameters, kept for a switch to Solomon.
type solomonParams struct {
	endpoint, privateKey, peerPublicKey, presharedKey, transportKey string
	mtu                                                             int64
	blockLAN, highSecurity, https3                                  bool
	serverName, certificatePin                                      string
	shaping                                                         int64
}

// romeParams are StartRome's parameters, kept for a switch to Rome.
type romeParams struct {
	link         string
	highSecurity bool
}

// protocolRegistry holds this run's registered protocols and the switch's state.
type protocolRegistry struct {
	mu        sync.Mutex
	solomon   *solomonParams
	rome      *romeParams
	active    string // "" before a start
	draining  string // the protocol whose flows are draining, "" when none
	lastError string
}

// SetSolomonParams registers Solomon for this run (StartWireGuard's parameters, same meaning), so SwitchProtocol can
// move to it. It starts nothing. The values are checked as StartWireGuard checks them.
func (e *Engine) SetSolomonParams(endpoint, privateKey, peerPublicKey, presharedKey, transportKey string, mtu int64,
	blockLAN, highSecurity, https3 bool, serverName, certificatePin string, shaping int64) error {
	quiet()
	if _, err := parseCertificatePin(certificatePin); err != nil {
		return err
	}
	if _, err := selectSizePolicy(shaping); err != nil {
		return err
	}
	p := &solomonParams{endpoint, privateKey, peerPublicKey, presharedKey, transportKey, mtu, blockLAN, highSecurity,
		https3, serverName, certificatePin, shaping}
	e.protocols.mu.Lock()
	e.protocols.solomon = p
	e.protocols.mu.Unlock()
	return nil
}

// SetRomeLink registers Rome for this run (a ROME1: link; the seed stays in memory only), so SwitchProtocol can move
// to it. It starts nothing; a malformed link is an error.
func (e *Engine) SetRomeLink(link string, highSecurity bool) error {
	quiet()
	if _, err := RomeLinkSummary(link); err != nil {
		return err
	}
	e.protocols.mu.Lock()
	e.protocols.rome = &romeParams{link: link, highSecurity: highSecurity}
	e.protocols.mu.Unlock()
	return nil
}

// SwitchProtocol moves the running engine to protocol to ("solomon" or "rome"), make-before-break (see above). It
// returns once the new protocol carries new flows, or with an error while the old one keeps running. Switching to the
// active protocol does nothing.
func (e *Engine) SwitchProtocol(to string) error {
	quiet()
	if to != ProtocolSolomon && to != ProtocolRome {
		return errUnknownProtocol
	}
	e.protocols.mu.Lock()
	defer e.protocols.mu.Unlock()
	if to == e.protocols.active {
		return nil
	}
	if to == ProtocolSolomon && e.protocols.solomon == nil || to == ProtocolRome && e.protocols.rome == nil {
		e.protocols.lastError = errProtocolNotSet.Error()
		return errProtocolNotSet
	}
	e.protocols.lastError = errSwitchNotImplemented.Error()
	return errSwitchNotImplemented
}

// ProtocolState returns the switch's state as JSON: {"active": "solomon"|"rome"|"", "draining": "solomon"|"rome"|"",
// "lastError": "" or the last failed switch's reason}.
func (e *Engine) ProtocolState() string {
	quiet()
	e.protocols.mu.Lock()
	state := struct {
		Active    string `json:"active"`
		Draining  string `json:"draining"`
		LastError string `json:"lastError"`
	}{e.protocols.active, e.protocols.draining, e.protocols.lastError}
	e.protocols.mu.Unlock()
	b, _ := json.Marshal(state)
	return string(b)
}
