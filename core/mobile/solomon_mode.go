package mobile

import (
	"errors"
	"sync"
	"sync/atomic"
)

// Solomon's mode (owner, SGT 12/9): the app's Solomon page has one choice, 模式: 智能 · 标准 · 高安全, and no
// experimental switches; each mode runs the protocol's defaults for that mode. Before SetSolomonMode the extension
// passed StartWireGuard's highSecurity as profile.strict (智能 or 高安全), so 智能 ran exactly as 高安全. With the
// mode set:
//   - 高安全 is exactly as before (highSecurity true).
//   - 智能 is relay-blind and runs its carrier engine (smart.go). Every default runs in 智能 except the ones
//     smartExclusions lists, each with its reason. Its packet policy stays 高安全's (plain DNS refused, inbound
//     filtered: device-side privacy, no relay involvement), and 后量子前向安全 stays in the carrier.
//   - 标准 runs every default.
//
// The strictest of the mode and ExperimentalSet's conditions wins ("high" over "smart" over neither), so a saved
// 高安全 profile is never run weaker than 高安全 because of the mode. StartWireGuard's highSecurity keeps its packet
// policy (plain DNS refused, inbound filtered) in every mode. Without the call nothing changes.

// Mode levels, in order of strictness.
const (
	solomonModeUnset int32 = iota
	solomonModeStandard
	solomonModeSmart
	solomonModeHigh
)

// solomonModeNames are SetSolomonMode's arguments.
var solomonModeNames = map[string]int32{
	"":         solomonModeUnset,
	"standard": solomonModeStandard,
	"smart":    solomonModeSmart,
	"high":     solomonModeHigh,
}

// solomonMode is the mode SetSolomonMode set, process-wide like ExperimentalSet's switches.
var solomonMode atomic.Int32

// experimentsHigh is whether the last ExperimentalSet's conditions held "high" (experimentsSmart's sibling).
var experimentsHigh atomic.Bool

var errSolomonMode = errors.New("solomon mode: want standard, smart, high or empty")

// SetSolomonMode sets the Cuven Solomon mode for the next start: "standard" (标准), "smart" (智能) or "high" (高安全);
// "" returns to the behaviour before this call existed (StartWireGuard's highSecurity decides 高安全, and
// ExperimentalSet's "smart" condition 智能, which then runs as 高安全). Call it before ExperimentalSet and the start;
// called after ExperimentalSet, it applies that call's arguments again under the new mode, so the order does not
// matter. An unknown mode changes nothing and returns an error.
func SetSolomonMode(mode string) error {
	quiet()
	m, ok := solomonModeNames[mode]
	if !ok {
		return errSolomonMode
	}
	solomonMode.Store(m)
	lastExperimentalSet.mu.Lock()
	args, called := lastExperimentalSet.args, lastExperimentalSet.called
	lastExperimentalSet.mu.Unlock()
	if called {
		ExperimentalSet(args[0], args[1], args[2])
	}
	return nil
}

// lastExperimentalSet holds ExperimentalSet's last arguments, for SetSolomonMode.
var lastExperimentalSet struct {
	mu     sync.Mutex
	called bool
	args   [3]string
}

// solomonModeSet reports whether the app has set the mode (SetSolomonMode with a mode).
func solomonModeSet() bool { return solomonMode.Load() != solomonModeUnset }

// smartInEffect reports whether the mode, or ExperimentalSet's conditions, say 智能 (the gates that keep relay
// termination out of 智能 check it).
func smartInEffect() bool {
	return experimentsSmart.Load() || solomonMode.Load() == solomonModeSmart
}

// solomonEffective is what a Cuven Solomon start runs.
type solomonEffective struct {
	// high: 高安全's exclusions (no 0-RTT ticket export, fixed tunnel controller, no ACK shaping, no relay
	// termination, no loss repair or flow duplication, no carrier engine).
	high bool
	// smart: 智能 (relay-blind; its other exclusions in smartExclusions).
	smart bool
	// strictPolicy: plain DNS refused and unsolicited inbound packets dropped.
	strictPolicy bool
	// pqInCarrier: 后量子前向安全's rotation may only ride the carrier connection.
	pqInCarrier bool
}

// effectiveSolomonMode resolves a start's mode from SetSolomonMode, ExperimentalSet's conditions and StartWireGuard's
// highSecurity.
func effectiveSolomonMode(highSecurity bool) solomonEffective {
	level := solomonMode.Load()
	if level == solomonModeUnset {
		// Before the mode API: highSecurity is profile.strict, so 智能 runs as 高安全.
		return solomonEffective{high: highSecurity, smart: experimentsSmart.Load(), strictPolicy: highSecurity,
			pqInCarrier: highSecurity}
	}
	if experimentsHigh.Load() {
		level = solomonModeHigh
	} else if experimentsSmart.Load() && level < solomonModeSmart {
		level = solomonModeSmart
	}
	high, smart := level == solomonModeHigh, level == solomonModeSmart
	return solomonEffective{high: high, smart: smart, strictPolicy: highSecurity || high || smart,
		pqInCarrier: high || smart}
}

// smartExclusions are the 实验性功能 rows that exclude 智能 and keep excluding it under SetSolomonMode, each with its
// reason. Every row that lists experimentNeedsSmart in Excludes is here or in smartAdmitted
// (TestSolomonModeSmartExclusions).
var smartExclusions = map[string]string{
	// 智能 is relay-blind: with TCP 加速 the relay sees each terminated TCP connection's destination, port and bytes
	// (security review, "What each mode protects").
	experimentTCPTerm: "relay-blind: the relay would see each TCP connection's destination and bytes",
	// The same for UDP flows (review M5).
	experimentUDPTerm: "relay-blind: the relay would see each UDP flow's destination and datagrams",
	// A fixed smaller MSS is one more bit a site can read about the network, and can show the feature is in use.
	experimentSegmentFit: "a site can read the fixed MSS: a fingerprint of the network and of the feature",
	// 智能's profile pair may route and resolve differently, so settings installed early could be the wrong ones.
	experimentEarlySettings: "the 智能 pair's second profile may use different routes and DNS",
}

// smartAdmitted are the rows that excluded 智能 only because 智能 ran as 高安全, and run in it under the mode:
//   - ack-shape: client-side only; it moves the uplink's ACK rate toward a browser's (a stealth gain), the relay is
//     not involved.
//   - fast-resume: 0-RTT carries the connect request only, never user data; the tickets are kept as in 标准.
//   - lossrepair: repair datagrams carry WireGuard ciphertext; the relay stays blind.
var smartAdmitted = map[string]bool{experimentACKShape: true, experimentFastResume: true, experimentLossRepair: true}

// modeExcludes returns e's exclusions under SetSolomonMode: its Excludes without 智能 for a row smartAdmitted names.
func (e experiment) modeExcludes() []string {
	out := []string{}
	for _, not := range e.Excludes {
		if not == experimentNeedsSmart && smartAdmitted[e.ID] {
			continue
		}
		out = append(out, not)
	}
	return out
}
