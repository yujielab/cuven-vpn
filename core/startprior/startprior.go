// Package startprior is DESIGN12 U4, 起步通道先验: six decayed counts per interface class decide whether a tunnel on
// that class of network starts on TCP instead of QUIC. It is counting, not a neural network: the rule and its
// ranges are fixed in code. A leaf: standard library only.
//
// The counts hold no network name, address, time or traffic content: one interface class (Wi-Fi, cellular, wired,
// other) and six numbers each. The tunnel extension keeps them as an opaque string (State) in its own storage, only
// when the owner-approved setting is on (decision D-07), and passes it in at each start and stop.
package startprior

import (
	"encoding/json"
	"errors"
	"math"
)

// Classes of interface, as netpath.InterfaceType numbers them (1 Wi-Fi, 2 cellular, 3 wired; anything else is
// other).
const (
	ClassOther    = "other"
	ClassWiFi     = "wifi"
	ClassCellular = "cellular"
	ClassWired    = "wired"
)

// ClassOf maps a netpath interface type to its class.
func ClassOf(interfaceType int) string {
	switch interfaceType {
	case 1:
		return ClassWiFi
	case 2:
		return ClassCellular
	case 3:
		return ClassWired
	}
	return ClassOther
}

// Counts are the six decayed counts of one interface class.
type Counts struct {
	// TCPBetter and TCPNoBetter count TCP A/B verdicts (TCP at least the trial gain faster, or not).
	TCPBetter   float64 `json:"tcpBetter"`
	TCPNoBetter float64 `json:"tcpNoBetter"`
	// QUICFailed counts sessions where QUIC failed while TCP worked; QUICHealthy sessions where QUIC carried the
	// whole session without a loss suspicion.
	QUICFailed  float64 `json:"quicFailed"`
	QUICHealthy float64 `json:"quicHealthy"`
	// Suspect counts sessions with a loss suspicion but no verdict; Sessions counts every session.
	Suspect  float64 `json:"suspect"`
	Sessions float64 `json:"sessions"`
}

// Outcome is what one session found, for Observe.
type Outcome int

// Outcomes, at most one per session, the strongest found.
const (
	OutcomeNone        Outcome = iota // nothing to learn (a short session, or no QUIC at all)
	OutcomeQUICHealthy                // QUIC carried the session without a suspicion
	OutcomeSuspect                    // a loss suspicion, no verdict
	OutcomeTCPNoBetter                // a TCP A/B found TCP not faster
	OutcomeTCPBetter                  // a TCP A/B found TCP faster
	OutcomeQUICFailed                 // QUIC failed while TCP worked
)

// The rule's fixed constants.
const (
	// Decay multiplies every count of the class at each observed session: an old network's evidence fades within
	// about ten sessions.
	Decay = 0.8
	// MinEvidence is the decayed weight of TCP-favouring sessions (TCPBetter + QUICFailed) needed to presume TCP.
	MinEvidence = 1.5
	// MinShare is the share of TCP-favouring sessions among the decisive ones (verdicts, failures and healthy QUIC
	// sessions) needed to presume TCP.
	MinShare = 0.6
	// maxCount keeps a stored count finite; decay bounds them by 1/(1−Decay) = 5 anyway.
	maxCount = 1 / (1 - Decay)
)

// Observe returns c after one session's outcome: every count decays, then the outcome's count and Sessions grow
// by one. OutcomeNone changes nothing.
func (c Counts) Observe(o Outcome) Counts {
	if o == OutcomeNone {
		return c
	}
	for _, p := range c.fields() {
		*p *= Decay
	}
	switch o {
	case OutcomeQUICHealthy:
		c.QUICHealthy++
	case OutcomeSuspect:
		c.Suspect++
	case OutcomeTCPNoBetter:
		c.TCPNoBetter++
	case OutcomeTCPBetter:
		c.TCPBetter++
	case OutcomeQUICFailed:
		c.QUICFailed++
	}
	c.Sessions++
	return c
}

// PresumeTCP reports whether a tunnel on this class should start on TCP: TCP-favouring sessions weigh at least
// MinEvidence and make at least MinShare of the decisive ones. A presumption is a guess: the wg core keeps it for
// two minutes on the first network only, in 自动 only, and never reports it as a TCP verdict.
func (c Counts) PresumeTCP() bool {
	favour := c.TCPBetter + c.QUICFailed
	decisive := favour + c.TCPNoBetter + c.QUICHealthy
	return favour >= MinEvidence && decisive > 0 && favour >= MinShare*decisive
}

func (c *Counts) fields() []*float64 {
	return []*float64{&c.TCPBetter, &c.TCPNoBetter, &c.QUICFailed, &c.QUICHealthy, &c.Suspect, &c.Sessions}
}

func (c Counts) valid() bool {
	for _, p := range c.fields() {
		if math.IsNaN(*p) || *p < 0 || *p > maxCount+1e-9 {
			return false
		}
	}
	return true
}

// State is the stored form: the counts per interface class, as JSON.
type State map[string]Counts

// maxState bounds a stored state.
const maxState = 1 << 10

// ErrState reports a stored state that is not a valid one; the caller starts again from empty counts.
var ErrState = errors.New("startprior: invalid state")

// Parse reads a stored state. An empty string is the empty state; anything malformed, with an unknown class or a
// count outside [0, 5], is ErrState.
func Parse(s string) (State, error) {
	if s == "" {
		return State{}, nil
	}
	if len(s) > maxState {
		return nil, ErrState
	}
	var st State
	if err := json.Unmarshal([]byte(s), &st); err != nil || st == nil {
		return nil, ErrState
	}
	for class, c := range st {
		switch class {
		case ClassWiFi, ClassCellular, ClassWired, ClassOther:
		default:
			return nil, ErrState
		}
		if !c.valid() {
			return nil, ErrState
		}
	}
	return st, nil
}

// String returns the stored form.
func (st State) String() string {
	data, err := json.Marshal(st)
	if err != nil {
		return ""
	}
	return string(data)
}
