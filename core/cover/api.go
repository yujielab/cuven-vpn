// Package cover schedules cover traffic and randomised keepalives, the
// countermeasures against traffic analysis that the app calls 流量混淆. It
// imports only the standard library, so every other core package may import
// it.
package cover

// Level is the obfuscation level the user chose.
type Level uint8

const (
	// Off keeps the fixed keepalive timers and sends no cover traffic.
	Off Level = 0
	// Balanced is the app default (平衡).
	Balanced Level = 1
	// Strong is the most expensive level (强).
	Strong Level = 2
)

// Valid reports whether l is Off, Balanced or Strong.
func (l Level) Valid() bool { return l <= Strong }

// State is the obfuscation state of one profile that outlives a tunnel: the
// cover budget and the rate limit of connect episodes. The mobile engine keeps
// one per profile for the life of the process, next to the TLS session
// caches, so reconnects and engine restarts do not refill the budget. It is
// safe for concurrent use. A nil *State gives each tunnel a fresh one.
type State struct {
	_ [0]func() // Not comparable; the implementation adds fields.
}

// NewState returns the state for one profile.
func NewState() *State { return &State{} }
