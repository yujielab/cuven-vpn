// Package cover schedules cover traffic and randomised keepalives, the
// countermeasures against traffic analysis that the app calls 流量混淆. It
// imports only the standard library, so every other core package may import
// it.
//
// The package holds the logic that does not depend on a carrier: the levels
// and their parameters, the client's cover budget and the per-source data
// ledger, the downstream cover request carried in Cover envelopes, the
// order-preserving delay line and its ReleaseSource, keeper draws, the
// recent-size histogram, and the Cuven Machine Runtime (machine.go,
// validate.go, interp.go): the bounded machine language, its validator and
// interpreter, which decide when cover is scheduled. FRONT episodes, flow
// blunting and adaptive gap filling are its built-in machines v1
// (builtin_v1.go). Every function takes its clock and its random source from
// the caller, so tests are deterministic.
package cover

import (
	"sync"
	"time"
)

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

	mu sync.Mutex
	// started is set once credit has been initialised to the first C0.
	started bool
	// credit is the cover budget in envelope bytes.
	credit float64
	// lastConnect is when the last connect episode started.
	lastConnect time.Time
	connected   bool
}

// NewState returns the state for one profile.
func NewState() *State { return &State{} }
