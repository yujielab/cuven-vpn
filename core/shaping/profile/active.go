package profile

import "sync/atomic"

// The 2026-12 Solomon push's switches (each defaults to what is expected to win; the lab turns them off to compare).
var (
	active atomic.Pointer[Profile]
	// relayWire: the relay pads its 1-RTT packets with the profile's down direction.
	relayWire atomic.Bool
)

func init() { relayWire.Store(true) }

// Active returns the profile in use: one set by SetActive, else Builtin.
func Active() *Profile {
	if p := active.Load(); p != nil {
		return p
	}
	p := Builtin()
	active.CompareAndSwap(nil, p)
	return active.Load()
}

// SetActive replaces the profile used by connections made afterwards (nil: Builtin).
func SetActive(p *Profile) { active.Store(p) }

// SetRelayWire turns the relay's profile wire shaping on or off for listeners started afterwards (default on).
func SetRelayWire(on bool) { relayWire.Store(on) }

// RelayWire reports whether relays shape their packets with the profile.
func RelayWire() bool { return relayWire.Load() }
