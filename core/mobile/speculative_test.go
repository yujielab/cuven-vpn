package mobile

import (
	"sync"
	"testing"

	"github.com/yujielab/cuven-vpn/core/wg"
)

// The speculative first flight is off by default, needs the app's remembered grant, and is only ever configured
// where TCP 加速 is in effect: never in 高安全模式 or 智能模式, never off the HTTP/3 carrier.
func TestSpeculativeFirstFlightConfig(t *testing.T) {
	if wg.SpeculativeFirstFlight() {
		t.Fatal("the speculative first flight is on by default")
	}
	if relayGrantedSpeculative.Load() {
		t.Fatal("the app's bit is set by default")
	}
	savedTerm, savedSmart := tcpTermination.Load(), experimentsSmart.Load()
	t.Cleanup(func() {
		tcpTermination.Store(savedTerm)
		experimentsSmart.Store(savedSmart)
		SetRelayGrantedSpeculative(false)
		SetSpeculativeFirstFlight(false)
	})
	tcpTermination.Store(true)
	experimentsSmart.Store(false)
	config := func(https3, highSecurity bool) bool {
		termOn, _ := tcpTermConfig(https3, highSecurity)
		return speculativeConfig(termOn)
	}
	if config(true, false) {
		t.Fatal("configured without the app's bit")
	}
	SetRelayGrantedSpeculative(true)
	SetSpeculativeFirstFlight(true)
	if !wg.SpeculativeFirstFlight() || !config(true, false) {
		t.Fatal("标准模式 on HTTP/3 with the bit: not configured")
	}
	if config(true, true) {
		t.Fatal("configured in 高安全模式")
	}
	if config(false, false) {
		t.Fatal("configured off the HTTP/3 carrier")
	}
	experimentsSmart.Store(true)
	if config(true, false) {
		t.Fatal("configured in 智能模式")
	}
	experimentsSmart.Store(false)
	tcpTermination.Store(false)
	if config(true, false) {
		t.Fatal("configured with TCP 加速 off")
	}
	if NewEngine().RelayGrantedSpeculative() {
		t.Fatal("an idle engine reports a grant")
	}
}

// The app's calls around a start race with the start's own reads: the extension sets the switches (and
// ExperimentalSet the rest) while a start reads them and the app asks the engine for the grant. Run under -race.
func TestSpeculativeSwitchesRace(t *testing.T) {
	savedTerm := tcpTermination.Load()
	t.Cleanup(func() {
		tcpTermination.Store(savedTerm)
		SetRelayGrantedSpeculative(false)
		SetSpeculativeFirstFlight(false)
		setNoTimeWait(false)
	})
	engine := NewEngine()
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			for n := range 200 {
				on := (n+i)%2 == 0
				switch i {
				case 0:
					SetSpeculativeFirstFlight(on)
				case 1:
					SetRelayGrantedSpeculative(on)
				case 2:
					setNoTimeWait(on)
				default:
					termOn, _ := tcpTermConfig(true, false)
					_ = speculativeConfig(termOn)
					_ = engine.RelayGrantedSpeculative()
				}
			}
		})
	}
	wg.Wait()
}
