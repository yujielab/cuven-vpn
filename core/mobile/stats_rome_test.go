package mobile

import (
	"testing"
	"time"
)

// Stats' Rome fields: a Rome session reports its carrier ("q" or "t") and counters; Solomon, and Rome after a switch
// to Solomon, report "" and -1 lost flows.
func TestStatsRomeFields(t *testing.T) {
	fastDrain(t)
	link, _ := strictRelay(t)
	sol := &solomonStandIn{}
	sol.install(t)

	e := NewEngine()
	defer e.Stop()
	if st := e.Stats(); st.RomeCarrier != "" || st.RomeFlowsLost != -1 {
		t.Fatalf("before a start: RomeCarrier %q, RomeFlowsLost %d", st.RomeCarrier, st.RomeFlowsLost)
	}
	if err := e.StartRome(link, 1280, false, false); err != nil {
		t.Fatal(err)
	}
	// With pipelining (built in) StartRome returns once the session request is written; the carrier shows once the
	// 200 installs it.
	st := e.Stats()
	for deadline := time.Now().Add(5 * time.Second); st.RomeCarrier == "" && time.Now().Before(deadline); st = e.Stats() {
		time.Sleep(5 * time.Millisecond)
	}
	if st.RomeCarrier != "q" && st.RomeCarrier != "t" {
		t.Fatalf("Rome: RomeCarrier %q, want q or t", st.RomeCarrier)
	}
	if st.RomeFlowsLost != 0 || st.RomeResumed != 0 || st.RomeFlowsResumed != 0 || st.RomeEarly {
		t.Fatalf("a fresh Rome session's counters: %+v", st)
	}
	if err := e.SetSolomonParams("192.0.2.1:51820", "k", "k", "", "k", 1280, false, false, false, "", "", 0); err != nil {
		t.Fatal(err)
	}
	if err := e.SwitchProtocol(ProtocolSolomon); err != nil {
		t.Fatal(err)
	}
	if st := e.Stats(); st.RomeCarrier != "" || st.RomeFlowsLost != -1 || st.RomeEarly {
		t.Fatalf("on Solomon: RomeCarrier %q, RomeFlowsLost %d, RomeEarly %v", st.RomeCarrier, st.RomeFlowsLost, st.RomeEarly)
	}
}

// Solomon from the start reports no Rome state.
func TestStatsRomeFieldsOnSolomon(t *testing.T) {
	sol := &solomonStandIn{}
	sol.install(t)
	e := NewEngine()
	defer e.Stop()
	if err := e.StartWireGuard("192.0.2.1:51820", "k", "k", "", "k", 1280, false, false, false, "", "", 0); err != nil {
		t.Fatal(err)
	}
	if st := e.Stats(); st.RomeCarrier != "" || st.RomeFlowsLost != -1 {
		t.Fatalf("Solomon: RomeCarrier %q, RomeFlowsLost %d", st.RomeCarrier, st.RomeFlowsLost)
	}
}
