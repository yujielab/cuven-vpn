package rometest

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// exp:udpfec end to end (product client and relay, in-process emulation of a 20 Mbit/s 80 ms path with 10 % random
// loss each way): the client takes the relay's offer up, both directions send repairs once the loss reports raise
// the level, and a real-time echo loses far less than the path. Without the switch the same flow loses about what
// the path does (TestRomeUDPLabRealtime's default arm).
func TestRomeUDPFECRecovers(t *testing.T) {
	if testing.Short() {
		t.Skip("emulation, several seconds")
	}
	labExp(t, "udpfec")
	before := cuventransport.RomeFECCounters.RepairsSent.Load()
	s, link, _ := labSession(t, labPath(0.10), Options{})
	u, err := s.OpenUDP()
	if err != nil {
		t.Fatal(err)
	}
	res := runRealtime(t, u, link, originEcho(t), 250, 1000, 4*time.Second)
	st := s.Stats().UDP
	relayRepairs := cuventransport.RomeFECCounters.RepairsSent.Load() - before
	t.Logf("in-process emulation, %v, udpfec: %v; client %+v; relay repairs %d", labPath(0.10), res, st, relayRepairs)
	if st.FECRepairs == 0 || relayRepairs == 0 {
		t.Fatalf("repairs: client %d, relay %d; want both", st.FECRepairs, relayRepairs)
	}
	if st.FECRecovered == 0 {
		t.Fatal("the client recovered nothing")
	}
	// The path alone loses about 19 % of the round trips; the level takes a moment to rise, so allow some.
	if res.loss() > 0.05 {
		t.Fatalf("%.2f %% of the packets had no echo", res.loss()*100)
	}
}
