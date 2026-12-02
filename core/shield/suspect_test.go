package shield

import (
	"bytes"
	"testing"
)

// scoreNames is a stand-in scorer (the real one is tracker.cvnn): names starting "beacon" score high, "maybe" pass
// the pre-threshold only.
func scoreNames(name []byte) int32 {
	switch {
	case bytes.HasPrefix(name, []byte("beacon")):
		return 10 << 16
	case bytes.HasPrefix(name, []byte("maybe")):
		return 2 << 16
	}
	return -5 << 16
}

// beaconFlow sends a hello for name, the server's flight, one small request and a smaller answer, then a FIN pair.
func beaconFlow(t *testing.T, s *Shield, port uint16, name string, answer int) []byte {
	hello := tcpPacket(device4, server4, port, 443, 1, 1, tcpACK, realHello(t, name, false))
	s.Outbound(hello)
	s.Inbound(tcpPacket(server4, device4, 443, port, 1, 1, tcpACK, make([]byte, 3000))) // certificates
	s.Outbound(tcpPacket(device4, server4, port, 443, 1, 1, tcpACK, make([]byte, 600)))  // the beacon
	s.Inbound(tcpPacket(server4, device4, 443, port, 1, 1, tcpACK, make([]byte, answer)))
	s.Outbound(tcpPacket(device4, server4, port, 443, 1, 1, tcpFIN|tcpACK, nil))
	return hello
}

func TestSuspectCountsAndExperimentalBlock(t *testing.T) {
	s, _ := testShield(t, Config{})
	s.SetNameScorer(scoreNames, 1<<16, 8<<16, true)
	beaconFlow(t, s, 55000, "beacon.collector.example", 200)
	beaconFlow(t, s, 55001, "maybe.collector.example", 200)
	beaconFlow(t, s, 55002, "beacon2.collector.example", 50_000) // a big answer: a pooled connection, not a beacon
	beaconFlow(t, s, 55003, "www.example.org", 200)               // scores low
	if st := s.Stats(); st.Suspect != 2 {
		t.Fatalf("suspect %d", st.Suspect)
	}
	// Only the name past the block threshold and seen as a beacon is blocked, from its next connection on.
	next := beaconFlow(t, s, 55004, "beacon.collector.example", 200)
	if next[20+13]&tcpRST == 0 || s.Stats().Categories["suspect"] != 1 {
		t.Fatal("next connection to the beacon name not blocked")
	}
	for i, name := range []string{"maybe.collector.example", "beacon2.collector.example"} {
		if hello := beaconFlow(t, s, uint16(55010+i), name, 200); hello[20+13]&tcpRST != 0 {
			t.Fatalf("%s blocked", name)
		}
	}
	s.Apply(Control{Rev: 1, Clear: true})
	if hello := beaconFlow(t, s, 55020, "beacon.collector.example", 200); hello[20+13]&tcpRST != 0 {
		t.Fatal("清除 kept the decided set")
	}
}

// 高安全模式 never offers the block; never-block names are never followed.
func TestSuspectStrictAndNeverBlock(t *testing.T) {
	strict, _ := testShield(t, Config{Strict: true})
	strict.SetNameScorer(scoreNames, 1<<16, 8<<16, true)
	beaconFlow(t, strict, 55030, "beacon.collector.example", 200)
	if hello := beaconFlow(t, strict, 55031, "beacon.collector.example", 200); hello[20+13]&tcpRST != 0 || strict.Stats().Suspect != 2 {
		t.Fatal("高安全模式 blocked on the model, or stopped counting")
	}
	s, _ := testShield(t, Config{SessionHosts: []string{"beacon.relay.example"}})
	s.SetNameScorer(scoreNames, 1<<16, 8<<16, true)
	beaconFlow(t, s, 55032, "beacon.relay.example", 200)
	if s.Stats().Suspect != 0 {
		t.Fatal("a never-block name was followed")
	}
}
